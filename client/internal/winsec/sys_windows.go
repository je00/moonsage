package winsec

import (
	"errors"
	"fmt"
	"os"
	"runtime"
	"unsafe"

	"golang.org/x/sys/windows"
)

var (
	modadvapi32                    = windows.NewLazySystemDLL("advapi32.dll")
	procImpersonateNamedPipeClient = modadvapi32.NewProc("ImpersonateNamedPipeClient")
)

// PeerOfPipe 读命名管道对端的令牌（D3）。ImpersonateNamedPipeClient 要先从管道读过数据（ctl.Serve 读完那一行才调），
// 不按 PID 查（没有 PID 复用的竞态）。对端是匿名级连的：取不到令牌，Level 是匿名，RoleOf 当认不出。
//
// 模拟在这个 OS 线程上：锁住线程、读完马上 RevertToSelf。RevertToSelf 失败时不解锁线程：goroutine 带着锁退出，
// Go 运行时会把这个线程整个结束，带着别人身份的线程不会被拿去跑别的 goroutine。
func PeerOfPipe(h windows.Handle) (Peer, error) {
	runtime.LockOSThread()
	reverted := true
	defer func() {
		if reverted {
			runtime.UnlockOSThread()
		}
	}()
	if r, _, e := procImpersonateNamedPipeClient.Call(uintptr(h)); r == 0 {
		return Peer{}, fmt.Errorf("ImpersonateNamedPipeClient：%w", e)
	}
	var tok windows.Token
	err := windows.OpenThreadToken(windows.CurrentThread(), windows.TOKEN_QUERY, true, &tok)
	if rerr := windows.RevertToSelf(); rerr != nil {
		reverted = false
		if err == nil {
			tok.Close()
		}
		return Peer{}, fmt.Errorf("RevertToSelf：%w", rerr)
	}
	if errors.Is(err, windows.ERROR_CANT_OPEN_ANONYMOUS) {
		return Peer{Level: LevelAnonymous}, nil
	}
	if err != nil {
		return Peer{}, fmt.Errorf("OpenThreadToken：%w", err)
	}
	defer tok.Close()
	return peerOfToken(tok)
}

func peerOfToken(tok windows.Token) (Peer, error) {
	var p Peer
	var lvl uint32
	var n uint32
	if err := windows.GetTokenInformation(tok, windows.TokenImpersonationLevel, (*byte)(unsafe.Pointer(&lvl)), 4, &n); err != nil {
		return p, fmt.Errorf("读模拟级别：%w", err)
	}
	p.Level = Level(lvl)
	u, err := tok.GetTokenUser()
	if err != nil {
		return p, err
	}
	p.System = u.User.Sid.String() == SIDSystem
	if p.Restricted, err = tok.IsRestricted(); err != nil {
		return p, fmt.Errorf("读是不是受限令牌：%w", err)
	}
	if p.Integrity, err = integrityOf(tok); err != nil {
		return p, fmt.Errorf("读完整性级别：%w", err)
	}
	gs, err := tok.GetTokenGroups()
	if err != nil {
		return p, err
	}
	for _, g := range gs.AllGroups() {
		if g.Sid.String() != SIDAdmins {
			continue
		}
		switch {
		case g.Attributes&windows.SE_GROUP_USE_FOR_DENY_ONLY != 0:
			p.Admins = GroupDenyOnly
		case g.Attributes&windows.SE_GROUP_ENABLED != 0:
			p.Admins = GroupEnabled
		}
	}
	return p, nil
}

// SDOf 把系统的安全描述符换成 SD（属主、DACL；DACL 逐条读，不经 SDDL 文本）。
func SDOf(sd *windows.SECURITY_DESCRIPTOR) (SD, error) {
	var out SD
	owner, _, err := sd.Owner()
	if err != nil {
		return out, err
	}
	if owner != nil {
		out.Owner = owner.String()
	}
	ctl, _, err := sd.Control()
	if err != nil {
		return out, err
	}
	out.Protected = ctl&windows.SE_DACL_PROTECTED != 0
	acl, _, err := sd.DACL()
	if errors.Is(err, windows.ERROR_OBJECT_NOT_FOUND) || (err == nil && acl == nil) {
		out.NullDACL = true
		return out, nil
	}
	if err != nil {
		return out, err
	}
	for i := uint32(0); i < uint32(acl.AceCount); i++ {
		var ace *windows.ACCESS_ALLOWED_ACE
		if err := windows.GetAce(acl, i, &ace); err != nil {
			return out, err
		}
		t := ace.Header.AceType
		if t != windows.ACCESS_ALLOWED_ACE_TYPE && t != windows.ACCESS_DENIED_ACE_TYPE {
			// 别的类型（带对象的、回调的）这里用不到：当成「谁都能写」，宁可不信
			return out, fmt.Errorf("不认识的 ACE 类型 %d", t)
		}
		sid := (*windows.SID)(unsafe.Pointer(&ace.SidStart))
		out.DACL = append(out.DACL, ACE{Allow: t == windows.ACCESS_ALLOWED_ACE_TYPE, SID: sid.String(),
			Mask: uint32(ace.Mask), InheritOnly: ace.Header.AceFlags&windows.INHERIT_ONLY_ACE != 0,
			Inherited: ace.Header.AceFlags&windows.INHERITED_ACE != 0})
	}
	return out, nil
}

// ErrLink：路径是链接（符号链接、目录联接这类重解析点）。以 SYSTEM 读的东西不跟着走（同 unix 的 O_NOFOLLOW）。
var ErrLink = errors.New("是个链接（重解析点），不跟着读")

// OpenNoFollow 只读打开，不跟链接：路径本身是重解析点就回 ErrLink。目录也打得开（BACKUP_SEMANTICS）。
func OpenNoFollow(path string) (*os.File, error) {
	p, err := windows.UTF16PtrFromString(path)
	if err != nil {
		return nil, err
	}
	h, err := windows.CreateFile(p, windows.GENERIC_READ|windows.READ_CONTROL,
		windows.FILE_SHARE_READ|windows.FILE_SHARE_WRITE|windows.FILE_SHARE_DELETE, nil, windows.OPEN_EXISTING,
		windows.FILE_FLAG_OPEN_REPARSE_POINT|windows.FILE_FLAG_BACKUP_SEMANTICS, 0)
	if err != nil {
		return nil, &os.PathError{Op: "open", Path: path, Err: err}
	}
	var fi windows.ByHandleFileInformation
	if err := windows.GetFileInformationByHandle(h, &fi); err != nil {
		windows.CloseHandle(h)
		return nil, err
	}
	if fi.FileAttributes&windows.FILE_ATTRIBUTE_REPARSE_POINT != 0 {
		windows.CloseHandle(h)
		return nil, ErrLink
	}
	return os.NewFile(uintptr(h), path), nil
}

// SDOfFile 读一个打开着的文件、目录的属主和 DACL。
func SDOfFile(f *os.File) (SD, error) {
	sd, err := windows.GetSecurityInfo(windows.Handle(f.Fd()), windows.SE_FILE_OBJECT,
		windows.OWNER_SECURITY_INFORMATION|windows.DACL_SECURITY_INFORMATION)
	if err != nil {
		return SD{}, err
	}
	return SDOf(sd)
}

// OpenTrusted 打开一个 moonsaged 以 SYSTEM 读的文件（手写例外表、钩子这类，WK4）：不跟链接；得是普通文件；
// 它自己和所在的目录都只有 SYSTEM、管理员改得了（CheckTrusted）。目录也要核：目录谁都能写的话，文件能被换掉。
// 文件不在回 os.ErrNotExist（调用方当空表）。
func OpenTrusted(path string) (*os.File, error) {
	f, err := OpenNoFollow(path)
	if err != nil {
		return nil, err
	}
	fail := func(e error) (*os.File, error) { f.Close(); return nil, e }
	st, err := f.Stat()
	if err != nil {
		return fail(err)
	}
	if !st.Mode().IsRegular() {
		return fail(errors.New("不是普通文件"))
	}
	sd, err := SDOfFile(f)
	if err != nil {
		return fail(err)
	}
	if why := CheckTrusted(sd); why != "" {
		return fail(errors.New(why))
	}
	dir, err := OpenNoFollow(dirOf(path))
	if err != nil {
		return fail(fmt.Errorf("所在的目录：%w", err))
	}
	defer dir.Close()
	dsd, err := SDOfFile(dir)
	if err != nil {
		return fail(err)
	}
	if why := CheckTrusted(dsd); why != "" {
		return fail(errors.New("所在的目录不可信：" + why))
	}
	return f, nil
}

func dirOf(p string) string {
	for i := len(p) - 1; i >= 0; i-- {
		if p[i] == '\\' || p[i] == '/' {
			return p[:i]
		}
	}
	return "."
}

// CheckPath 核一个已有的目录或文件可不可信：不跟链接，只看它自己（整棵树用 CheckInstalledTree）。
func CheckPath(path string) string {
	h, e, err := openEntry(path, 0)
	if err != nil {
		return err.Error()
	}
	windows.CloseHandle(h)
	return CheckInstalled(e)
}

// integrityOf 读令牌的完整性级别：强制标签 SID（S-1-16-x）的最后一段。
func integrityOf(tok windows.Token) (uint32, error) {
	var n uint32
	windows.GetTokenInformation(tok, windows.TokenIntegrityLevel, nil, 0, &n)
	if n == 0 {
		return 0, errors.New("读不出长度")
	}
	b := make([]byte, n)
	if err := windows.GetTokenInformation(tok, windows.TokenIntegrityLevel, &b[0], n, &n); err != nil {
		return 0, err
	}
	sid := (*windows.Tokenmandatorylabel)(unsafe.Pointer(&b[0])).Label.Sid
	c := sid.SubAuthorityCount()
	if c == 0 {
		return 0, errors.New("强制标签没有子授权")
	}
	return sid.SubAuthority(uint32(c) - 1), nil
}
