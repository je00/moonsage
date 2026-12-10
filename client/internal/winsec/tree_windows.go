package winsec

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"runtime"
	"unsafe"

	"golang.org/x/sys/windows"
)

// openEntry 不跟链接地打开一项（FILE_FLAG_OPEN_REPARSE_POINT），读它是不是目录、是不是重解析点、属主和 DACL。
// access 另加要的权限（设权限时要 WRITE_DAC、WRITE_OWNER）。调用方关句柄。
func openEntry(path string, access uint32) (windows.Handle, Entry, error) {
	e := Entry{Path: path}
	p, err := windows.UTF16PtrFromString(path)
	if err != nil {
		return 0, e, err
	}
	h, err := windows.CreateFile(p, windows.READ_CONTROL|access,
		windows.FILE_SHARE_READ|windows.FILE_SHARE_WRITE|windows.FILE_SHARE_DELETE, nil, windows.OPEN_EXISTING,
		windows.FILE_FLAG_OPEN_REPARSE_POINT|windows.FILE_FLAG_BACKUP_SEMANTICS, 0)
	if err != nil {
		return 0, e, &os.PathError{Op: "open", Path: path, Err: err}
	}
	var fi windows.ByHandleFileInformation
	if err := windows.GetFileInformationByHandle(h, &fi); err != nil {
		windows.CloseHandle(h)
		return 0, e, err
	}
	e.Dir = fi.FileAttributes&windows.FILE_ATTRIBUTE_DIRECTORY != 0
	e.Reparse = fi.FileAttributes&windows.FILE_ATTRIBUTE_REPARSE_POINT != 0
	e.Links = fi.NumberOfLinks
	sd, err := windows.GetSecurityInfo(h, windows.SE_FILE_OBJECT, windows.OWNER_SECURITY_INFORMATION|windows.DACL_SECURITY_INFORMATION)
	if err != nil {
		windows.CloseHandle(h)
		return 0, e, err
	}
	if e.SD, err = SDOf(sd); err != nil {
		windows.CloseHandle(h)
		return 0, e, err
	}
	return h, e, nil
}

// Walk 不跟链接地读 root 和它下面的每一项。root 不在回 nil、false。重解析点只记它自己，不往里走。
func Walk(root string) ([]Entry, bool, error) {
	h, e, err := openEntry(root, 0)
	if errors.Is(err, os.ErrNotExist) {
		return nil, false, nil
	}
	if err != nil {
		return nil, false, err
	}
	windows.CloseHandle(h)
	out := []Entry{e}
	if !e.Dir || e.Reparse {
		return out, true, nil
	}
	ents, err := os.ReadDir(root)
	if err != nil {
		return out, true, err
	}
	for _, d := range ents {
		sub, _, err := Walk(filepath.Join(root, d.Name()))
		if err != nil {
			return out, true, err
		}
		out = append(out, sub...)
	}
	return out, true, nil
}

// CheckInstalledTree 核装好的一棵树（moonsaged 起来、import、doctor）：每一项都 CheckInstalled。空是可信。
func CheckInstalledTree(root string) string {
	es, ok, err := Walk(root)
	switch {
	case err != nil:
		return err.Error()
	case !ok:
		return root + " 不在"
	}
	return CheckTree(es, CheckInstalled)
}

func sdFrom(sddl string) (*windows.SID, *windows.ACL, *windows.SECURITY_DESCRIPTOR, error) {
	sd, err := windows.SecurityDescriptorFromString(sddl)
	if err != nil {
		return nil, nil, nil, err
	}
	owner, _, err := sd.Owner()
	if err != nil {
		return nil, nil, nil, err
	}
	dacl, _, err := sd.DACL()
	if err != nil {
		return nil, nil, nil, err
	}
	return owner, dacl, sd, nil
}

// SecureTree 是 install 给数据目录、程序目录上权限（审查 B1）：
//  1. 先不跟链接地读整棵树，有一项不是装好的样子（CheckInstalled：别的账户建的、谁的写权限（继承来的也算）、链接、
//     硬链接）就拒，什么都不改；
//  2. root 不在：CreateDirectory 带上安全描述符一次建成；被人抢先建了（已经在）就拒；
//  3. root 在：从上往下，每一项都用不跟链接的句柄重核一遍再 SetSecurityInfo（属主、受保护的 DACL）——先把 root 收紧，
//     别人就不能再往里建东西；目录用 dirSDDL，文件用 fileSDDL。
func SecureTree(root, dirSDDL, fileSDDL string) error {
	es, exists, err := Walk(root)
	if err != nil {
		return err
	}
	if why := CheckTree(es, CheckInstalled); why != "" {
		return fmt.Errorf("%s 装之前就有、不是装好的样子，不能接着用（%s）。确认里面没有要留的，以管理员删掉 %s 再装", root, why, root)
	}
	if !exists {
		return MkdirSecure(root, dirSDDL)
	}
	return secureEntry(root, dirSDDL, fileSDDL)
}

// afterReadDir 是测试用的口子：secureEntry 读完一个目录、往下走之前调（测子项中途消失）。
var afterReadDir = func(string) {}

func secureEntry(path, dirSDDL, fileSDDL string) error {
	h, e, err := openEntry(path, windows.WRITE_DAC|windows.WRITE_OWNER)
	if errors.Is(err, os.ErrNotExist) {
		return nil // 读目录以后它被别的进程删了（升级时）：没了就不用设，跳过（规划 79）
	}
	if err != nil {
		return err
	}
	if why := CheckInstalled(e); why != "" {
		windows.CloseHandle(h)
		return fmt.Errorf("%s：%s", path, why)
	}
	sddl := fileSDDL
	if e.Dir {
		sddl = dirSDDL
	}
	owner, dacl, sd, err := sdFrom(sddl)
	if err == nil {
		err = windows.SetSecurityInfo(h, windows.SE_FILE_OBJECT,
			windows.OWNER_SECURITY_INFORMATION|windows.DACL_SECURITY_INFORMATION|windows.PROTECTED_DACL_SECURITY_INFORMATION,
			owner, nil, dacl, nil)
	}
	runtime.KeepAlive(sd) // owner、dacl 指在 sd 里
	windows.CloseHandle(h)
	if err != nil {
		return fmt.Errorf("设 %s 的权限：%w", path, err)
	}
	if !e.Dir {
		return nil
	}
	ents, err := os.ReadDir(path)
	if errors.Is(err, os.ErrNotExist) {
		return nil
	}
	if err != nil {
		return err
	}
	afterReadDir(path)
	for _, d := range ents {
		if err := secureEntry(filepath.Join(path, d.Name()), dirSDDL, fileSDDL); err != nil {
			return err
		}
	}
	return nil
}

// checkSecureDir：path 是目录、不是链接、只有 SYSTEM、管理员改得了（不跟链接地读）。
func checkSecureDir(path string) error {
	h, e, err := openEntry(path, 0)
	if err != nil {
		return err
	}
	windows.CloseHandle(h)
	if !e.Dir {
		return fmt.Errorf("%s 已经有了、不是目录（是个文件）：以管理员删掉再装", path)
	}
	if why := CheckInstalled(e); why != "" {
		return fmt.Errorf("%s 已经有了、不能用（%s，多半是被别的账户抢先建的）：以管理员删掉再装", path, why)
	}
	return nil
}

// MkdirSecure 建一个目录，安全描述符在建的时候就带上（不先建再改：中间那一下谁都能抢）。已经在了：是装好的、可信的
// 就照用，不然拒（多半是被人抢先建了）。上一级要已经在。
func MkdirSecure(path, sddl string) error {
	_, _, sd, err := sdFrom(sddl)
	if err != nil {
		return err
	}
	p, err := windows.UTF16PtrFromString(path)
	if err != nil {
		return err
	}
	sa := windows.SecurityAttributes{Length: uint32(unsafe.Sizeof(windows.SecurityAttributes{})), SecurityDescriptor: sd}
	err = windows.CreateDirectory(p, &sa)
	runtime.KeepAlive(sd)
	if errors.Is(err, windows.ERROR_ALREADY_EXISTS) {
		return checkSecureDir(path)
	}
	if err != nil {
		return fmt.Errorf("建 %s：%w", path, err)
	}
	return nil
}
