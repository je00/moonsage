package ctl

import (
	"errors"
	"fmt"
	"net"
	"os"
	"time"

	"github.com/amnezia-vpn/amneziawg-go/ipc/namedpipe"
	"golang.org/x/sys/windows"

	"moonsage/client/internal/winpaths"
	"moonsage/client/internal/winsec"
)

// DefaultSocket 是默认的控制口：命名管道（Z9 方案 D3）。
const DefaultSocket = winpaths.Pipe

// SetSocketPerms：管道的权限在建的时候就带上（winsec.PipeSDDL），这里没有要做的。
func SetSocketPerms(string) error { return nil }

// listen 建命名管道。属主写 SYSTEM：以服务身份跑时就是它；从提权的控制台起（排查）时系统可能不让把属主设成 SYSTEM
// （ERROR_INVALID_OWNER），那就去掉属主那一段（属主是建它的管理员）再建一次，第三个返回值说一声。
func listen(path string) (net.Listener, error, error) {
	l, err := listenSDDL(path, winsec.PipeSDDL)
	if errors.Is(err, windows.ERROR_INVALID_OWNER) {
		l, err = listenSDDL(path, winsec.PipeSDDL[len("O:SY"):])
		if err == nil {
			return l, nil, errors.New("管道的属主设不成 SYSTEM（不是以服务身份跑），属主是建它的账户")
		}
	}
	return l, err, nil
}

func listenSDDL(path, sddl string) (net.Listener, error) {
	sd, err := windows.SecurityDescriptorFromString(sddl)
	if err != nil {
		return nil, err
	}
	return (&namedpipe.ListenConfig{SecurityDescriptor: sd}).Listen(path)
}

// dial 连控制口。按 SECURITY_IDENTIFICATION 级别连：库里的拨号用的是匿名级，服务端取不到身份，什么命令都会被拒（D3）。
// 连上以后核管道的属主是 SYSTEM 或 Administrators：普通用户抢先建的同名管道（不带 ProtectedPrefix 时）属主是它自己，
// 不把问话（含登记码这类回话）交给它。
func dial(path string, timeout time.Duration) (net.Conn, error) {
	p, err := windows.UTF16PtrFromString(path)
	if err != nil {
		return nil, err
	}
	deadline := time.Now().Add(timeout)
	var h windows.Handle
	for {
		h, err = windows.CreateFile(p, windows.GENERIC_READ|windows.GENERIC_WRITE, 0, nil, windows.OPEN_EXISTING,
			windows.FILE_FLAG_OVERLAPPED|windows.SECURITY_SQOS_PRESENT|windows.SECURITY_IDENTIFICATION, 0)
		if err == nil {
			break
		}
		if errors.Is(err, windows.ERROR_ACCESS_DENIED) {
			return nil, fmt.Errorf("请用 Administrators 组的账户访问 MoonSage 控制口：%w", err)
		}
		if err != windows.ERROR_PIPE_BUSY || time.Now().After(deadline) {
			return nil, &os.PathError{Op: "open", Path: path, Err: err}
		}
		time.Sleep(10 * time.Millisecond)
	}
	if err := checkPipeOwner(h); err != nil {
		windows.CloseHandle(h)
		return nil, err
	}
	// Go 1.25 起 os.NewFile 认重叠 I/O 的句柄：读写不占线程，SetDeadline 管用
	return pipeConn{File: os.NewFile(uintptr(h), path), path: path}, nil
}

func checkPipeOwner(h windows.Handle) error {
	sd, err := windows.GetSecurityInfo(h, windows.SE_KERNEL_OBJECT, windows.OWNER_SECURITY_INFORMATION)
	if err != nil {
		return fmt.Errorf("读不了控制口的属主：%w", err)
	}
	owner, _, err := sd.Owner()
	if err != nil || owner == nil {
		return errors.New("读不了控制口的属主")
	}
	if s := owner.String(); s != winsec.SIDSystem && s != winsec.SIDAdmins {
		return fmt.Errorf("控制口的属主是 %s，不是 SYSTEM 或 Administrators：不是 moonsaged 建的，不连", s)
	}
	return nil
}

type pipeAddr string

func (a pipeAddr) Network() string { return "pipe" }
func (a pipeAddr) String() string  { return string(a) }

type pipeConn struct {
	*os.File
	path string
}

func (c pipeConn) LocalAddr() net.Addr  { return pipeAddr(c.path) }
func (c pipeConn) RemoteAddr() net.Addr { return pipeAddr(c.path) }
