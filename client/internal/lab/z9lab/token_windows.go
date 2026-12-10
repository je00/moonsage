//go:build lab

// 令牌、UDP 绑定、控制口那几件（Z9a 第 2–4 件）：whoami、ringbind、pipe-serve、pipe-call。

package main

import (
	"errors"
	"fmt"
	"net"
	"net/netip"
	"os"
	"os/exec"
	"syscall"
	"time"
	"unsafe"

	"github.com/amnezia-vpn/amneziawg-go/conn"
	"golang.org/x/sys/windows"

	"moonsage/client/internal/ctl"
	"moonsage/client/internal/winsec"
)

func whoami() error {
	t := windows.GetCurrentProcessToken()
	u, err := t.GetTokenUser()
	if err != nil {
		return err
	}
	gs, err := t.GetTokenGroups()
	if err != nil {
		return err
	}
	admins := "没有"
	for _, g := range gs.AllGroups() {
		if g.Sid.String() == winsec.SIDAdmins {
			switch {
			case g.Attributes&windows.SE_GROUP_USE_FOR_DENY_ONLY != 0:
				admins = "deny-only"
			case g.Attributes&windows.SE_GROUP_ENABLED != 0:
				admins = "启用"
			}
		}
	}
	il := "?"
	var n uint32
	windows.GetTokenInformation(t, windows.TokenIntegrityLevel, nil, 0, &n)
	if n > 0 {
		b := make([]byte, n)
		if windows.GetTokenInformation(t, windows.TokenIntegrityLevel, &b[0], n, &n) == nil {
			tml := (*windows.Tokenmandatorylabel)(unsafe.Pointer(&b[0]))
			il = tml.Label.Sid.String()
		}
	}
	fmt.Printf("用户 %s；Administrators %s；完整性 %s；提权 %v\n", u.User.Sid.String(), admins, il, t.IsElevated())
	return nil
}

// ringbind：本地起一个 UDP 回显口（127.0.0.1），两种收发层各开一个、往回显口发一包、等回来。
func ringbind() error {
	echo, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		return err
	}
	defer echo.Close()
	go func() {
		buf := make([]byte, 2048)
		for {
			n, from, err := echo.ReadFromUDP(buf)
			if err != nil {
				return
			}
			echo.WriteToUDP(buf[:n], from)
		}
	}()
	dst := echo.LocalAddr().(*net.UDPAddr)
	for name, b := range map[string]conn.Bind{"WinRingBind": conn.NewWinRingBind(), "StdNetBind": conn.NewStdNetBind()} {
		fmt.Printf("%s：%s\n", name, tryBind(b, dst))
	}
	return nil
}

func tryBind(b conn.Bind, dst *net.UDPAddr) string {
	fns, port, err := b.Open(0)
	if err != nil {
		return "开不了：" + err.Error()
	}
	defer b.Close()
	ep, err := b.ParseEndpoint(netip.AddrPortFrom(netip.MustParseAddr("127.0.0.1"), uint16(dst.Port)).String())
	if err != nil {
		return "认不了对端：" + err.Error()
	}
	got := make(chan string, 1)
	for _, fn := range fns {
		go func(fn conn.ReceiveFunc) {
			bufs := [][]byte{make([]byte, 2048)}
			sizes := []int{0}
			eps := []conn.Endpoint{nil}
			n, err := fn(bufs, sizes, eps)
			if err != nil || n == 0 {
				return
			}
			got <- string(bufs[0][:sizes[0]])
		}(fn)
	}
	if err := b.Send([][]byte{[]byte("z9-hello")}, ep); err != nil {
		return fmt.Sprintf("本地口 %d，发不出：%v", port, err)
	}
	select {
	case s := <-got:
		return fmt.Sprintf("本地口 %d，收回 %q", port, s)
	case <-time.After(3 * time.Second):
		return fmt.Sprintf("本地口 %d，3 秒没收回", port)
	}
}

func pipeServe(name string) error {
	l, err, permErr := ctl.Listen(name)
	if err != nil {
		return err
	}
	fmt.Printf("在听 %s（权限：%v）\n", name, permErr)
	ctl.Serve(l, func(r ctl.Request) ctl.Response {
		msg := fmt.Sprintf("认成了：FromRoot=%v（命令 %s）", r.FromRoot(), r.Cmd)
		fmt.Println(msg)
		return ctl.Response{Msg: msg}
	})
	return nil
}

func pipeCall(name, cmd string) error {
	r, err := ctl.Call(name, ctl.Request{Cmd: cmd})
	if err != nil {
		return err
	}
	fmt.Println("回话：", r.Msg)
	return nil
}

var procCreateRestrictedToken = windows.NewLazySystemDLL("advapi32.dll").NewProc("CreateRestrictedToken")

// limited <程序> [参数…]：用本进程的令牌拼一个受限令牌（管理员组改成只拒绝、去掉特权、完整性降到中，同 UAC 下没提权），
// 拿它起子进程、等它跑完（审查二轮清单第 7 条：普通程序绑不绑得上 68、546）。SSH 进来是完整令牌、没有链接的受限令牌，
// 控制台会话没人登录时计划任务 Interactive 也跑不起来，所以自己拼。
func limited(args []string) error {
	if len(args) == 0 {
		return errors.New("要给程序")
	}
	var tok windows.Token
	if err := windows.OpenProcessToken(windows.CurrentProcess(), windows.TOKEN_DUPLICATE|windows.TOKEN_QUERY|windows.TOKEN_ASSIGN_PRIMARY|windows.TOKEN_ADJUST_DEFAULT, &tok); err != nil {
		return err
	}
	defer tok.Close()
	admins, err := windows.CreateWellKnownSid(windows.WinBuiltinAdministratorsSid)
	if err != nil {
		return err
	}
	disable := []windows.SIDAndAttributes{{Sid: admins}}
	var rt windows.Token
	const disableMaxPrivilege = 0x1
	if r, _, e := procCreateRestrictedToken.Call(uintptr(tok), disableMaxPrivilege, 1, uintptr(unsafe.Pointer(&disable[0])), 0, 0, 0, 0,
		uintptr(unsafe.Pointer(&rt))); r == 0 {
		return fmt.Errorf("CreateRestrictedToken：%w", e)
	}
	defer rt.Close()
	medium, err := windows.StringToSid("S-1-16-8192")
	if err != nil {
		return err
	}
	tml := windows.Tokenmandatorylabel{Label: windows.SIDAndAttributes{Sid: medium, Attributes: windows.SE_GROUP_INTEGRITY}}
	if err := windows.SetTokenInformation(rt, windows.TokenIntegrityLevel, (*byte)(unsafe.Pointer(&tml)), tml.Size()); err != nil {
		return fmt.Errorf("完整性降到中：%w", err)
	}
	cmd := exec.Command(args[0], args[1:]...)
	cmd.SysProcAttr = &syscall.SysProcAttr{Token: syscall.Token(rt)}
	cmd.Stdout, cmd.Stderr = os.Stdout, os.Stderr
	return cmd.Run()
}
