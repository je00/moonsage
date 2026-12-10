package wst

import (
	"bytes"
	"encoding/binary"
	"errors"
	"syscall"

	"golang.org/x/sys/unix"
)

// sysProcAttr：macOS 没有 Pdeathsig。wstunnel 不另开进程组，留在 moonsaged 那一组里：moonsaged 由 launchd 跑，
// 它一退出（包括被 kill -9），launchd 连同它的进程组一起清掉（AbandonProcessGroup 默认不开），不留孤儿。
// 万一还是留下了（不在 launchd 下跑），重启时 KillLeftover 照进程号文件杀。
func sysProcAttr() *syscall.SysProcAttr { return &syscall.SysProcAttr{} }

// udpListening：macOS 上不看（没有 /proc），照起来后等一下的老办法。
func udpListening(int, string) (ok, supported bool) { return false, false }

// exePath：进程启动时的可执行文件（sysctl kern.procargs2：开头 4 字节 argc，接着是以 0 结尾的路径）。
// 不用 ps -o comm=：路径长了会被截断（11-17 在 mini 上看到只剩目录）。
func exePath(pid int) (string, error) {
	b, err := unix.SysctlRaw("kern.procargs2", pid)
	if err != nil {
		return "", err
	}
	if len(b) < 5 {
		return "", errors.New("kern.procargs2 太短")
	}
	_ = binary.LittleEndian.Uint32(b[:4]) // argc
	p := b[4:]
	if i := bytes.IndexByte(p, 0); i > 0 {
		return string(p[:i]), nil
	}
	return "", errors.New("kern.procargs2 里没有路径")
}
