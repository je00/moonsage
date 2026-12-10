package ctl

import (
	"net"

	"golang.org/x/sys/unix"
)

// peerUID 读控制口对端的 uid（LOCAL_PEERCRED）。读不出来是 -1。
func peerUID(c net.Conn) int {
	uc, ok := c.(*net.UnixConn)
	if !ok {
		return -1
	}
	rc, err := uc.SyscallConn()
	if err != nil {
		return -1
	}
	uid := -1
	rc.Control(func(fd uintptr) {
		if x, err := unix.GetsockoptXucred(int(fd), unix.SOL_LOCAL, unix.LOCAL_PEERCRED); err == nil {
			uid = int(x.Uid)
		}
	})
	return uid
}
