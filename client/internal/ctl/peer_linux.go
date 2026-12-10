package ctl

import (
	"net"
	"syscall"
)

// peerUID 读控制口对端的 uid（SO_PEERCRED）。读不出来是 -1。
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
		if u, err := syscall.GetsockoptUcred(int(fd), syscall.SOL_SOCKET, syscall.SO_PEERCRED); err == nil {
			uid = int(u.Uid)
		}
	})
	return uid
}
