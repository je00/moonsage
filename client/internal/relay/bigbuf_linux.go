package relay

import (
	"net"
	"syscall"
)

// bigBuf 照 amneziawg-go 把收发缓冲区设成 7 MB（SO_RCVBUFFORCE 要 root），不行退回普通设置。
func bigBuf(c *net.UDPConn) {
	const size = 7 << 20
	rc, err := c.SyscallConn()
	if err == nil {
		forced := true
		rc.Control(func(fd uintptr) {
			if syscall.SetsockoptInt(int(fd), syscall.SOL_SOCKET, syscall.SO_RCVBUFFORCE, size) != nil ||
				syscall.SetsockoptInt(int(fd), syscall.SOL_SOCKET, syscall.SO_SNDBUFFORCE, size) != nil {
				forced = false
			}
		})
		if forced {
			return
		}
	}
	c.SetReadBuffer(size)
	c.SetWriteBuffer(size)
}
