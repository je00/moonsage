//go:build !linux

package relay

import "net"

func bigBuf(c *net.UDPConn) {
	const size = 7 << 20
	c.SetReadBuffer(size)
	c.SetWriteBuffer(size)
}
