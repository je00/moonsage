package winudp

import (
	"fmt"
	"net"
	"net/netip"

	"golang.org/x/sys/windows"
)

// ListenPktInfo 开一个绑在 a 上的 UDP 套接字，打开 IP_PKTINFO：之后 ReadFrom 交回包从哪张网卡进来（网卡号）。
func ListenPktInfo(a netip.AddrPort) (*Conn, error) {
	c, err := net.ListenUDP("udp4", net.UDPAddrFromAddrPort(a))
	if err != nil {
		return nil, err
	}
	rc, err := c.SyscallConn()
	if err != nil {
		c.Close()
		return nil, err
	}
	var serr error
	if err := rc.Control(func(fd uintptr) {
		serr = windows.SetsockoptInt(windows.Handle(fd), ipprotoIP, ipPktinfo, 1)
	}); err != nil {
		serr = err
	}
	if serr != nil {
		c.Close()
		return nil, fmt.Errorf("设不了 IP_PKTINFO：%w", serr)
	}
	return &Conn{UDPConn: c}, nil
}

// Conn 是带 IP_PKTINFO 的 UDP 套接字。
type Conn struct{ *net.UDPConn }

// ReadFrom 收一个包：长度、来源、从哪张网卡进来（网卡号，认不出是 0）。
func (c *Conn) ReadFrom(b []byte) (int, netip.AddrPort, int, error) {
	oob := make([]byte, OOBSize)
	n, oobn, _, from, err := c.ReadMsgUDPAddrPort(b, oob)
	if err != nil {
		return n, from, 0, err
	}
	return n, from, IfIndex(oob[:oobn]), nil
}
