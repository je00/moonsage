//go:build !windows

package daemon

import (
	"fmt"
	"net"
	"net/netip"
	"runtime"

	"golang.org/x/net/ipv4"

	"moonsage/client/internal/awgext"
	"moonsage/client/internal/direct"
)

// hostRoutes：指向 awg1 的 /32 主机路由，Linux 用 ip、macOS 用 route（direct.HostRoutes 拼命令）。
func hostRoutes() func(iface string, peer netip.Addr, add bool) error {
	return direct.HostRoutes(runtime.GOOS, awgext.Exec)
}

// listenCoord 开协调口：UDP，只绑在本机隧道地址上（外面的网卡上不开）。每个包带上从哪张网卡进来（IP_PKTINFO、IP_RECVIF，
// x/net/ipv4 按平台挑），协调口只认经 awg0、awg1 进来的（Z13c 审查中 2）。
func listenCoord(a netip.AddrPort) (direct.PacketConn, error) {
	c, err := net.ListenUDP("udp4", net.UDPAddrFromAddrPort(a))
	if err != nil {
		return nil, err
	}
	p := ipv4.NewPacketConn(c)
	if err := p.SetControlMessage(ipv4.FlagInterface, true); err != nil {
		c.Close()
		return nil, fmt.Errorf("协调口认不了入口网卡：%w", err)
	}
	return &udpConn{c: c, p: p}, nil
}

type udpConn struct {
	c *net.UDPConn
	p *ipv4.PacketConn
}

func (u *udpConn) ReadFrom(b []byte) (int, netip.AddrPort, string, error) {
	n, cm, src, err := u.p.ReadFrom(b)
	if err != nil {
		return n, netip.AddrPort{}, "", err
	}
	ua, _ := src.(*net.UDPAddr)
	if ua == nil {
		return n, netip.AddrPort{}, "", nil
	}
	return n, ua.AddrPort(), ifaceName(cm), nil
}

// ifaceName：包从哪张网卡进来；认不出是空（协调口就丢它）。
func ifaceName(cm *ipv4.ControlMessage) string {
	if cm == nil || cm.IfIndex <= 0 {
		return ""
	}
	ifi, err := net.InterfaceByIndex(cm.IfIndex)
	if err != nil {
		return ""
	}
	return ifi.Name
}

func (u *udpConn) WriteTo(b []byte, to netip.AddrPort) (int, error) {
	return u.c.WriteToUDPAddrPort(b, to)
}

func (u *udpConn) Close() error { return u.c.Close() }
