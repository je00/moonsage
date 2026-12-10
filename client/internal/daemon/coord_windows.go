package daemon

import (
	"net"
	"net/netip"

	"moonsage/client/internal/direct"
	"moonsage/client/internal/winudp"
)

// hostRoutes：Windows 上指向 awg1 的 /32 主机路由走 iphlpapi（direct.HostRoutesWindows）。
func hostRoutes() func(iface string, peer netip.Addr, add bool) error {
	return direct.HostRoutesWindows()
}

// listenCoord 开协调口：UDP，只绑在本机隧道地址上。Windows 上 x/net/ipv4 的控制消息没实现，网卡号由 IP_PKTINFO 经 WSARecvMsg
// 交回（winudp）。但 Windows 上它报的是目的地址所在的那张（awg0），不是包真正进来的那张：从 awg1 弱主机收进来的、本机进程发给
// 隧道地址的，都报 awg0（Z9d 上机）。所以协调口照 Classify 认「经 awg0 进来」，分不出入口；Z13c 审查中 2 在 Windows 上靠的是
// 本机进程只能拿本机地址当源（伪造别人要原始套接字、要管理员）、物理网卡上伪造内网源的包有强主机收和 G1 两层挡。
func listenCoord(a netip.AddrPort) (direct.PacketConn, error) {
	c, err := winudp.ListenPktInfo(a)
	if err != nil {
		return nil, err
	}
	return winCoord{c}, nil
}

type winCoord struct{ c *winudp.Conn }

func (w winCoord) ReadFrom(b []byte) (int, netip.AddrPort, string, error) {
	n, from, idx, err := w.c.ReadFrom(b)
	if err != nil {
		return n, from, "", err
	}
	return n, from, ifaceByIndex(idx), nil
}

// ifaceByIndex：网卡号对应的名字（Windows 上是 FriendlyName，Wintun 建的网卡就是建时给的名字）；认不出是空（协调口就丢它）。
func ifaceByIndex(idx int) string {
	if idx <= 0 {
		return ""
	}
	ifi, err := net.InterfaceByIndex(idx)
	if err != nil {
		return ""
	}
	return ifi.Name
}

func (w winCoord) WriteTo(b []byte, to netip.AddrPort) (int, error) {
	return w.c.WriteToUDPAddrPort(b, to)
}
func (w winCoord) Close() error { return w.c.Close() }
