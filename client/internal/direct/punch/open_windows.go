package punch

import (
	"net"
	"net/netip"
	"syscall"

	"golang.org/x/sys/windows"
)

// busyCodes：Windows 上「地址已占用」是 WSAEADDRINUSE（10048）；绑到系统保留的端口段回 WSAEACCES（10013）。
var busyCodes = []syscall.Errno{windows.WSAEADDRINUSE, windows.WSAEACCES}

// Windows 的套接字选项（ws2ipdef.h），x/sys 里没有。
const (
	ipUnicastIf   = 31 // IP_UNICAST_IF：值是网络字节序的网卡号
	ipv6UnicastIf = 31 // IPV6_UNICAST_IF：值是主机字节序的网卡号
)

// bindIface：Windows 上套接字绑到候选地址所在的网卡（IP_UNICAST_IF、IPV6_UNICAST_IF，同 amneziawg-go 的
// BindSocketToInterface4/6，Z9 方案 D11）：mihomo 的 TUN 在 Meta 上加了 0.0.0.0/0，没绑的包会被带进 mihomo，
// NAT 映射就成了它的。回环（只在离线题里）不绑。
func bindIface(c syscall.RawConn, v6 bool, ifi *net.Interface) error {
	if ifi.Flags&net.FlagLoopback != 0 {
		return nil
	}
	var serr error
	err := c.Control(func(fd uintptr) {
		h := windows.Handle(fd)
		if v6 {
			serr = windows.SetsockoptInt(h, windows.IPPROTO_IPV6, ipv6UnicastIf, ifi.Index)
		} else {
			serr = windows.SetsockoptInt(h, windows.IPPROTO_IP, ipUnicastIf, unicastIfV4(ifi.Index))
		}
	})
	if err != nil {
		return err
	}
	return serr
}

// routeNote：Windows 没有 rp_filter，不查。
func routeNote(netip.Addr, netip.Addr) string { return "" }
