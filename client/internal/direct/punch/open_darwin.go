package punch

import (
	"net"
	"net/netip"
	"syscall"

	"golang.org/x/sys/unix"
)

var busyCodes = []syscall.Errno{syscall.EADDRINUSE}

// bindIface：macOS 上套接字绑到物理网卡（IP_BOUND_IF、IPV6_BOUND_IF），同 DoH 的写法（killswitch/doh_darwin.go）。
func bindIface(c syscall.RawConn, v6 bool, ifi *net.Interface) error {
	var serr error
	err := c.Control(func(fd uintptr) {
		if v6 {
			serr = unix.SetsockoptInt(int(fd), unix.IPPROTO_IPV6, unix.IPV6_BOUND_IF, ifi.Index)
		} else {
			serr = unix.SetsockoptInt(int(fd), unix.IPPROTO_IP, unix.IP_BOUND_IF, ifi.Index)
		}
	})
	if err != nil {
		return err
	}
	return serr
}

// routeNote：macOS 没有 rp_filter，不查。
func routeNote(netip.Addr, netip.Addr) string { return "" }
