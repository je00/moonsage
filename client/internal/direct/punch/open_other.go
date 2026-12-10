//go:build !darwin && !linux && !windows

package punch

import (
	"net"
	"net/netip"
	"syscall"
)

var busyCodes = []syscall.Errno{syscall.EADDRINUSE}

// bindIface：别的平台（只给离线编译）不另绑网卡。
func bindIface(syscall.RawConn, bool, *net.Interface) error { return nil }

// routeNote：别的平台不查（rp_filter 是 Linux 的）。
func routeNote(netip.Addr, netip.Addr) string { return "" }
