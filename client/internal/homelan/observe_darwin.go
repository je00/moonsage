package homelan

import (
	"fmt"
	"net"
	"net/netip"
	"syscall"

	"golang.org/x/net/route"
)

// Observe 在进程内读一次内核的 IPv4 路由表（sysctl NET_RT_DUMP，邻居表项也在里面），取默认网关、它的 MAC 和
// 那张网卡上的 IPv4 地址。不起外部命令，不发包。
func Observe() (Obs, error) {
	rib, err := route.FetchRIB(syscall.AF_INET, route.RIBTypeRoute, 0)
	if err != nil {
		return Obs{}, fmt.Errorf("读不了路由表：%w", err)
	}
	return observeRIB(rib, func(index int) (string, []netip.Addr, error) {
		ifc, err := net.InterfaceByIndex(index)
		if err != nil {
			return "", nil, err
		}
		addrs, err := ifc.Addrs()
		if err != nil {
			return "", nil, err
		}
		return ifc.Name, ipv4Addrs(addrs), nil
	})
}
