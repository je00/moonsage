package winnet

import (
	"fmt"
	"net"
	"net/netip"
	"slices"
	"sort"
	"strings"
)

// Route 是系统路由表里的一条（Windows 上由 RoutesV4 读，winnet_windows.go）：目的前缀和出口网卡名（alias）。
type Route struct {
	Dst   netip.Prefix
	Iface string
}

// Taken 认出内网被别人占着（Z9e 方案 E6 第 3 条，审查 M2、第二轮低 4）：一条路由落在内网网段里面（前缀长度不短于网段），
// 出口不是 ours 里的网卡。Meta 拆 0.0.0.0/0 拆出来的大段（比网段短）、网段外的、我们自己网卡上的都不算。回给人看的那句，
// 没有是空。「我们的隧道地址在别的网卡上」不归这里（那是网卡没起来，awgemb.AddrBusyError）：调用方那时不问它。
func Taken(routes []Route, nets []netip.Prefix, ours []string) string {
	var says []string
	for _, n := range nets {
		if !n.Addr().Is4() {
			continue
		}
		n = n.Masked()
		var who []string
		for _, r := range routes {
			if r.Dst.Bits() < n.Bits() || !n.Contains(r.Dst.Addr()) || slices.Contains(ours, r.Iface) || slices.Contains(who, r.Iface) {
				continue
			}
			who = append(who, r.Iface)
		}
		if len(who) == 0 {
			continue
		}
		sort.Strings(who)
		says = append(says, fmt.Sprintf("内网 %s 被网卡 %s 占着（多半是 AmneziaWG 或别的 WireGuard 隧道开着）：先在 AmneziaWG 里断开它",
			n, strings.Join(who, "、")))
	}
	return strings.Join(says, "；")
}

// isOurs 认一张名字和 skip 一样的网卡是不是真是我们那张（Windows 上核固定 GUID，winnet_windows.go；别处只看名字）。
var isOurs = func(net.Interface) bool { return true }

// Logf 记不致命的事（daemon 接上它的日志；setup 里不接，不记）。
var Logf = func(string) {}

// InterfacesWith 是配着 addr 的网卡名（skip 那张不算；net.Interfaces，Windows 上网卡名就是「网络连接」里的名字）。
// import 拒装（setup）和 moonsaged 不起网卡（Net.AddrBusy）用这同一个判法（Z9e 第二轮低 9）。
// 跳过自己那张时名字不分大小写（Windows 的网卡名不分），并且要真是我们那张（isOurs）：别人的隧道也叫 MoonSage 时照算占着
// （Z9e 独立审查低 7）。
func InterfacesWith(addr netip.Addr, skip string) []string {
	ifs, err := net.Interfaces()
	if err != nil {
		return nil
	}
	var out []string
	for _, ifc := range ifs {
		if skip != "" && strings.EqualFold(ifc.Name, skip) && isOurs(ifc) {
			continue
		}
		addrs, _ := ifc.Addrs()
		for _, a := range addrs {
			if n, ok := a.(*net.IPNet); ok {
				if x, ok := netip.AddrFromSlice(n.IP); ok && x.Unmap() == addr.Unmap() {
					out = append(out, ifc.Name)
					break
				}
			}
		}
	}
	return out
}

// AddrBusy 实现 awgemb.AddrChecker：建设备之前查隧道地址在不在别的网卡上。
func (n *Net) AddrBusy(addr netip.Addr, skip string) []string { return InterfacesWith(addr, skip) }
