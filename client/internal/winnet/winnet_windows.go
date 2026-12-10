// Package winnet 给 Windows 上内嵌驱动建的 Wintun 网卡配地址、MTU、路由（Z9 方案 D4），实现 awgemb.Net。
// 走 iphlpapi（internal/winipcfg），不用 netsh：netsh 的输出是本地化的。
//
// 内网网段照 macOS 拆两条 /25 挂在 AWG 网卡上（Z9e 方案 E6 第 2 条）：Windows 先比前缀长短、再比 metric，别人（AmneziaWG）
// 整段 /24 挂在它网卡上、metric 0 时，不拆的话不绑地址的包走它（97 上机）。「moonsaged 不在时不外泄」由 WFP 的 G 组管（D6），
// 不靠黑洞路由：Guard 交给 GuardFn（daemon 接上 WFP）。
package winnet

import (
	"context"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"time"
	"unsafe"

	"golang.org/x/sys/windows"

	"moonsage/client/internal/awgemb"
	"moonsage/client/internal/winipcfg"
	"moonsage/client/internal/winpaths"
)

var (
	modiphlpapi                     = windows.NewLazySystemDLL("iphlpapi.dll")
	procConvertInterfaceAliasToLuid = modiphlpapi.NewProc("ConvertInterfaceAliasToLuid")
)

// awg0GUID 是我们 awg0 那张 Wintun 的固定 GUID（winpaths.TunnelGUID）。
var awg0GUID, _ = windows.GUIDFromString(winpaths.TunnelGUID)

func init() {
	// Windows 上「名字叫 MoonSage 的那张是不是我们的」按固定 GUID 认（Z9e 独立审查低 7）：别人的隧道也取名 MoonSage 时照算占着
	isOurs = func(ifc net.Interface) bool {
		luid, err := winipcfg.LUIDFromIndex(uint32(ifc.Index))
		var g *windows.GUID
		if err == nil {
			g, err = luid.GUID()
		}
		if err != nil {
			// 读不到 GUID：按名字算是我们的（复看 N7：不然自己那张会被当成占着），记一句
			Logf(fmt.Sprintf("读不到网卡 %s 的 GUID（%v），按名字当成我们的", ifc.Name, err))
			return true
		}
		return *g == awg0GUID
	}
}

// LUIDOf 按网卡名（Wintun 建的网卡名就是它的 alias）找 LUID。
func LUIDOf(name string) (winipcfg.LUID, error) {
	p, err := windows.UTF16PtrFromString(name)
	if err != nil {
		return 0, err
	}
	var luid winipcfg.LUID
	if r, _, _ := procConvertInterfaceAliasToLuid.Call(uintptr(unsafe.Pointer(p)), uintptr(unsafe.Pointer(&luid))); r != 0 {
		return 0, fmt.Errorf("找不到网卡 %s：%w", name, windows.Errno(r))
	}
	return luid, nil
}

// Configure 配地址（只留这一个 IPv4）、MTU，把内网网段挂到这张网卡上（metric 0，下一跳空）。
// 刚开机时 iphlpapi 可能还认不出新网卡（ERROR_NOT_FOUND），照 wireguard-windows 隔 1 秒重试，最多 15 次。
func (n *Net) Configure(ctx context.Context, iface string, addr netip.Prefix, mtu int, routes []netip.Prefix) error {
	var err error
	for try := 0; try < 15; try++ {
		if try > 0 {
			select {
			case <-ctx.Done():
				return ctx.Err()
			case <-time.After(time.Second):
			}
		}
		err = n.configure(iface, addr, mtu, routes)
		if !errors.Is(err, windows.ERROR_NOT_FOUND) {
			return err
		}
		n.log(fmt.Sprintf("给 %s 配地址时系统还认不出这张网卡（%v），1 秒后再试", iface, err))
	}
	return err
}

func (n *Net) configure(iface string, addr netip.Prefix, mtu int, routes []netip.Prefix) error {
	luid, err := LUIDOf(iface)
	if err != nil {
		return err
	}
	addr = AddrPrefix(addr, routes) // 配成内网网段的长度：/32 时回来的包被当成不是发给本机的
	if err := luid.SetIPAddressesForFamily(windows.AF_INET, []netip.Prefix{addr}); err != nil {
		if errors.Is(err, windows.ERROR_OBJECT_ALREADY_EXISTS) || errors.Is(err, windows.ERROR_ALREADY_EXISTS) {
			// 查完到配之间地址被别人抢了（97 上机：AmneziaWG 先起时就是这一句）：同 awgemb 建设备之前查到的那种错
			return &awgemb.AddrBusyError{Addr: addr.Addr(), Ifaces: InterfacesWith(addr.Addr(), iface)}
		}
		return fmt.Errorf("配地址 %s：%w", addr, err)
	}
	// 网段拆两半加（系统配地址时按地址自建的那条整段前缀路由留着，比两半短，不碍事），已经有了不算错。
	// 不用 SetRoutesForFamily：它先清掉网卡上全部路由再加，清系统那条时报 ERROR_NOT_FOUND（Z9a 上机碰到）。
	for _, r := range HalfRoutes(routes) {
		if err := luid.AddRoute(r, netip.IPv4Unspecified(), 0); err != nil && !errors.Is(err, windows.ERROR_OBJECT_ALREADY_EXISTS) {
			return fmt.Errorf("加内网路由 %s：%w", r, err)
		}
	}
	ifaceMu.Lock() // 和弱主机设置（Runner 那个 goroutine）的读改写错开（审查低 5）
	ipif, err := luid.IPInterface(windows.AF_INET)
	if err != nil {
		ifaceMu.Unlock()
		return err
	}
	ipif.RouterDiscoveryBehavior = winipcfg.RouterDiscoveryDisabled
	ipif.DadTransmits = 0
	ipif.ManagedAddressConfigurationSupported = false
	ipif.OtherStatefulConfigurationSupported = false
	if mtu > 0 {
		ipif.NLMTU = uint32(mtu)
	}
	err = ipif.Set()
	ifaceMu.Unlock()
	if err != nil {
		return fmt.Errorf("设 MTU：%w", err)
	}
	// 网卡有了：按它的 LUID 把转发那层的放行加上（Guard 在建网卡之前跑，那时还不知道 LUID）。加不上只记一句，
	// 隧道照用：拦的那条早加上了，缺的只是「转发到我们网卡」的放行。
	n.configured(routes, uint64(luid))
	return nil
}

// Remove 撤掉挂在这张网卡上的内网路由。网卡关掉（Wintun 跟着进程没了）时路由本来就跟着没了；这里是 link down 这类
// 网卡还在、要下线的时候。尽力而为，不报错。
func (n *Net) Remove(ctx context.Context, iface string, routes []netip.Prefix) {
	n.removed(ctx) // 网卡要下线了：转发那层按 LUID 的放行跟着撤（复审 L2：link down、Restart 期间原来一直留着）
	luid, err := LUIDOf(iface)
	if err != nil {
		return
	}
	for _, r := range HalfRoutes(routes) {
		luid.DeleteRoute(r, netip.IPv4Unspecified())
	}
}

// RoutesV4 读系统的 IPv4 路由表（目的前缀、出口网卡名），给 Taken 认「内网被别人占着」。网卡名读不到的那条照 LUID 写成数字。
func RoutesV4() ([]Route, error) {
	rows, err := winipcfg.GetIPForwardTable2(windows.AF_INET)
	if err != nil {
		return nil, fmt.Errorf("读路由表：%w", err)
	}
	names := map[winipcfg.LUID]string{}
	out := make([]Route, 0, len(rows))
	for i := range rows {
		l := rows[i].InterfaceLUID
		name, ok := names[l]
		if !ok {
			if row, err := l.Interface(); err == nil {
				name = row.Alias()
			} else {
				name = fmt.Sprintf("LUID %d", uint64(l))
			}
			names[l] = name
		}
		out = append(out, Route{Dst: rows[i].DestinationPrefix.Prefix(), Iface: name})
	}
	return out, nil
}
