package winnet

import (
	"net"
	"net/netip"
	"slices"
	"strings"
	"testing"
)

// Z9e（方案 E6 第 2 条，审查 L2）：内网网段在 Windows 上也拆两条 /25 挂到我们网卡上：别人整段 /24（metric 0）占着时，
// 不绑地址的包按最长前缀走我们。只拆加路由这一步：地址照旧配成 /24，G、S 两组照旧按 AllowedIPs。
func TestHalfRoutes(t *testing.T) {
	in := []netip.Prefix{
		netip.MustParsePrefix("10.99.0.0/24"),
		netip.MustParsePrefix("10.20.0.7/24"), // 没掩干净的照掩
		netip.MustParsePrefix("10.30.0.5/32"), // 主机路由不拆
		netip.MustParsePrefix("fd00::/64"),    // IPv6 不归这里（Configure 只加 IPv4）
	}
	want := []string{"10.99.0.0/25", "10.99.0.128/25", "10.20.0.0/25", "10.20.0.128/25", "10.30.0.5/32"}
	var got []string
	for _, p := range HalfRoutes(in) {
		got = append(got, p.String())
	}
	if !slices.Equal(got, want) {
		t.Errorf("拆出来 %v，要 %v", got, want)
	}
}

// Z9e（方案 E6 第 3 条，审查 M2、第二轮低 4）：认出「别人占着」：一条路由落在内网网段里面（前缀长度 ≥ 网段），出口不是
// 我们的网卡。三种不算的：Meta 拆 0.0.0.0/0 拆出来的大段、网段外的、我们自己（awg0、awg1）的。
func TestTaken(t *testing.T) {
	nets := []netip.Prefix{netip.MustParsePrefix("10.20.0.0/24")}
	ours := []string{"MoonSage", "MoonSageP2P"}
	r := func(dst, iface string) Route { return Route{Dst: netip.MustParsePrefix(dst), Iface: iface} }
	quiet := []Route{
		r("0.0.0.0/1", "Mihomo"), r("8.0.0.0/7", "Mihomo"), r("10.0.0.0/8", "Mihomo"), r("10.16.0.0/12", "Mihomo"), // Meta 拆 /0 的大段
		r("10.20.1.0/24", "home-office"), r("10.21.0.0/16", "x"), // 网段外
		r("10.20.0.0/25", "MoonSage"), r("10.20.0.128/25", "MoonSage"), r("10.20.0.0/24", "MoonSage"), r("10.20.0.101/32", "MoonSage"),
		r("10.20.0.33/32", "MoonSageP2P"), // awg1 的对端主机路由
		r("0.0.0.0/0", "WLAN"), r("192.168.1.0/24", "WLAN"),
	}
	if w := Taken(quiet, nets, ours); w != "" {
		t.Errorf("这些都不算被占：%q", w)
	}
	for _, c := range []struct {
		name  string
		route Route
	}{
		{"整段", r("10.20.0.0/24", "test-desktop")},
		{"更细的一段", r("10.20.0.64/26", "test-desktop")},
		{"一个主机", r("10.20.0.1/32", "test-desktop")},
	} {
		w := Taken(append(slices.Clone(quiet), c.route), nets, ours)
		want := "内网 10.20.0.0/24 被网卡 test-desktop 占着（多半是 AmneziaWG 或别的 WireGuard 隧道开着）：先在 AmneziaWG 里断开它"
		if w != want {
			t.Errorf("%s：%q", c.name, w)
		}
	}
	// 两张别人的网卡：都列出来，同一张只写一次
	w := Taken([]Route{r("10.20.0.0/24", "b"), r("10.20.0.255/32", "b"), r("10.20.0.0/24", "a")}, nets, ours)
	if w != "内网 10.20.0.0/24 被网卡 a、b 占着（多半是 AmneziaWG 或别的 WireGuard 隧道开着）：先在 AmneziaWG 里断开它" {
		t.Errorf("%q", w)
	}
}

// 查地址被占（第二轮低 9）：import 拒、moonsaged 不起网卡用同一个判法。
func TestInterfacesWith(t *testing.T) {
	ifs, err := net.Interfaces()
	if err != nil {
		t.Skip(err)
	}
	var lo string
	for _, i := range ifs {
		if i.Flags&net.FlagLoopback != 0 {
			lo = i.Name
		}
	}
	if lo == "" {
		t.Skip("没有回环网卡")
	}
	if got := InterfacesWith(netip.MustParseAddr("127.0.0.1"), ""); !slices.Contains(got, lo) {
		t.Errorf("127.0.0.1 在 %s 上：%v", lo, got)
	}
	old := isOurs // Windows 上 isOurs 核我们那张的固定 GUID，回环网卡不是：这里只测「认出是我们的就跳过」
	defer func() { isOurs = old }()
	isOurs = func(net.Interface) bool { return true }
	if got := InterfacesWith(netip.MustParseAddr("127.0.0.1"), lo); slices.Contains(got, lo) {
		t.Errorf("跳过的那张不算：%v", got)
	}
	if got := InterfacesWith(netip.MustParseAddr("192.0.2.123"), ""); len(got) != 0 {
		t.Errorf("没人配的地址：%v", got)
	}
}

// 独立审查低 7：跳过自己那张时名字不分大小写；名字一样但认出来不是我们那张（Windows 上核固定 GUID）时照算占着。
func TestInterfacesWithSkipsOnlyOurs(t *testing.T) {
	ifs, _ := net.Interfaces()
	lo := ""
	for _, i := range ifs {
		if i.Flags&net.FlagLoopback != 0 {
			lo = i.Name
		}
	}
	if lo == "" {
		t.Skip("没有回环网卡")
	}
	a := netip.MustParseAddr("127.0.0.1")
	old := isOurs
	defer func() { isOurs = old }()
	isOurs = func(net.Interface) bool { return true }
	if got := InterfacesWith(a, strings.ToUpper(lo)); slices.Contains(got, lo) {
		t.Errorf("名字不分大小写：%v", got)
	}
	isOurs = func(net.Interface) bool { return false }
	if got := InterfacesWith(a, lo); !slices.Contains(got, lo) {
		t.Errorf("同名却不是我们那张：照算占着：%v", got)
	}
}
