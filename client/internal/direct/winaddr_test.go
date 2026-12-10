package direct

import (
	"net/netip"
	"testing"
)

// TestWinAddrInfo：Windows 上地址的标记怎么认（Z9d，D11、D14）。
func TestWinAddrInfo(t *testing.T) {
	v6 := netip.MustParseAddr("2408:8207:1:2::5")
	v4 := netip.MustParseAddr("192.168.1.20")
	good := WinAddr{Iface: "以太网", IfType: 6, OperStatus: 1, Addr: v6, SuffixOrigin: 5, DadState: 4, Preferred: 3600}
	stable := func(a *WinAddr) { a.SuffixOrigin = 4 }
	with := func(f func(*WinAddr)) WinAddr { a := good; f(&a); return a }
	cases := []struct {
		name string
		in   WinAddr
		want AddrInfo
	}{
		{"后缀来源 Random 一律算临时", good, AddrInfo{Iface: "以太网", Addr: v6, Up: true, Temporary: true}},
		{"后缀来源 Link（含 Windows 随机生成的稳定后缀）不算临时", with(func(a *WinAddr) { a.SuffixOrigin = 4 }), AddrInfo{Iface: "以太网", Addr: v6, Up: true}},
		{"过期（DAD 状态）", with(func(a *WinAddr) { stable(a); a.DadState = 3 }), AddrInfo{Iface: "以太网", Addr: v6, Up: true, Deprecated: true}},
		{"过期（首选寿命 0）", with(func(a *WinAddr) { stable(a); a.Preferred = 0 }), AddrInfo{Iface: "以太网", Addr: v6, Up: true, Deprecated: true}},
		{"查重中", with(func(a *WinAddr) { stable(a); a.DadState = 1 }), AddrInfo{Iface: "以太网", Addr: v6, Up: true, Tentative: true}},
		{"查重重了", with(func(a *WinAddr) { stable(a); a.DadState = 2 }), AddrInfo{Iface: "以太网", Addr: v6, Up: true, Tentative: true}},
		{"网卡没开", with(func(a *WinAddr) { stable(a); a.OperStatus = 2 }), AddrInfo{Iface: "以太网", Addr: v6}},
		{"Wintun（Meta）是隧道", with(func(a *WinAddr) { a.Iface, a.IfType, a.Addr = "Meta", 53, v4 }), AddrInfo{Iface: "Meta", Addr: v4, Up: true, PointToPoint: true}},
		{"类型 131 是隧道", with(func(a *WinAddr) { a.IfType, a.Addr = 131, v4 }), AddrInfo{Iface: "以太网", Addr: v4, Up: true, PointToPoint: true}},
		{"回环", with(func(a *WinAddr) {
			a.Iface, a.IfType, a.Addr = "Loopback Pseudo-Interface 1", 24, netip.MustParseAddr("127.0.0.1")
		}),
			AddrInfo{Iface: "Loopback Pseudo-Interface 1", Addr: netip.MustParseAddr("127.0.0.1"), Up: true, Loopback: true}},
		{"IPv4 不看 IPv6 那几样", with(func(a *WinAddr) { a.Addr, a.DadState, a.Preferred = v4, 1, 0 }), AddrInfo{Iface: "以太网", Addr: v4, Up: true}},
	}
	for _, c := range cases {
		if got := winAddrInfo(c.in); got != c.want {
			t.Errorf("%s：\n得 %+v\n要 %+v", c.name, got, c.want)
		}
	}
}

// TestPickWindows：Windows 上一台开着 mihomo TUN、AmneziaWG、装了 Hyper-V 的机器：Wintun 上的地址不当候选，
// vEthernet 排在真网卡后面。
func TestPickWindows(t *testing.T) {
	s := Self{Network: netip.MustParsePrefix("10.20.0.0/24"), Address: netip.MustParseAddr("10.20.0.5")}
	in := []WinAddr{
		{Iface: "vEthernet (WSL)", IfType: 6, OperStatus: 1, Addr: netip.MustParseAddr("172.29.0.1")},
		{Iface: "Meta", IfType: 53, OperStatus: 1, Addr: netip.MustParseAddr("198.18.0.1")},
		{Iface: "AmneziaWG", IfType: 53, OperStatus: 1, Addr: netip.MustParseAddr("10.8.1.2")}, // 别人的 Wintun 隧道，私网地址
		{Iface: "MoonSage", IfType: 53, OperStatus: 1, Addr: netip.MustParseAddr("10.20.0.5")},
		{Iface: "以太网", IfType: 6, OperStatus: 1, Addr: netip.MustParseAddr("192.168.1.20")},
		{Iface: "以太网", IfType: 6, OperStatus: 1, Addr: netip.MustParseAddr("2408:8207:1:2::5"), SuffixOrigin: 4, DadState: 4, Preferred: 3600},
		{Iface: "以太网", IfType: 6, OperStatus: 1, Addr: netip.MustParseAddr("2408:8207:1:2::99"), SuffixOrigin: 5, DadState: 4, Preferred: 3600},
	}
	var infos []AddrInfo
	for _, a := range in {
		infos = append(infos, winAddrInfo(a))
	}
	c := Pick(infos, s)
	want4 := []netip.Addr{netip.MustParseAddr("192.168.1.20"), netip.MustParseAddr("172.29.0.1")}
	if len(c.V4) != 2 || c.V4[0] != want4[0] || c.V4[1] != want4[1] {
		t.Errorf("IPv4 候选 %v，要 %v", c.V4, want4)
	}
	if len(c.V6) != 1 || c.V6[0] != netip.MustParseAddr("2408:8207:1:2::5") {
		t.Errorf("IPv6 候选 %v，要只有稳定的那个", c.V6)
	}
}
