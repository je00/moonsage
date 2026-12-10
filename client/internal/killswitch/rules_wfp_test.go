package killswitch

import (
	"flag"
	"net/netip"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"moonsage/client/internal/wfp"
	"moonsage/client/internal/winsec"
)

var updateWFP = flag.Bool("update-wfp", false, "重写 testdata 下 WFP K 组的金样本")

const (
	winCore = `C:\ProgramData\moonsage-service\cores\verge-mihomo.exe`
	meta    = "Meta#0x6000000a000000"
	ours    = "MoonSage#0x35000000300000"
)

func winIn() Input {
	return Input{CoreApps: []string{winCore}, AWG: []string{"10.99.0.0/24"}}
}

func withAllow(in Input) Input {
	in.Allow = []Allow{
		{Port: 443, Proto: "tcp", Addrs: []string{"203.0.113.7"}},                                // 自动的（来自档案）：任何进程都放，同手写的（主线 11-20）
		{Port: 443, Proto: "tcp", Addrs: []string{"198.51.100.2", "198.51.100.3"}, Manual: true}, // 手写的：一个地址一条
		{Port: 3478, Proto: "udp", Manual: true},                                                 // 还没有地址：暂时不通
	}
	return in
}

func withTunnels(in Input) Input { in.Extra = []string{meta, ours}; return in }

// WK1：K 组的金样本（层、权重、条件、动作）。改规则时 go test -run WFPGolden -update-wfp 重写，读改动时看金样本的差。
func TestWFPGolden(t *testing.T) {
	for name, in := range map[string]Input{
		"wfp-blocked.txt": winIn(),
		"wfp-allow.txt":   withAllow(winIn()),
		"wfp-tunnels.txt": withTunnels(winIn()),
	} {
		fs, err := WFPRules(in)
		if err != nil {
			t.Fatalf("%s：%v", name, err)
		}
		got := wfp.Dump(fs)
		path := filepath.Join("testdata", name)
		if *updateWFP {
			os.WriteFile(path, []byte(got), 0o644)
			continue
		}
		want, err := os.ReadFile(path)
		if err != nil {
			t.Fatalf("没有金样本 %s（go test -run WFPGolden -update-wfp 生成）：%v", path, err)
		}
		if got != string(want) {
			t.Errorf("%s 变了：\n得\n%s\n要\n%s", name, got, want)
		}
	}
}

// WK1：内核在不在、内网网段有没有，K 组一字不变（K3 常驻；内网网段归 G1）。Keeper 比的是出好的规则，所以内核来去不重载。
func TestWFPIndependentOfCoreAndAWG(t *testing.T) {
	base, err := WFPRules(winIn())
	if err != nil {
		t.Fatal(err)
	}
	for why, in := range map[string]Input{
		"内核在跑":   func() Input { in := winIn(); in.Core = true; return in }(),
		"没有内网网段": func() Input { in := winIn(); in.AWG = nil; return in }(),
		"带打洞直连":  func() Input { in := winIn(); in.Direct = true; return in }(),
	} {
		fs, err := WFPRules(in)
		if err != nil {
			t.Fatal(err)
		}
		if wfp.Dump(fs) != wfp.Dump(base) {
			t.Errorf("%s：K 组变了", why)
		}
	}
}

func find(fs []wfp.Filter, f func(wfp.Filter) bool) []wfp.Filter {
	var out []wfp.Filter
	for _, x := range fs {
		if f(x) {
			out = append(out, x)
		}
	}
	return out
}

func cond(f wfp.Filter, field wfp.Field) (wfp.Cond, bool) {
	for _, c := range f.Conds {
		if c.Field == field {
			return c, true
		}
	}
	return wfp.Cond{}, false
}

var aleLayers = []wfp.Layer{wfp.ConnectV4, wfp.ConnectV6, wfp.RecvAcceptV4, wfp.RecvAcceptV6}

// WK1：不变量逐条核（金样本以外，改规则时不能悄悄丢的几样）。
func TestWFPInvariants(t *testing.T) {
	fs, err := WFPRules(withTunnels(withAllow(winIn())))
	if err != nil {
		t.Fatal(err)
	}
	// 全是静态的：重启就没，由 moonsaged 起来时加（D5）；persistent 的只有 G、S 两组
	for _, f := range fs {
		if f.Persistent {
			t.Errorf("%s 是 persistent", f.Name)
		}
	}
	// 和装上就在的 G、S 两组放一起照样过 Check：同层不重名（核对按名字比）、W1、地址和层对得上
	base, err := wfp.Base(wfp.Ours(`C:\Program Files\MoonSage\service\moonsaged.exe`, `C:\Program Files\MoonSage\service\wstunnel.exe`,
		[]netip.Prefix{netip.MustParsePrefix("10.99.0.0/24")}, 0x35000000300000))
	if err != nil {
		t.Fatal(err)
	}
	if err := wfp.Check(append(base, fs...)); err != nil {
		t.Fatal(err)
	}
	// K8：六层（ALE 四层、转发两层）各一条没有条件的拦，权重 0
	for _, l := range wfp.Layers {
		k8 := find(fs, func(f wfp.Filter) bool { return f.Layer == l && f.Action == wfp.Block && len(f.Conds) == 0 })
		if len(k8) != 1 || k8[0].Weight != WeightK8 {
			t.Errorf("%s 层的全拦：%+v", l, k8)
		}
	}
	// W1：按程序放行的只有 K3，四层各一条，硬放行，账户是 SYSTEM
	byApp := find(fs, func(f wfp.Filter) bool { _, ok := cond(f, wfp.AppID); return ok })
	if len(byApp) != len(aleLayers) {
		t.Fatalf("按程序的规则 %d 条", len(byApp))
	}
	for _, f := range byApp {
		app, _ := cond(f, wfp.AppID)
		u, ok := cond(f, wfp.UserID)
		if f.Action != wfp.PermitHard || app.Path != winCore || !app.Built || !ok || u.SDDL != winsec.MatchSDDL(winsec.SIDSystem) || f.Weight != WeightK3 {
			t.Errorf("K3 不对：%s %+v", f.Name, f)
		}
	}
	// 除了 K3，K 组里没有硬放行：别的子层（Defender、mihomo）照样拦得住
	for _, f := range fs {
		if f.Action == wfp.PermitHard && f.Weight != WeightK3 {
			t.Errorf("%s 是硬放行", f.Name)
		}
	}
	// K5：出去那两层拦 53，排在内核、回环、虚拟网卡之后，局域网、例外之前（谁都不能直连 DNS，W2）
	k5 := find(fs, func(f wfp.Filter) bool {
		c, ok := cond(f, wfp.RemotePort)
		return ok && c.Num == 53 && f.Action == wfp.Block
	})
	if len(k5) != 2 || k5[0].Layer != wfp.ConnectV4 || k5[1].Layer != wfp.ConnectV6 {
		t.Fatalf("拦 53：%+v", k5)
	}
	if !(WeightK3 > WeightK5 && WeightK1 > WeightK5 && WeightK2 > WeightK5 && WeightK5 > WeightK6 && WeightK5 > WeightK7 && WeightK6 > WeightK8) {
		t.Error("权重先后不对")
	}
	if wfp.WeightG1 <= WeightK3 {
		t.Error("G1 要压过 K3")
	}
	// G2（隧道地址不从别的网卡出去，转发层）的拦要压过 K 组转发层的放行：不然断网保护开着时，经 Meta 这类虚拟网卡、
	// 或发往局域网的隧道地址包被 K 组先放了（局域网回包那条 G2 自己有）
	if !(wfp.WeightG2Fwd > WeightK2Fwd && wfp.WeightG2Fwd > WeightK6Fwd) {
		t.Error("G2 的拦要压过 K2、K6 的转发层放行")
	}
	// K 组不碰内网网段（归 G1）：没有一条的地址条件落在 10.99.0.0/24 里头
	inner := netip.MustParsePrefix("10.99.0.0/24")
	for _, f := range fs {
		for _, c := range f.Conds {
			if (c.Field == wfp.RemoteAddr || c.Field == wfp.DestAddr) && c.Prefix.Bits() >= 24 && inner.Contains(c.Prefix.Addr()) {
				t.Errorf("%s 碰了内网网段", f.Name)
			}
		}
	}
	// K2：ALE 四层各两条，都要本机网卡类型 53，再加一条「下一跳也是 53」、一条「到达也是 53」（审查第 6 问、第二轮中 1：
	// 只看本机网卡类型的话弱主机发送绕得过去；只看一种的话，重新授权时那一组字段是空的，已有连接会被掐断）。交叉的那条
	// （连接层到达、接收层下一跳）带「是重新授权」标志，第一次授权时不管用；本层那条不带（审查第三轮低 1）。转发两层按 LUID。
	for _, l := range aleLayers {
		k2 := find(fs, func(f wfp.Filter) bool {
			c, ok := cond(f, wfp.InterfaceType)
			return f.Layer == l && ok && c.Match == wfp.Equal && c.Num == wfp.IfTypeVirtual
		})
		if len(k2) != 2 {
			t.Errorf("%s 层的虚拟网卡放行要两条：%+v", l, k2)
			continue
		}
		first, cross := wfp.NextHopIfType, wfp.ArrivalIfType
		if l == wfp.RecvAcceptV4 || l == wfp.RecvAcceptV6 {
			first, cross = cross, first
		}
		var nFirst, nCross int
		for _, f := range k2 {
			if f.Action != wfp.Permit || f.Weight != WeightK2 {
				t.Errorf("%s 层的 K2：%+v", l, f)
			}
			flag, hasFlag := cond(f, wfp.Flags)
			reauthOnly := hasFlag && flag.Match == wfp.AllSet && flag.Num == wfp.FlagIsReauthorize
			if c, ok := cond(f, first); ok && c.Match == wfp.Equal && c.Num == wfp.IfTypeVirtual && !hasFlag && len(f.Conds) == 2 {
				nFirst++
			}
			if c, ok := cond(f, cross); ok && c.Match == wfp.Equal && c.Num == wfp.IfTypeVirtual && reauthOnly && len(f.Conds) == 3 {
				nCross++
			}
		}
		if nFirst != 1 || nCross != 1 {
			t.Errorf("%s 层的 K2 要一条核 %s（不带标志）、一条核 %s 且只在重新授权时管用：%+v", l, first, cross, k2)
		}
	}
	for _, l := range []wfp.Layer{wfp.ForwardV4, wfp.ForwardV6} {
		k2 := find(fs, func(f wfp.Filter) bool { _, ok := cond(f, wfp.ForwardIface); return f.Layer == l && ok })
		if len(k2) != 2 || k2[0].Weight != WeightK2Fwd || k2[0].Action != wfp.Permit {
			t.Errorf("%s 层转发到虚拟网卡：%+v", l, k2)
		}
	}
	// K7：有地址的例外出规则（自动的、手写的都出，主线 11-20；原来这里只认手写的 2 条），一个地址一条，只在出去那层
	k7 := find(fs, func(f wfp.Filter) bool { c, ok := cond(f, wfp.RemotePort); return ok && c.Num == 443 })
	if len(k7) != 3 {
		t.Fatalf("直连例外：%+v", k7)
	}
	for _, f := range k7 {
		a, _ := cond(f, wfp.RemoteAddr)
		p, _ := cond(f, wfp.Protocol)
		if f.Layer != wfp.ConnectV4 || f.Action != wfp.Permit || p.Num != 6 || a.Prefix.Bits() != 32 {
			t.Errorf("直连例外：%+v", f)
		}
	}
	if len(find(fs, func(f wfp.Filter) bool { c, ok := cond(f, wfp.RemotePort); return ok && c.Num == 3478 })) != 0 {
		t.Error("还没有地址的例外不该有规则")
	}
}

// WK1：没配内核（CoreApps 空）就没有 K3，其余照有：外网全断、内网照通。坏的输入回错，不出半份规则。
func TestWFPRulesEdges(t *testing.T) {
	in := winIn()
	in.CoreApps = nil
	fs, err := WFPRules(in)
	if err != nil {
		t.Fatal(err)
	}
	if len(find(fs, func(f wfp.Filter) bool { _, ok := cond(f, wfp.AppID); return ok })) != 0 {
		t.Error("没配内核还有 K3")
	}
	if len(find(fs, func(f wfp.Filter) bool { return f.Weight == WeightK8 && f.Action == wfp.Block })) != len(wfp.Layers) {
		t.Error("没配内核时全拦也得在")
	}
	for why, bad := range map[string]Input{
		"虚拟网卡没有 LUID":   func() Input { in := winIn(); in.Extra = []string{"Meta"}; return in }(),
		"虚拟网卡 LUID 是 0": func() Input { in := winIn(); in.Extra = []string{"Meta#0"}; return in }(),
		"例外的地址不对": func() Input {
			in := winIn()
			in.Allow = []Allow{{Port: 1, Proto: "tcp", Addrs: []string{"x"}, Manual: true}}
			return in
		}(),
		"例外的协议不对": func() Input {
			in := winIn()
			in.Allow = []Allow{{Port: 1, Proto: "icmp", Addrs: []string{"1.2.3.4"}, Manual: true}}
			return in
		}(),
		"内核路径是相对的": func() Input { in := winIn(); in.CoreApps = []string{"verge-mihomo.exe"}; return in }(),
	} {
		if fs, err := WFPRules(bad); err == nil {
			t.Errorf("%s：没回错（出了 %d 条）", why, len(fs))
		}
	}
}

// 审查 B1：例外、内核名单里有重复不能让整份出不来。两个域名解析到同一个地址（CDN 上常见）、同一行写两遍、一条写 IP 一条域名
// 解析到同一个 IP、core_names 写重：K7 按（协议、端口、地址）去重，K3 按路径（不分大小写）去重。
func TestWFPRulesDedup(t *testing.T) {
	in := winIn()
	in.CoreApps = []string{winCore, strings.ToUpper(winCore)}
	in.Allow = []Allow{
		{Port: 443, Proto: "tcp", Addrs: []string{"198.51.100.2"}, Manual: true},                 // a.example.com
		{Port: 443, Proto: "tcp", Addrs: []string{"198.51.100.2", "198.51.100.3"}, Manual: true}, // b.example.com，同一个 CDN
		{Port: 443, Proto: "tcp", Addrs: []string{"198.51.100.2"}, Manual: true},                 // 同一行写两遍
		{Port: 443, Proto: "udp", Addrs: []string{"198.51.100.2"}, Manual: true},                 // 协议不同：另算
	}
	fs, err := WFPRules(in)
	if err != nil {
		t.Fatalf("有重复就出不来：%v", err)
	}
	k3 := find(fs, func(f wfp.Filter) bool { _, ok := cond(f, wfp.AppID); return ok })
	if len(k3) != len(aleLayers) {
		t.Errorf("K3 没按路径去重：%d 条", len(k3))
	}
	k7 := find(fs, func(f wfp.Filter) bool { c, ok := cond(f, wfp.RemotePort); return ok && c.Num == 443 })
	if len(k7) != 3 { // tcp 两个地址、udp 一个
		t.Errorf("K7 没按（协议、端口、地址）去重：%d 条", len(k7))
	}
}

// 审查 M2：出去的 DHCP、DHCPv6 不按端口放（普通程序绑得上本地 68、546 就能往任意公网地址带数据出去）；它们该去的
// 255.255.255.255、ff02::1:2、ff05::1:3 在 K6 的局域网放行里。进来的照放。
func TestWFPDHCPOutboundOnlyViaLAN(t *testing.T) {
	fs, err := WFPRules(winIn())
	if err != nil {
		t.Fatal(err)
	}
	for _, f := range fs {
		c, ok := cond(f, wfp.LocalPort)
		if ok && (c.Num == 68 || c.Num == 546) && (f.Layer == wfp.ConnectV4 || f.Layer == wfp.ConnectV6) {
			t.Errorf("出去那层按端口放了 DHCP：%s", f.Name)
		}
	}
	for _, l := range []wfp.Layer{wfp.RecvAcceptV4, wfp.RecvAcceptV6} {
		if len(find(fs, func(f wfp.Filter) bool {
			c, ok := cond(f, wfp.LocalPort)
			return f.Layer == l && ok && (c.Num == 68 || c.Num == 546)
		})) != 1 {
			t.Errorf("%s 层要放进来的 DHCP", l)
		}
	}
	// 审查二轮低 1：进来的 DHCPv6 照 WireGuard 只认远端 fe80::/10，公网 IPv6 主动打不进 546。
	if v6 := find(fs, func(f wfp.Filter) bool {
		c, ok := cond(f, wfp.LocalPort)
		return f.Layer == wfp.RecvAcceptV6 && ok && c.Num == 546
	}); len(v6) == 1 {
		if c, ok := cond(v6[0], wfp.RemoteAddr); !ok || c.Prefix.String() != "fe80::/10" {
			t.Errorf("进来的 DHCPv6 要限远端 fe80::/10：%v", v6[0].Conds)
		}
	}
	for _, a := range []string{"255.255.255.255", "ff02::1:2", "ff05::1:3"} {
		ip := netip.MustParseAddr(a)
		l := wfp.ConnectV4
		if ip.Is6() {
			l = wfp.ConnectV6
		}
		if len(find(fs, func(f wfp.Filter) bool {
			c, ok := cond(f, wfp.RemoteAddr)
			return f.Layer == l && ok && f.Action == wfp.Permit && f.Weight == WeightK6 && c.Prefix.Contains(ip)
		})) == 0 {
			t.Errorf("出去的 DHCP 要能到 %s（K6）", a)
		}
	}
}

// 兜底最后一档（NoVirtual）：只去掉 ALE 那四条 K2，K8 各层都在，转发层的 K2（按 LUID，条件真机上加载成过）照留。
func TestWFPNoVirtual(t *testing.T) {
	in := withTunnels(winIn())
	full, _ := WFPRules(in)
	in.NoVirtual = true
	fs, err := WFPRules(in)
	if err != nil {
		t.Fatal(err)
	}
	if len(full)-len(fs) != 2*len(aleLayers) {
		t.Fatalf("应只少 ALE 那 %d 条 K2，少了 %d 条", 2*len(aleLayers), len(full)-len(fs))
	}
	if len(find(fs, func(f wfp.Filter) bool { _, ok := cond(f, wfp.InterfaceType); return ok })) != 0 {
		t.Error("NoVirtual 还有按网卡类型放的")
	}
	if len(find(fs, func(f wfp.Filter) bool { return f.Weight == WeightK8 && f.Action == wfp.Block && len(f.Conds) == 0 })) != len(wfp.Layers) {
		t.Error("K8 要各层都在")
	}
}

// 主线 11-20：自动例外（档案里的 VPS 前门）和手写的一样，任何进程都放（不带程序、账户条件），只放表里的地址、协议、端口；
// 不在例外里的照拦（K8 不带条件，权重最低）。
func TestWFPAutoAllowAnyProcess(t *testing.T) {
	fs, err := WFPRules(withAllow(winIn()))
	if err != nil {
		t.Fatal(err)
	}
	var k7, k8 int
	for _, f := range fs {
		switch {
		case strings.Contains(f.Name, "K7 直连例外 tcp/443 203.0.113.7"):
			k7++
			for _, c := range f.Conds {
				if c.Field == wfp.AppID || c.Field == wfp.UserID {
					t.Errorf("自动例外不该限进程、账户：%+v", f)
				}
			}
			if f.Action != wfp.Permit || f.Weight != WeightK7 {
				t.Errorf("自动例外要是 K7 的放行：%+v", f)
			}
		case strings.Contains(f.Name, "K8 其余一律拦"):
			k8++
			if len(f.Conds) != 0 || f.Action != wfp.Block || f.Weight >= WeightK7 {
				t.Errorf("K8 要不带条件地拦、权重低于 K7：%+v", f)
			}
		}
	}
	if k7 != 1 || k8 != 4 {
		t.Fatalf("自动例外 %d 条（要 1）、K8 %d 条（要 4，ALE 四层）", k7, k8)
	}
}
