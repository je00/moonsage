package killswitch

import (
	"fmt"
	"net/netip"
	"strconv"
	"strings"

	"moonsage/client/internal/wfp"
	"moonsage/client/internal/winsec"
)

// K 组的权重（Z9 方案 D6 的权重表；子层里先判权重大的，判到第一条对得上的就定）。G1（15）、S1（14）是装上就在的那两组
// （wfp.Base，persistent）；K 组是断网保护开着、没在临时直连时才有的，静态（重启就没，由 moonsaged 起来时加）。
const (
	WeightK3 = wfp.WeightS1 // 14 内核硬放行（和 S1 同档：两条条件不重叠）
	WeightK1 = 13           // 回环
	WeightK2 = 12           // 虚拟网卡（类型 53）
	WeightK4 = 12           // DHCP、DHCPv6、NDP
	WeightK5 = 11           // 拦 53：排在内核、回环、虚拟网卡之后（同 pf）
	WeightK6 = 10           // 局域网
	WeightK7 = 10           // 手写例外
	WeightK8 = 0            // 其余一律拦
	// 转发层（本机下面的机器：WSL2、Hyper-V、热点；不经 ALE）。G1 转发那两条是 15、14。
	WeightK2Fwd = 11 // 转发到虚拟网卡（按 LUID：转发层不认网卡类型）；在 G2 的拦（12）下面
	WeightK6Fwd = 10 // 转发到局域网
	WeightK8Fwd = 0  // 其余一律拦
)

// lan4、lan6 同 pf 的 $lan4、$lan6（和 G2 共用 wfp 里那一份）。
var (
	lan4 = wfp.LAN4
	lan6 = wfp.LAN6
	// linkLocal6 是进来的 DHCPv6 认的远端（同 WireGuard）。
	linkLocal6 = netip.MustParsePrefix("fe80::/10")
)

// IP 协议号。
const (
	protoTCP    = 6
	protoUDP    = 17
	protoICMPv6 = 58
)

// WFPRules 出 Windows 的 K 组（Z9 方案 D6），排好序。不分平台的纯函数（金样本在 mac 上跑）。和 pf 那份逐条对上：
//
//   - K1 回环（pf：pass out on lo0）：看「是回环」标志。
//   - K2 虚拟网卡（pf：pass out on $tun）：ALE 四层看本机网卡类型 53（Meta、我们的两张、别的 Wintun）；转发两层不认类型，
//     按 Extra 里每张虚拟网卡的 LUID 放。
//   - K3 内核（pf：user root，内核在跑时才有）：程序是特权服务装的内核，并且账户是 SYSTEM，硬放行。常驻，不随内核在不在换：
//     内核不在时没有进程对得上。所以 in.Core 不进规则。
//   - K4 DHCP（pf：port 68 to port 67），加 DHCPv6 和 NDP（同 WireGuard）。DHCP、DHCPv6 只放进来那半（本地 68、546）：
//     出去的照 WireGuard 只该发往 255.255.255.255、ff02::1:2、ff05::1:3，这几个本来就在 K6 的局域网里；按端口放出去的话，
//     普通程序绑得上本地 68、546 就能往任意公网地址的 67、547 带数据出去（审查 M2）。进来的 DHCPv6 照 WireGuard 只认远端
//     fe80::/10，不让公网 IPv6 主动打进 546（审查二轮低 1）；进来的 DHCP 不限远端（中继、单播回复的服务器可以在任何网段，
//     同 WireGuard）。NDP 两个方向都放。
//   - K5 拦 53（TCP、UDP），只在出去那两层。
//   - K6 局域网（pf：$lan4、$lan6），出去、进来都放（本机下面的局域网连进来照通）；转发层按目的地址放。
//   - K7 直连例外，自动的（档案里的 VPS 前门、UDP 入口）和手写的一起出：任何进程、指定协议和端口、表里的地址，同 macOS 的 pf
//     （主线 11-20：App 自己刷本机订阅要直连前门，原来只靠 S1 放 moonsaged、wstunnel，App 进程被拦）。S1 照留，打洞、DoH 归它。
//   - K8 其余一律拦：ALE 四层、转发两层（本机下面的机器经物理网卡出去，真实 IP 一样漏）。
//
// 发往内网网段的归 G1（权重 15，persistent），这里不碰；pf 的 <direct>、<direct_wan> 两张表不要（S1 已管打洞）。
// 规则全是静态的；软放行只管我们这一个子层，别的子层（Defender、mihomo）照样拦得住，只有 K3 是硬放行。
func WFPRules(in Input) ([]wfp.Filter, error) {
	var out []wfp.Filter
	add := func(name string, l wfp.Layer, w uint8, a wfp.Action, conds ...wfp.Cond) {
		out = append(out, wfp.Filter{Name: "MoonSage " + name, Layer: l, Weight: w, Action: a, Conds: conds})
	}
	ale := []wfp.Layer{wfp.ConnectV4, wfp.ConnectV6, wfp.RecvAcceptV4, wfp.RecvAcceptV6}
	sys := winsec.MatchSDDL(winsec.SIDSystem)
	seenApp := map[string]bool{} // 审查 B1：同一个程序写了两遍（core_names 写重），同名规则会让整份加不上
	for _, app := range in.CoreApps {
		if !isAbsWindows(app) {
			return nil, fmt.Errorf("内核程序要完整路径，不是 %q", app)
		}
		if seenApp[strings.ToLower(app)] {
			continue
		}
		seenApp[strings.ToLower(app)] = true
		for _, l := range ale {
			add("K3 上网内核 "+app, l, WeightK3, wfp.PermitHard,
				wfp.Cond{Field: wfp.AppID, Match: wfp.Equal, Path: app, Built: true}, // 不碰文件（审查 M1）
				wfp.Cond{Field: wfp.UserID, Match: wfp.Equal, SDDL: sys})
		}
	}
	for _, l := range ale {
		add("K1 回环", l, WeightK1, wfp.Permit, wfp.Cond{Field: wfp.Flags, Match: wfp.AllSet, Num: wfp.FlagIsLoopback})
		if in.NoVirtual {
			continue
		}
		// 本机网卡类型看的是本地地址所在那张；awg0 开着弱主机发送时，绑隧道地址的包会从物理网卡出去（审查第 6 问、Z9d B1），
		// 所以还要包真正出去（下一跳）、真正进来（到达）的那张也是虚拟网卡。一条规则里不同字段只能是「且」，所以每层两条：
		//   - 本层第一次授权看的那组（连接层下一跳、接收层到达）一条；
		//   - 交叉的那组（连接层到达、接收层下一跳）一条，加「是重新授权」标志，只在重新授权时管用（审查第三轮低 1）：规则一增删，
		//     已有连接的下一个包要重新授权，别人连进来的连接，本机先发的包拿到接收层判，那时到达那组是空的（微软文档），
		//     接收层只有「到达」一条的话这种连接每次重载都被掐（审查第二轮中 1）。连接层那半上机核过：重新授权时下一跳那组
		//     两个方向都有，到达那组只在进来的包上有。第一次授权时交叉那组是不是空的文档没写，带上标志就不管它：第一次授权
		//     只认本层那条，不会重开弱主机那条缝。
		cross := wfp.ArrivalIfType // 连接层第一次授权看下一跳，交叉的是到达；接收层反过来
		if l == wfp.RecvAcceptV4 || l == wfp.RecvAcceptV6 {
			cross = wfp.NextHopIfType
		}
		for _, fld := range []wfp.Field{wfp.NextHopIfType, wfp.ArrivalIfType} {
			name := "K2 虚拟网卡（下一跳）"
			if fld == wfp.ArrivalIfType {
				name = "K2 虚拟网卡（到达）"
			}
			conds := []wfp.Cond{{Field: wfp.InterfaceType, Match: wfp.Equal, Num: wfp.IfTypeVirtual}, {Field: fld, Match: wfp.Equal, Num: wfp.IfTypeVirtual}}
			if fld == cross {
				conds = append(conds, wfp.Cond{Field: wfp.Flags, Match: wfp.AllSet, Num: wfp.FlagIsReauthorize})
			}
			add(name, l, WeightK2, wfp.Permit, conds...)
		}
	}
	add("K4 DHCP", wfp.RecvAcceptV4, WeightK4, wfp.Permit, wfp.Cond{Field: wfp.Protocol, Match: wfp.Equal, Num: protoUDP},
		wfp.Cond{Field: wfp.LocalPort, Match: wfp.Equal, Num: 68}, wfp.Cond{Field: wfp.RemotePort, Match: wfp.Equal, Num: 67})
	add("K4 DHCPv6", wfp.RecvAcceptV6, WeightK4, wfp.Permit, wfp.Cond{Field: wfp.Protocol, Match: wfp.Equal, Num: protoUDP},
		wfp.Cond{Field: wfp.LocalPort, Match: wfp.Equal, Num: 546}, wfp.Cond{Field: wfp.RemotePort, Match: wfp.Equal, Num: 547},
		wfp.Cond{Field: wfp.RemoteAddr, Match: wfp.Equal, Prefix: linkLocal6})
	for _, l := range []wfp.Layer{wfp.ConnectV6, wfp.RecvAcceptV6} {
		for _, typ := range []uint64{133, 134, 135, 136, 137} { // 路由器请求、通告，邻居请求、通告，重定向
			add("K4 NDP "+strconv.FormatUint(typ, 10), l, WeightK4, wfp.Permit,
				wfp.Cond{Field: wfp.Protocol, Match: wfp.Equal, Num: protoICMPv6}, wfp.Cond{Field: wfp.IcmpType, Match: wfp.Equal, Num: typ})
		}
	}
	for _, l := range []wfp.Layer{wfp.ConnectV4, wfp.ConnectV6} {
		add("K5 拦 53", l, WeightK5, wfp.Block, wfp.Cond{Field: wfp.RemotePort, Match: wfp.Equal, Num: 53})
	}
	for _, l := range ale {
		lan := lan4
		if l.V6() {
			lan = lan6
		}
		for _, c := range lan {
			add("K6 局域网 "+c, l, WeightK6, wfp.Permit, wfp.Cond{Field: wfp.RemoteAddr, Match: wfp.Equal, Prefix: netip.MustParsePrefix(c)})
		}
	}
	seenAllow := map[string]bool{} // 审查 B1：两个域名解析到同一个地址（CDN）、同一行写两遍，按（协议、端口、地址）去重
	for _, a := range in.Allow {
		proto := map[string]uint64{"tcp": protoTCP, "udp": protoUDP}[a.Proto]
		if proto == 0 || a.Port < 1 || a.Port > 65535 {
			return nil, fmt.Errorf("直连例外 %s/%d 不对", a.Proto, a.Port)
		}
		for _, s := range a.Addrs {
			ip, err := netip.ParseAddr(s)
			if err != nil {
				return nil, fmt.Errorf("直连例外的地址 %q 不对", s)
			}
			key := fmt.Sprintf("%s/%d/%s", a.Proto, a.Port, ip)
			if seenAllow[key] {
				continue
			}
			seenAllow[key] = true
			l := wfp.ConnectV4
			if ip.Is6() {
				l = wfp.ConnectV6
			}
			add(fmt.Sprintf("K7 直连例外 %s/%d %s", a.Proto, a.Port, ip), l, WeightK7, wfp.Permit,
				wfp.Cond{Field: wfp.RemoteAddr, Match: wfp.Equal, Prefix: netip.PrefixFrom(ip, ip.BitLen())},
				wfp.Cond{Field: wfp.Protocol, Match: wfp.Equal, Num: proto},
				wfp.Cond{Field: wfp.RemotePort, Match: wfp.Equal, Num: uint64(a.Port)})
		}
	}
	for _, l := range ale {
		add("K8 其余一律拦", l, WeightK8, wfp.Block)
	}
	// 转发层：转发到虚拟网卡的（内核在跑时 WSL2 这类经 Meta 出去）、到局域网的放，其余拦。
	for _, t := range in.Extra {
		name, luid, err := tunnelLUID(t)
		if err != nil {
			return nil, err
		}
		for _, l := range []wfp.Layer{wfp.ForwardV4, wfp.ForwardV6} {
			add(fmt.Sprintf("K2 转发到虚拟网卡 %s 0x%x", name, luid), l, WeightK2Fwd, wfp.Permit,
				wfp.Cond{Field: wfp.ForwardIface, Match: wfp.Equal, Num: luid})
		}
	}
	for _, l := range []wfp.Layer{wfp.ForwardV4, wfp.ForwardV6} {
		lan := lan4
		if l.V6() {
			lan = lan6
		}
		for _, c := range lan {
			add("K6 转发到局域网 "+c, l, WeightK6Fwd, wfp.Permit, wfp.Cond{Field: wfp.DestAddr, Match: wfp.Equal, Prefix: netip.MustParsePrefix(c)})
		}
		add("K8 转发其余一律拦", l, WeightK8Fwd, wfp.Block)
	}
	wfp.Sort(out)
	return out, wfp.Check(out)
}

// tunnelLUID 拆 Sys.Tunnels 的一项「名字#LUID」。
func tunnelLUID(s string) (string, uint64, error) {
	name, v, ok := strings.Cut(s, "#")
	if !ok {
		return "", 0, fmt.Errorf("虚拟网卡 %q 没有 LUID", s)
	}
	luid, err := strconv.ParseUint(v, 0, 64)
	if err != nil || luid == 0 {
		return "", 0, fmt.Errorf("虚拟网卡 %q 的 LUID 不对", s)
	}
	return name, luid, nil
}

// isAbsWindows：盘符开头的完整路径（C:\…）。
func isAbsWindows(p string) bool {
	return len(p) > 3 && (p[0]|0x20 >= 'a' && p[0]|0x20 <= 'z') && p[1] == ':' && p[2] == '\\'
}
