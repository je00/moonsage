package killswitch

import (
	"crypto/sha256"
	"encoding/hex"
	"net/netip"
	"strings"

	"moonsage/client/internal/desktop"
	"moonsage/client/internal/profile"
)

// Linux 断网保护的规则（102，方案 E8）：nft 一张自己的表 inet moonsage，output、forward 两条链，逐包判（不用 ct state，不拉 conntrack），
// 先后照 macOS pf 那份。整张表在一个 nft -f 事务里换（先建、再删、再整张加）：换表没有空窗（X1），失败时旧表一字不差留着（X2）。
// 只用 nft 1.0.9 在 Lima 7.0.0-38 上真加载过的写法（docs/client/实测/z102/）。

// NFTTable 是表名（inet 族）。
const NFTTable = "moonsage"

// AWGIface 是 Linux 上主隧道的网卡（内核 AWG，setup.Iface）：按名字放（它也可能是 tun）。
const AWGIface = "moonsage"

const nftLAN4 = "{ 10.0.0.0/8, 172.16.0.0/12, 192.168.0.0/16, 169.254.0.0/16, 224.0.0.0/4, 255.255.255.255 }"

// NFTRender 是比对用的文本（Keeper 比它决定要不要重载）：整张表，不含打洞集合的元素、不含 comment。认出内核的 cgroup、
// 自己的 cgroup 的 id 写在规则的 comment 里，服务一重启文本就变。
func NFTRender(in Input) string { return nftTable(in, "", false) }

// NFTHash 是比对文本的 sha256（写进表的 comment，Present 拿它和上次加成的那份比）。
func NFTHash(in Input) string {
	sum := sha256.Sum256([]byte(NFTRender(in)))
	return hex.EncodeToString(sum[:])
}

// NFTScript 是 nft -f 的整份：一个事务，先建（不在也不错）、再删、再整张加；表带 comment（hash），打洞集合带此刻的元素。
func NFTScript(in Input) string {
	return "table inet " + NFTTable + " {}\ndelete table inet " + NFTTable + "\n" + nftTable(in, "moonsage sha256:"+NFTHash(in), true)
}

// nftDeleteScript 是撤：一个事务，先建（不在也不错）再删。
const nftDeleteScript = "table inet " + NFTTable + " {}\ndelete table inet " + NFTTable + "\n"

func nftTable(in Input, comment string, elems bool) string {
	var b strings.Builder
	b.WriteString("table inet " + NFTTable + " {\n")
	if comment != "" {
		b.WriteString("\tcomment \"" + comment + "\"\n")
	}
	set := func(name, typ string, interval bool, addrs []string) {
		b.WriteString("\tset " + name + " {\n\t\ttype " + typ + "\n")
		if interval {
			// 重叠的段一次给进去 nft 报 conflicting intervals、整份加不上（Lima nft 1.0.9 核过）：Go 里先并掉，再带 auto-merge
			b.WriteString("\t\tflags interval\n\t\tauto-merge\n")
		}
		if len(addrs) > 0 {
			b.WriteString("\t\telements = { " + strings.Join(addrs, ", ") + " }\n")
		}
		b.WriteString("\t}\n")
	}
	if awg := mergeCIDRs(in.AWG); len(awg) > 0 {
		set("awg", "ipv4_addr", true, awg)
	}
	if in.Direct {
		var d4, d6, wan []string
		if elems {
			d4, d6 = family(in.DirectAddrs[0])
			wan, _ = family(in.DirectAddrs[1])
		}
		set("direct4", "ipv4_addr", false, d4)
		set("direct6", "ipv6_addr", false, d6)
		set("direct_wan", "ipv4_addr", false, wan)
	}
	for i, a := range in.Allow {
		v4, v6 := family(a.Addrs)
		set("allow4_"+itoa(i), "ipv4_addr", false, v4)
		set("allow6_"+itoa(i), "ipv6_addr", false, v6)
	}
	chain := func(name, hook string, out bool) {
		r := func(s string) { b.WriteString("\t\t" + s + "\n") }
		b.WriteString("\tchain " + name + " {\n\t\ttype filter hook " + hook + " priority filter; policy accept;\n")
		r(`oif "lo" accept`)                   // 1 回环
		r(`meta oifkind "tun" accept`)         // 2 mihomo 的 TUN、直连网卡 moonsage-p2p（都是 tun）
		r(`oifname "` + AWGIface + `" accept`) // 2 主隧道（内核 AWG）按名字
		if len(in.AWG) > 0 {
			r("ip daddr @awg reject") // 3 内网网段只许走隧道
		}
		self := ""
		if in.Self != nil {
			self = cgMatch(*in.Self)
		}
		if out {
			for _, c := range in.Cgroups { // 4 内核（核过的那几个 cgroup）
				r(cgMatch(c) + " accept comment \"core id " + utoa(c.ID) + "\"")
			}
			if len(in.Cgroups) > 0 && self != "" { // 5 DoH：只跟着第 4 条出，只在自己在 system.slice 下时
				seen := map[netip.AddrPort]bool{}
				for _, url := range in.DoH {
					if addr, ok := profile.DoHAddress(url); ok && !seen[addr] {
						seen[addr] = true
						r(self + " ip daddr " + addr.Addr().String() + " tcp dport " + itoa(int(addr.Port())) +
							" accept comment \"doh id " + utoa(in.Self.ID) + "\"")
					}
				}
			}
		}
		r("ip daddr 255.255.255.255 udp sport 68 udp dport 67 accept") // 6 DHCP
		if out {
			// 6 邻居请求、邻居通告：只从以太网类的网卡出、跳数 255（审查二轮中 4）；forward 不带
			r("meta oiftype ether icmpv6 type { nd-neighbor-solicit, nd-neighbor-advert } ip6 hoplimit 255 accept")
		}
		r("meta l4proto { tcp, udp } th dport 53 reject") // 7
		r("ip daddr " + nftLAN4 + " accept")              // 8 lan4
		r("ip6 daddr { fe80::/10, ff00::/8 } accept")     // 8 lan6
		if out && in.Direct && self != "" {
			// 9 打洞：只放自己的 cgroup 发的（Linux 的临时端口段盖住了打洞那一段，X8）
			ports := itoa(DirectPortLo) + "-" + itoa(DirectPortHi)
			c := " accept comment \"punch id " + utoa(in.Self.ID) + "\""
			r(self + " udp sport " + ports + " ip daddr @direct4 udp dport " + ports + c)
			r(self + " udp sport " + ports + " ip6 daddr @direct6 udp dport " + ports + c)
			r(self + " udp sport " + ports + " ip daddr @direct_wan udp dport 1024-65535" + c)
		}
		for i, a := range in.Allow { // 10 例外：只按地址，任何进程都能走（同 macOS）
			r("ip daddr @allow4_" + itoa(i) + " " + a.Proto + " dport " + itoa(a.Port) + " accept")
			r("ip6 daddr @allow6_" + itoa(i) + " " + a.Proto + " dport " + itoa(a.Port) + " accept")
		}
		r("reject") // 11 其余拦
		b.WriteString("\t}\n")
	}
	chain("out", "output", true)
	chain("forward", "forward", false)
	b.WriteString("}\n")
	return b.String()
}

// mergeCIDRs 把内网段去重、去掉被别的段盖住的（10.20.1.0/24 在 10.20.0.0/16 里），照原来的先后；不是段的丢掉。
// 审查一轮低 8：AllowedIPs 里有重叠的私网段时，带着它的三档全加不上。
func mergeCIDRs(cidrs []string) []string {
	var ps []netip.Prefix
	for _, c := range cidrs {
		if p, err := netip.ParsePrefix(c); err == nil {
			ps = append(ps, p.Masked())
		}
	}
	var out []string
	for i, p := range ps {
		covered := false
		for j, q := range ps {
			if i != j && q.Bits() <= p.Bits() && q.Contains(p.Addr()) && (q.Bits() < p.Bits() || j < i) {
				covered = true
				break
			}
		}
		if !covered {
			out = append(out, p.String())
		}
	}
	return out
}

// cgMatch 是按 cgroup 认的那一截：level 一律写路径的段数（X10：写错照样加得上、一个包都不认）。
func cgMatch(c Cgroup) string {
	return "socket cgroupv2 level " + itoa(strings.Count(c.Path, "/")+1) + " \"" + c.Path + "\""
}

// family 把地址按地址族分开、去重（nft 一次加两个一样的会报错）；不是地址的丢掉。
func family(addrs []string) (v4, v6 []string) {
	seen := map[netip.Addr]bool{}
	for _, s := range addrs {
		a, err := netip.ParseAddr(s)
		if err != nil || seen[a.Unmap()] {
			continue
		}
		a = a.Unmap()
		seen[a] = true
		if a.Is4() {
			v4 = append(v4, a.String())
		} else {
			v6 = append(v6, a.String())
		}
	}
	return v4, v6
}

func utoa(u uint64) string {
	if u == 0 {
		return "0"
	}
	var d []byte
	for ; u > 0; u /= 10 {
		d = append([]byte{byte('0' + u%10)}, d...)
	}
	return string(d)
}

// linuxTier 是 Linux 兜底第几档的那份（审查二轮低 1）：
//   - 第 1 档：去掉按 cgroup 认的 4、5、9，例外留着、只按地址（地址取自断网保护自己的状态文件，同 macOS 不靠档案）。外网全拦；
//     内网的中转（moonsaged 发往 VPS）、刷档案照通；
//   - 第 2 档：例外也去掉，只剩 1、2、3、6、7、8、11：连中转到 VPS 也拦，内网跟着断。
func linuxTier(in Input, tier int) Input {
	in.Core, in.Cgroups, in.Self = false, nil, nil
	if tier >= 2 {
		in.Allow = nil
	}
	return in
}

// LinuxWords 是 Linux 的说法。撤不掉时的急用办法是 --offline（停 moonsaged、写状态、删表，不靠守护进程、关了就持久）：
// 只手工删表的话，状态文件还开着，moonsaged 一起来、下次开机，表就回来（审查二轮阻断 1）。
var LinuxWords = Words{Admin: "sudo ", Engine: "nft", FlushHelp: "sudo moonsage killswitch off --offline",
	EngineDown: "nft 用不了（5 秒后再试）：", AllowFix: "要是 root 的普通文件、组和别人不能写：sudo chown root:root %[1]s && sudo chmod 644 %[1]s",
	Where: "nft 表 inet " + NFTTable,
	Tier1: "完整的 nft 规则加不上，退成了只拦的一份（上网内核不放、外网全断；直连例外照放，内网的中转、刷档案照通；5 秒后再试完整的）：",
	Tier2: "；连直连例外也加不上，内网的中转也拦了，内网也断了（只剩局域网、回环、隧道网卡）"}

// LinuxPlatform 是 Linux 电脑版的 Keeper.Platform。
var LinuxPlatform = &Platform{RawTunnels: true, BlockOnlyFallback: true, Cgroups: true, Tier: linuxTier, Words: LinuxWords}

// coreDir 是一个特权服务装内核的目录：system.slice/<名字>.service → /var/lib/<名字>/cores（我们的 moonsage-service、
// 上游的 clash-verge-service 都是这样）。不是那种形状的给空。
func coreDir(cgroup string) string {
	if !desktop.ServiceCgroup(cgroup) {
		return ""
	}
	return "/var/lib/" + strings.TrimSuffix(strings.TrimPrefix(cgroup, "system.slice/"), ".service") + "/cores"
}
