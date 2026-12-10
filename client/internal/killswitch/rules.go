package killswitch

import "strings"

// Anchor 是规则挂的地方：com.apple 下面，不改 /etc/pf.conf。旧版外部断网保护使用 com.apple/100.clash-killswitch。
const Anchor = "com.apple/100.moonsage"

// TunBase 是一直放行的隧道网卡：系统自己的 utun 多在这一段。此刻存在的别的 utunN 由 Input.Extra 补上。
const TunBase = "utun0 utun1 utun2 utun3 utun4 utun5 utun6 utun7 utun8 utun9 utun10 utun11 utun12 utun13 utun14 utun15"

// Allow 是一条例外在 pf 里的样子。
type Allow struct {
	Port  int
	Proto string   // tcp、udp
	Addrs []string // 空是还没有地址：表是空的，这条暂时不通
	// Manual：手写的（不是来自档案的）。规则不看它：Windows 的 K7 自动的、手写的一起出、任何进程都放，同 pf（主线 11-20：
	// App 刷本机订阅要直连前门）。只是记着是哪一种。
	Manual bool
}

// Input 是生成一份规则要的全部东西。
type Input struct {
	Core  bool     // 上网内核在跑：root 进程可以直连（内核靠它连节点）
	Extra []string // utun0–15 以外此刻存在的 utunN，按网卡顺序
	Allow []Allow  // 直连例外：自动的在前、手写的在后
	AWG   []string // 开着时只许走隧道网卡的内网网段（方案 N4）；空就不加那两行
	// Direct：打洞直连（Z13d，D16、I10）。加两张空表和两条放行，都只放打洞套接字那一段本地端口出去的 UDP：
	// <direct>（对端套接字绑的地址）只放到打洞那一段目的端口；<direct_wan>（Z13e：对端 NAT 的公网映射、STUN）只放 IPv4、
	// 目的端口不小于 1024。表里的地址不进规则文本，由 Keeper.SetDirect 只换表（候选变了不重载规则）。
	Direct bool
	// CoreApps：Windows 的 K3 放行的内核程序（完整路径，特权服务装内核的位置）。pf 不看它。
	CoreApps []string
	// NoVirtual：Windows 兜底的最后一档，不带 ALE 那四条 K2（它们的下一跳、到达网卡类型条件要是 WFP 不认，带着就整份加不上）。
	// pf 不看它。
	NoVirtual bool
	// Cgroups、Self：Linux 的 nft（rules_nft.go）。认出内核的那几个 cgroup（第 4 条），moonsaged 自己的 cgroup（第 5、9 条）。
	// pf、WFP 不看它们。
	Cgroups []Cgroup
	Self    *Cgroup
	DoH     []string // 当前档案提供的 JSON DoH 入口
	// DirectAddrs：打洞两张表此刻要的地址（<direct>、<direct_wan>）。nft 的整张表在一个事务里换，集合元素一起带进去（不然每次
	// 重载打洞都断一下）；不进比对用的文本。pf、WFP 不看它（pf 的表加载后照定义是空的，由 SetTable 换）。
	DirectAddrs [2][]string
}

// DHCPRule 只放发往广播的 DHCP；LegacyDHCPRule 是旧版脚本的原始规则，用于测试逐字比对。
const (
	DHCPRule       = "pass out quick inet proto udp from any port 68 to 255.255.255.255 port 67 no state"
	LegacyDHCPRule = "pass out quick inet proto udp from any port 68 to any port 67 no state"
)

// DirectTable、DirectWANTable 是打洞直连放行的两张表；DirectPortLo、DirectPortHi 是打洞套接字的本地端口段
// （同 punch.PortLo、PortHi，D16）。
const (
	DirectTable    = "direct"
	DirectWANTable = "direct_wan"
	DirectPortLo   = 41000
	DirectPortHi   = 41999
)

// Rules 生成规则文本。除了标「加」或「改」的几行，与旧版外部断网保护脚本的输出逐字相同（离线题 K1、K2、K4）。
//
// 先后有讲究，加载时用 pfctl -o none 保住：回环、隧道在前，只有走物理网卡的包才查 user root；带 user 的那条用 keep state，
// 一条连接只查一次（2026-11-13 pf 按 user 查 socket 和 utun 收包线程死锁过，只能重启）。
func Rules(in Input) string {
	var b strings.Builder
	for i, a := range in.Allow {
		b.WriteString("table <allow_" + itoa(i) + "> persist { " + strings.Join(a.Addrs, " ") + " }\n")
	}
	if len(in.AWG) > 0 { // 加：内网网段
		b.WriteString("table <awg> persist { " + strings.Join(in.AWG, " ") + " }\n")
	}
	if in.Direct { // 加：打洞直连的表，地址另外换
		b.WriteString("table <" + DirectTable + "> persist\n")
		b.WriteString("table <" + DirectWANTable + "> persist\n")
	}
	tun := TunBase
	if len(in.Extra) > 0 {
		tun += " " + strings.Join(in.Extra, " ")
	}
	b.WriteString(`tun  = "{ ` + tun + ` }"` + "\n")
	b.WriteString(`lan4 = "{ 10.0.0.0/8, 172.16.0.0/12, 192.168.0.0/16, 169.254.0.0/16, 224.0.0.0/4, 255.255.255.255 }"` + "\n")
	b.WriteString(`lan6 = "{ fe80::/10, ff00::/8 }"` + "\n")
	b.WriteString("pass out quick on lo0 all no state\n")
	b.WriteString("pass out quick on $tun all no state\n")
	if len(in.AWG) > 0 {
		// 加：发往内网网段的包只许走隧道网卡。排在 root 放行之前、不带 user：mihomo 是 root，直连模式下它绑物理网卡
		// 发往内网地址的包，原来会被 root 放行、lan4 的 10/8 放过两次（Z8d 验收题测到的 9 个包）
		b.WriteString("block return out quick to <awg>\n")
	}
	if in.Core {
		b.WriteString("pass out quick proto { tcp udp } all user root keep state\n")
	}
	// 改（Z9b 审查 M2）：旧版规则是 to any port 67，不限目的地址。macOS 上没 root 的进程绑得上 UDP 68，
	// 就能往任意公网地址的 67 带数据出去。DHCP 只该发广播（同 WireGuard）；发往局域网 DHCP 服务器的单播续租由后面的 lan4 放
	b.WriteString(DHCPRule + "\n")
	b.WriteString("block return out quick proto { tcp udp } to any port 53\n")
	b.WriteString("pass out quick inet to $lan4 no state\n")
	b.WriteString("pass out quick inet6 to $lan6 no state\n")
	if in.Direct {
		// 加：打洞直连（D16、I10）。按本地端口、不按 user（11-13 按 user 查死锁过）；排在 53 端口、内网网段拦截之后。
		// 对端套接字绑的地址（IPv4、IPv6）：目的端口也只放这一段（Z13d 审查低 3）。
		// 公网 IPv4（Z13e：对端 NAT 的映射端口什么都有、STUN 在 3478 这类）：另一张表，只放 IPv4、目的端口不小于 1024。
		// 留下的缝：内核没跑时，别的进程占了这一段里空着的端口，也能往表里的地址发 UDP（设计 6.4「仍然有的缝」）
		ports := itoa(DirectPortLo) + ":" + itoa(DirectPortHi)
		b.WriteString("pass out quick proto udp from any port " + ports + " to <" + DirectTable + "> port " + ports + " no state\n")
		b.WriteString("pass out quick inet proto udp from any port " + ports + " to <" + DirectWANTable + "> port 1024:65535 no state\n")
	}
	for i, a := range in.Allow {
		b.WriteString("pass out quick inet proto " + a.Proto + " to <allow_" + itoa(i) + "> port " + itoa(a.Port) + " no state\n")
	}
	b.WriteString("block return out quick all\n")
	return b.String()
}

func itoa(i int) string {
	if i == 0 {
		return "0"
	}
	var d []byte
	for ; i > 0; i /= 10 {
		d = append([]byte{byte('0' + i%10)}, d...)
	}
	return string(d)
}
