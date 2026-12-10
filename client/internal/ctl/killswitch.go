package ctl

import "time"

// 断网保护（Z8b，设计 6.4）：控制口 killswitch 的问答。电脑版上有（macOS、Windows、Linux 电脑版），
// 没装电脑版的 Linux（NAS、服务器）上回错。
// 只看的 admin 组能问；改的（on、off、pause、allow-add、allow-del）只认 root：App 弹管理员认证跑 moonsage killswitch …。
// 控制口不收内核的 PID、不收网卡名：moonsaged 自己认（方案 D1、D2），非 root 说的话不让 pf 多放行一个包。

// KillswitchState 是断网保护的几种状态（KillswitchStatus.State）。
const (
	KSOn          = "on"     // 开着：上网内核不在时外网断
	KSOff         = "off"    // 关着（从没开过也是）
	KSPaused      = "paused" // 临时直连，到 PausedUntil 自动恢复
	KSGateNoProxy = "no_proxy"
)

// pf 里现在是哪份规则（KillswitchStatus.Rules）。
const (
	KSRulesCore    = "core"    // 内核在跑：root 进程可以直连（内核靠它连节点）
	KSRulesBlocked = "blocked" // 内核不在：只有局域网、DHCP、直连例外
	KSRulesNone    = "none"    // 没加载（关着、临时直连、加载失败）
)

// KSAllow 是一条手写的直连例外（allow-add、allow-del 时带）。
type KSAllow struct {
	Domain string `json:"domain"` // 域名或 IPv4
	Port   int    `json:"port"`
	Proto  string `json:"proto"` // tcp、udp
}

// KSException 是回话里的一条直连例外。
type KSException struct {
	Source string `json:"source"` // auto（来自档案）、manual（手写表）
	Domain string `json:"domain"`
	Port   int    `json:"port"`
	Proto  string `json:"proto"`
	// Addrs 是 pf 表里放的地址（hosts 那层写的也是它们）；空是还没有地址，这条暂时不通。
	Addrs []string `json:"addrs"`
	// From 是地址从哪来：doh（这次起来以后 DoH 解析的）、cache（存下的上次结果）、seed（初始值：档案 tun 排除里的 /32、
	// 手写行里的初始 IP）、ip（主机本身就是 IP）。
	From     string    `json:"from"`
	Resolved time.Time `json:"resolved"` // 上次 DoH 解析成的时刻；没解析成过是零值
}

// KSCore 是认出来的上网内核（euid、real uid 都是 0，名字在名单里）。
type KSCore struct {
	PID   int       `json:"pid"`
	Name  string    `json:"name"`
	Since time.Time `json:"since"` // 认出它的时刻
}

// KSEgress 是外网出口：发往 1.1.1.1 的路由走哪张网卡（排查「开着 App 却上不了网」先看它）。
type KSEgress struct {
	Iface  string `json:"interface"`
	Tunnel bool   `json:"tunnel"` // 是隧道网卡（已放行）；不是的话流量会被拦：内核的虚拟网卡没接管路由
}

// KillswitchStatus 是断网保护的现状（killswitch 的回话、Status 里的 killswitch 段）。时刻是零值时表示没有。
type KillswitchStatus struct {
	State       string    `json:"state"`
	Gate        string    `json:"gate,omitempty"`
	PausedUntil time.Time `json:"paused_until"`
	Rules       string    `json:"rules"`
	Core        *KSCore   `json:"core,omitempty"`
	CoreNames   []string  `json:"core_names"`
	PFEnabled   bool      `json:"pf_enabled"`
	// Tunnels 是 utun0–15 以外此刻放行的隧道网卡（内核的虚拟网卡、moonsaged 自己的 AWG 网卡多半在这里）。
	Tunnels  []string  `json:"tunnels"`
	Egress   *KSEgress `json:"egress,omitempty"`
	Physical string    `json:"physical"` // 物理网卡（默认路由里第一张不是 utun 的）；没有是空
	// AWGCIDRs 是开着时只许走隧道网卡的内网网段（和黑洞同一份）。
	AWGCIDRs   []string      `json:"awg_cidrs"`
	Exceptions []KSException `json:"exceptions"`
	// OtherAnchor 是旧版外部断网保护仍在加载时的 anchor 名。两份都在时先排到的那份说了算。
	OtherAnchor string    `json:"other_anchor,omitempty"`
	Checked     time.Time `json:"checked"`         // 最近一次 5 秒核对的时刻
	Error       string    `json:"error,omitempty"` // 最近一次加载或核对出的错；没有是空
	// Fallback：Windows 上完整那份加不上、退成了只拦的第几档（Z9b 审查 B1、第二轮中 2）：0 没退；1 不放上网内核、直连例外
	// （外网全断）；2 连隧道网卡也不放（内网也断，只有 moonsaged 自己连得出去）。
	Fallback int `json:"fallback,omitempty"`
}
