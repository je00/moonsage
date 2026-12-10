// Package killswitch 是断网保护（设计 6.4，Z8b）：上网内核（mihomo）不在跑，这台 Mac 就上不了外网，
// 真实 IP 不出去；任何时候都不许直连 DNS；开着时发往内网网段的包只许走隧道网卡。
//
// 规则生成（rules.go）、例外（allow.go）、状态（state.go）、状态机（keeper.go）是纯 Go，所有平台都能测；碰系统的
// （pfctl、进程表、绑网卡）只在 *_darwin.go 里，Keeper 经 Sys 接口用它们。
package killswitch

import "time"

// Proc 是进程表里的一个进程（认上网内核用）。
type Proc struct {
	PID        int
	Ruid, Euid int
	Comm       string    // 内核给的名字（p_comm，最多 16 个字）
	Path       string    // proc_pidpath 的真路径（解析过链接）；读不到是空
	Start      time.Time // 起始时刻（防 PID 复用）
}

// Sys 是断网保护碰系统的那一头：macOS 上是 pfctl、sysctl、路由（sys_darwin.go），Windows 上是 WFP（sys_windows.go），
// 测试里是假的。规则由各平台自己出：macOS 是 pf 文本（Rules），Windows 是 WFP 的 K 组（WFPRules）。
type Sys interface {
	Render(in Input) string // 这份输入出的规则的文本样子（Keeper 比它决定要不要重载；出不了规则时是一句以「!」开头的错）
	Load(in Input) error    // 把这份输入出的规则整份换进去（pf：自己的 anchor，pfctl -o none；WFP：我们子层里的静态规则，一个事务）
	Flush() error           // 撤掉自己 anchor 里的规则
	FlushStates() error     // 清 pf 的状态表（内核没了时：root 进程不许借着旧状态继续直连）
	PFEnabled() (bool, error)
	EnablePF() (token string, err error) // pfctl -E，返回令牌（关掉、卸载时还）
	ReleasePF(token string) error
	AnchorPoint() (bool, error) // main 规则里还有 com.apple/* 的锚点
	ReloadMain() error          // 重载 /etc/pf.conf（锚点没了时）
	Present() (bool, error)     // 自己的规则还在（pf：以 block return out quick all 收尾；WFP：上次加的一条不少，撤过以后是「还有没有」）
	Other() string              // 旧版外部断网保护的 anchor 名，未加载时为空
	Tunnels() ([]string, error) // macOS：此刻存在的 utunN（全部）；Windows：此刻的虚拟网卡（类型 53），一张一项「名字#LUID」
	Procs(names []string) []Proc
	Proc(pid int) (Proc, bool)
	Egress() string   // 发往 1.1.1.1 的路由走哪张网卡
	Physical() string // 物理网卡（默认路由里第一张不是 utun 的）
	// SetTable 把自己 anchor 里的表 name 换成 addrs（pfctl -T replace；空就清空），不重载规则（D16）。
	SetTable(name string, addrs []string) error
}

// Platform 是 Keeper 在 macOS 以外的平台上不一样的几处；nil 是 macOS。
type Platform struct {
	// StaticCore：内核的放行常驻在规则里、不随内核在不在换（Windows 的 K3 按程序加 SYSTEM 核）。现状里「内核在跑」看此刻认没认出内核。
	StaticCore bool
	// RawTunnels：Sys.Tunnels 交来的就是要放行的虚拟网卡，不按 utun0–15 筛。
	RawTunnels bool
	// BlockOnlyFallback：完整那份加不上时退成只拦的一份（不放内核、例外），不整份放弃（审查 B1）。
	BlockOnlyFallback bool
	// Cgroups：内核按「在名单里的 cgroup 里」认（Linux，102 方案 E8）：每 0.5 秒经 Sys 的 CgroupSys 认一遍，认出来的 cgroup
	// （路径和 id）进 Input.Cgroups；自己的 cgroup 进 Input.Self。重载带着打洞集合的元素（Input.DirectAddrs），不是空的。
	Cgroups bool
	// Tier 是兜底第几档的那份输入；nil 是 Windows 的（tierInput）。两档的内容按平台出（审查二轮低 1）。
	Tier  func(in Input, tier int) Input
	Words Words
}

// Words 是现状、日志、回话里跟平台有关的说法。
type Words struct {
	Admin      string // 管理员跑一条 moonsage 命令的前缀：「sudo 」「管理员终端里 」
	Engine     string // 规则引擎：pf、WFP
	FlushHelp  string // 撤不掉时手工撤的办法
	EngineDown string // 引擎没开（pf 没开、BFE 没在跑）时的那句，后面接错
	AllowFix   string // 手写例外表不合格时怎么修（%s 是表的路径）
	Where      string // 自己的规则放在哪：anchor、子层
	// Tier1、Tier2 是兜底第 1、2 档那句（tierMsg）；空是 Windows 的说法。
	Tier1, Tier2 string
}

// Cgroup 是一个 cgroup v2 的路径（不带开头的斜杠，如 system.slice/moonsage-service.service）和它的 id（目录的 inode）。
// 服务一重启 id 就换（K1b），id 不复用（X4）。
type Cgroup struct {
	Path string
	ID   uint64
}

// CoreCG 是认出来的一个内核：在哪个 cgroup 里、是哪个进程。
type CoreCG struct {
	Cgroup Cgroup
	Proc   Proc
}

// CgroupSys 是 Linux 的 Sys 多出来的两样（Platform.Cgroups 时 Keeper 用）。
type CgroupSys interface {
	// CoreCgroups：名单里此刻在、并且里面核过有内核的 cgroup，照名单的先后。
	CoreCgroups(cgroups, names []string) []CoreCG
	// Self：moonsaged 自己的 cgroup；不在 system.slice/<名字>.service 下时是 nil。
	Self() *Cgroup
}

// DarwinWords 是 macOS 的说法（Platform 为 nil 时用）。
var DarwinWords = Words{Admin: "sudo ", Engine: "pf", FlushHelp: "sudo pfctl -a " + Anchor + " -F rules",
	EngineDown: "打开 pf 失败（5 秒后再试）：", AllowFix: "要是 root 的普通文件、组和别人不能写：sudo chown root:wheel %[1]s && sudo chmod 644 %[1]s",
	Where: "anchor"}

// WindowsWords 是 Windows 的说法。
var WindowsWords = Words{Admin: "管理员终端里 ", Engine: "WFP",
	FlushHelp:  "先托盘退出 MoonSage App，再在管理员终端里 moonsage wfp-clear（内网保护那两组也一起撤，重启 MoonSage 服务加回）",
	EngineDown: "BFE 服务没在跑，WFP 规则全不管事（要管理员 sc start BFE；5 秒后再看）：",
	AllowFix:   "要是普通文件、不是链接，它和所在的目录都只有 SYSTEM、管理员改得了：%[1]s", Where: "子层"}
