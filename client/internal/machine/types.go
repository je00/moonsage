package machine

// 状态机对外的东西：配置和默认值、读数、事件、安排、动作、输出、状态和存盘的部分。逻辑在别的文件里，都是 run 的方法。

import (
	"fmt"
	"time"
)

// Exec 是换线路的做法。
type Exec int

const (
	ExecRelay    Exec = iota // 本地中转：AWG 的对端地址固定是中转口，中转换上游
	ExecEndpoint             // 改对端地址：v9 的做法，用 awg set 改 peer 的 endpoint
)

// Pin 是线路自动还是手动钉住（moonsage path auto|udp|tcp）。
type Pin int

const (
	PinAuto Pin = iota
	PinUDP
	PinTCP
)

func (p Pin) String() string {
	switch p {
	case PinUDP:
		return "udp"
	case PinTCP:
		return "tcp"
	}
	return "auto"
}

// ParsePin 认 auto、udp、tcp。
func ParsePin(s string) (Pin, bool) {
	switch s {
	case "auto":
		return PinAuto, true
	case "udp":
		return PinUDP, true
	case "tcp":
		return PinTCP, true
	}
	return PinAuto, false
}

// Path 是包现在走哪条线路。
type Path int

const (
	PathUDP Path = iota
	PathTCP
)

// Mode 是判断通不通的办法（设计 5.1，同 v9 的 probe()）。
type Mode int

const (
	ModeUnknown Mode = iota // 还没探出来：先按握手判断，下一轮再探
	ModePing                // ping 探测口
	ModeRx                  // 看收到的字节（VPS 不回 ping 时），同时看握手（单向断）
	ModeHS                  // 只看握手
)

func (m Mode) String() string {
	switch m {
	case ModePing:
		return "ping"
	case ModeRx:
		return "rx"
	case ModeHS:
		return "handshake"
	}
	return "unknown"
}

// Phase 是状态机现在在哪一步。
type Phase int

const (
	PhaseUDP        Phase = iota // 走 UDP，每 Interval 探一次
	PhasePort                    // 刚换了端口，窗口内等它通
	PhaseEnterTCP                // 刚切到 TCP，窗口内等它通
	PhaseTCP                     // 走 TCP，每 Interval 探一次，到点试切回 UDP
	PhaseTry                     // 试切回 UDP（wstunnel 还开着），窗口内等 UDP 来的回包
	PhaseObserve                 // 切回了 UDP，观察期内 wstunnel 还开着，一断就退回 TCP
	PhaseTCPRestart              // 走 TCP 时不通，刚重启了 wstunnel，窗口内等它通
	PhasePull                    // 刚重拉了网卡，等 PullWait 再探
	PhaseRestart                 // 刚重启了 AWG，等 RestartWait 再探
)

var phaseNames = map[Phase]string{
	PhaseUDP: "udp", PhasePort: "port", PhaseEnterTCP: "enter-tcp", PhaseTCP: "tcp", PhaseTry: "try",
	PhaseObserve: "observe", PhaseTCPRestart: "tcp-restart", PhasePull: "pull", PhaseRestart: "restart",
}

func (p Phase) String() string { return phaseNames[p] }

// Config 是状态机的参数。默认值见 Defaults，出处是设计 5.1、5.2、5.4。
type Config struct {
	Exec        Exec
	Iface       string // 日志里的网卡名
	RelayAddr   string // 中转口（中转做法下 AWG 的对端地址）
	TCPAddr     string // wstunnel 的本地口（改对端地址做法下走 TCP 时 AWG 的对端地址）
	ProbeTarget string // 探测口（档案 probe.target），只用于日志
	RestartDesc string // 「重启 AWG」具体做什么，只用于日志

	Interval    time.Duration // 平时多久探一次
	StartupStep time.Duration // 刚启动、还没通过时多久探一次
	PingWait    time.Duration // 平时一次 ping 最多等多久
	DetectWait  time.Duration // 探模式时 ping 最多等多久（v9 的 -W 3）
	Fails       int           // 连续几次不通算断
	PortTries   int           // 断了先换几次端口
	PortFlap    time.Duration // 换端口救回来以后这么久内又断：换端口没用，不再换、直接进 TCP（Z5b，主线 11-18）
	PortPerHour int           // 1 小时内最多换几次端口，到了就不再换、直接进 TCP（Z5b，主线 11-18：换得太勤可能把家里出口的 UDP 整个挡掉）
	WinStep     time.Duration // 窗口里多久探一次
	PortWin     time.Duration // 换端口后等多久（ping 模式）
	TryWin      time.Duration // 试切回 UDP 判多久（ping 模式）；到点就退回，所以整段中断不超过它加一个往返（头一次到末尾才回时顺延一次，再多约 1.5 秒）
	SlowWin     time.Duration // 没有 ping 时（看字节、看握手）换端口、试切的窗口：VPS 收到包后最多 10 秒才回 keepalive
	EnterWin    time.Duration // 进 TCP、重启 wstunnel 后等多久
	Observe     time.Duration // 观察期
	// ObserveSlow 是没有 ping 时（看字节、只看握手）的观察期：要长过握手判断线 Stale，只丢出方向的断才在观察期里判得出
	// （Z5c：60 秒的观察期里看不出，满了停 wstunnel、清掉退避，每 7 分钟来回一轮）
	ObserveSlow  time.Duration
	ObserveEvery time.Duration // 观察期里多久探一次
	Retry        []time.Duration
	FlapWindow   time.Duration
	FlapMax      int // FlapWindow 内从 UDP 掉回 TCP 超过这么多次就锁在 TCP
	LockFor      time.Duration
	PullWait     time.Duration
	RestartWait  time.Duration
	Hard         time.Duration // 握手超过这么久才重启 AWG
	Cooldown     time.Duration // 重启 AWG 的冷却
	Stale        time.Duration // 握手超过这么久算断（看握手、看字节两种模式）
	RxStale      time.Duration // 收的字节这么久没涨算断
	RxWait       time.Duration // 探模式时看字节涨没涨等多久
	ProfileEvery time.Duration // 档案多久刷新一次
	BusyRetry    time.Duration // 网卡没起来（地址被占，Z9e）时多久再起一次
}

// BusyRetryDefault 是网卡没起来（地址被占，Z9e）时多久再起一次网卡；命令行 status 那一句也照它写（客户端线审查低 3）。
const BusyRetryDefault = 30 * time.Second

// Defaults 是设计里的参数。
func Defaults() Config {
	return Config{
		Exec: ExecRelay, Iface: "awg0", RelayAddr: "127.0.0.1:51900", TCPAddr: "127.0.0.1:51821",
		RestartDesc:  "重拉网卡",
		Interval:     10 * time.Second,
		StartupStep:  time.Second,
		PingWait:     2 * time.Second,
		DetectWait:   3 * time.Second,
		Fails:        2,
		PortTries:    1,
		PortFlap:     2 * time.Minute,
		PortPerHour:  6,
		WinStep:      time.Second,
		PortWin:      5 * time.Second,
		TryWin:       4500 * time.Millisecond,
		SlowWin:      15 * time.Second,
		EnterWin:     15 * time.Second,
		Observe:      60 * time.Second,
		ObserveSlow:  180 * time.Second, // Stale 150 秒再多 30 秒
		ObserveEvery: 5 * time.Second,
		Retry:        []time.Duration{2 * time.Minute, 5 * time.Minute, 15 * time.Minute, 30 * time.Minute},
		FlapWindow:   30 * time.Minute,
		FlapMax:      3,
		LockFor:      time.Hour,
		PullWait:     20 * time.Second,
		RestartWait:  30 * time.Second,
		Hard:         600 * time.Second,
		Cooldown:     30 * time.Minute,
		Stale:        150 * time.Second,
		RxStale:      30 * time.Second,
		RxWait:       12 * time.Second,
		ProfileEvery: 6 * time.Hour,
		BusyRetry:    BusyRetryDefault,
	}
}

// NeverHS 是没握过手时的握手时长（同 v9 的 99999）。
const NeverHS = 99999 * time.Second

// Reading 是一次探测读到的东西。守护进程每次醒来都读一遍。
type Reading struct {
	DriverOK  bool          // 读得到 AWG（网卡在、命令跑得通）
	PingAvail bool          // 能发 ping（ICMP 套接字开得出来）
	Pinged    bool          // 这次 ping 了并等了回包
	PingOK    bool          // ping 通了
	PingSeen  bool          // 上一次读数以后，只发不等的那些 ping（Poke）有回包到了
	RxKnown   bool          // 收的字节读到了
	Rx        int64         // 从 VPS 收到的字节
	Tx        int64         // 发给 VPS 的字节（和 Rx 一起读到；发出去不等于到了）
	HSAge     time.Duration // 最近一次握手过去多久；没握过手是 NeverHS
	Endpoint  string        // AWG 现在的对端地址；读不到是空
	UpRx      bool          // 中转：上一次动作以后，当前上游的套接字收到过 VPS 的包
	NetID     string        // 本机网络的指纹（出口网卡、源地址、默认网关），空是读不到
	// IfaceBusy 是网卡没起来、因为隧道地址被别的网卡占着时的说明（例「10.20.0.101 被网卡 test-desktop 占着」，Z9e 方案 E6 第 4 条）；
	// 只由内嵌驱动立（Windows），每次起网卡先清、这一次起网卡回「地址被占」时再立。空是没有这回事：外挂驱动、macOS 永远是空。
	IfaceBusy string
}

// Kind 是事件种类。
type Kind int

const (
	EvStart Kind = iota // 守护进程刚起来（读了一次，还没探）
	EvWake              // 到了 Output.Wake，照 Output 探过了
	EvPin               // moonsage path …
)

// Event 是喂给状态机的一件事。
type Event struct {
	Kind     Kind
	Now      time.Time
	R        Reading
	Pin      Pin
	TCPAvail bool     // 有 TCP 线路（档案里 tcp 不是 null、wstunnel 二进制在、sha256 对得上）
	EPNames  []string // UDP 入口的名字（主入口、备用 1…），顺序同档案；至少一个
}

// Sched 是下一次什么时候醒、醒来怎么探。
type Sched struct {
	Wake      time.Time
	Ping      bool          // ping 探测口并等回包，最多等 Wait
	Poke      bool          // 只往探测口发一个 ping、不等（看字节时让 VPS 回 keepalive）
	Wait      time.Duration // ping 最多等多久；不 ping 时是发完以后再等多久才读
	EarlyPing bool          // ping 回了就不再等
	EarlyUpRx bool          // 中转的当前上游收到包就不再等
}

// ActKind 是动作种类。
type ActKind int

const (
	ActUDP            ActKind = iota // 走 UDP 入口 Idx，换一个新端口（中转：新开 UDP 套接字；改对端地址：listen-port 0 并把 endpoint 设成该入口）
	ActEnterTCP                      // 起 wstunnel（没在跑的话）、等它听，包改走它；中转关掉 UDP 套接字，改对端地址换端口再改 endpoint
	ActTryUDP                        // 试 UDP 入口 Idx，wstunnel 不停（中转：新开 UDP 套接字当上游、TCP 那个照收；改对端地址：只改 endpoint）
	ActBackTCP                       // 退回 TCP（中转：上游换回 wstunnel、关掉 UDP 套接字；改对端地址：endpoint 改回 TCP），再经 TCP 发一个包
	ActSetTCP                        // 改对端地址：endpoint 被漫游改回 UDP 后重设成 TCP；NewPort 时连端口一起换
	ActRestartWST                    // 停掉 wstunnel 再起（没在跑就直接起）
	ActStopTCP                       // 停掉 wstunnel（中转先关掉往它发包的套接字）
	ActPull                          // 重拉网卡（awg-quick down/up），再按 TCP 接上当前线路
	ActRestart                       // 重启 AWG，再按 TCP 接上当前线路
	ActNudge                         // 经隧道发一个包，让 VPS 漫游到当前线路
	ActFixRelay                      // 中转：AWG 的对端地址不是中转口，改回中转口
	ActRefreshProfile                // 刷新档案（刷不到不影响运行）
	ActSave                          // 存状态（钉住、锁定、掉回记录），重启后还认
	ActUp                            // 网卡没起来（地址被占）时再起一次网卡（Z9e）
)

var actNames = map[ActKind]string{
	ActUDP: "udp", ActEnterTCP: "enter-tcp", ActTryUDP: "try-udp", ActBackTCP: "back-tcp", ActSetTCP: "set-tcp",
	ActRestartWST: "restart-wstunnel", ActStopTCP: "stop-tcp", ActPull: "pull", ActRestart: "restart",
	ActNudge: "nudge", ActFixRelay: "fix-relay-endpoint", ActRefreshProfile: "refresh-profile", ActSave: "save",
	ActUp: "up",
}

func (k ActKind) String() string { return actNames[k] }

// Action 是一个要执行的动作。
type Action struct {
	Kind    ActKind
	Idx     int  // UDP 入口
	TCP     bool // ActPull、ActRestart：当前走 TCP
	NewPort bool // ActSetTCP：连端口一起换
}

func (a Action) String() string {
	switch a.Kind {
	case ActUDP, ActTryUDP:
		return fmt.Sprintf("%s#%d", a.Kind, a.Idx)
	case ActPull, ActRestart:
		if a.TCP {
			return a.Kind.String() + "+tcp"
		}
	case ActSetTCP:
		if a.NewPort {
			return a.Kind.String() + "+port"
		}
	}
	return a.Kind.String()
}

// Output 是状态机这一步的结果。
type Output struct {
	Actions []Action
	Logs    []string
	Sched
}

// State 是状态机记着的全部东西。是值：Step 不改传进来的那份。
type State struct {
	Phase Phase
	Path  Path
	Pin   Pin
	Mode  Mode

	Detect int   // 0 不在探模式；1 刚 ping 过（等这次的结果）；2 等 RxWait 后看字节
	Rx0    int64 // 探模式时第一次读到的字节
	Rx0OK  bool

	LastRx  int64
	RxKnown bool
	RxAt    time.Time // 收的字节最近一次涨的时刻

	Fails   int
	Startup bool // 刚启动、还没通过一次
	Down    bool // 一次断线从判出到恢复
	DownAt  time.Time
	NPort   int
	NPull   int
	NRst    int
	NWst    int

	LastRst    time.Time // 最近一次重启 AWG；恢复后清零
	CoolLogged bool

	Until     time.Time // 当前窗口的截止时刻
	WinProbe  time.Time // 窗口里上一次探的时刻
	WinRx     int64     // 窗口开始时收、发的字节（看字节时判通要两个方向都涨过它们，Z5b）
	WinTx     int64
	WinBytes  bool        // WinRx、WinTx 读到了
	PortTry   int         // 这次断线换了几次端口
	PortOKAt  time.Time   // 最近一次靠换端口救回来的时刻（PortFlap 防抖，Z5b）
	PortTimes []time.Time // 1 小时内换端口的时刻（PortPerHour 上限，Z5b），存盘
	UDPIdx    int         // 当前（或最近一次）用的 UDP 入口
	TryIdx    int
	TryRescue bool // 这次试 UDP 是因为 TCP 不通（不是到点试切回）
	TryOK     int  // 试切时连着几次有来回了（ping 模式要连着两次才算通，Z5c）
	TryLong   bool // 这次试切的窗口已经顺延过（头一次到窗口末尾才回时顺延一次，只一次）

	TCPSince  time.Time
	RetryIdx  int
	NextTry   time.Time
	LockUntil time.Time
	Drops     []time.Time // 从 UDP 掉回 TCP 的时刻（FlapWindow 内的）
	HoldN     int         // 改对端地址：这次退回后被漫游拉回 UDP 几次

	NetID       string
	LastRefresh time.Time
	// LastHS 是最近一次读到的真握手的时刻（读数不是 NeverHS 时按 now - HSAge 算）。重拉、重启换掉 peer 以后
	// 驱动读回「从没握过手」，「握手不到 Hard 不重启」那道门就按它算（89，Z9d 上机查到）；判通、判断不用它。不存盘。
	LastHS time.Time

	// Busy：网卡没起来（读数 IfaceBusy 立着，Z9e）。立着时不探、不进梯子；BusyUpAt 是最近一次（或判出时）起网卡的时刻，
	// BusySaid 是记过的那句（换了说法再记）。都不存盘：重启以后由新的读数重新判。
	Busy     bool
	BusyUpAt time.Time
	BusySaid string

	LastSwitch    time.Time
	LastSwitchWhy string
	Switches      []time.Time // 24 小时内切换线路的时刻

	Sched Sched // 上一次的安排（钉住线路这类事件不改安排时照原样给回去）
}

// Restore 是重启后从磁盘读回的部分（ActSave 存的）。
type Restore struct {
	Pin       Pin
	LockUntil time.Time
	Drops     []time.Time
	Mode      Mode // 上次探出来的判断办法：重启后不用再花十几秒探，马上能快探（设计 5.4「守护进程崩溃重启」）
	// LastRst 是最近一次重启 AWG 的时刻（30 分钟冷却从它算）。NAS 上重启 awg 容器以后 moonsaged 自己要退出、被拉起来
	// ，冷却不存盘就丢了，长时间断网时会反复重启 AWG。
	LastRst time.Time
	// PortTimes 是 1 小时内换端口的时刻（Z5b）：重启以后照算上限。不单为它存盘，随下一次存（进 TCP 时就存）。
	PortTimes []time.Time
}

// Initial 是守护进程刚起来时的状态。
func Initial(r Restore) State {
	return State{Pin: r.Pin, LockUntil: r.LockUntil, Drops: append([]time.Time(nil), r.Drops...), Mode: r.Mode, LastRst: r.LastRst,
		PortTimes: append([]time.Time(nil), r.PortTimes...), Startup: true}
}

// Saved 是状态里要存盘的部分。
func (s State) Saved() Restore {
	return Restore{Pin: s.Pin, LockUntil: s.LockUntil, Drops: append([]time.Time(nil), s.Drops...), Mode: s.Mode, LastRst: s.LastRst,
		PortTimes: append([]time.Time(nil), s.PortTimes...)}
}
