package daemon

import (
	"context"
	"errors"
	"fmt"
	"os"
	"regexp"
	"strings"
	"testing"
	"time"

	"moonsage/client/internal/machine"
)

// sim 是 v9 测试里那个假 docker 的 Go 版：一个按场景旋钮表现的「世界」（UDP、TCP 线路、VPS、AWG、中转、wstunnel），
// 加一个假时钟。主循环（Loop）和状态机都是真的，只有世界是假的。
//
// 世界的模型：设备经当前线路发包（ping、发一个包），这条线路两个方向都通，VPS 就把这台设备的对端地址改到这条线路
// （WireGuard 漫游），并经它回包；VPS 往哪条线路回包、那条线路通不通、设备那头的套接字（端口）还在不在，决定回包到不到。
type sim struct {
	t     *testing.T
	cfg   machine.Config
	start time.Time
	now   time.Time
	end   time.Time
	loop  *Loop
	pins  []timedPin

	// 场景旋钮（时间都是从开始算的偏移）
	downFrom time.Duration // 从这时起 UDP 断（两个方向）；0 是一直通，fromStart 是一开始就断
	heal     string        // port:K 第 K 次换端口后好；pull 重拉后好；restart 重启 AWG 后好；空是不好
	blipAt   time.Duration // 这之后的第一次 ping 单独失败一次；0 是没有
	noPing   bool          // 发不了 ping
	peerNo   bool          // VPS 不回 ping（隧道照通，VPS 照回 keepalive）
	rxNone   bool          // 收的字节一直不涨（VPS 不回 keepalive）
	oneway   bool          // 断线是单向的：设备发的 VPS 收不到，VPS 发的照样到
	leak     bool          // 和 oneway 一起用：新开的 UDP 套接字（换端口、试切）上 AWG 自己的一个包（业务、keepalive，不是 ping）过得去，VPS 记下新地址，之后照丢（Z5b，11-18 NAS 现网）
	leakPing bool          // 和 oneway 一起用：新开的 UDP 套接字上第一次 send（多半就是窗口里那次 ping）过得去，之后照丢
	leakHS   bool          // 和 leak 一起用：漏过去的那一下握手也成了（11-18 NAS 日志：换端口后 1–3 秒握手的 N 回落到 23–34 秒，数据照样不通）
	leaked   int           // leakPing：已经放过一个包的那个套接字（gen）
	inOnly   bool          // 断线是单向的：VPS 发的设备收不到，设备发的照样到
	hsDown   time.Duration // 断线时握手过去多久（默认 200 秒，同 v9 的 HS_DOWN）；realHS 是照实算（两个方向都通时最多 120 秒握一次手）
	// pullNever：重拉、重启换掉 peer 以后握手读回「从没握过手」，直到两个方向又通、握上手（内嵌驱动，89）
	pullNever bool
	hsNever   bool
	down2     time.Duration // 恢复之后，这时起再断一次
	tcpAvail  bool          // 有 TCP 线路
	tcpDown   bool          // TCP 线路也不通（重启 AWG 后好）
	udpBack   time.Duration // 这时起 UDP 好了
	roam      bool          // 改对端地址：VPS 一直有包要发给设备（经它记着的那条线路）
	roamAt    time.Duration // 改对端地址：这之后走 TCP 时 endpoint 被一个在途的 UDP 包改回 UDP 一次
	roamTCP   bool          // 改对端地址：试切 UDP 而 UDP 不通时，VPS 经 TCP 来的包让 AWG 漫游回 TCP
	initEP    string        // 改对端地址：启动时 AWG 的 endpoint
	restore   machine.Restore
	backup    bool          // 档案里有备用 1
	upAt      time.Duration // 刚起来时隧道这么久以后才通（第一次握手还没完）
	wstDie    time.Duration // 这时 wstunnel 自己退出（被人停了）

	// 世界
	healed, down2done, tcpHealed, blipped, roamedAt bool
	nPortHeal                                       int
	upstream                                        string // 中转的上游：udp、tcp
	udpOpen, tcpSock                                bool
	udpGen                                          int
	wst                                             bool
	vps                                             string // VPS 往哪条线路发：udp、tcp、空
	vpsGen                                          int
	ep                                              string // 改对端地址：AWG 的 endpoint
	portGen                                         int
	rx, tx                                          int64
	lastHS                                          time.Time
	upRx                                            bool
	roams, tcpRoams                                 int

	logs     []string        // 「秒数 内容」
	calls    []string        // 「秒数 动作」
	pings    []time.Duration // ping 并等回包的时刻
	pokes    []time.Duration // 只发一个 ping 的时刻
	restarts []time.Duration
	saves    []saved // 存盘：存的时候 calls 有几条、存了什么
}

type saved struct {
	nCalls int
	r      machine.Restore
}

type timedPin struct {
	at  time.Duration
	pin machine.Pin
}

const (
	udpAddr   = "1.2.3.4:443"
	fromStart = time.Duration(-1)
	realHS    = time.Duration(-1)
)

var errStop = errors.New("测试到点")

func newSim(t *testing.T, exec machine.Exec) *sim {
	c := machine.Defaults()
	c.Exec, c.ProbeTarget, c.RestartDesc = exec, "10.20.0.1", "重拉网卡"
	st := time.Date(2026, 11, 16, 8, 0, 0, 0, time.UTC)
	return &sim{t: t, cfg: c, start: st, now: st, hsDown: 200 * time.Second, tcpAvail: true, lastHS: st.Add(-10 * time.Second)}
}

func (s *sim) el() time.Duration { return s.now.Sub(s.start) }

func (s *sim) relay() bool { return s.cfg.Exec == machine.ExecRelay }

// run 跑 d 这么久（假时钟），返回主循环的错误（到点是 errStop）。
func (s *sim) run(d time.Duration) {
	s.t.Helper()
	s.end = s.start.Add(d)
	if s.initEP != "" {
		s.ep = s.initEP
	} else {
		s.ep = udpAddr
	}
	if s.initEP == s.cfg.TCPAddr {
		s.vps = "tcp"
	}
	s.loop = &Loop{Cfg: &s.cfg, World: s, Clock: s, Log: func(m string) {
		s.logs = append(s.logs, fmt.Sprintf("%d %s", int(s.el()/time.Second), m))
	}, Save: func(r machine.Restore) error {
		s.saves = append(s.saves, saved{len(s.calls), r})
		return nil
	}}
	err := s.loop.Run(context.Background(), s.restore)
	if !errors.Is(err, errStop) {
		s.t.Fatalf("主循环提前退出：%v", err)
	}
	if os.Getenv("SIMLOG") != "" {
		s.t.Logf("日志：\n  %s\n动作：\n  %s", strings.Join(s.logs, "\n  "), strings.Join(s.calls, "\n  "))
	}
}

// ---------------------------------------------------------------- Clock

func (s *sim) Now() time.Time { return s.now }

func (s *sim) Sleep(_ context.Context, t time.Time, _ <-chan struct{}) error {
	for i, p := range s.pins {
		due := s.start.Add(p.at)
		if !due.After(t) {
			s.pins = append(s.pins[:i], s.pins[i+1:]...)
			if due.After(s.now) {
				s.now = due
			}
			s.loop.SetPin(p.pin)
			return nil
		}
	}
	if t.After(s.end) {
		s.now = s.end
		return errStop
	}
	if t.After(s.now) {
		s.now = t
	}
	return nil
}

func (s *sim) advance(d time.Duration) {
	s.now = s.now.Add(d)
}

// ---------------------------------------------------------------- 线路

// udpBroken：UDP 这时断着（不分方向）。
func (s *sim) udpBroken() bool { return !s.udpOK() }

func (s *sim) udpC2S() bool { return !s.udpBroken() || s.inOnly }

func (s *sim) udpOK() bool {
	e := s.el()
	if s.upAt > 0 && e < s.upAt {
		return false
	}
	if s.udpBack > 0 && e >= s.udpBack {
		return true
	}
	if s.down2 > 0 && s.healed && !s.down2done && e >= s.down2 {
		s.healed, s.down2done = false, true
	}
	if s.healed {
		return true
	}
	return !(s.downFrom != 0 && e >= s.downFrom)
}

func (s *sim) udpS2C() bool { return !s.udpBroken() || s.oneway }

func (s *sim) tcpOK() bool {
	if s.wstDie > 0 && s.el() >= s.wstDie && s.wst {
		s.wst = false
		s.wstDie = 0
	}
	return s.wst && !(s.tcpDown && !s.tcpHealed)
}

// cur 是设备的包现在走哪条线路。
func (s *sim) cur() string {
	if s.relay() {
		return s.upstream
	}
	if s.ep == s.cfg.TCPAddr {
		return "tcp"
	}
	return "udp"
}

func (s *sim) gen() int {
	if s.relay() {
		return s.udpGen
	}
	return s.portGen
}

// send：设备经当前线路发一个包（AWG 自己的 keepalive、探测的 ping）；到了 VPS，VPS 就改往这条线路发。返回到没到。
func (s *sim) send() bool {
	switch s.cur() {
	case "udp":
		pass := s.udpC2S()
		if !pass && s.leakPing && s.leaked != s.gen() {
			s.leaked, pass = s.gen(), true
		}
		if (!s.relay() || s.udpOpen) && pass {
			s.vps, s.vpsGen = "udp", s.gen()
			return true
		}
	case "tcp":
		if s.tcpOK() && (!s.relay() || s.tcpSock) {
			s.vps = "tcp"
			return true
		}
	}
	return false
}

// back：VPS 回的包到不到设备、从哪个套接字进来。
func (s *sim) back() (arrived bool, via string) {
	switch s.vps {
	case "udp":
		if s.udpS2C() && s.vpsGen == s.gen() && (!s.relay() || s.udpOpen) {
			return true, "udp"
		}
	case "tcp":
		if s.tcpOK() && (!s.relay() || s.tcpSock) {
			return true, "tcp"
		}
	}
	return false, ""
}

// arrive：VPS 的包经 via 到了设备。改对端地址做法下 AWG 收到包就把 endpoint 改到来的那条线路（WireGuard 漫游）；
// 中转做法下 AWG 只认中转口，没有这回事。
func (s *sim) arrive(via string) {
	if via == s.cur() {
		s.upRx = true
	}
	if s.relay() {
		return
	}
	switch {
	case via == "tcp" && s.ep != s.cfg.TCPAddr:
		s.ep = s.cfg.TCPAddr
		s.tcpRoams++
	case via == "udp" && s.ep == s.cfg.TCPAddr:
		s.ep = udpAddr
		s.roams++
	}
}

// vpsTraffic：VPS 自己有包要发（roam、roamTCP），经它记着的那条线路发；还有 roamAt 那一个在途的 UDP 包。
func (s *sim) vpsTraffic() {
	if !s.relay() && s.roamAt > 0 && !s.roamedAt && s.el() >= s.roamAt && s.ep == s.cfg.TCPAddr {
		s.roamedAt = true
		s.ep = udpAddr
		s.roams++
	}
	if s.roam || s.roamTCP {
		if ok, via := s.back(); ok {
			s.arrive(via)
		}
	}
}

// leakFirst：只丢出（leak）时，新开的套接字上 AWG 自己的一个包到了 VPS：VPS 记下新地址、改往它发，之后设备发的照丢。
func (s *sim) leakFirst() {
	if s.leak && s.udpBroken() && !s.inOnly {
		s.vps, s.vpsGen = "udp", s.gen()
		if s.leakHS {
			s.lastHS = s.now
		}
	}
}

// ---------------------------------------------------------------- World

func (s *sim) Env() (bool, []string) {
	if s.backup {
		return s.tcpAvail, []string{"主入口", "备用 1"}
	}
	return s.tcpAvail, []string{"主入口"}
}

func (s *sim) Measure(_ context.Context, sc machine.Sched) machine.Reading {
	s.vpsTraffic()
	r := machine.Reading{DriverOK: true, PingAvail: !s.noPing}
	if (sc.Ping || sc.Poke) && !s.noPing {
		if sc.Ping {
			s.pings = append(s.pings, s.el())
		} else {
			s.pokes = append(s.pokes, s.el())
		}
	}
	// 每次读数之间 AWG 自己也发包（keepalive、业务）：到了 VPS，VPS 就回（ping 的回包、keepalive）
	got := s.send()
	arrived, via := false, ""
	if got {
		if arrived, via = s.back(); arrived {
			s.arrive(via)
		}
	}
	if sc.Poke && !s.noPing && arrived && !s.peerNo {
		r.PingSeen = true
	}
	if sc.Ping && !s.noPing {
		r.Pinged = true
		r.PingOK = arrived && !s.peerNo
		if s.blipAt > 0 && !s.blipped && s.el() >= s.blipAt {
			s.blipped, r.PingOK = true, false
		}
	}
	switch {
	case sc.Ping && r.PingOK && sc.EarlyPing, sc.EarlyUpRx && s.upRx:
		s.advance(50 * time.Millisecond)
	default:
		s.advance(sc.Wait)
	}
	s.vpsTraffic()
	if !s.rxNone && (arrived || s.oneway && s.udpS2C()) {
		s.rx += 32
	}
	s.tx += 32 // AWG 每次都发（发得出去、到不到是另一回事）
	r.RxKnown, r.Rx, r.Tx = true, s.rx, s.tx
	bidir := got && arrived
	if bidir && s.now.Sub(s.lastHS) >= 120*time.Second {
		s.lastHS = s.now
	}
	switch {
	case s.hsNever && !bidir:
		r.HSAge = machine.NeverHS
	case s.hsDown == realHS:
		s.hsNever = false
		r.HSAge = s.now.Sub(s.lastHS)
	case bidir:
		r.HSAge = 5 * time.Second
	default:
		r.HSAge = s.hsDown
	}
	if s.relay() {
		r.Endpoint = s.cfg.RelayAddr
	} else {
		r.Endpoint = s.ep
	}
	r.UpRx = s.upRx
	return r
}

func (s *sim) call(a string) {
	s.calls = append(s.calls, fmt.Sprintf("%d %s", int(s.el()/time.Second), a))
}

func (s *sim) healOn(ev string) {
	if s.heal == ev {
		s.healed = true
	}
}

func (s *sim) Do(_ context.Context, a machine.Action) error {
	s.call(a.String())
	s.upRx = false
	switch a.Kind {
	case machine.ActUDP:
		if s.relay() {
			s.udpGen++
			s.upstream, s.udpOpen = "udp", true
			if s.udpGen == 1 {
				return nil // 启动时开的第一个套接字，不算换端口
			}
		} else {
			s.portGen++
			s.ep = udpAddr
		}
		s.leakFirst()
		s.nPortHeal++
		s.healOn(fmt.Sprintf("port:%d", s.nPortHeal))
	case machine.ActEnterTCP:
		if !s.wst {
			s.wst = true
		}
		if s.relay() {
			s.tcpSock, s.upstream, s.udpOpen = true, "tcp", false
		} else {
			s.portGen++
			s.ep = s.cfg.TCPAddr
		}
		s.send()
	case machine.ActTryUDP:
		if s.relay() {
			s.udpGen++
			s.upstream, s.udpOpen = "udp", true
		} else {
			s.ep = udpAddr
		}
		s.leakFirst()
	case machine.ActBackTCP:
		if s.relay() {
			s.upstream, s.udpOpen = "tcp", false
		} else {
			s.ep = s.cfg.TCPAddr
		}
		s.send()
	case machine.ActSetTCP:
		if a.NewPort {
			s.portGen++
		}
		s.ep = s.cfg.TCPAddr
		s.send()
	case machine.ActRestartWST:
		s.wst = true
	case machine.ActStopTCP:
		s.wst, s.tcpSock = false, false
	case machine.ActPull, machine.ActRestart:
		s.hsNever = s.pullNever
		if a.Kind == machine.ActPull {
			s.healOn("pull")
		} else {
			s.restarts = append(s.restarts, s.el())
			s.healOn("restart")
			s.tcpHealed = true
		}
		s.rx = 0
		if !s.relay() {
			s.portGen++
			s.ep = udpAddr
			if a.TCP {
				s.call("restart-wstunnel")
				s.wst = true
				s.ep = s.cfg.TCPAddr
				s.send()
			}
		}
	case machine.ActNudge:
		s.send()
	}
	return nil
}

// ---------------------------------------------------------------- 断言

func (s *sim) has(re string) bool {
	r := regexp.MustCompile(re)
	for _, l := range s.logs {
		if r.MatchString(l) {
			return true
		}
	}
	return false
}

func (s *sim) count(re string) int {
	r := regexp.MustCompile(re)
	n := 0
	for _, l := range s.logs {
		if r.MatchString(l) {
			n++
		}
	}
	return n
}

func (s *sim) ncalls(re string) int {
	r := regexp.MustCompile(re)
	n := 0
	for _, c := range s.calls {
		if r.MatchString(c) {
			n++
		}
	}
	return n
}

// expect 是一条用例里的一项断言；失败时打出日志和动作，方便看。
func (s *sim) expect(name string, ok bool) {
	s.t.Helper()
	if !ok {
		s.t.Errorf("%s\n日志：\n  %s\n动作：\n  %s", name, strings.Join(s.logs, "\n  "), strings.Join(s.calls, "\n  "))
	}
}
