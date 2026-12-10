package machine

import (
	"reflect"
	"regexp"
	"strconv"
	"strings"
	"testing"
	"time"
)

// 状态机的表格测试：假时钟（每一步的 at 是从开始算的偏移），一步一个事件，核这一步的动作、日志、走到哪一步、下一次怎么探。
// 这里测设计 5.2 新加的规矩（试切窗口、观察期、防抖锁定、钉住、换网络、主备入口、TCP 线路不通时重启 wstunnel……）；
// v9 的场景经主循环跑，见 internal/daemon/v9_test.go。

var t0 = time.Date(2026, 11, 16, 8, 0, 0, 0, time.UTC)

const relayAddr = "127.0.0.1:51900"

// 几种读数
var (
	up     = Reading{DriverOK: true, PingAvail: true, Pinged: true, PingOK: true, RxKnown: true, HSAge: 5 * time.Second, Endpoint: relayAddr}
	down   = Reading{DriverOK: true, PingAvail: true, Pinged: true, PingOK: false, RxKnown: true, HSAge: 200 * time.Second, Endpoint: relayAddr}
	upRx   = with(down, func(r *Reading) { r.UpRx = true })                           // 当前上游（新 UDP 套接字）收到了 VPS 的包，ping 不回（只丢出方向，Z5b）
	viaTCP = with(down, func(r *Reading) { r.PingOK, r.HSAge = true, 5*time.Second }) // ping 回了，但是经 TCP 回的（UDP 套接字没收到）
	viaUDP = with(up, func(r *Reading) { r.UpRx = true })                             // ping 回了，UDP 套接字也收到了包
)

func with(r Reading, f func(*Reading)) Reading { f(&r); return r }

// rx：看字节模式的读数（不 ping）：收、发的字节和握手过去几秒。
func rx(in, out int64, hs int) Reading {
	return Reading{DriverOK: true, PingAvail: true, RxKnown: true, Rx: in, Tx: out, HSAge: time.Duration(hs) * time.Second, Endpoint: relayAddr}
}

type step struct {
	at    time.Duration
	start bool // EvStart
	kind  Kind // EvPin；不写是 EvWake
	r     Reading
	pin   Pin
	eps   int // UDP 入口个数，默认 1
	noTCP bool

	acts  *string // 这一步的动作，空格分开；nil 不核
	log   string  // 这一步的日志里要有一行匹配它
	nolog string  // 这一步的日志里不能有匹配它的
	phase *Phase
	check func(t *testing.T, s State, o Output)
}

func acts(s string) *string { return &s }
func ph(p Phase) *Phase     { return &p }

type tcase struct {
	name  string
	exec  Exec
	cfg   func(c *Config)
	init  Restore
	state func(s *State) // 开始前再改状态
	steps []step
}

func runCase(t *testing.T, tc tcase) {
	c := Defaults()
	c.Exec, c.ProbeTarget = tc.exec, "10.20.0.1"
	if tc.cfg != nil {
		tc.cfg(&c)
	}
	s := Initial(tc.init)
	if tc.state != nil {
		tc.state(&s)
	}
	for i, st := range tc.steps {
		kind := EvWake
		if st.start {
			kind = EvStart
		} else if st.kind == EvPin {
			kind = EvPin
		}
		ev := Event{Kind: kind, Now: t0.Add(st.at), R: st.r, Pin: st.pin, TCPAvail: !st.noTCP, EPNames: []string{"主入口"}}
		if st.eps == 2 {
			ev.EPNames = []string{"主入口", "备用 1"}
		}
		var o Output
		s, o = Step(&c, s, ev)
		var got []string
		for _, a := range o.Actions {
			got = append(got, a.String())
		}
		where := func() string {
			return "第 " + itoa(i+1) + " 步（" + st.at.String() + "）：动作 [" + strings.Join(got, " ") + "]，日志 " + strings.Join(o.Logs, " | ") +
				"，步骤 " + s.Phase.String()
		}
		if st.acts != nil && strings.Join(got, " ") != *st.acts {
			t.Fatalf("%s：要的动作是 [%s]", where(), *st.acts)
		}
		if st.log != "" && !anyMatch(st.log, o.Logs) {
			t.Fatalf("%s：日志里没有 %q", where(), st.log)
		}
		if st.nolog != "" && anyMatch(st.nolog, o.Logs) {
			t.Fatalf("%s：日志里不该有 %q", where(), st.nolog)
		}
		if st.phase != nil && s.Phase != *st.phase {
			t.Fatalf("%s：要走到 %s", where(), st.phase)
		}
		if st.check != nil {
			st.check(t, s, o)
		}
	}
}

func anyMatch(re string, logs []string) bool {
	r := regexp.MustCompile(re)
	for _, l := range logs {
		if r.MatchString(l) {
			return true
		}
	}
	return false
}

func itoa(i int) string { return strconv.Itoa(i) }

// pingMode：已经探出来是 ping 模式、正走 UDP 主入口（中转）。
func pingMode(s *State) { s.Mode = ModePing; s.LastRefresh = t0 }

// onTCP：正走 TCP，进 TCP 的时刻是 t0。
func onTCP(s *State) {
	pingMode(s)
	s.Phase, s.Path, s.TCPSince, s.NextTry = PhaseTCP, PathTCP, t0, t0.Add(2*time.Minute)
	s.Startup = false
}

func TestStep(t *testing.T) {
	sec := time.Second
	cases := []tcase{
		{name: "中转启动：开 UDP 套接字走主入口，刷新档案，马上探模式", exec: ExecRelay, steps: []step{
			{start: true, r: up, acts: acts("udp#0 refresh-profile"), log: `^启动，走 UDP（主入口）$`, phase: ph(PhaseUDP),
				check: func(t *testing.T, s State, o Output) {
					if !o.Wake.Equal(t0) || !o.Ping || o.Wait != 3*time.Second || s.Detect != 1 {
						t.Fatalf("要马上 ping 探模式：%+v", o.Sched)
					}
				}},
			{at: 1 * sec, r: up, acts: acts("save"), phase: ph(PhaseUDP), check: func(t *testing.T, s State, o Output) {
				if s.Mode != ModePing || o.Wait != 2*time.Second || !o.Wake.Equal(t0.Add(11*time.Second)) {
					t.Fatalf("ping 通了就是 ping 模式，存盘，10 秒后再探：%v %+v", s.Mode, o.Sched)
				}
			}},
		}},
		{name: "探模式：第一次 ping 不通（还没握完手），过 RxWait 再 ping 通了就是 ping 模式", exec: ExecRelay, steps: []step{
			{start: true, r: down, acts: acts("udp#0 refresh-profile")},
			{at: 3 * sec, r: down, acts: acts(""), check: func(t *testing.T, s State, o Output) {
				if s.Detect != 2 || !o.Ping || !o.Wake.Equal(t0.Add(15*time.Second)) {
					t.Fatalf("过 12 秒再 ping 一次：%+v", o.Sched)
				}
			}},
			{at: 15 * sec, r: with(up, func(r *Reading) { r.Rx = 100 }), acts: acts("save"), nolog: `改看收到的字节`, check: func(t *testing.T, s State, o Output) {
				if s.Mode != ModePing {
					t.Fatalf("该是 ping 模式：%v", s.Mode)
				}
			}},
		}},
		{name: "看字节时每轮发的 ping 有回包了：改回 ping 判断", exec: ExecRelay, state: func(s *State) { pingMode(s); s.Mode = ModeRx }, steps: []step{
			{at: 10 * sec, r: with(down, func(r *Reading) { r.Pinged, r.PingSeen = false, true }), acts: acts("save"), log: `^VPS 回 ping 了，改用 ping 判断$`,
				check: func(t *testing.T, s State, o Output) {
					if s.Mode != ModePing || !o.Ping || !o.Wake.Equal(t0.Add(10*time.Second)) {
						t.Fatalf("改回 ping、马上 ping 一次：%v %+v", s.Mode, o.Sched)
					}
				}},
		}},
		{name: "中转启动时 AWG 的对端地址不是中转口：改回来", exec: ExecRelay, steps: []step{
			{start: true, r: with(up, func(r *Reading) { r.Endpoint = "1.2.3.4:443" }), acts: acts("fix-relay-endpoint udp#0 refresh-profile"),
				log: `不是中转口，改成 127\.0\.0\.1:51900`},
		}},
		{name: "启动时钉在 TCP：直接进 TCP", exec: ExecRelay, init: Restore{Pin: PinTCP}, steps: []step{
			{start: true, r: up, acts: acts("enter-tcp refresh-profile"), phase: ph(PhaseEnterTCP), log: `钉在 TCP`},
		}},
		{name: "启动时锁定没到期：先走 TCP；到期了：走 UDP、清掉锁定", exec: ExecRelay, init: Restore{LockUntil: t0.Add(10 * time.Minute)}, steps: []step{
			{start: true, r: up, acts: acts("enter-tcp refresh-profile"), log: `锁定还没到期（到 08:10）`},
		}},
		{name: "锁定已过期", exec: ExecRelay, init: Restore{LockUntil: t0.Add(-time.Minute)}, steps: []step{
			{start: true, r: up, acts: acts("udp#0 refresh-profile"), check: func(t *testing.T, s State, o Output) {
				if !s.LockUntil.IsZero() {
					t.Fatal("过期的锁定该清掉")
				}
			}},
		}},
		{name: "连续 2 次不通才换端口；换端口后窗口 5 秒、每秒探；上游只收到包不算通，ping 回了才算（Z5b）", exec: ExecRelay, state: pingMode, steps: []step{
			{at: 10 * sec, r: down, acts: acts(""), phase: ph(PhaseUDP)},
			{at: 20 * sec, r: down, acts: acts("udp#0"), log: `^断线（ping 不通，握手 200s）$`, phase: ph(PhasePort),
				check: func(t *testing.T, s State, o Output) {
					if !s.Until.Equal(t0.Add(25*time.Second)) || !o.Ping || o.Wait != time.Second || o.EarlyUpRx || !o.EarlyPing {
						t.Fatalf("窗口不对：%v %+v", s.Until, o.Sched)
					}
				}},
			{at: 21 * sec, r: down, acts: acts(""), phase: ph(PhasePort)},
			{at: 21500 * time.Millisecond, r: upRx, acts: acts(""), nolog: `已恢复`, phase: ph(PhasePort)},
			{at: 22 * sec, r: up, acts: acts(""), log: `^已恢复，用时 12 秒，换了 1 次端口、重拉 0 次、重启 0 次$`, phase: ph(PhaseUDP)},
		}},
		{name: "换端口窗口里一直只收到包、ping 不回（只丢出，Z5b）：到点进 TCP", exec: ExecRelay, state: func(s *State) { pingMode(s); s.Fails = 1 }, steps: []step{
			{at: 0, r: down, acts: acts("udp#0"), phase: ph(PhasePort)},
			{at: 1 * sec, r: upRx, acts: acts(""), phase: ph(PhasePort)},
			{at: 3 * sec, r: upRx, acts: acts(""), phase: ph(PhasePort)},
			{at: 5 * sec, r: upRx, acts: acts("save enter-tcp"), log: `^切到 TCP`, nolog: `已恢复`, phase: ph(PhaseEnterTCP)},
		}},
		{name: "换端口救回来 2 分钟内又断：不再换端口，直接进 TCP（Z5b，主线 11-18）", exec: ExecRelay, state: pingMode, steps: []step{
			{at: 10 * sec, r: down, acts: acts("")},
			{at: 20 * sec, r: down, acts: acts("udp#0"), phase: ph(PhasePort)},
			{at: 21 * sec, r: up, acts: acts(""), log: `^已恢复`, phase: ph(PhaseUDP)},
			{at: 31 * sec, r: down, acts: acts("")},
			{at: 41 * sec, r: down, acts: acts("save enter-tcp"), log: `^换端口救回来 20 秒又断，换端口没用，直接进 TCP$`, nolog: `换端口（第`, phase: ph(PhaseEnterTCP),
				check: func(t *testing.T, s State, o Output) {
					if len(s.Drops) != 1 || !s.NextTry.Equal(t0.Add(41*time.Second+2*time.Minute)) || !s.PortOKAt.IsZero() {
						t.Fatalf("要记一次掉回、2 分钟后试切回 UDP：%v %v %v", s.Drops, s.NextTry, s.PortOKAt)
					}
				}},
		}},
		{name: "换端口救回来 2 分钟内又断、没有 TCP 线路：重拉网卡", exec: ExecRelay, state: func(s *State) { pingMode(s); s.PortOKAt = t0 }, steps: []step{
			{at: 10 * sec, r: down, noTCP: true, acts: acts("")},
			{at: 20 * sec, r: down, noTCP: true, acts: acts("pull"), log: `^换端口救回来 20 秒又断，换端口没用，重拉 awg0$`},
		}},
		{name: "换端口救回来过了 2 分钟才断：照常换端口", exec: ExecRelay, state: func(s *State) { pingMode(s); s.PortOKAt = t0 }, steps: []step{
			{at: 2*time.Minute + 10*sec, r: down, acts: acts("")},
			{at: 2*time.Minute + 20*sec, r: down, acts: acts("udp#0"), log: `^换端口（第 1 次）$`},
		}},
		{name: "看字节时救回来 2 分钟加 150 秒内又断也算（没有 ping 时单向断要等握手过 150 秒才判得出）", exec: ExecRelay,
			state: func(s *State) { pingMode(s); s.Mode, s.PortOKAt = ModeRx, t0 }, steps: []step{
				{at: 4 * time.Minute, r: with(down, func(r *Reading) { r.Pinged = false }), acts: acts("")},
				{at: 4*time.Minute + 10*sec, r: with(down, func(r *Reading) { r.Pinged = false }), acts: acts("save enter-tcp"), log: `^换端口救回来 250 秒又断`},
			}},
		{name: "1 小时内已换 6 次端口：第 7 次断线不换，直接进 TCP，照 2 分钟后试切回（Z5b，主线 11-18）", exec: ExecRelay, state: func(s *State) {
			pingMode(s)
			for i := 1; i <= 6; i++ {
				s.PortTimes = append(s.PortTimes, t0.Add(-time.Duration(60-9*i)*time.Minute))
			}
		}, steps: []step{
			{at: 10 * sec, r: down, acts: acts("")},
			{at: 20 * sec, r: down, acts: acts("save enter-tcp"), log: `^1 小时内已换 6 次端口，不再换，直接进 TCP$`, nolog: `换端口（第`,
				check: func(t *testing.T, s State, o Output) {
					if !s.NextTry.Equal(t0.Add(20*time.Second + 2*time.Minute)) {
						t.Fatalf("2 分钟后试切回：%v", s.NextTry)
					}
				}},
		}},
		{name: "1 小时内已换 6 次端口、没有 TCP 线路：重拉网卡", exec: ExecRelay, state: func(s *State) {
			pingMode(s)
			for i := 0; i < 6; i++ {
				s.PortTimes = append(s.PortTimes, t0.Add(-time.Duration(i)*time.Minute))
			}
		}, steps: []step{
			{at: 10 * sec, r: down, noTCP: true, acts: acts("")},
			{at: 20 * sec, r: down, noTCP: true, acts: acts("pull"), log: `^1 小时内已换 6 次端口，不再换，重拉 awg0$`},
		}},
		{name: "1 小时以前换的不算；换端口记下时刻、存盘时带上", exec: ExecRelay, state: func(s *State) {
			pingMode(s)
			for i := 0; i < 6; i++ {
				s.PortTimes = append(s.PortTimes, t0.Add(-time.Hour-time.Duration(i)*time.Minute))
			}
		}, steps: []step{
			{at: 10 * sec, r: down, acts: acts("")},
			{at: 20 * sec, r: down, acts: acts("udp#0"), log: `^换端口（第 1 次）$`, check: func(t *testing.T, s State, o Output) {
				if len(s.PortTimes) != 1 || !s.PortTimes[0].Equal(t0.Add(20*time.Second)) || len(s.Saved().PortTimes) != 1 {
					t.Fatalf("只留这一次：%v", s.PortTimes)
				}
			}},
		}},
		{name: "看字节时钉 TCP（钉住的事件不带读数）：拿窗口里第一次读到的字节当基数，之后两个方向都涨就算通", exec: ExecRelay,
			state: func(s *State) { pingMode(s); s.Mode, s.Startup = ModeRx, false }, steps: []step{
				{at: 1 * sec, kind: EvPin, pin: PinTCP, acts: acts("save enter-tcp"), phase: ph(PhaseEnterTCP)},
				{at: 2 * sec, r: rx(100, 100, 5), acts: acts(""), phase: ph(PhaseEnterTCP)},
				{at: 3 * sec, r: rx(150, 150, 5), acts: acts("refresh-profile"), nolog: `TCP 也不通`, phase: ph(PhaseTCP)},
			}},
		{name: "看字节时窗口里要收、发的字节都涨、握手新鲜才算通；只有握手新鲜不算（Z5b）", exec: ExecRelay, state: func(s *State) {
			pingMode(s)
			s.Mode, s.Phase, s.Path, s.Until, s.PortTry = ModeRx, PhasePort, PathUDP, t0.Add(15*time.Second), 1
			s.Down, s.DownAt, s.WinRx, s.WinTx, s.WinBytes = true, t0.Add(-10*time.Second), 100, 100, true
			s.RxKnown, s.LastRx, s.RxAt = true, 100, t0.Add(-40*time.Second)
		}, steps: []step{
			{at: 1 * sec, r: rx(100, 200, 5), acts: acts(""), phase: ph(PhasePort)},
			{at: 2 * sec, r: rx(150, 100, 5), acts: acts(""), phase: ph(PhasePort)},
			{at: 3 * sec, r: rx(160, 210, 200), acts: acts(""), phase: ph(PhasePort)},
			{at: 4 * sec, r: rx(170, 220, 5), acts: acts(""), log: `^已恢复`, phase: ph(PhaseUDP)},
		}},
		{name: "换端口窗口到点：有 TCP 进 TCP、记一次掉回；进 TCP 的窗口通了刷新档案", exec: ExecRelay, state: func(s *State) { pingMode(s); s.Fails = 1 }, steps: []step{
			{at: 0, r: down, acts: acts("udp#0"), phase: ph(PhasePort)},
			{at: 5 * sec, r: down, acts: acts("save enter-tcp"), log: `^切到 TCP（经 wstunnel，127\.0\.0\.1:51821）$`, phase: ph(PhaseEnterTCP),
				check: func(t *testing.T, s State, o Output) {
					if len(s.Drops) != 1 || !s.NextTry.Equal(t0.Add(5*time.Second+2*time.Minute)) || s.Path != PathTCP {
						t.Fatalf("掉回、下次试切不对：%v %v", s.Drops, s.NextTry)
					}
				}},
			{at: 6 * sec, r: upRx, acts: acts(""), phase: ph(PhaseEnterTCP)},
			{at: 7 * sec, r: up, acts: acts("refresh-profile"), log: `现走 TCP$`, phase: ph(PhaseTCP)},
		}},
		{name: "换端口窗口到点：没有 TCP 线路就重拉网卡", exec: ExecRelay, state: func(s *State) { pingMode(s); s.Fails = 1 }, steps: []step{
			{at: 0, r: down, noTCP: true, acts: acts("udp#0")},
			{at: 5 * sec, r: down, noTCP: true, acts: acts("pull"), log: `^换 1 次端口仍不通，重拉 awg0$`, phase: ph(PhasePull),
				check: func(t *testing.T, s State, o Output) {
					if !o.Wake.Equal(t0.Add(25 * time.Second)) {
						t.Fatal("重拉后等 20 秒再探")
					}
				}},
		}},
		{name: "到点试切：中转要 UDP 套接字收到包、ping 也回了，经 TCP 回的 ping 不算；4.5 秒到点就退回", exec: ExecRelay, state: onTCP, steps: []step{
			{at: 2 * time.Minute, r: up, acts: acts("try-udp#0"), log: `^走 TCP 已 120 秒，试切回 UDP（主入口）$`, phase: ph(PhaseTry),
				check: func(t *testing.T, s State, o Output) {
					if !s.Until.Equal(t0.Add(2*time.Minute+4500*time.Millisecond)) || !o.EarlyPing || o.EarlyUpRx {
						t.Fatalf("试切窗口不对：%v %+v", s.Until, o.Sched)
					}
				}},
			{at: 2*time.Minute + time.Second, r: viaTCP, acts: acts(""), phase: ph(PhaseTry)},
			{at: 2*time.Minute + 2*time.Second, r: upRx, acts: acts(""), nolog: `^切回 UDP`, phase: ph(PhaseTry)},
			{at: 2*time.Minute + 4*time.Second, r: viaTCP, acts: acts(""), check: func(t *testing.T, s State, o Output) {
				if !o.Wake.Add(o.Wait).Equal(t0.Add(2*time.Minute + 4500*time.Millisecond)) {
					t.Fatalf("最后一次探要卡在截止时刻收工：%+v", o.Sched)
				}
			}},
			{at: 2*time.Minute + 4500*time.Millisecond, r: viaTCP, acts: acts("back-tcp"), log: `^UDP 仍不通，切回 TCP，5 分钟后再试$`, phase: ph(PhaseTCP),
				check: func(t *testing.T, s State, o Output) {
					if !s.NextTry.Equal(t0.Add(7*time.Minute+4500*time.Millisecond)) || s.Path != PathTCP {
						t.Fatal("下次试切该在 5 分钟后")
					}
				}},
		}},
		{name: "试切：主入口不通试备用 1，都不通才退回", exec: ExecRelay, state: onTCP, steps: []step{
			{at: 2 * time.Minute, r: up, eps: 2, acts: acts("try-udp#0")},
			{at: 2*time.Minute + 4500*time.Millisecond, r: viaTCP, eps: 2, acts: acts("try-udp#1"), log: `^UDP 主入口 不通$`},
			{at: 2*time.Minute + 5*time.Second, r: viaUDP, eps: 2, acts: acts(""), nolog: `^切回 UDP`, phase: ph(PhaseTry)},
			{at: 2*time.Minute + 6*time.Second, r: viaUDP, eps: 2, acts: acts(""), log: `^切回 UDP（备用 1）$`, phase: ph(PhaseObserve),
				check: func(t *testing.T, s State, o Output) {
					if s.UDPIdx != 1 || !o.Wake.Equal(t0.Add(2*time.Minute+11*time.Second)) {
						t.Fatalf("观察期每 5 秒探：%+v", o.Sched)
					}
				}},
		}},
		{name: "观察期：一次不通马上退回 TCP、记一次掉回；下次试切 5 分钟后", exec: ExecRelay, state: func(s *State) {
			onTCP(s)
			s.Phase, s.Path, s.Until = PhaseObserve, PathUDP, t0.Add(60*time.Second)
		}, steps: []step{
			{at: 5 * sec, r: up, acts: acts(""), phase: ph(PhaseObserve)},
			{at: 10 * sec, r: down, acts: acts("back-tcp save refresh-profile"), log: `^观察期内 UDP 又断，退回 TCP，5 分钟后再试$`, phase: ph(PhaseTCP),
				check: func(t *testing.T, s State, o Output) {
					if len(s.Drops) != 1 || s.Path != PathTCP || s.Down {
						t.Fatal("观察期又断：退回 TCP、记掉回，不算断线")
					}
				}},
		}},
		{name: "观察期满 60 秒：停 wstunnel、刷新档案、试切间隔从头算", exec: ExecRelay, state: func(s *State) {
			onTCP(s)
			s.Phase, s.Path, s.Until, s.RetryIdx = PhaseObserve, PathUDP, t0.Add(60*time.Second), 2
		}, steps: []step{
			{at: 60 * sec, r: up, acts: acts("stop-tcp refresh-profile"), log: `^UDP 稳定 60 秒，停 wstunnel$`, phase: ph(PhaseUDP),
				check: func(t *testing.T, s State, o Output) {
					if s.RetryIdx != 0 || s.Path != PathUDP {
						t.Fatal("切回 UDP 后间隔从头算")
					}
				}},
		}},
		{name: "防抖：30 分钟内第 4 次掉回 TCP 就锁 1 小时；锁着不试切；到期再试", exec: ExecRelay, state: func(s *State) {
			onTCP(s)
			s.Phase, s.Path, s.Until = PhaseObserve, PathUDP, t0.Add(time.Hour)
			s.Drops = []time.Time{t0.Add(-40 * time.Minute), t0.Add(-20 * time.Minute), t0.Add(-10 * time.Minute), t0.Add(-5 * time.Minute)}
		}, steps: []step{
			{at: 0, r: down, log: `^30 分钟内从 UDP 掉回 TCP 4 次，UDP 不稳，锁定到 09:00$`, check: func(t *testing.T, s State, o Output) {
				if !s.LockUntil.Equal(t0.Add(time.Hour)) || len(s.Drops) != 0 {
					t.Fatal("锁定不对")
				}
			}},
			{at: 30 * time.Minute, r: up, acts: acts(""), phase: ph(PhaseTCP)},
			{at: time.Hour, r: up, acts: acts("save try-udp#0"), log: `^UDP 不稳的锁定到期了$`, phase: ph(PhaseTry)},
		}},
		{name: "30 分钟内掉回 3 次不锁", exec: ExecRelay, state: func(s *State) {
			onTCP(s)
			s.Phase, s.Path, s.Until = PhaseObserve, PathUDP, t0.Add(time.Hour)
			s.Drops = []time.Time{t0.Add(-20 * time.Minute), t0.Add(-10 * time.Minute)}
		}, steps: []step{
			{at: 0, r: down, nolog: `锁定`, check: func(t *testing.T, s State, o Output) {
				if !s.LockUntil.IsZero() || len(s.Drops) != 3 {
					t.Fatal("3 次不该锁")
				}
			}},
		}},
		{name: "走 TCP 时换了网络：马上试切、间隔从头算", exec: ExecRelay, state: func(s *State) {
			onTCP(s)
			s.NetID, s.RetryIdx, s.NextTry = "192.168.1.5 wlan0", 3, t0.Add(30*time.Minute)
		}, steps: []step{
			{at: 10 * sec, r: with(up, func(r *Reading) { r.NetID = "192.168.1.5 wlan0" }), acts: acts("")},
			{at: 20 * sec, r: with(up, func(r *Reading) { r.NetID = "10.0.0.8 wlan0" }), acts: acts("try-udp#0"), log: `^网络变了，马上试切回 UDP，间隔从头算$`,
				check: func(t *testing.T, s State, o Output) {
					if s.RetryIdx != 0 {
						t.Fatal("间隔该从头算")
					}
				}},
		}},
		{name: "断网时读不到网络指纹：不当成换了网络", exec: ExecRelay, state: func(s *State) { onTCP(s); s.NetID = "a" }, steps: []step{
			{at: 10 * sec, r: up, acts: acts(""), nolog: `网络变了`},
		}},
		{name: "试切间隔 2、5、15、30、30 分钟", exec: ExecRelay, state: onTCP, steps: func() []step {
			var out []step
			at := 2 * time.Minute
			for _, gap := range []time.Duration{5, 15, 30, 30} {
				out = append(out, step{at: at, r: up, acts: acts("try-udp#0")},
					step{at: at + 4500*time.Millisecond, r: viaTCP, acts: acts("back-tcp"), log: "，" + itoa(int(gap)) + ` 分钟后再试$`})
				at += 4500*time.Millisecond + gap*time.Minute
			}
			return out
		}()},
		{name: "钉住：走 TCP 时钉 UDP 马上换回、停 wstunnel；钉 TCP 马上进 TCP；改回自动后马上试切", exec: ExecRelay, state: onTCP, steps: []step{
			{at: 5 * sec, kind: EvPin, pin: PinUDP, acts: acts("save udp#0 stop-tcp"), log: `^线路钉在 UDP$`, phase: ph(PhaseUDP)},
			{at: 15 * sec, r: down, acts: acts("")},
			{at: 25 * sec, r: down, noTCP: false, acts: acts("udp#0"), log: `断线`},
			{at: 30 * sec, r: down, acts: acts("pull"), nolog: `切到 TCP`, phase: ph(PhasePull)},
			{at: 31 * sec, kind: EvPin, pin: PinTCP, acts: acts("save enter-tcp"), phase: ph(PhaseEnterTCP)},
			{at: 32 * sec, r: up, acts: acts("refresh-profile"), phase: ph(PhaseTCP)},
			{at: 40 * sec, kind: EvPin, pin: PinAuto, acts: acts("save"), log: `^线路改回自动$`},
			{at: 41 * sec, r: up, acts: acts("try-udp#0")},
		}},
		{name: "钉在 TCP 时到点不试切", exec: ExecRelay, init: Restore{Pin: PinTCP}, state: onTCP, steps: []step{
			{at: 3 * time.Minute, r: up, acts: acts("")},
		}},
		{name: "观察期里钉 TCP：退回 TCP", exec: ExecRelay, state: func(s *State) {
			onTCP(s)
			s.Phase, s.Path, s.Until = PhaseObserve, PathUDP, t0.Add(time.Minute)
		}, steps: []step{
			{at: 1 * sec, kind: EvPin, pin: PinTCP, acts: acts("save back-tcp"), phase: ph(PhaseTCP)},
		}},
		{name: "钉住同一条：什么都不做、安排不变", exec: ExecRelay, state: onTCP, steps: []step{
			{at: 0, r: up, acts: acts("")},
			{at: 1 * sec, kind: EvPin, pin: PinAuto, acts: acts(""), check: func(t *testing.T, s State, o Output) {
				if !o.Wake.Equal(t0.Add(10 * time.Second)) {
					t.Fatalf("安排该照旧：%v", o.Wake)
				}
			}},
		}},
		{name: "走 TCP 时不通：重启 wstunnel；还不通试 UDP；都不通退回 TCP 再重拉", exec: ExecRelay, state: onTCP, steps: []step{
			{at: 10 * sec, r: down, acts: acts("")},
			{at: 20 * sec, r: down, acts: acts("restart-wstunnel"), log: `^TCP 线路不通，重启 wstunnel$`, phase: ph(PhaseTCPRestart)},
			{at: 35 * sec, r: down, acts: acts("try-udp#0"), log: `^TCP 线路仍不通，试 UDP（主入口）$`, phase: ph(PhaseTry)},
			{at: 39500 * time.Millisecond, r: down, acts: acts("back-tcp pull+tcp"), log: `^UDP 也不通，重拉 awg0$`, phase: ph(PhasePull)},
		}},
		{name: "走 TCP 时不通、重启 wstunnel 后通了：算恢复", exec: ExecRelay, state: onTCP, steps: []step{
			{at: 10 * sec, r: down, acts: acts("")},
			{at: 20 * sec, r: down, acts: acts("restart-wstunnel")},
			{at: 22 * sec, r: upRx, acts: acts(""), nolog: `已恢复`, phase: ph(PhaseTCPRestart)},
			{at: 23 * sec, r: up, acts: acts(""), log: `^已恢复，用时 13 秒，换了 0 次端口、重拉 0 次、重启 0 次，现走 TCP$`, phase: ph(PhaseTCP)},
		}},
		{name: "TCP 不通、试 UDP 通了：算恢复，进观察期", exec: ExecRelay, state: onTCP, steps: []step{
			{at: 10 * sec, r: down},
			{at: 20 * sec, r: down},
			{at: 35 * sec, r: down, acts: acts("try-udp#0")},
			{at: 36 * sec, r: viaUDP, nolog: `^已恢复`, phase: ph(PhaseTry)},
			{at: 37 * sec, r: viaUDP, log: `^已恢复`, phase: ph(PhaseObserve)},
		}},
		{name: "试切回 UDP 要连着两次 ping 回（Z5c）：回一次、断一次重新数；新流头一个包正好是 ping 骗不过", exec: ExecRelay, state: onTCP, steps: []step{
			{at: 2 * time.Minute, r: up, acts: acts("try-udp#0"), phase: ph(PhaseTry)},
			{at: 2*time.Minute + sec, r: viaUDP, acts: acts(""), nolog: `^切回 UDP`, phase: ph(PhaseTry)},
			{at: 2*time.Minute + 2*sec, r: upRx, acts: acts(""), phase: ph(PhaseTry)},
			{at: 2*time.Minute + 3*sec, r: viaUDP, acts: acts(""), nolog: `^切回 UDP`, phase: ph(PhaseTry)},
			{at: 2*time.Minute + 4*sec, r: viaUDP, acts: acts(""), log: `^切回 UDP（主入口）$`, phase: ph(PhaseObserve)},
		}},
		{name: "试切只回了一次 ping 就到点：退回 TCP（Z5c）", exec: ExecRelay, state: onTCP, steps: []step{
			{at: 2 * time.Minute, r: up, acts: acts("try-udp#0")},
			{at: 2*time.Minute + sec, r: viaUDP, acts: acts(""), phase: ph(PhaseTry)},
			{at: 2*time.Minute + 2*sec, r: upRx, acts: acts(""), phase: ph(PhaseTry)},
			{at: 2*time.Minute + 4500*time.Millisecond, r: upRx, acts: acts("back-tcp"), log: `^UDP 仍不通，切回 TCP`, phase: ph(PhaseTCP)},
		}},
		{name: "没有 ping 时观察期长过握手判断线（Z5c）：看字节切回 UDP 后观察 180 秒", exec: ExecRelay, state: func(s *State) {
			onTCP(s)
			s.Mode, s.RxKnown, s.LastRx = ModeRx, true, 0
		}, steps: []step{
			{at: 2 * time.Minute, r: rx(100, 100, 5), acts: acts("try-udp#0"), phase: ph(PhaseTry)},
			{at: 2*time.Minute + sec, r: with(rx(200, 200, 5), func(r *Reading) { r.UpRx = true }), acts: acts(""), log: `^切回 UDP`, phase: ph(PhaseObserve),
				check: func(t *testing.T, s State, o Output) {
					if !s.Until.Equal(t0.Add(2*time.Minute + sec + 180*time.Second)) {
						t.Fatalf("观察期到 %v", s.Until.Sub(t0))
					}
				}},
		}},
		{name: "只看握手时也是（Z5c）", exec: ExecRelay, state: func(s *State) { onTCP(s); s.Mode = ModeHS }, steps: []step{
			{at: 2 * time.Minute, r: rx(100, 100, 5), acts: acts("try-udp#0")},
			{at: 2*time.Minute + sec, r: with(rx(200, 200, 5), func(r *Reading) { r.UpRx = true }), log: `^切回 UDP`, check: func(t *testing.T, s State, o Output) {
				if !s.Until.Equal(t0.Add(2*time.Minute + sec + 180*time.Second)) {
					t.Fatalf("观察期到 %v", s.Until.Sub(t0))
				}
			}},
		}},
		{name: "存盘的换端口时刻比现在还新（开机时钟没对上）：当没有，照常换端口（Z5c）", exec: ExecRelay, state: func(s *State) {
			pingMode(s)
			for i := 1; i <= 6; i++ {
				s.PortTimes = append(s.PortTimes, t0.Add(time.Duration(i)*time.Hour))
			}
		}, steps: []step{
			{at: 10 * sec, r: down, acts: acts("")},
			{at: 20 * sec, r: down, acts: acts("udp#0"), log: `^换端口（第 1 次）$`, check: func(t *testing.T, s State, o Output) {
				if len(s.PortTimes) != 1 {
					t.Fatalf("将来的那些要扔掉：%v", s.PortTimes)
				}
			}},
		}},
		{name: "存盘的掉回时刻比现在还新：不算，不锁（Z5c）", exec: ExecRelay, state: func(s *State) {
			pingMode(s)
			s.Fails, s.Drops = 1, []time.Time{t0.Add(time.Hour), t0.Add(2 * time.Hour), t0.Add(3 * time.Hour)}
		}, steps: []step{
			{at: 0, r: down, acts: acts("udp#0")},
			{at: 5 * sec, r: down, acts: acts("save enter-tcp"), nolog: `锁定`, check: func(t *testing.T, s State, o Output) {
				if !s.LockUntil.IsZero() || len(s.Drops) != 1 {
					t.Fatalf("不该锁：%v %v", s.LockUntil, s.Drops)
				}
			}},
		}},
		{name: "换了 1 次端口后 1 小时内已满：不再换第 2 次，直接进 TCP（!full 那一支，Z5c 补题）", exec: ExecRelay, cfg: func(c *Config) { c.PortTries = 2 },
			state: func(s *State) {
				pingMode(s)
				for i := 1; i <= 5; i++ {
					s.PortTimes = append(s.PortTimes, t0.Add(-time.Duration(i)*time.Minute))
				}
				s.Fails = 1
			}, steps: []step{
				{at: 0, r: down, acts: acts("udp#0"), log: `^换端口（第 1 次）$`},
				{at: 5 * sec, r: down, acts: acts("save enter-tcp"), nolog: `换端口（第 2 次）`, log: `^切到 TCP`},
			}},
		{name: "看字节时计数归零过（重拉）也算涨了（grew，Z5c 补题）", exec: ExecRelay, state: func(s *State) {
			pingMode(s)
			s.Mode, s.Phase, s.Path, s.Until, s.PortTry = ModeRx, PhasePort, PathUDP, t0.Add(15*time.Second), 1
			s.Down, s.DownAt, s.WinRx, s.WinTx, s.WinBytes = true, t0.Add(-10*time.Second), 5000, 5000, true
			s.RxKnown, s.LastRx = true, 5000
		}, steps: []step{
			{at: 1 * sec, r: rx(0, 0, 5), acts: acts(""), phase: ph(PhasePort)},
			{at: 2 * sec, r: rx(64, 64, 5), acts: acts(""), log: `^已恢复`, phase: ph(PhaseUDP)},
		}},
		{name: "只看握手时窗口判通看握手新不新（Z5c 补题）", exec: ExecRelay, state: func(s *State) {
			pingMode(s)
			s.Mode, s.Phase, s.Path, s.Until, s.PortTry = ModeHS, PhasePort, PathUDP, t0.Add(15*time.Second), 1
			s.Down, s.DownAt = true, t0.Add(-10*time.Second)
		}, steps: []step{
			{at: 1 * sec, r: with(rx(0, 0, 200), func(r *Reading) { r.PingAvail = false }), acts: acts(""), phase: ph(PhasePort)},
			{at: 2 * sec, r: with(rx(0, 0, 5), func(r *Reading) { r.PingAvail = false }), acts: acts(""), log: `^已恢复`, phase: ph(PhaseUDP)},
		}},
		{name: "档案每 6 小时刷新一次", exec: ExecRelay, state: pingMode, steps: []step{
			{at: 6*time.Hour - sec, r: up, acts: acts("")},
			{at: 6 * time.Hour, r: up, acts: acts("refresh-profile")},
			{at: 6*time.Hour + 10*sec, r: up, acts: acts("")},
		}},
		{name: "中转做法：平时读到对端地址被改了就改回中转口，这一轮不算不通", exec: ExecRelay, state: pingMode, steps: []step{
			{at: 10 * sec, r: with(down, func(r *Reading) { r.Endpoint = "1.2.3.4:443" }), acts: acts("fix-relay-endpoint nudge"), nolog: `断线`,
				check: func(t *testing.T, s State, o Output) {
					if s.Fails != 0 {
						t.Fatal("不该算一次不通")
					}
				}},
		}},
		{name: "改对端地址：一次退回里被漫游拉回 2 次，就重启 wstunnel 再换端口", exec: ExecEndpoint, state: func(s *State) {
			onTCP(s)
			s.NextTry = t0.Add(time.Hour)
		}, steps: []step{
			{at: 10 * sec, r: with(up, func(r *Reading) { r.Endpoint = "1.2.3.4:443" }), acts: acts("set-tcp"), log: `^endpoint 被改回 1\.2\.3\.4:443`},
			{at: 11 * sec, r: with(up, func(r *Reading) { r.Endpoint = "127.0.0.1:51821" }), acts: acts("")},
			{at: 21 * sec, r: with(up, func(r *Reading) { r.Endpoint = "1.2.3.4:443" }), acts: acts("restart-wstunnel set-tcp+port"), log: `已被拉回 2 次，重启 wstunnel 再换端口`},
		}},
		{name: "改对端地址：试切时 ping 通了但对端地址被拉回 TCP，不算切回", exec: ExecEndpoint, state: onTCP, steps: []step{
			{at: 2 * time.Minute, r: with(up, func(r *Reading) { r.Endpoint = "127.0.0.1:51821" }), acts: acts("try-udp#0"), check: func(t *testing.T, s State, o Output) {
				if !o.EarlyPing || o.EarlyUpRx {
					t.Fatal("改对端地址做法看 ping 和对端地址，没有中转")
				}
			}},
			{at: 2*time.Minute + sec, r: with(up, func(r *Reading) { r.Endpoint = "127.0.0.1:51821" }), acts: acts(""), phase: ph(PhaseTry)},
			{at: 2*time.Minute + 2*sec, r: with(up, func(r *Reading) { r.Endpoint = "1.2.3.4:443" }), acts: acts(""), nolog: `^切回 UDP`, phase: ph(PhaseTry)},
			{at: 2*time.Minute + 3*sec, r: with(up, func(r *Reading) { r.Endpoint = "1.2.3.4:443" }), acts: acts(""), log: `^切回 UDP（主入口）$`, phase: ph(PhaseObserve)},
		}},
		{name: "改对端地址：观察期里对端地址被拉回 TCP，算 UDP 又断", exec: ExecEndpoint, state: func(s *State) {
			onTCP(s)
			s.Phase, s.Path, s.Until = PhaseObserve, PathUDP, t0.Add(time.Minute)
		}, steps: []step{
			{at: 5 * sec, r: with(up, func(r *Reading) { r.Endpoint = "127.0.0.1:51821" }), acts: acts("back-tcp save refresh-profile"), log: `观察期内 UDP 又断`},
		}},
		{name: "看字节、看握手时窗口放宽到 15 秒（VPS 收到包后最多 10 秒才回 keepalive）", exec: ExecRelay, state: func(s *State) {
			onTCP(s)
			s.Mode, s.RxKnown, s.LastRx = ModeRx, true, 0
		}, steps: []step{
			{at: 2 * time.Minute, r: with(up, func(r *Reading) { r.Rx = 100 }), acts: acts("try-udp#0"), check: func(t *testing.T, s State, o Output) {
				if !s.Until.Equal(t0.Add(2*time.Minute+15*time.Second)) || !o.Poke || o.Ping {
					t.Fatalf("窗口 %v，%+v", s.Until.Sub(t0), o.Sched)
				}
			}},
		}},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) { runCase(t, tc) })
	}
}

// Step 是纯函数：不改传进去的状态，同样的输入给同样的输出。
func TestStepIsPure(t *testing.T) {
	c := Defaults()
	s := Initial(Restore{Drops: []time.Time{t0.Add(-time.Minute)}})
	s.Mode, s.Phase, s.Path, s.Until = ModePing, PhaseObserve, PathUDP, t0.Add(time.Minute)
	s.Switches = []time.Time{t0.Add(-time.Hour)}
	before := s
	before.Drops = append([]time.Time(nil), s.Drops...)
	before.Switches = append([]time.Time(nil), s.Switches...)
	ev := Event{Kind: EvWake, Now: t0, R: down, TCPAvail: true}
	s1, o1 := Step(&c, s, ev)
	s2, o2 := Step(&c, s, ev)
	if !reflect.DeepEqual(s, before) {
		t.Fatal("Step 改了传进去的状态")
	}
	if !reflect.DeepEqual(s1, s2) || !reflect.DeepEqual(o1, o2) {
		t.Fatal("同样的输入给了不同的输出")
	}
	if len(s1.Drops) != 2 {
		t.Fatal("新状态里该多一次掉回")
	}
}

func TestParsePin(t *testing.T) {
	for _, s := range []string{"auto", "udp", "tcp"} {
		p, ok := ParsePin(s)
		if !ok || p.String() != s {
			t.Fatal(s)
		}
	}
	if _, ok := ParsePin("fast"); ok {
		t.Fatal("不认识的不该认")
	}
}
