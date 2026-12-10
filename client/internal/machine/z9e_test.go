package machine

import (
	"testing"
	"time"
)

// Z9e（方案 docs/client/z9e-windows-package-方案.md E6 第 4 条，审查 B2）：网卡没起来（隧道地址被别的网卡占着）时，
// 内嵌驱动立读数 IfaceBusy。状态机这时：Down 立、phase 停在当前线路的稳定那一步、不探测（ping 会借别人的路通）、
// 不进梯子、不存盘；每 30 秒出一个 ActUp，1 秒后醒来看结果；读数清掉就照常探、判通。读数是空的照旧（外挂驱动不立它）。

const busyText = "10.99.0.2 被网卡 awgA 占着"

var busy = Reading{PingAvail: true, HSAge: NeverHS, IfaceBusy: busyText}

// busySched：忙着时的安排：不 ping、不 poke，到 wake 醒。
func busySched(wake time.Duration) func(t *testing.T, s State, o Output) {
	return func(t *testing.T, s State, o Output) {
		t.Helper()
		if !s.Down || !s.Busy {
			t.Fatalf("忙着时要 Down、Busy 都立着：Down=%v Busy=%v", s.Down, s.Busy)
		}
		if o.Ping || o.Poke || o.Wait != 0 {
			t.Fatalf("忙着时不探：%+v", o.Sched)
		}
		if !o.Wake.Equal(t0.Add(wake)) {
			t.Fatalf("下一次醒在 %s，要 %s", o.Wake.Sub(t0), wake)
		}
		if s.Fails != 0 || s.NPort != 0 || s.NPull != 0 || s.NRst != 0 || len(s.Drops) != 0 {
			t.Fatalf("忙着时不进梯子：%+v", s)
		}
	}
}

func noSave(t *testing.T, o Output) {
	t.Helper()
	for _, a := range o.Actions {
		if a.Kind == ActSave {
			t.Fatalf("忙着时不存盘：%v", o.Actions)
		}
	}
}

func TestIfaceBusy(t *testing.T) {
	sec := time.Second
	cases := []tcase{
		{name: "存过 ping 模式、起来时地址被占：停在 UDP 稳定、Down，不 ping；30 秒拉一次、1 秒后看；空了马上探、通了恢复",
			exec: ExecRelay, init: Restore{Mode: ModePing}, steps: []step{
				{start: true, r: busy, acts: acts("udp#0 refresh-profile"), phase: ph(PhaseUDP), log: `^网卡没起来（` + busyText + `），不探测、不切换线路，每 30 秒再起一次$`,
					check: busySched(30 * sec)},
				{at: 30 * sec, r: busy, acts: acts("up"), phase: ph(PhaseUDP), nolog: `网卡没起来`, check: busySched(31 * sec)},
				{at: 31 * sec, r: busy, acts: acts(""), phase: ph(PhaseUDP), check: busySched(60 * sec)},
				{at: 60 * sec, r: busy, acts: acts("up"), check: busySched(61 * sec)},
				{at: 61 * sec, r: Reading{DriverOK: true, PingAvail: true, RxKnown: true, HSAge: NeverHS, Endpoint: relayAddr}, acts: acts(""),
					phase: ph(PhaseUDP), log: `^网卡起来了，照常探测$`, check: func(t *testing.T, s State, o Output) {
						if s.Busy || !s.Down || !o.Ping || !o.Wake.Equal(t0.Add(61*sec)) {
							t.Fatalf("读数空了：Busy 清掉、Down 照留，马上 ping：Busy=%v Down=%v %+v", s.Busy, s.Down, o.Sched)
						}
					}},
				{at: 63 * sec, r: up, acts: acts(""), log: `^已恢复，用时 63 秒`, phase: ph(PhaseUDP), check: func(t *testing.T, s State, o Output) {
					if s.Down || s.Busy {
						t.Fatal("通了要恢复")
					}
				}},
			}},
		{name: "钉在 TCP、起来时地址被占：照常进 TCP（中转的上游不碰驱动），停在 TCP 稳定，不重启 wstunnel",
			exec: ExecRelay, init: Restore{Mode: ModePing, Pin: PinTCP}, steps: []step{
				{start: true, r: busy, acts: acts("enter-tcp refresh-profile"), phase: ph(PhaseTCP), check: busySched(30 * sec)},
				{at: 30 * sec, r: busy, acts: acts("up"), phase: ph(PhaseTCP), check: busySched(31 * sec)},
				{at: 31 * sec, r: busy, acts: acts(""), phase: ph(PhaseTCP), check: busySched(60 * sec)},
			}},
		{name: "刚装好（没探过模式）、地址被占：不探模式；空了再探",
			exec: ExecRelay, steps: []step{
				{start: true, r: busy, acts: acts("udp#0 refresh-profile"), check: func(t *testing.T, s State, o Output) {
					busySched(30*sec)(t, s, o)
					if s.Detect != 0 || s.Mode != ModeUnknown {
						t.Fatalf("忙着时不探模式：Detect=%d Mode=%s", s.Detect, s.Mode)
					}
				}},
				{at: 30 * sec, r: Reading{DriverOK: true, PingAvail: true, HSAge: NeverHS, Endpoint: relayAddr}, acts: acts(""),
					check: func(t *testing.T, s State, o Output) {
						if s.Detect != 1 || !o.Ping || o.Wait != 3*sec {
							t.Fatalf("空了照刚起来那样探模式：Detect=%d %+v", s.Detect, o.Sched)
						}
					}},
			}},
		{name: "通着时重启 AWG 回来地址被占：不再判断、不再重启，停在稳定那一步",
			exec: ExecRelay, state: func(s *State) {
				pingMode(s)
				s.Phase, s.Down, s.DownAt, s.Startup = PhaseRestart, true, t0, false
			}, steps: []step{
				{at: 30 * sec, r: busy, acts: acts(""), phase: ph(PhaseUDP), log: `^网卡没起来`, check: busySched(60 * sec)},
				{at: 60 * sec, r: busy, acts: acts("up"), phase: ph(PhaseUDP), check: func(t *testing.T, s State, o Output) {
					busySched(61*sec)(t, s, o)
					if !s.DownAt.Equal(t0) {
						t.Fatalf("断线时刻照记原来的：%s", s.DownAt)
					}
				}},
			}},
		{name: "忙着时钉线路：钉住照存，线路照换（中转只动上游），停在稳定那一步、照旧不探",
			exec: ExecRelay, init: Restore{Mode: ModePing}, steps: []step{
				{start: true, r: busy, check: busySched(30 * sec)},
				{at: 10 * sec, kind: EvPin, pin: PinTCP, acts: acts("save enter-tcp"), phase: ph(PhaseTCP), check: func(t *testing.T, s State, o Output) {
					if s.Pin != PinTCP || s.Path != PathTCP {
						t.Fatalf("钉住要记下、线路要换：Pin=%s Path=%d", s.Pin, s.Path)
					}
					busySched(30*sec)(t, s, o)
				}},
				{at: 30 * sec, r: busy, acts: acts("up"), phase: ph(PhaseTCP), check: busySched(31 * sec)},
			}},
		{name: "试切 UDP 时读数立起（现在碰不到）：上游退回 TCP，停在 TCP 稳定",
			exec: ExecRelay, state: func(s *State) {
				onTCP(s)
				s.Phase, s.Until = PhaseTry, t0.Add(4*sec)
			}, steps: []step{
				{at: sec, r: busy, acts: acts("back-tcp"), phase: ph(PhaseTCP), check: func(t *testing.T, s State, o Output) {
					if s.Path != PathTCP {
						t.Fatalf("线路要和相位对得上：Path=%d", s.Path)
					}
					busySched(31*sec)(t, s, o)
				}},
				{at: 31 * sec, r: busy, acts: acts("up"), phase: ph(PhaseTCP)},
			}},
		{name: "观察期里读数立起（现在碰不到）：停掉 wstunnel，停在 UDP 稳定",
			exec: ExecRelay, state: func(s *State) {
				pingMode(s)
				s.Phase, s.Path, s.Until, s.Startup = PhaseObserve, PathUDP, t0.Add(60*sec), false
			}, steps: []step{
				{at: sec, r: busy, acts: acts("stop-tcp"), phase: ph(PhaseUDP), check: busySched(31 * sec)},
			}},
		{name: "换了一张网卡占着：说法变了再记一次",
			exec: ExecRelay, init: Restore{Mode: ModePing}, steps: []step{
				{start: true, r: busy},
				{at: 30 * sec, r: with(busy, func(r *Reading) { r.IfaceBusy = "10.99.0.2 被网卡 awgB 占着" }), acts: acts("up"),
					log: `^网卡没起来（10.99.0.2 被网卡 awgB 占着）`},
			}},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			for i := range tc.steps {
				st := &tc.steps[i]
				if st.kind == EvPin {
					continue // 钉住本来就存盘
				}
				prev := st.check
				st.check = func(t *testing.T, s State, o Output) {
					noSave(t, o)
					if prev != nil {
						prev(t, s, o)
					}
				}
			}
			runCase(t, tc)
		})
	}
}

// 不变（第二轮低 5）：读数是空的——外挂驱动 Read 出错（DriverOK false）、或 Up 回别的错——照旧判断、走梯子。
func TestIfaceBusyEmptyKeepsLadder(t *testing.T) {
	sec := time.Second
	noDrv := Reading{PingAvail: true, Pinged: true, PingOK: false, HSAge: NeverHS} // 网卡读不到，没立 IfaceBusy
	runCase(t, tcase{name: "读不到网卡、没立读数", exec: ExecRelay, state: pingMode, steps: []step{
		{at: 0, r: up, acts: acts("")},
		{at: 10 * sec, r: noDrv, acts: acts("")},
		{at: 20 * sec, r: noDrv, acts: acts("udp#0"), log: `^断线（ping 不通`, phase: ph(PhasePort), check: func(t *testing.T, s State, o Output) {
			if s.Busy || !o.Ping {
				t.Fatalf("读数空的照旧走梯子：Busy=%v %+v", s.Busy, o.Sched)
			}
		}},
	}})
}
