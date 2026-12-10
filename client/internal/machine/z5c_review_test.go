package machine

// Z5c 独立审查（主线 11-18）报的几条低：试切头一次 ping 到窗口末尾才回、观察期的日志和长度、离谱的锁定时刻。

import (
	"testing"
	"time"
)

func TestZ5cReview(t *testing.T) {
	try := 2 * time.Minute
	var rxObserve []step // 看字节切回 UDP 以后观察满 180 秒：每 20 秒收、发的字节都涨，握手新
	for i := 1; i <= 9; i++ {
		at := try + time.Second + time.Duration(i)*20*time.Second
		st := step{at: at, r: rx(int64(200+100*i), int64(200+100*i), 5)}
		if i == 9 {
			st.log, st.phase = `^UDP 稳定 180 秒，停 wstunnel$`, ph(PhaseUDP)
		}
		rxObserve = append(rxObserve, st)
	}
	for _, tc := range []tcase{
		{name: "试切头一次 ping 到窗口末尾（T+4 秒那一探）才回：给第二次留足一探，不被夹成 0 秒等待", exec: ExecRelay, state: onTCP, steps: []step{
			{at: try, r: up, acts: acts("try-udp#0"), phase: ph(PhaseTry)},
			{at: try + time.Second, r: upRx},
			{at: try + 2*time.Second, r: upRx},
			{at: try + 3*time.Second, r: upRx},
			{at: try + 4*time.Second, r: upRx, phase: ph(PhaseTry)},
			{at: try + 4300*time.Millisecond, r: viaUDP, acts: acts(""), nolog: `^切回 UDP`, phase: ph(PhaseTry),
				check: func(t *testing.T, s State, o Output) {
					if o.Sched.Wait < time.Second || !o.Sched.Wake.Before(s.Until) {
						t.Fatalf("第二探要来得及等回包：醒在 %v、等 %v，窗口到 %v", o.Sched.Wake.Sub(t0), o.Sched.Wait, s.Until.Sub(t0))
					}
				}},
			{at: try + 5200*time.Millisecond, r: viaUDP, log: `^切回 UDP（主入口）$`, phase: ph(PhaseObserve)},
		}},
		{name: "顺延只一次：回、不回、又回交替时窗口不一直拖长，到点退回 TCP", exec: ExecRelay, state: onTCP, steps: []step{
			{at: try, r: up, acts: acts("try-udp#0"), phase: ph(PhaseTry)},
			{at: try + time.Second, r: upRx},
			{at: try + 2*time.Second, r: upRx},
			{at: try + 3*time.Second, r: upRx},
			{at: try + 4*time.Second, r: upRx},
			{at: try + 4300*time.Millisecond, r: viaUDP, phase: ph(PhaseTry)},
			{at: try + 5*time.Second, r: viaTCP, phase: ph(PhaseTry)}, // ping 回了，可是经 TCP 回的：重新数
			{at: try + 5400*time.Millisecond, r: viaUDP, phase: ph(PhaseTry), check: func(t *testing.T, s State, o Output) {
				if !s.Until.Equal(t0.Add(try + 6*time.Second)) {
					t.Fatalf("只顺延一次，窗口到 %v", s.Until.Sub(t0))
				}
			}},
			{at: try + 6*time.Second, r: upRx, acts: acts("back-tcp"), log: `^UDP 仍不通，切回 TCP`, phase: ph(PhaseTCP)},
		}},
		{name: "没有 ping 时观察满了，日志照实写观察了多久（180 秒，不是 60 秒）", exec: ExecRelay, state: func(s *State) {
			onTCP(s)
			s.Mode, s.RxKnown, s.LastRx = ModeRx, true, 0
		}, steps: append([]step{
			{at: try, r: rx(100, 100, 5), acts: acts("try-udp#0"), phase: ph(PhaseTry)},
			{at: try + time.Second, r: with(rx(200, 200, 5), func(r *Reading) { r.UpRx = true }), log: `^切回 UDP`, phase: ph(PhaseObserve)},
		}, rxObserve...)},
		{name: "timers 把握手判断线 Stale 调到 300 秒：没有 ping 时观察期跟着变成 330 秒", exec: ExecRelay,
			cfg: func(c *Config) { c.Stale = 300 * time.Second },
			state: func(s *State) {
				onTCP(s)
				s.Mode = ModeHS
			}, steps: []step{
				{at: try, r: rx(100, 100, 5), acts: acts("try-udp#0"), phase: ph(PhaseTry)},
				{at: try + time.Second, r: with(rx(100, 100, 2), func(r *Reading) { r.UpRx = true }), log: `^切回 UDP`, phase: ph(PhaseObserve),
					check: func(t *testing.T, s State, o Output) {
						if got := s.Until.Sub(t0.Add(try + time.Second)); got != 330*time.Second {
							t.Fatalf("观察期 %v", got)
						}
					}},
			}},
		{name: "存下的锁定到期时刻比现在加 1 小时还远（存盘时钟比现在快）：当没有，走 UDP、清掉", exec: ExecRelay,
			init: Restore{LockUntil: t0.Add(3 * time.Hour)}, steps: []step{
				{start: true, r: up, acts: acts("udp#0 refresh-profile"), log: `^启动，走 UDP（主入口）$`, check: func(t *testing.T, s State, o Output) {
					if !s.LockUntil.IsZero() {
						t.Fatalf("锁定要清掉：%v", s.LockUntil)
					}
				}},
			}},
	} {
		t.Run(tc.name, func(t *testing.T) { runCase(t, tc) })
	}
}
