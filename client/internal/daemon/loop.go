// Package daemon 把线路状态机（internal/machine）接到真东西上：照状态机的安排探测、执行动作、记日志，
// 并给 moonsage 命令开本机控制口。
package daemon

import (
	"context"
	"errors"
	"moonsage/client/internal/asadmin"
	"sync"
	"time"

	"moonsage/client/internal/machine"
)

// World 是状态机看到和摆布的那部分世界：AWG、中转、wstunnel、探测。
// 真的实现见 world.go；测试里换成模拟的（v9_test.go）。
type World interface {
	// Measure 照安排探一次（ping 并等回包、或只发一个、或只等），再读 AWG 和中转。安排是空的就只读。
	Measure(ctx context.Context, sc machine.Sched) machine.Reading
	// Do 执行一个动作。出错只记日志，状态机照常往下走：下一次探测会看出来。
	Do(ctx context.Context, a machine.Action) error
	// Env 是现在有没有 TCP 线路、UDP 入口的名字。
	Env() (tcpAvail bool, eps []string)
}

// Clock 是时钟。测试里换成假的：Sleep 直接把时间拨到点。
type Clock interface {
	Now() time.Time
	// Sleep 睡到 t；kick 来了提前返回 nil；ctx 取消（或假时钟到了测试的终点）返回错误。
	Sleep(ctx context.Context, t time.Time, kick <-chan struct{}) error
}

// RealClock 是真时钟。
type RealClock struct{}

func (RealClock) Now() time.Time { return time.Now() }

func (RealClock) Sleep(ctx context.Context, t time.Time, kick <-chan struct{}) error {
	d := time.Until(t)
	if d <= 0 {
		return ctx.Err()
	}
	tm := time.NewTimer(d)
	defer tm.Stop()
	select {
	case <-ctx.Done():
		return ctx.Err()
	case <-kick:
		return nil
	case <-tm.C:
		return nil
	}
}

// Snapshot 是给 status 看的现状。
type Snapshot struct {
	State    machine.State
	Reading  machine.Reading
	At       time.Time
	Started  time.Time
	Paused   bool // 手动断开了
	PausedAt time.Time
}

// Loop 是守护进程的主循环。
type Loop struct {
	Cfg   *machine.Config
	World World
	Clock Clock
	Log   func(string)                // 一行一件事（状态机的日志和动作失败）
	Save  func(machine.Restore) error // 存钉住、锁定、掉回记录
	// Watch 在每一步的动作做完后调：这一步前后的状态、做了的动作（moonsaged 用它认出钩子事件）。
	Watch func(prev, cur machine.State, acts []machine.Action, now time.Time)
	// OnPause 在手动断开（true）、连上（false）时调：moonsaged 用它下线、拉起 AWG，停 wstunnel（link.go）。
	OnPause func(ctx context.Context, paused bool)
	// OnPaused 在 SetPaused 里马上调（不等主循环）：直连那个 goroutine 靠它马上撤（Z13c 审查低 7）。
	OnPaused func(paused bool)

	mu      sync.Mutex
	pins    []machine.Pin
	kick    chan struct{}
	snap    Snapshot
	started bool
	prev    machine.State // 最近一步之前的状态（只在主循环里用）

	paused   bool // 手动断开了（moonsage link down）：不探测、不切换
	pausedAt time.Time
}

// SetPin 把 moonsage path 的结果交给主循环；主循环在下一次等待时处理。
func (l *Loop) SetPin(p machine.Pin) {
	l.mu.Lock()
	l.pins = append(l.pins, p)
	k := l.kickCh()
	l.mu.Unlock()
	select {
	case k <- struct{}{}:
	default:
	}
}

// SetPaused 手动断开（true）、连上（false）；主循环在下一次等待时处理。
func (l *Loop) SetPaused(p bool) {
	l.mu.Lock()
	if p && !l.paused {
		l.pausedAt = l.Clock.Now()
	}
	l.paused = p
	k := l.kickCh()
	on := l.OnPaused
	l.mu.Unlock()
	select {
	case k <- struct{}{}:
	default:
	}
	if on != nil {
		on(p)
	}
}

// restorePaused 照 link.json 恢复手动断开（起来时、主循环跑之前）：断开的时刻用存下来的，不用现在。
func (l *Loop) restorePaused(at time.Time) {
	l.mu.Lock()
	l.paused, l.pausedAt = true, at
	l.mu.Unlock()
}

// Paused 是不是手动断开了、从什么时候起。
func (l *Loop) Paused() (bool, time.Time) {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.paused, l.pausedAt
}

// holdWhilePaused 断开着就一直等到连上：进来时让 moonsaged 下线 AWG，连上时拉起来。没断开直接返回。
func (l *Loop) holdWhilePaused(ctx context.Context, kick <-chan struct{}) error {
	if p, _ := l.Paused(); !p {
		return nil
	}
	if l.OnPause != nil {
		l.OnPause(ctx, true)
	}
	l.Log("内网手动断开了：不探测、不切换、不上报；" + asadmin.Cmd("link up") + " 连上")
	for {
		if p, _ := l.Paused(); !p {
			break
		}
		if err := l.Clock.Sleep(ctx, l.Clock.Now().Add(time.Hour), kick); err != nil {
			return err
		}
	}
	if l.OnPause != nil {
		l.OnPause(ctx, false)
	}
	l.Log("内网手动连上了：AWG 拉起来，重新开始探测")
	return nil
}

func (l *Loop) kickCh() chan struct{} {
	if l.kick == nil {
		l.kick = make(chan struct{}, 1)
	}
	return l.kick
}

// Snapshot 是最近一步之后的状态和读数。
func (l *Loop) Snapshot() Snapshot {
	l.mu.Lock()
	defer l.mu.Unlock()
	s := l.snap
	s.Paused, s.PausedAt = l.paused, l.pausedAt
	s.State.Drops = append([]time.Time(nil), s.State.Drops...)
	s.State.Switches = append([]time.Time(nil), s.State.Switches...)
	return s
}

func (l *Loop) popPin() (machine.Pin, bool) {
	l.mu.Lock()
	defer l.mu.Unlock()
	if len(l.pins) == 0 {
		return 0, false
	}
	p := l.pins[0]
	l.pins = l.pins[1:]
	return p, true
}

// Run 一直跑到 ctx 取消（或时钟说停）。restore 是上次存下的钉住、锁定。
func (l *Loop) Run(ctx context.Context, restore machine.Restore) error {
	l.mu.Lock()
	kick := l.kickCh()
	l.mu.Unlock()
	// 开机时就是手动断开的：连上之前不探测
	if err := l.holdWhilePaused(ctx, kick); err != nil {
		return err
	}
	st := machine.Initial(restore)
	r := l.World.Measure(ctx, machine.Sched{})
	l.mu.Lock()
	l.snap.Started = l.Clock.Now()
	l.mu.Unlock()
	st, out := l.step(st, machine.Event{Kind: machine.EvStart, R: r}, r)
	for {
		l.exec(ctx, st, out)
		for {
			if p, ok := l.popPin(); ok {
				st, out = l.step(st, machine.Event{Kind: machine.EvPin, Pin: p}, l.Snapshot().Reading)
				l.exec(ctx, st, out)
				continue
			}
			if p, _ := l.Paused(); p {
				// 手动断开：等到连上，再照刚起来那样重新开始（钉住、锁定照留）
				saved := st.Saved()
				if err := l.holdWhilePaused(ctx, kick); err != nil {
					return err
				}
				r := l.World.Measure(ctx, machine.Sched{})
				st, out = l.step(machine.Initial(saved), machine.Event{Kind: machine.EvStart, R: r}, r)
				l.exec(ctx, st, out)
				continue
			}
			if !l.Clock.Now().Before(out.Wake) {
				break
			}
			if err := l.Clock.Sleep(ctx, out.Wake, kick); err != nil {
				return err
			}
		}
		if err := ctx.Err(); err != nil {
			return err
		}
		r := l.World.Measure(ctx, out.Sched)
		st, out = l.step(st, machine.Event{Kind: machine.EvWake, R: r}, r)
	}
}

func (l *Loop) step(st machine.State, ev machine.Event, r machine.Reading) (machine.State, machine.Output) {
	ev.Now = l.Clock.Now()
	ev.TCPAvail, ev.EPNames = l.World.Env()
	l.prev = st
	st, out := machine.Step(l.Cfg, st, ev)
	l.mu.Lock()
	l.snap.State, l.snap.Reading, l.snap.At = st, r, ev.Now
	l.mu.Unlock()
	return st, out
}

func (l *Loop) exec(ctx context.Context, st machine.State, out machine.Output) {
	for _, s := range out.Logs {
		l.Log(s)
	}
	for _, a := range out.Actions {
		if a.Kind == machine.ActSave {
			if l.Save != nil {
				if err := l.Save(st.Saved()); err != nil {
					l.Log("存状态失败：" + err.Error())
				}
			}
			continue
		}
		if err := l.World.Do(ctx, a); err != nil && !errors.Is(err, context.Canceled) {
			l.Log(actionLabel(a) + "失败：" + err.Error())
		}
	}
	if l.Watch != nil {
		l.Watch(l.prev, st, out.Actions, l.Clock.Now())
	}
}

func actionLabel(a machine.Action) string {
	switch a.Kind {
	case machine.ActUDP:
		return "换 UDP 端口"
	case machine.ActEnterTCP:
		return "切到 TCP"
	case machine.ActTryUDP:
		return "试切 UDP"
	case machine.ActBackTCP:
		return "退回 TCP"
	case machine.ActSetTCP:
		return "把 endpoint 设成 TCP"
	case machine.ActRestartWST:
		return "重启 wstunnel"
	case machine.ActStopTCP:
		return "停 wstunnel"
	case machine.ActPull:
		return "重拉网卡"
	case machine.ActRestart:
		return "重启 AWG"
	case machine.ActNudge:
		return "经隧道发包"
	case machine.ActFixRelay:
		return "把 AWG 的对端地址改回中转口"
	case machine.ActRefreshProfile:
		return "刷新档案"
	case machine.ActUp:
		return "起网卡"
	}
	return a.String()
}
