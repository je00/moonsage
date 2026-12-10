// Package machine 是 moonsaged 的线路状态机（docs/client/客户端设计.md 5.1、5.2）。
//
// 它是纯函数：Step(配置, 状态, 事件) → (新状态, 输出)。不碰网络、不读时钟、不起进程；
// 时间只从事件里来，所有「等多久」都写成状态里的截止时刻。输出里是要执行的动作、要记的日志，
// 以及下一次什么时候、怎么探测。守护进程（internal/daemon）照输出执行、探测，再把结果喂回来。
//
// 两种做法共用这一份逻辑：本地中转（推荐，AWG 的对端地址固定是中转口）和改对端地址（退回做法，同 NAS 看门狗 v9）。
// 差别只在几处判断：试切回 UDP 算不算通、走 TCP 时要不要守着对端地址（漫游）、重拉网卡后怎么接上当前线路。
package machine

import (
	"fmt"
	"time"
)

type run struct {
	c   *Config
	s   State
	ev  Event
	now time.Time
	out Output
}

// Step 是状态机的一步。
func Step(c *Config, s State, ev Event) (State, Output) {
	m := &run{c: c, s: s, ev: ev, now: ev.Now}
	m.s.Drops = append([]time.Time(nil), s.Drops...)
	m.s.Switches = append([]time.Time(nil), s.Switches...)
	m.s.PortTimes = append([]time.Time(nil), s.PortTimes...)
	if len(m.ev.EPNames) == 0 {
		m.ev.EPNames = []string{"主入口"}
	}
	if m.s.UDPIdx >= len(m.ev.EPNames) {
		m.s.UDPIdx = 0
	}
	if m.ev.Kind != EvPin && m.ev.R.DriverOK && m.ev.R.HSAge < NeverHS {
		// 读到真握手就照它记，不比大小：睡眠以后墙上时间和单调钟对不上，算出的时刻可能比记着的早，那也以这次读到的为准
		m.s.LastHS = m.now.Add(-m.ev.R.HSAge)
	}
	switch ev.Kind {
	case EvStart:
		m.start()
	case EvPin:
		m.pin()
	default:
		m.wake()
	}
	if m.s.LastRefresh.IsZero() || !m.now.Before(m.s.LastRefresh.Add(c.ProfileEvery)) {
		m.refresh()
	}
	m.s.Sched = m.out.Sched
	return m.s, m.out
}

// ---------------------------------------------------------------- 小工具

func (m *run) log(format string, a ...any) {
	m.out.Logs = append(m.out.Logs, fmt.Sprintf(format, a...))
}
func (m *run) act(a Action)             { m.out.Actions = append(m.out.Actions, a) }
func (m *run) do(k ActKind)             { m.act(Action{Kind: k}) }
func (m *run) relay() bool              { return m.c.Exec == ExecRelay }
func (m *run) secs(d time.Duration) int { return int(d / time.Second) }
func (m *run) ep(i int) string          { return m.ev.EPNames[i] }

// hsAgeAcross 是重启门用的握手时长：这次读到真握手就用它；读回「从没握过手」（重拉、重启换掉了 peer）时，
// 用记着的最近一次真握手算（89）。起来以后从没握过手的照旧是 NeverHS。时钟往回跳的当 0。
func (m *run) hsAgeAcross() time.Duration {
	a := m.ev.R.HSAge
	if a < NeverHS || m.s.LastHS.IsZero() {
		return a
	}
	if d := m.now.Sub(m.s.LastHS); d < a {
		if d < 0 {
			return 0
		}
		return d
	}
	return a
}

func (m *run) refresh() {
	m.do(ActRefreshProfile)
	m.s.LastRefresh = m.now
}

func (m *run) switched(why string) {
	m.s.LastSwitch, m.s.LastSwitchWhy = m.now, why
	keep := m.s.Switches[:0]
	for _, t := range m.s.Switches {
		if m.now.Sub(t) < 24*time.Hour {
			keep = append(keep, t)
		}
	}
	m.s.Switches = append(keep, m.now)
}

func minutes(d time.Duration) string {
	if d%time.Minute == 0 {
		return fmt.Sprintf("%d 分钟", int(d/time.Minute))
	}
	return fmt.Sprintf("%d 秒", int(d/time.Second))
}

func (m *run) retryIn(i int) time.Duration {
	if len(m.c.Retry) == 0 {
		return 30 * time.Minute
	}
	if i >= len(m.c.Retry) {
		i = len(m.c.Retry) - 1
	}
	return m.c.Retry[i]
}

// locked：锁在 TCP 还没到期。到期时刻比现在加 LockFor 还远的当没有（锁是在「现在」以后才加的：存盘时钟比现在快，
// NAS 这类开机才对时、往回跳过的；同换端口、掉回时刻，Z5c 审查低），只会多锁，不会少锁。
func (m *run) locked() bool {
	return !m.s.LockUntil.IsZero() && m.now.Before(m.s.LockUntil) && m.s.LockUntil.Sub(m.now) <= m.c.LockFor
}

func (m *run) canTCP() bool { return m.ev.TCPAvail && m.s.Pin != PinUDP }

func (m *run) steadyPhase() Phase {
	if m.s.Path == PathTCP {
		return PhaseTCP
	}
	return PhaseUDP
}
