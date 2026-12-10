package machine

// 怎么探、怎么判通不通：安排下一次探测（平时、窗口里），按 ping、看字节、看握手三种办法判断，探模式（v9 的 probe()）。

import (
	"fmt"
	"time"
)

// schedSteady 安排下一次平时的探测。
func (m *run) schedSteady(after time.Duration) {
	sc := Sched{Wake: m.now.Add(after)}
	switch {
	case m.s.Mode == ModeUnknown:
		m.s.Detect = 1
		sc.Ping, sc.Wait, sc.EarlyPing = true, m.c.DetectWait, true
	case m.s.Mode == ModePing:
		sc.Ping, sc.Wait, sc.EarlyPing = true, m.c.PingWait, true
	case m.s.Mode == ModeRx:
		sc.Poke = true
	}
	m.out.Sched = sc
}

func (m *run) schedNext() {
	switch {
	case m.s.Phase == PhaseObserve:
		m.schedSteady(m.c.ObserveEvery)
	case m.s.Startup:
		m.schedSteady(m.c.StartupStep)
	default:
		m.schedSteady(m.c.Interval)
	}
}

// openWindow 开一个窗口：Until 前一直探，通了就算。记下这时收、发的字节，看字节时判通要两个方向都涨过它们。
func (m *run) openWindow(p Phase, d time.Duration) {
	m.s.Phase, m.s.Until, m.s.WinProbe = p, m.now.Add(d), time.Time{}
	r := m.ev.R
	m.s.WinRx, m.s.WinTx, m.s.WinBytes = r.Rx, r.Tx, r.RxKnown
	m.schedWindow()
}

func (m *run) slow() bool { return m.s.Mode == ModeRx || m.s.Mode == ModeHS }

func (m *run) portWin() time.Duration {
	if m.slow() {
		return m.c.SlowWin
	}
	return m.c.PortWin
}

func (m *run) tryWin() time.Duration {
	if m.slow() {
		return m.c.SlowWin
	}
	return m.c.TryWin
}

func (m *run) schedWindow() {
	wake := m.now
	if !m.s.WinProbe.IsZero() && wake.Before(m.s.WinProbe.Add(m.c.WinStep)) {
		wake = m.s.WinProbe.Add(m.c.WinStep)
	}
	if wake.After(m.s.Until) {
		wake = m.s.Until
	}
	wait := m.s.Until.Sub(wake)
	if wait > m.c.WinStep {
		wait = m.c.WinStep
	}
	sc := Sched{Wake: wake, Wait: wait}
	if m.s.Mode == ModeHS || m.s.Mode == ModeRx {
		// 没有 ping：中转的上游一收到包就醒来读握手、字节（只是早点看，收到包本身不算通）
		sc.Poke, sc.EarlyUpRx = m.s.Mode == ModeRx, m.relay()
	} else {
		// 等 ping 的回包：判通要它（中转试切时还要 UDP 套接字收到过包，回包经 UDP 进来时那个记号已经先立起来了）
		sc.Ping, sc.EarlyPing = true, true
	}
	m.s.WinProbe = wake
	m.out.Sched = sc
}

// ---------------------------------------------------------------- 判断通不通

// seen：收的字节涨了吗（v9 的 seen）。重拉网卡、重启后计数归零，只换基数。
func (m *run) seen() {
	r := m.ev.R
	if !r.RxKnown {
		return
	}
	if !m.s.RxKnown {
		m.s.LastRx, m.s.RxKnown = r.Rx, true
		return
	}
	if r.Rx < m.s.LastRx {
		// 计数归零过（重拉、重启）：只换基数；归零以后已经收到了字节，也算涨了
		m.s.LastRx = r.Rx
		if r.Rx > 0 {
			m.s.RxAt = m.now
		}
		return
	}
	if r.Rx > m.s.LastRx {
		m.s.LastRx, m.s.RxAt = r.Rx, m.now
	}
}

func (m *run) rxFresh() bool { return !m.s.RxAt.IsZero() && m.now.Sub(m.s.RxAt) < m.c.RxStale }

func (m *run) hsFresh() bool { return m.ev.R.DriverOK && m.ev.R.HSAge < m.c.Stale }

// judge：照当前模式判这次通不通。
func (m *run) judge() bool {
	r := m.ev.R
	m.seen()
	switch m.s.Mode {
	case ModePing:
		return r.Pinged && r.PingOK
	case ModeRx:
		return m.rxFresh() && m.hsFresh()
	}
	return m.hsFresh()
}

// winUp：窗口里（换端口、进 TCP、重启 wstunnel、试切）判通，只认有来回的证据（Z5b，主线 11-18）：
//   - ping 模式只认 ping 回包；
//   - 看字节时要窗口开始以后收、发的字节都涨了，握手也新鲜；
//   - 只看握手时只有握手可看（没有 ping、字节也不涨的设备），靠 PortFlap 兜。
//
// 上游收到了包、握手更新都不单独算：只丢出方向时新流的头几个包过得去，VPS 往新端口发、握手也成，数据照样不通（11-18 NAS 现网）。
func (m *run) winUp() bool {
	r := m.ev.R
	m.seen()
	switch m.s.Mode {
	case ModePing:
		return r.Pinged && r.PingOK
	case ModeRx:
		if !m.s.WinBytes {
			// 开窗口时没读数（钉住线路的事件不带读数）：拿窗口里第一次读到的当基数，这一次不算
			m.s.WinRx, m.s.WinTx, m.s.WinBytes = r.Rx, r.Tx, r.RxKnown
			return false
		}
		return r.RxKnown && grew(r.Rx, m.s.WinRx) && grew(r.Tx, m.s.WinTx) && m.hsFresh()
	}
	return m.hsFresh()
}

// grew：计数比窗口开始时涨了。计数归零过（重拉、重启）时，归零以后有数就算涨。
func grew(now, base int64) bool { return now > base || now < base && now > 0 }

func (m *run) downWhy() string {
	a := m.secs(m.ev.R.HSAge)
	switch m.s.Mode {
	case ModePing:
		return fmt.Sprintf("ping 不通，握手 %ds", a)
	case ModeRx:
		if m.rxFresh() {
			return fmt.Sprintf("收的字节在涨，但握手 %ds 没更新：发的包 VPS 收不到", a)
		}
		since := m.now.Sub(m.s.RxAt)
		if m.s.RxAt.IsZero() {
			since = 0
		}
		return fmt.Sprintf("收的字节 %ds 没涨，握手 %ds", m.secs(since), a)
	}
	return fmt.Sprintf("握手 %ds", a)
}

// detect：探模式（v9 的 probe()）。返回 true 表示这次读数可以拿来判通不通。
func (m *run) detect() bool {
	r := m.ev.R
	switch m.s.Detect {
	case 1:
		m.s.Detect = 0
		if !r.DriverOK {
			return true // AWG 读不到：不下结论，按握手判断，下一轮再探
		}
		if !r.PingAvail {
			m.s.Mode = ModeHS
			m.log("不能发 ping，退回握手判断（握手超过 %d 秒没更新算断）", m.secs(m.c.Stale))
			m.do(ActSave)
			return true
		}
		if r.Pinged && r.PingOK {
			m.s.Mode = ModePing
			m.do(ActSave)
			return true
		}
		m.s.Rx0, m.s.Rx0OK = r.Rx, r.RxKnown
		m.s.Detect = 2
		// 过 RxWait 再 ping 一次：刚起来时隧道可能还没握完手，第一次 ping 不通不等于 VPS 不回 ping
		// （11-17 测试机上就这样被探成了看字节，窗口全变 15 秒）
		m.out.Sched = Sched{Wake: m.now.Add(m.c.RxWait), Ping: true, Wait: m.c.DetectWait, EarlyPing: true}
		return false
	case 2:
		m.s.Detect = 0
		switch {
		case r.Pinged && r.PingOK:
			m.s.Mode = ModePing
			m.do(ActSave)
		case m.s.Rx0OK && r.RxKnown && r.Rx > m.s.Rx0:
			m.s.Mode = ModeRx
			m.s.LastRx, m.s.RxKnown, m.s.RxAt = r.Rx, true, m.now
			m.log("VPS 不回 ping，改看收到的字节（每轮 ping 一下 VPS 让它回 keepalive，超过 %d 秒没涨算断）", m.secs(m.c.RxStale))
			m.do(ActSave)
		case m.hsFresh():
			m.s.Mode = ModeHS
			m.log("握手新鲜但 ping 不通 %s、收的字节也不涨，改用握手判断（握手超过 %d 秒没更新算断）", m.c.ProbeTarget, m.secs(m.c.Stale))
			m.do(ActSave)
		}
	}
	return true
}
