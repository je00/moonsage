package machine

// 三种事件：启动、钉住线路（moonsage path）、到点醒来；醒来后平时的一轮（走 UDP、走 TCP、观察期）。

import "time"

// start：照常定线路（中转的上游、钉在 TCP 时的 wstunnel 都不碰驱动），网卡没起来（地址被占）就再停住（Z9e）。
func (m *run) start() {
	m.startPath()
	if m.ev.R.IfaceBusy != "" {
		m.holdBusy()
	}
}

func (m *run) startPath() {
	r := m.ev.R
	if r.NetID != "" {
		m.s.NetID = r.NetID
	}
	if !m.s.LockUntil.IsZero() && !m.locked() {
		m.s.LockUntil = time.Time{} // 停机期间到期了，或到期时刻离谱（比现在加 LockFor 还远）
	}
	if m.relay() {
		if r.Endpoint != "" && r.Endpoint != m.c.RelayAddr {
			m.log("AWG 的对端地址是 %s，不是中转口，改成 %s", r.Endpoint, m.c.RelayAddr)
			m.do(ActFixRelay)
		}
		switch {
		case m.s.Pin == PinTCP && m.ev.TCPAvail:
			m.log("启动，线路钉在 TCP")
			m.enterTCP("启动时钉在 TCP", false)
		case m.locked() && m.canTCP():
			m.log("启动，UDP 不稳的锁定还没到期（到 %s），先走 TCP", m.s.LockUntil.Format("15:04"))
			m.enterTCP("启动时 UDP 锁定中", false)
		default:
			m.log("启动，走 UDP（%s）", m.ep(0))
			m.s.Path, m.s.UDPIdx = PathUDP, 0
			m.act(Action{Kind: ActUDP})
			m.s.Phase = PhaseUDP
			m.schedSteady(0)
		}
		return
	}
	// 改对端地址：看 AWG 现在走哪条（v9：看门狗自己重启过、awg 还走着 TCP 就接着按 TCP 算）
	if r.Endpoint == m.c.TCPAddr && m.ev.TCPAvail {
		m.s.Path, m.s.Phase, m.s.TCPSince = PathTCP, PhaseTCP, m.now
		m.s.RetryIdx, m.s.NextTry = 0, m.now.Add(m.retryIn(0))
		m.log("AWG 现在走 TCP（%s），%s后试切回 UDP", m.c.TCPAddr, minutes(m.retryIn(0)))
		m.do(ActRestartWST)
		if m.s.Pin == PinUDP {
			m.toUDPByPin()
			return
		}
		m.schedSteady(0)
		return
	}
	m.s.Path, m.s.Phase = PathUDP, PhaseUDP
	if m.s.Pin == PinTCP && m.ev.TCPAvail {
		m.log("启动，线路钉在 TCP")
		m.enterTCP("启动时钉在 TCP", false)
		return
	}
	m.log("启动，走 UDP（%s）", nonEmpty(r.Endpoint, m.ep(0)))
	m.schedSteady(0)
}

func nonEmpty(a, b string) string {
	if a != "" {
		return a
	}
	return b
}

// pin：钉住照记、照存，线路照换；网卡没起来时换完再停住，照旧不探（Z9e）。
func (m *run) pin() {
	m.pinPath()
	if m.s.Busy {
		m.holdBusy()
	}
}

func (m *run) pinPath() {
	p := m.ev.Pin
	m.out.Sched = m.s.Sched
	if p == m.s.Pin {
		return
	}
	m.s.Pin = p
	m.do(ActSave)
	onTCP := m.s.Path == PathTCP || m.s.Phase == PhaseObserve || m.s.Phase == PhaseTry
	switch p {
	case PinUDP:
		m.log("线路钉在 UDP")
		if onTCP {
			m.toUDPByPin()
		}
	case PinTCP:
		m.log("线路钉在 TCP")
		if !m.ev.TCPAvail {
			m.log("没有 TCP 线路（档案里没有，或 wstunnel 不可用），照旧走 UDP")
			return
		}
		switch m.s.Phase {
		case PhaseTry, PhaseObserve:
			m.do(ActBackTCP)
			m.s.Path, m.s.Phase = PathTCP, PhaseTCP
			m.switched("钉在 TCP")
			m.schedSteady(m.c.WinStep)
		case PhaseUDP, PhasePort, PhasePull, PhaseRestart:
			if m.s.Path == PathUDP {
				m.enterTCP("钉在 TCP", false)
			}
		}
	default:
		m.log("线路改回自动")
		if m.s.Path == PathTCP && m.s.Phase == PhaseTCP && !m.locked() {
			m.s.NextTry = m.now
			m.schedSteady(m.c.WinStep)
		}
	}
}

// toUDPByPin：钉在 UDP，正走 TCP（或观察期、试切中）时马上换到 UDP、停 wstunnel。
func (m *run) toUDPByPin() {
	m.act(Action{Kind: ActUDP, Idx: 0})
	m.do(ActStopTCP)
	m.s.Path, m.s.Phase, m.s.UDPIdx, m.s.Fails = PathUDP, PhaseUDP, 0, 0
	m.switched("钉在 UDP")
	m.schedSteady(m.c.WinStep)
}

func (m *run) wake() {
	r := m.ev.R
	netChanged := false
	if r.NetID != "" {
		if m.s.NetID != "" && r.NetID != m.s.NetID {
			netChanged = true
			m.log("本机网络变了")
		}
		m.s.NetID = r.NetID
	}
	// 网卡没起来（地址被占，Z9e）：门在探模式之前。立着时不判通、不进梯子；空了马上照常探
	if r.IfaceBusy != "" {
		m.busyWake()
		return
	}
	if m.s.Busy {
		m.busyCleared()
		return
	}
	if m.s.Detect > 0 && !m.detect() {
		return
	}
	switch m.s.Phase {
	case PhaseUDP, PhaseTCP, PhaseObserve:
		m.steady(netChanged)
	case PhaseTry:
		m.tryWindow()
	case PhasePull, PhaseRestart:
		m.afterFix()
	default:
		m.window()
	}
}

// steady：平时的一轮（走 UDP、走 TCP、观察期）。
func (m *run) steady(netChanged bool) {
	r := m.ev.R
	if m.relay() && r.Endpoint != "" && r.Endpoint != m.c.RelayAddr {
		m.log("AWG 的对端地址被改成了 %s，改回中转口 %s", r.Endpoint, m.c.RelayAddr)
		m.do(ActFixRelay)
		m.do(ActNudge)
		m.schedSteady(m.c.WinStep)
		return
	}
	if !m.relay() && m.s.Phase == PhaseTCP && r.Endpoint != "" && r.Endpoint != m.c.TCPAddr {
		m.holdTCP(r.Endpoint)
		return
	}
	if m.s.Mode == ModeRx && r.PingSeen {
		// 看字节时每轮发的 ping 有回包了：VPS 其实回 ping（或后来开了探测口），改回 ping 判断
		m.s.Mode = ModePing
		m.log("VPS 回 ping 了，改用 ping 判断")
		m.do(ActSave)
		m.schedSteady(0)
		return
	}
	up := m.judge()
	if !m.relay() && m.s.Phase == PhaseObserve && r.Endpoint == m.c.TCPAddr {
		up = false // VPS 经 TCP 回的包让 AWG 漫游回了 TCP：UDP 其实不通
	}
	if up {
		m.s.Fails, m.s.Startup = 0, false
		if m.s.Down {
			m.recovered()
		}
		switch m.s.Phase {
		case PhaseObserve:
			if !m.now.Before(m.s.Until) {
				m.finishObserve()
				return
			}
		case PhaseTCP:
			if m.wantTry(netChanged) {
				m.startTry(0, false)
				return
			}
		}
		m.schedNext()
		return
	}
	if m.s.Phase == PhaseObserve {
		m.observeFail()
		return
	}
	m.s.Fails++
	if m.s.Fails == 1 && !m.s.Down {
		m.s.DownAt = m.now
	}
	if m.s.Fails < m.c.Fails {
		m.schedNext()
		return
	}
	m.s.Fails = 0
	if !m.s.Down {
		m.s.Down = true
		if m.s.DownAt.IsZero() {
			m.s.DownAt = m.now
		}
		m.log("断线（%s）", m.downWhy())
	}
	if m.s.Path == PathUDP {
		if m.skipPort() {
			return
		}
		m.s.PortTry = 0
		m.portChange()
		return
	}
	m.tcpRescue()
}

// wantTry：走 TCP、通着，该不该试切回 UDP。
func (m *run) wantTry(netChanged bool) bool {
	if m.s.Pin != PinAuto {
		return false
	}
	if !m.s.LockUntil.IsZero() {
		if m.locked() {
			return false
		}
		m.log("UDP 不稳的锁定到期了")
		m.s.LockUntil = time.Time{}
		m.s.RetryIdx = 0
		m.do(ActSave)
		return true
	}
	if netChanged {
		m.log("网络变了，马上试切回 UDP，间隔从头算")
		m.s.RetryIdx = 0
		return true
	}
	return !m.now.Before(m.s.NextTry)
}

// holdTCP：改对端地址做法下走 TCP 时 endpoint 被漫游改回 UDP（v9 的 hold_tcp）。
func (m *run) holdTCP(ep string) {
	m.s.HoldN++
	m.log("endpoint 被改回 %s（WireGuard 漫游：VPS 从 UDP 发来了包），重新设为 TCP", ep)
	if m.s.HoldN >= 2 {
		m.log("这次退回已被拉回 %d 次，重启 wstunnel 再换端口", m.s.HoldN)
		m.s.HoldN, m.s.NWst = 0, m.s.NWst+1
		m.do(ActRestartWST)
		m.act(Action{Kind: ActSetTCP, NewPort: true})
	} else {
		m.act(Action{Kind: ActSetTCP})
	}
	m.schedSteady(m.c.WinStep)
}

func (m *run) recovered() {
	tail := ""
	if m.s.Path == PathTCP {
		tail = "，现走 TCP"
	}
	m.log("已恢复，用时 %d 秒，换了 %d 次端口、重拉 %d 次、重启 %d 次%s",
		m.secs(m.now.Sub(m.s.DownAt)), m.s.NPort, m.s.NPull, m.s.NRst, tail)
	m.s.Down, m.s.DownAt = false, time.Time{}
	m.s.NPort, m.s.NPull, m.s.NRst, m.s.NWst = 0, 0, 0, 0
	if !m.s.LastRst.IsZero() {
		m.s.LastRst = time.Time{}
		m.do(ActSave) // 冷却清零也存盘：不然重启以后读回旧的，下次断线该重启时不重启
	}
	m.s.CoolLogged = false
	m.s.Fails, m.s.Startup = 0, false
}

// ---------------------------------------------------------------- 网卡没起来（Z9e，方案 E6 第 4 条）

// busyWake：醒来时读数说网卡没起来。刚判出时（读数来自刚做过的起网卡）从现在起算 BusyRetry；到点了再起一次，1 秒后醒来看结果。
func (m *run) busyWake() {
	retry := false
	if !m.s.Busy {
		m.s.BusyUpAt = m.now
	} else if !m.now.Before(m.s.BusyUpAt.Add(m.c.BusyRetry)) {
		m.do(ActUp)
		m.s.BusyUpAt, retry = m.now, true
	}
	m.holdBusy()
	if retry {
		m.out.Sched = Sched{Wake: m.now.Add(m.c.WinStep)}
	}
}

// holdBusy：网卡没起来时停住：算断（Down 立、DownAt 照记原来的），phase 停在当前线路的稳定那一步，不探（ping 会借别人的路通）、
// 不进梯子、不记掉回、不存盘；下一次在 BusyRetry 到点时醒。说法第一次出、换了才记。
func (m *run) holdBusy() {
	if !m.s.Busy {
		m.s.Busy = true
		if m.s.BusyUpAt.IsZero() {
			m.s.BusyUpAt = m.now
		}
	}
	if w := m.ev.R.IfaceBusy; w != "" && w != m.s.BusySaid {
		m.log("网卡没起来（%s），不探测、不切换线路，每 %s再起一次", w, minutes(m.c.BusyRetry))
		m.s.BusySaid = w
	}
	if !m.s.Down {
		m.s.Down, m.s.DownAt = true, m.now
	}
	// 停在稳定那一步时，线路也要和它对得上（客户端线审查低 2）。现在读数只在起网卡（启动、重拉、重启、ActUp）以后立，
	// 碰不到这两种；碰到了也不留半截：试切时上游是试的 UDP、相位要回 TCP，就把上游退回 TCP；观察期 wstunnel 还开着、相位回 UDP，就停掉它
	switch m.s.Phase {
	case PhaseTry:
		m.do(ActBackTCP)
	case PhaseObserve:
		m.do(ActStopTCP)
	}
	m.s.Phase, m.s.Fails, m.s.Detect, m.s.Until = m.steadyPhase(), 0, 0, time.Time{}
	m.out.Sched = Sched{Wake: m.s.BusyUpAt.Add(m.c.BusyRetry)}
}

// busyCleared：读数空了（起网卡成了，或别的错不再算地址被占）：马上照常探一次，通了照常恢复，不通照常走梯子。
func (m *run) busyCleared() {
	m.log("网卡起来了，照常探测")
	m.s.Busy, m.s.BusyUpAt, m.s.BusySaid, m.s.Fails = false, time.Time{}, "", 0
	m.schedSteady(0)
}
