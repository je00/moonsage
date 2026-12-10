package machine

// 换线路和抢救：换端口、进 TCP、记掉回和防抖锁定、试切回 UDP、观察期；走 TCP 不通时重启 wstunnel，再不通重拉网卡、重启 AWG。

import (
	"fmt"
	"time"
)

func (m *run) portChange() {
	m.s.PortTry++
	m.s.NPort++
	m.s.PortTimes = append(m.recentPorts(), m.now)
	m.log("换端口（第 %d 次）", m.s.PortTry)
	m.act(Action{Kind: ActUDP, Idx: m.s.UDPIdx})
	m.openWindow(PhasePort, m.portWin())
}

// recentPorts：1 小时内换端口的时刻（更早的扔掉）。另起一份，不改 m.s.PortTimes。
func (m *run) recentPorts() []time.Time {
	var keep []time.Time
	for _, t := range m.s.PortTimes {
		if !t.After(m.now) && m.now.Sub(t) < time.Hour { // 比现在还新的不算：NAS 这类开机才对时的会被拖住（Z5c）
			keep = append(keep, t)
		}
	}
	return keep
}

// portsFull：1 小时内换端口已经到了上限（Z5b，主线 11-18）。
func (m *run) portsFull() (int, bool) {
	n := len(m.recentPorts())
	return n, m.c.PortPerHour > 0 && n >= m.c.PortPerHour
}

// portFlap：换端口救回来以后多久内又断算「换端口没用」。ping 模式是 PortFlap；没有 ping 时只丢出方向要等握手超过
// Stale 才判得出断，所以再加上 Stale，不然这个窗口永远等不到（Z5b）。
func (m *run) portFlap() time.Duration {
	if m.s.Mode == ModePing {
		return m.c.PortFlap
	}
	return m.c.PortFlap + m.c.Stale
}

// skipPort：这次断线不换端口的两种情况（Z5b，主线 11-18），有 TCP 就直接进 TCP，没有就重拉网卡：
//   - 换端口救回来不到 portFlap 又断：换端口没用（只丢出方向时新流的头几个包过得去，救回来是假的）；
//   - 1 小时内已经换了 PortPerHour 次：换得太勤，从家里出口一下开出很多新的 UDP 流。
func (m *run) skipPort() bool {
	why := ""
	if !m.s.PortOKAt.IsZero() && m.now.Sub(m.s.PortOKAt) < m.portFlap() {
		why = fmt.Sprintf("换端口救回来 %d 秒又断，换端口没用", m.secs(m.now.Sub(m.s.PortOKAt)))
	} else if n, full := m.portsFull(); full {
		why = fmt.Sprintf("1 小时内已换 %d 次端口，不再换", n)
	}
	if why == "" {
		return false
	}
	m.s.PortOKAt = time.Time{}
	if m.canTCP() {
		m.log("%s，直接进 TCP", why)
		m.enterTCP("UDP 不通", true)
		return true
	}
	m.pull(why)
	return true
}

// window：换端口、进 TCP、重启 wstunnel 之后的窗口。判通见 winUp：只认有来回的证据，中转的上游收到了包、握手更新都不单独算。
func (m *run) window() {
	if m.winUp() {
		entered := m.s.Phase == PhaseEnterTCP
		if m.s.Phase == PhasePort {
			m.s.PortOKAt = m.now // 换端口救回来的：PortFlap 内又断就不再换（Z5b）
		}
		if m.s.Down {
			m.recovered()
		}
		m.s.Fails, m.s.Startup = 0, false
		m.s.Phase = m.steadyPhase()
		if entered {
			m.refresh()
		}
		m.schedNext()
		return
	}
	if m.now.Before(m.s.Until) {
		m.schedWindow()
		return
	}
	switch m.s.Phase {
	case PhasePort:
		if _, full := m.portsFull(); m.s.PortTry < m.c.PortTries && !full {
			m.portChange()
			return
		}
		if m.canTCP() && m.s.Path == PathUDP {
			m.log("换 %d 次端口仍不通", m.s.PortTry)
			m.enterTCP("UDP 不通", true)
			return
		}
		m.pull(fmt.Sprintf("换 %d 次端口仍不通", m.s.PortTry))
	case PhaseEnterTCP:
		m.log("TCP 也不通")
		if !m.s.Down {
			m.s.Down, m.s.DownAt = true, m.now
		}
		m.pull("TCP 也不通")
	case PhaseTCPRestart:
		if m.s.Pin == PinAuto {
			m.startTry(0, true)
			return
		}
		m.pull("重启 wstunnel 后 TCP 仍不通")
	}
}

func (m *run) enterTCP(why string, drop bool) {
	if drop {
		m.drop()
	}
	m.s.Path, m.s.TCPSince, m.s.HoldN, m.s.PortOKAt = PathTCP, m.now, 0, time.Time{}
	m.s.RetryIdx, m.s.NextTry = 0, m.now.Add(m.retryIn(0))
	m.log("切到 TCP（经 wstunnel，%s）", m.c.TCPAddr)
	m.do(ActEnterTCP)
	m.switched(why)
	m.openWindow(PhaseEnterTCP, m.c.EnterWin)
}

// drop：记一次从 UDP 掉回 TCP；FlapWindow 内超过 FlapMax 次就锁在 TCP。
func (m *run) drop() {
	keep := m.s.Drops[:0]
	for _, t := range m.s.Drops {
		if !t.After(m.now) && m.now.Sub(t) < m.c.FlapWindow { // 比现在还新的（开机时钟没对上、往回跳过）不算（Z5c）
			keep = append(keep, t)
		}
	}
	m.s.Drops = append(keep, m.now)
	if len(m.s.Drops) > m.c.FlapMax && m.s.Pin == PinAuto {
		m.s.LockUntil = m.now.Add(m.c.LockFor)
		m.log("%s内从 UDP 掉回 TCP %d 次，UDP 不稳，锁定到 %s", minutes(m.c.FlapWindow), len(m.s.Drops), m.s.LockUntil.Format("15:04"))
		m.s.Drops = nil
	}
	m.do(ActSave)
}

func (m *run) startTry(idx int, rescue bool) {
	m.s.TryIdx, m.s.TryRescue, m.s.TryOK, m.s.TryLong = idx, rescue, 0, false
	switch {
	case idx > 0:
		m.log("试 UDP %s", m.ep(idx))
	case rescue:
		m.log("TCP 线路仍不通，试 UDP（%s）", m.ep(0))
	default:
		m.log("走 TCP 已 %d 秒，试切回 UDP（%s）", m.secs(m.now.Sub(m.s.TCPSince)), m.ep(0))
	}
	m.act(Action{Kind: ActTryUDP, Idx: idx})
	m.openWindow(PhaseTry, m.tryWin())
}

func (m *run) tryWindow() {
	r := m.ev.R
	up := m.winUp()
	var ok bool
	if m.relay() {
		// 两样都要：UDP 套接字收到了 VPS 的包（经 TCP 回的不算），而且有来回（ping 回了）。只收到包不算：
		// 只丢出时新套接字上有一个包到了 VPS，VPS 就改往 UDP 发，可设备之后发的照丢（Z5b）
		ok = r.UpRx && up
	} else {
		ok = up && r.Endpoint != "" && r.Endpoint != m.c.TCPAddr // 只认对端地址真是 UDP（v9）
	}
	if ok && m.s.Mode == ModePing && m.s.TryOK == 0 {
		// 有 ping 的要连着两次（Z5c）：只丢出方向时新流的头一个包过得去，那正好是 ping 的话，一次骗得过、两次骗不过；
		// 真好了只多等一个 WinStep（约 1 秒）
		m.s.TryOK = 1
		// 头一次到窗口末尾才回（比如 T+4 秒那一探）：下一探会被夹到窗口末尾、一点都不等，必判不通。给第二次留足一探：
		// 再隔一个 WinStep 探、等一个 WinStep 的回包（Z5c 审查低）。每次试切只顺延一次：回、不回、又回交替时不一直拖长，
		// 整段最多多出约 1.5 秒
		if need := m.s.WinProbe.Add(2 * m.c.WinStep); !m.s.TryLong && m.s.Until.Before(need) {
			m.s.Until, m.s.TryLong = need, true
		}
		m.schedWindow()
		return
	}
	if !ok {
		m.s.TryOK = 0
	}
	if ok {
		m.s.UDPIdx, m.s.Path, m.s.HoldN = m.s.TryIdx, PathUDP, 0
		m.log("切回 UDP（%s）", m.ep(m.s.TryIdx))
		if m.s.Down {
			m.recovered()
		}
		m.switched("UDP 通了")
		m.s.Phase, m.s.Until = PhaseObserve, m.now.Add(m.observeFor())
		m.schedSteady(m.c.ObserveEvery)
		return
	}
	if m.now.Before(m.s.Until) {
		m.schedWindow()
		return
	}
	if m.s.TryIdx+1 < len(m.ev.EPNames) {
		m.log("UDP %s 不通", m.ep(m.s.TryIdx))
		m.startTry(m.s.TryIdx+1, m.s.TryRescue)
		return
	}
	m.do(ActBackTCP)
	m.s.Path, m.s.HoldN = PathTCP, 0
	if m.s.TryRescue {
		m.pull("UDP 也不通")
		return
	}
	m.s.RetryIdx++
	if m.s.RetryIdx >= len(m.c.Retry) {
		m.s.RetryIdx = len(m.c.Retry) - 1
	}
	wait := m.retryIn(m.s.RetryIdx)
	m.s.NextTry = m.now.Add(wait)
	m.log("UDP 仍不通，切回 TCP，%s后再试", minutes(wait))
	m.s.Phase = PhaseTCP
	m.schedSteady(m.c.Interval)
}

// observeFor 是观察期多长：有 ping 的 Observe（60 秒）；没有 ping 时（看字节、只看握手）只有握手过了 Stale 才判得出
// 只丢出方向的断，观察期要长过它（ObserveSlow，180 秒），被骗的那次就在观察期里退回、记掉回，退避照常往后推（Z5c）。
// timers 单独把 Stale 调长时观察期跟着变长：至少 Stale 再多 30 秒（Z5c 审查低）。
func (m *run) observeFor() time.Duration {
	if m.s.Mode == ModePing {
		return m.c.Observe
	}
	d := m.c.ObserveSlow
	if min := m.c.Stale + 30*time.Second; d < min {
		d = min
	}
	if d < m.c.Observe {
		d = m.c.Observe
	}
	return d
}

func (m *run) observeFail() {
	m.s.Path, m.s.HoldN = PathTCP, 0
	m.s.RetryIdx++
	if m.s.RetryIdx >= len(m.c.Retry) {
		m.s.RetryIdx = len(m.c.Retry) - 1
	}
	wait := m.retryIn(m.s.RetryIdx)
	m.s.NextTry = m.now.Add(wait)
	m.log("观察期内 UDP 又断，退回 TCP，%s后再试", minutes(wait))
	m.do(ActBackTCP)
	m.drop()
	m.switched("观察期内 UDP 又断")
	m.s.Phase = PhaseTCP
	m.refresh()
	m.schedSteady(m.c.Interval)
}

func (m *run) finishObserve() {
	m.log("UDP 稳定 %d 秒，停 wstunnel", m.secs(m.observeFor())) // 照实际观察了多久写（没有 ping 时 180 秒，Z5c 审查低）
	m.do(ActStopTCP)
	m.s.Path, m.s.Phase, m.s.RetryIdx = PathUDP, PhaseUDP, 0
	m.refresh()
	m.schedSteady(m.c.Interval)
}

// tcpRescue：走 TCP 时不通，先重启 wstunnel（不等它自己发现旧连接断了，设计 4.4、附录 B 的 T3）。
func (m *run) tcpRescue() {
	m.s.NWst++
	m.log("TCP 线路不通，重启 wstunnel")
	m.do(ActRestartWST)
	m.openWindow(PhaseTCPRestart, m.c.EnterWin)
}

func (m *run) pull(why string) {
	m.s.NPull++
	m.log("%s，重拉 %s", why, m.c.Iface)
	m.act(Action{Kind: ActPull, TCP: m.s.Path == PathTCP})
	m.s.Phase = PhasePull
	m.schedSteady(m.c.PullWait)
}

// afterFix：重拉、重启之后探一次。
func (m *run) afterFix() {
	if m.judge() {
		if m.s.Down {
			m.recovered()
		}
		m.s.Phase = m.steadyPhase()
		m.schedNext()
		return
	}
	if m.s.Phase == PhaseRestart {
		m.log("重启后仍未恢复，下轮继续")
		m.toSteady()
		return
	}
	a := m.hsAgeAcross() // 重拉换了 peer、读回「从没握过手」时按重拉前最近一次握手算（89）
	if a < m.c.Hard {
		m.log("仍不通（握手 %ds，不到 %ds 不重启），下轮继续", m.secs(a), m.secs(m.c.Hard))
		m.toSteady()
		return
	}
	if !m.s.LastRst.IsZero() && m.now.Before(m.s.LastRst.Add(m.c.Cooldown)) {
		if !m.s.CoolLogged {
			m.log("重启冷却中，还剩 %d 秒（握手 %ds），只换端口和重拉 %s", m.secs(m.s.LastRst.Add(m.c.Cooldown).Sub(m.now)), m.secs(a), m.c.Iface)
			m.s.CoolLogged = true
		}
		m.toSteady()
		return
	}
	m.s.NRst++
	m.s.LastRst, m.s.CoolLogged = m.now, false
	m.log("仍不通且握手 %ds 未更新，重启 AWG（%s）", m.secs(a), m.c.RestartDesc)
	m.do(ActSave) // 先存冷却：NAS 上重启完 moonsaged 自己要退出、被拉起来（Z5）
	m.act(Action{Kind: ActRestart, TCP: m.s.Path == PathTCP})
	m.s.Phase = PhaseRestart
	m.schedSteady(m.c.RestartWait)
}

func (m *run) toSteady() {
	m.s.Phase, m.s.Fails = m.steadyPhase(), 0
	m.schedSteady(m.c.Interval)
}
