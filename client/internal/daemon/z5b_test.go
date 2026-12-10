package daemon

// Z5b（11-18 NAS 现网故障）：家里出口只丢出方向的 UDP，NAS 8 分钟里 16 次「断线 → 换端口（第 1 次）→ 1 秒后已恢复」，
// 没进 TCP。日志里换端口后 1–3 秒握手的 N 常回落（34、23、24 秒）：新流的头几个包过得去，握手成了，数据照样不通。
// 判恢复的是「上游收到了包」，或者窗口里那次 ping 正好是过得去的那几个包之一；现网分不出，两种都堵（主线 11-18）：
//   - 窗口、试切回 UDP 判通只认 ping 回包；上游收到包、握手更新都不单独算；看字节的设备要收、发两个方向的字节都涨；
//   - 换端口救回来 2 分钟内又断，不再换端口，直接进 TCP；
//   - 1 小时最多换 6 次端口，到了就留在 TCP，照 2、5、15、30 分钟再试 UDP。
// 断法照 v8、v9：只丢出（加上新流头一个包过得去的两种：过去的是 AWG 自己的包、是那次 ping）、只丢进、全丢。

import (
	"testing"

	"moonsage/client/internal/machine"
)

type z5bCut struct {
	name                         string
	oneway, leak, leakHS, inOnly bool
}

var z5bCuts = []z5bCut{
	{name: "照 11-18 日志：只丢出，新套接字上 AWG 自己的一个包过得去、握手也成了，ping 一直不通", oneway: true, leak: true, leakHS: true},
	{name: "只丢出，新套接字上 AWG 自己的一个包过得去", oneway: true, leak: true},
	{name: "只丢出", oneway: true},
	{name: "只丢进", inOnly: true},
	{name: "全丢"},
}

func (c z5bCut) apply(s *sim) {
	s.oneway, s.leak, s.leakHS, s.inOnly = c.oneway, c.leak, c.leakHS, c.inOnly
	s.roam = true // VPS 一直有包要发给设备（别的节点访问 NAS、keepalive）
	if c.leakHS {
		s.hsDown = realHS
	}
}

// 走 UDP 时断了：换满端口仍不通就进 TCP，中间不误判恢复。
func TestZ5b_UDPCutEntersTCP(t *testing.T) {
	for _, c := range z5bCuts {
		t.Run(c.name, func(t *testing.T) {
			both(t, func(t *testing.T, ex machine.Exec) {
				s := newSim(t, ex)
				c.apply(s)
				s.downFrom = 60 * sec
				s.run(3 * mn)
				s.expect("只记一次断线（没有恢复了又断的来回）", s.count(`断线`) == 1)
				s.expect("走 UDP 时没误判恢复", s.count(`已恢复`) == s.count(`已恢复.*现走 TCP$`))
				s.expect("换满 1 次端口", s.count(`换端口（第`) == 1)
				s.expect("进了 TCP，只进一次", s.count(`切到 TCP`) == 1)
				in := times(s, `切到 TCP`)
				s.expect("断开后 25 秒内进 TCP", len(in) == 1 && in[0]-60*sec <= 25*sec)
				s.expect("最后走 TCP", s.cur() == "tcp")
			})
		})
	}
}

// 走 TCP 时到点试切回 UDP：UDP 还是这几种断法时都不算通，退回 TCP、照间隔再试，不进观察期、不记掉回。
// 一起来就走 TCP（经 TCP 探出 ping 模式）：中转从「UDP 不稳的锁定还没到期」起步，1 分钟后锁定到期马上试；
// 改对端地址启动时不看锁定，从「AWG 正走 TCP」起步，2 分钟后试。之后都隔 5 分钟再试。
func TestZ5b_TryUDPNotFooled(t *testing.T) {
	for _, c := range z5bCuts {
		t.Run(c.name, func(t *testing.T) {
			both(t, func(t *testing.T, ex machine.Exec) {
				s := newSim(t, ex)
				c.apply(s)
				s.downFrom = fromStart
				if ex == machine.ExecRelay {
					s.restore = machine.Restore{LockUntil: s.start.Add(mn)}
				} else {
					s.initEP = s.cfg.TCPAddr
				}
				s.run(8 * mn)
				tries := times(s, `秒，试切回 UDP（`)
				s.expect("到点试了 2 次（隔 5 分钟）", len(tries) == 2 && tries[1]-tries[0] >= 5*mn)
				s.expect("每次都记 UDP 仍不通、切回 TCP", s.count(`UDP 仍不通，切回 TCP，\d+ 分钟后再试$`) == 2)
				s.expect("没记切回 UDP", !s.has(`^\d+ 切回 UDP（`))
				s.expect("没进观察期又断", !s.has(`观察期内 UDP 又断`))
				s.expect("最后走 TCP", s.cur() == "tcp")
			})
		})
	}
}

// 新套接字上过得去的那一个包正好是窗口里的 ping：判断改了也会「恢复」一次；之后 2 分钟内又断，不再换端口，直接进 TCP。
func TestZ5b_PortFlapGoesTCP(t *testing.T) {
	both(t, func(t *testing.T, ex machine.Exec) {
		s := newSim(t, ex)
		s.oneway, s.leakPing, s.roam, s.downFrom = true, true, true, 60*sec
		s.run(4 * mn)
		s.expect("只换了 1 次端口", s.count(`换端口（第`) == 1)
		s.expect("记了救回来不久又断、直接进 TCP", s.has(`换端口救回来 \d+ 秒又断，换端口没用，直接进 TCP$`))
		s.expect("进了 TCP，只进一次", s.count(`切到 TCP`) == 1)
		in := times(s, `切到 TCP`)
		s.expect("断开后 1 分钟内进 TCP", len(in) == 1 && in[0]-60*sec <= mn)
		s.expect("最后走 TCP", s.cur() == "tcp")
	})
}
