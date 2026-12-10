package daemon

// Z5c（Z5b 独立审查留下，主线 11-18）：不回 ping 的设备（看字节、只看握手）在「只丢出、新流漏一个包、握手也成」下，
// 试切回 UDP 被骗过、观察期 60 秒里也看不出来（单向断要握手过 150 秒才判得出），观察期满就停 wstunnel、退避清零；
// 过一会儿又断、进 TCP、2 分钟后再试，每 7 分钟一轮，2、5、15、30 分钟的退避从没生效。
// 改成：没有 ping 时观察期长过握手判断线，被骗的那次在观察期里就退回、记掉回，退避照常往后推。
// 有 ping 的：试切回 UDP 要连着两次 ping 回才算通，新流头一个包正好是 ping 也骗不过。

import (
	"testing"
	"time"

	"moonsage/client/internal/machine"
)

// 不回 ping 的设备，UDP 一直只丢出（新流漏一个包、握手也成）：试切按 2、5、15、30 分钟往后推，不会观察期满停 wstunnel。
func TestZ5c_NoPingBackoff(t *testing.T) {
	for _, mode := range []struct {
		name   string
		noPing bool // 发不了 ping：只看握手；否则 VPS 不回 ping：看字节
	}{{"看字节", false}, {"只看握手", true}} {
		t.Run(mode.name, func(t *testing.T) {
			both(t, func(t *testing.T, ex machine.Exec) {
				s := newSim(t, ex)
				s.peerNo, s.noPing = !mode.noPing, mode.noPing
				s.oneway, s.leak, s.leakHS, s.roam, s.hsDown = true, true, true, true, realHS
				s.downFrom = 5 * mn // 先探出判断办法、在 UDP 上稳定一会儿
				s.run(50 * mn)
				s.expect("UDP 坏着时没有观察期满停 wstunnel", !s.has(`UDP 稳定 \d+ 秒，停 wstunnel`))
				tries := times(s, `秒，试切回 UDP（`)
				s.expect("试切了几次", len(tries) >= 2)
				for i := 1; i < len(tries); i++ {
					s.expect("试切间隔往后推（第二次起不少于 5 分钟）", tries[i]-tries[i-1] >= 5*mn)
				}
				s.expect("最后走 TCP", s.cur() == "tcp")
			})
		})
	}
}

// 有 ping 的设备：试切回 UDP 时新套接字漏过去的正好是那次 ping，只回一次不算切回（要连着两次）；不进观察期、不记掉回。
func TestZ5c_TryNeedsTwoPings(t *testing.T) {
	both(t, func(t *testing.T, ex machine.Exec) {
		s := newSim(t, ex)
		s.oneway, s.leakPing, s.roam = true, true, true
		s.downFrom = fromStart
		if ex == machine.ExecRelay {
			s.restore = machine.Restore{LockUntil: s.start.Add(mn)}
		} else {
			s.initEP = s.cfg.TCPAddr
		}
		s.run(8 * mn)
		s.expect("试了 2 次", len(times(s, `秒，试切回 UDP（`)) == 2)
		s.expect("没记切回 UDP", !s.has(`^\d+ 切回 UDP（`))
		s.expect("没进观察期又断", !s.has(`观察期内 UDP 又断`))
		s.expect("最后走 TCP", s.cur() == "tcp")
	})
}

// UDP 好了：连着两次 ping 回，多等约 1 秒就切回（不拖慢正常的切回）。
func TestZ5c_TryTwoPingsQuick(t *testing.T) {
	s := newSim(t, machine.ExecRelay)
	s.downFrom, s.udpBack = fromStart, 90*sec
	s.run(4 * mn)
	try, back := numIn(s, `^(\d+) 走 TCP 已 \d+ 秒，试切回 UDP`), numIn(s, `^(\d+) 切回 UDP（主入口）$`)
	s.expect("切回了", back > 0)
	s.expect("试切开始到切回不超过 3 秒", back-try <= 3)
	_ = time.Second
}
