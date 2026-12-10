package daemon

// 从旧版 NAS 看门狗 v9 迁移的测试场景。
// 每个用例的名字是 v9 里 run 的那个名字；设计改了数字的照新数字写，注释里写明：换端口 3 次 → 1 次，
// 试切间隔 30 分钟 → 2、5、15、30 分钟，走 TCP 时断了换端口 → 重启 wstunnel，切回 UDP 就重启 wstunnel → 观察期满停 wstunnel。
// 大多数用例两种做法（本地中转、改对端地址）各跑一遍。
//
// v9 的假时钟是每次探测走 CLOCK_STEP 秒；这里真的按时间走：探测等多久、睡多久，假时钟就走多久。
//
// v9 → 这里：
//
//	ok、blip、port1、pull、soft、hard、never、cool、cool2、coolreset   → TestV9_OK … TestV9_CoolReset
//	「没有 wstunnel 容器时不切」                                          → TestV9_Pull 里（档案 tcp 是 null、二进制不在、sha256 不对都算没有）
//	tcp、roam、roamback、tcpretry、udpback、tcpdown、tcpdown2、tcphard → TestV9_TCP … TestV9_TCPHard（roamback 只有改对端地址做法有）
//	tcpinit                                                             → TestV9_TCPInit（改对端地址）、TestV9_TCPInitRelay（中转：从 UDP 起）
//	roamtcp、tcpinitfail、udpback_stopped                               → TestV9_RoamTCP、TestV9_TCPInitFail、TestV9_UDPBackWSTGone
//	noping、noping_ok、peernoping、rxdown、oneway、oneway_never、rxpull、rxnone、peernoping_down
//	                                                                    → TestV9_NoPing … TestV9_PeerNoPingDown
//	「不给 WD_ROUNDS 就一直循环」                                         → TestV9_Forever
//	「RESTART_COOLDOWN=1800」这类常量                                    → TestV9_Defaults
//
// 没搬的，逐条（client-prep 11-17 同意：只跟 NAS 有关的不搬）：
//
//	orphan、orphan5、orphan_stuck、orphan_long、orphan_down、nonetstat、orphan_vpndown
//	    归 Z5，不搬，理由：v6「gitea、npm 跟没跟上 awg 的网络」查的是 NAS 上别的容器，交给外部 on-recovered 钩子。
//	fix（每天查一次 NPM 腾讯云插件补丁）
//	    归 Z5，不搬，理由：NAS 上 nginx-proxy-manager 容器的事，设计 8.2 定做成外部钩子。
//	compose-add.yml 的 10 项（挂载、重启策略、日志限制……）
//	    归 Z5，不搬，理由：NAS 上看门狗容器的写法，Z5 换成 moonsaged 的容器写法时另有用例。
//	wstunnel-run.sh 的 9 种换旧容器流程、6 项一致性检查
//	    归 Z5，不搬，理由：NAS 上常驻 awg-wstunnel 容器的起法；现在 wstunnel 由 moonsaged 起停，
//	    它的起、停、重启、杀残留另有用例（internal/wst、world_test.go）。
//	sh -n、busybox sh -n、CR 换行、不依赖 $0、bash 专用写法
//	    不搬，理由：管的是 sh 脚本的语法；Go 由 gofmt、go vet 管。
//	「重启 awg 容器及 gitea、npm」
//	    搬成状态机里抽象的「重启 AWG」（握手超过 600 秒、30 分钟冷却，用例照 v9 全搬）：外挂驱动在 Linux 上是
//	    再 awg-quick down/up 一次；重启容器归 Z5，重启后调钩子归 Z4、Z5。

import (
	"testing"
	"time"

	"moonsage/client/internal/machine"
)

const (
	sec = time.Second
	mn  = time.Minute
)

// 两种做法都跑一遍的用例。
func both(t *testing.T, f func(t *testing.T, ex machine.Exec)) {
	t.Run("中转", func(t *testing.T) { f(t, machine.ExecRelay) })
	t.Run("改对端地址", func(t *testing.T) { f(t, machine.ExecEndpoint) })
}

// v9 ok：一直通，不动手；每轮 ping 一次。
func TestV9_OK(t *testing.T) {
	both(t, func(t *testing.T, ex machine.Exec) {
		s := newSim(t, ex)
		s.run(60 * sec)
		s.expect("没有断线日志", !s.has(`断线|换端口|重拉|重启`))
		s.expect("没换端口、没重拉、没重启", s.ncalls(`udp#|pull|restart`) <= 1) // 中转启动时开一次 UDP 套接字
		s.expect("用的是 ping（每 10 秒一次）", len(s.pings) >= 6 && len(s.pings) <= 8)
		s.expect("没记退回握手", !s.has(`握手判断`))
	})
}

// v9 blip：单次抖动不动手。
func TestV9_Blip(t *testing.T) {
	both(t, func(t *testing.T, ex machine.Exec) {
		s := newSim(t, ex)
		s.blipAt = 25 * sec
		s.run(60 * sec)
		s.expect("没有断线日志", !s.has(`断线|换端口|恢复`))
		s.expect("没换端口", s.ncalls(`udp#`) == map[bool]int{true: 1, false: 0}[ex == machine.ExecRelay])
	})
}

// firstCall 是第一次匹配 re 的动作的秒数；没有是 -1。
func (s *sim) firstCall(re string) int {
	for _, c := range s.calls {
		if matched(re, c) {
			var n int
			fmtSscan(c, &n)
			return n
		}
	}
	return -1
}

// v9 port1：断了，换 1 次端口恢复；第 2 次不通才动手、只记一次断线。
func TestV9_Port1(t *testing.T) {
	both(t, func(t *testing.T, ex machine.Exec) {
		s := newSim(t, ex)
		s.downFrom, s.heal = 25*sec, "port:1"
		s.run(90 * sec)
		s.expect("记断线（ping 不通）", s.has(`^\d+ 断线（ping 不通，握手 \d+s）$`))
		s.expect("只记一次断线", s.count(`断线`) == 1)
		s.expect("换了 1 次端口", s.has(`换端口（第 1 次）`) && !s.has(`换端口（第 2 次）`))
		s.expect("没重拉", s.ncalls(`pull`) == 0)
		s.expect("记恢复（用时、次数）", s.has(`^\d+ 已恢复，用时 \d+ 秒，换了 1 次端口、重拉 0 次、重启 0 次$`))
		n := 0
		at := s.firstCall(`udp#0`)
		if ex == machine.ExecRelay {
			at = secondCall(s, `udp#0`)
		}
		for _, p := range s.pings {
			if p >= 25*sec && p < time.Duration(at)*sec {
				n++
			}
		}
		s.expect("断了以后连续 2 次 ping 不通才换端口", n == 2)
	})
}

// v9 pull：换端口不行 → 重拉，重拉后恢复（没有 TCP 线路时；设计把换 3 次端口减到 1 次）。
func TestV9_Pull(t *testing.T) {
	both(t, func(t *testing.T, ex machine.Exec) {
		s := newSim(t, ex)
		s.downFrom, s.heal, s.tcpAvail = fromStart, "pull", false
		s.run(90 * sec)
		s.expect("换了 1 次端口", s.count(`换端口（第`) == 1)
		s.expect("重拉 1 次", s.ncalls(`pull`) == 1)
		s.expect("记重拉", s.has(`换 1 次端口仍不通，重拉 awg0$`))
		s.expect("没重启", len(s.restarts) == 0)
		s.expect("记恢复（1 次端口、重拉 1 次）", s.has(`已恢复，用时 \d+ 秒，换了 1 次端口、重拉 1 次、重启 0 次$`))
		// v9「TCP 备用：没有 wstunnel 容器时不切」
		s.expect("没有 TCP 线路时不切 TCP", !s.has(`TCP`) && s.ncalls(`enter-tcp|wstunnel`) == 0)
	})
}

// v9 soft：握手不到 600 秒，重拉后仍不通也不重启。
func TestV9_Soft(t *testing.T) {
	both(t, func(t *testing.T, ex machine.Exec) {
		s := newSim(t, ex)
		s.downFrom, s.hsDown, s.tcpAvail = fromStart, 300*sec, false
		s.run(80 * sec)
		s.expect("没重启", len(s.restarts) == 0)
		s.expect("记不重启的原因", s.has(`仍不通（握手 300s，不到 600s 不重启），下轮继续$`))
		s.expect("没记恢复", !s.has(`已恢复`))
	})
}

// v9 hard：握手超过 600 秒，重启 AWG（v9 是重启 awg 容器和 gitea、npm；容器和钩子归 Z5）。
func TestV9_Hard(t *testing.T) {
	both(t, func(t *testing.T, ex machine.Exec) {
		s := newSim(t, ex)
		s.downFrom, s.hsDown, s.heal, s.tcpAvail = fromStart, 700*sec, "restart", false
		s.run(150 * sec)
		s.expect("先换 1 次端口、重拉 1 次", s.count(`换端口（第`) == 1 && s.ncalls(`pull`) == 1)
		s.expect("重启了 AWG", len(s.restarts) == 1)
		s.expect("记重启", s.has(`仍不通且握手 700s 未更新，重启 AWG（重拉网卡）$`))
		s.expect("记恢复（重启 1 次）", s.has(`已恢复，用时 \d+ 秒，换了 1 次端口、重拉 1 次、重启 1 次$`))
	})
}

// v9 never：一直断，每次抢救都换端口、重拉，恢复前不重复记断线。
func TestV9_Never(t *testing.T) {
	both(t, func(t *testing.T, ex machine.Exec) {
		s := newSim(t, ex)
		s.downFrom, s.hsDown, s.tcpAvail = fromStart, 300*sec, false
		s.run(10 * mn)
		s.expect("抢救了多次（换端口 >3）", s.count(`换端口（第`) > 3)
		s.expect("重拉了多次", s.ncalls(`pull`) > 3)
		s.expect("断线只记一次", s.count(`断线`) == 1)
	})
}

// v9 cool：一直断、握手 >600 秒，30 分钟内只重启一次，冷却提示只写一次。
func TestV9_Cool(t *testing.T) {
	both(t, func(t *testing.T, ex machine.Exec) {
		s := newSim(t, ex)
		s.downFrom, s.hsDown, s.tcpAvail = fromStart, 700*sec, false
		s.run(25 * mn)
		s.expect("AWG 只重启 1 次", len(s.restarts) == 1)
		s.expect("冷却期仍在换端口、重拉", s.count(`换端口（第`) > 3 && s.ncalls(`pull`) > 1)
		s.expect("记冷却（格式）", s.has(`^\d+ 重启冷却中，还剩 \d+ 秒（握手 700s），只换端口和重拉 awg0$`))
		s.expect("冷却提示同一次断线只写一次", s.count(`重启冷却中`) == 1)
		left := numIn(s, `还剩 (\d+) 秒`)
		s.expect("剩余秒数在 1..1800 之间", left > 0 && left <= 1800)
	})
}

// v9 cool2：冷却过后会再重启；相邻两次重启隔 ≥1800 秒；每个冷却期提示一次。
func TestV9_Cool2(t *testing.T) {
	both(t, func(t *testing.T, ex machine.Exec) {
		s := newSim(t, ex)
		s.downFrom, s.hsDown, s.tcpAvail = fromStart, 700*sec, false
		s.run(100 * mn)
		r := len(s.restarts)
		s.expect("AWG 重启了不止 1 次", r >= 2)
		for i := 1; i < r; i++ {
			s.expect("相邻两次重启隔 ≥1800 秒", s.restarts[i]-s.restarts[i-1] >= 30*mn)
		}
		c := s.count(`重启冷却中`)
		s.expect("每个冷却期提示一次", c == r || c == r-1)
		s.expect("断线只记一次", s.count(`断线`) == 1)
	})
}

// v9 coolreset：恢复后冷却清零，不到 30 分钟再断也能马上重启。
func TestV9_CoolReset(t *testing.T) {
	both(t, func(t *testing.T, ex machine.Exec) {
		s := newSim(t, ex)
		s.downFrom, s.hsDown, s.heal, s.down2, s.tcpAvail = fromStart, 700*sec, "restart", 5*mn, false
		s.run(15 * mn)
		s.expect("断了两次、恢复两次（各重启 1 次）", s.count(`断线`) == 2 && s.count(`已恢复.*重启 1 次`) == 2)
		s.expect("AWG 重启 2 次、隔了不到 1800 秒", len(s.restarts) == 2 && s.restarts[1]-s.restarts[0] < 30*mn)
		s.expect("没有冷却提示", !s.has(`重启冷却中`))
	})
}

// v9 tcp：换端口救不回 → 切到 TCP（设计：换 1 次端口）。
func TestV9_TCP(t *testing.T) {
	both(t, func(t *testing.T, ex machine.Exec) {
		s := newSim(t, ex)
		s.downFrom = fromStart
		s.run(100 * sec)
		s.expect("换了 1 次端口", s.count(`换端口（第`) == 1)
		s.expect("记切到 TCP", s.has(`^\d+ 切到 TCP（经 wstunnel，127\.0\.0\.1:51821）$`))
		s.expect("没重拉、没重启", s.ncalls(`pull|restart`) == 0)
		s.expect("记恢复（现走 TCP）", s.has(`已恢复，用时 \d+ 秒，换了 1 次端口、重拉 0 次、重启 0 次，现走 TCP$`))
		s.expect("走 TCP 时不再动手（只切一次）", s.count(`切到 TCP`) == 1)
		s.expect("走 UDP 时换端口不碰 wstunnel", s.ncalls(`restart-wstunnel|stop-tcp`) == 0)
		s.expect("进 TCP 后刷新档案", s.ncalls(`refresh-profile`) >= 2)
		s.expect("最后走 TCP", s.cur() == "tcp")
	})
}

// v9 roam：设成 TCP 后马上经 TCP 发包，VPS 改走 TCP，不被漫游改回 UDP。
// 现在进 TCP 时还连端口一起换（T4：换端口挡得住漫游），中转做法下 AWG 只认中转口，本来就不会被拉回。
func TestV9_Roam(t *testing.T) {
	both(t, func(t *testing.T, ex machine.Exec) {
		s := newSim(t, ex)
		s.downFrom, s.roam = fromStart, true
		s.run(80 * sec)
		s.expect("切过去时就经 TCP 发了包，VPS 改走 TCP", s.vps == "tcp")
		s.expect("没被漫游改回", s.roams == 0 && !s.has(`被改回`))
		s.expect("最后仍走 TCP", s.cur() == "tcp")
	})
}

// v9 roamback：（改对端地址）走 TCP 时 endpoint 被在途的 UDP 包改回 → 下一轮重设为 TCP。
func TestV9_RoamBack(t *testing.T) {
	s := newSim(t, machine.ExecEndpoint)
	s.downFrom, s.roamAt = fromStart, 70*sec
	s.run(110 * sec)
	s.expect("确实被改回过一次", s.roams == 1)
	s.expect("记被改回、重设 TCP（一行）", s.count(`^\d+ endpoint 被改回 1\.2\.3\.4:443（WireGuard 漫游：VPS 从 UDP 发来了包），重新设为 TCP$`) == 1)
	s.expect("重设了一次 TCP", s.ncalls(`set-tcp$`) == 1)
	s.expect("最后仍走 TCP", s.ep == s.cfg.TCPAddr && s.vps == "tcp")
	s.expect("没重新抢救（只切一次 TCP、没重拉）", s.count(`切到 TCP`) == 1 && s.ncalls(`pull`) == 0)
	s.expect("没把这次当成断线", s.count(`断线`) == 1)
}

// v9 tcpretry：走 TCP 时到点试切回 UDP，不通再切回 TCP（设计：间隔 2、5、15、30 分钟封顶，v9 是每 30 分钟）。
func TestV9_TCPRetry(t *testing.T) {
	both(t, func(t *testing.T, ex machine.Exec) {
		s := newSim(t, ex)
		s.downFrom = fromStart
		s.run(90 * mn)
		tries := times(s, `试切回 UDP`)
		s.expect("试了不止 1 次", len(tries) >= 4)
		s.expect("每次都记 UDP 仍不通、切回 TCP", len(tries) == s.count(`UDP 仍不通，切回 TCP，\d+ 分钟后再试$`))
		want := []time.Duration{5 * mn, 15 * mn, 30 * mn, 30 * mn}
		for i := 1; i < len(tries) && i <= len(want); i++ {
			gap := tries[i] - tries[i-1]
			s.expect("间隔照 2、5、15、30 分钟", gap >= want[i-1] && gap < want[i-1]+20*sec)
		}
		first := tries[0] - time.Duration(s.firstCall(`enter-tcp`))*sec
		s.expect("第一次在进 TCP 后 2 分钟", first >= 2*mn && first < 2*mn+20*sec)
		s.expect("试的是主入口", s.ncalls(`try-udp#0`) == len(tries) && s.ncalls(`try-udp#1`) == 0)
		s.expect("最后仍走 TCP", s.cur() == "tcp")
		s.expect("没记切回 UDP（成功）", !s.has(`^\d+ 切回 UDP（`))
		s.expect("没重拉、没重启、wstunnel 也不动", s.ncalls(`pull|restart|stop-tcp`) == 0)
		s.expect("断线只记一次", s.count(`断线`) == 1)
	})
}

// v9 udpback：UDP 好了 → 到点切回 UDP；观察期满停 wstunnel（v9 是切回就重启 awg-wstunnel 清隧道）。
func TestV9_UDPBack(t *testing.T) {
	both(t, func(t *testing.T, ex machine.Exec) {
		s := newSim(t, ex)
		s.downFrom, s.udpBack = fromStart, 90*sec
		s.run(6 * mn)
		s.expect("记切回 UDP（主入口）", s.has(`^\d+ 切回 UDP（主入口）$`))
		s.expect("只试一次、之后不再试", s.count(`试切回 UDP`) == 1)
		s.expect("最后走 UDP", s.cur() == "udp")
		s.expect("切回后没再切 TCP", s.count(`切到 TCP`) == 1 && !s.has(`退回 TCP`))
		s.expect("观察期满停 wstunnel", s.has(`UDP 稳定 60 秒，停 wstunnel$`) && s.ncalls(`stop-tcp`) == 1)
		stop, back := s.firstCall(`stop-tcp`), numIn(s, `^(\d+) 切回 UDP`)
		s.expect("停 wstunnel 在切回后 60 秒左右", stop-back >= 60 && stop-back <= 66)
		s.expect("只动了 wstunnel、没动 AWG", s.ncalls(`pull|restart`) == 0)
	})
}

// v9 tcpdown：TCP 也不通 → 重拉后按当前线路（TCP）接上；握手 <600s 不重启。
func TestV9_TCPDown(t *testing.T) {
	both(t, func(t *testing.T, ex machine.Exec) {
		s := newSim(t, ex)
		s.downFrom, s.tcpDown, s.hsDown = fromStart, true, 300*sec
		s.run(80 * sec)
		s.expect("记 TCP 也不通", s.has(`TCP 也不通$`))
		s.expect("重拉了 1 次（按 TCP 接上）", s.ncalls(`pull\+tcp`) == 1)
		s.expect("没重启 AWG", len(s.restarts) == 0)
		if ex == machine.ExecEndpoint {
			s.expect("重拉后重启 wstunnel、改回 TCP（v9：旧端口的隧道丢掉）", s.ncalls(`restart-wstunnel`) == 1 && s.ep == s.cfg.TCPAddr)
		}
	})
}

// v9 tcpdown2：走 TCP 时又断。v9 是换端口、每次都重启 awg-wstunnel；现在走 TCP 时不换端口（4.4），只重启 wstunnel，
// 还不通就试 UDP、再重拉。
func TestV9_TCPDown2(t *testing.T) {
	both(t, func(t *testing.T, ex machine.Exec) {
		s := newSim(t, ex)
		s.downFrom, s.tcpDown, s.hsDown = fromStart, true, 300*sec
		s.run(4 * mn)
		enter := s.firstCall(`enter-tcp`)
		s.expect("走 TCP 时又断：重启了 wstunnel", s.has(`TCP 线路不通，重启 wstunnel$`))
		ports := 0
		for _, c := range s.calls {
			var n int
			fmtSscan(c, &n)
			if n > enter && matched(` udp#`, c) {
				ports++
			}
		}
		s.expect("走 TCP 以后没换过 UDP 端口", ports == 0)
		s.expect("重启 wstunnel 还不通就试 UDP", s.has(`TCP 线路仍不通，试 UDP（主入口）$`))
		s.expect("走 UDP 时那次换端口没碰 wstunnel", s.firstCall(`restart-wstunnel`) > enter)
	})
}

// v9 tcphard：握手 >600s 时重启 AWG，重启后仍走 TCP。
func TestV9_TCPHard(t *testing.T) {
	both(t, func(t *testing.T, ex machine.Exec) {
		s := newSim(t, ex)
		s.downFrom, s.tcpDown, s.hsDown = fromStart, true, 700*sec
		s.run(150 * sec)
		s.expect("记重启", s.has(`仍不通且握手 700s 未更新，重启 AWG（重拉网卡）$`))
		s.expect("重启时按 TCP 接上", s.ncalls(`restart\+tcp`) == 1)
		s.expect("重启后经 TCP 恢复", s.has(`已恢复，用时 \d+ 秒，换了 1 次端口、重拉 1 次、重启 1 次，现走 TCP$`))
		s.expect("最后走 TCP", s.cur() == "tcp")
	})
}

// v9 tcpinit：看门狗启动时 AWG 已在走 TCP → 接着按 TCP 算，到点试切回 UDP（改对端地址做法）。
// v9 不知道 UDP endpoint 要重拉读回文件；现在 UDP 入口在档案里，不用重拉。
func TestV9_TCPInit(t *testing.T) {
	s := newSim(t, machine.ExecEndpoint)
	s.initEP = s.cfg.TCPAddr
	s.run(5 * mn)
	s.expect("记现在走 TCP", s.has(`^\d+ AWG 现在走 TCP（127\.0\.0\.1:51821），2 分钟后试切回 UDP$`))
	s.expect("先把 wstunnel 起来（残留的已经杀掉）", s.firstCall(`restart-wstunnel`) == 0)
	s.expect("到点试切回 UDP，没重拉", s.has(`试切回 UDP`) && s.ncalls(`pull`) == 0)
	s.expect("UDP 通，切回 UDP", s.has(`切回 UDP（主入口）$`))
	s.expect("观察期满停了 wstunnel", s.ncalls(`stop-tcp`) == 1)
}

// 中转做法下守护进程重启（设计 5.4「守护进程崩溃重启」）：不管上次走哪条，从 UDP 起（残留的 wstunnel 由 Run 起来时先杀掉，见 run.go 和 internal/wst 的 TestKillLeftover）。
func TestV9_TCPInitRelay(t *testing.T) {
	s := newSim(t, machine.ExecRelay)
	s.downFrom = fromStart
	s.restore.Mode = machine.ModePing // 上次跑时探出来的模式，存着
	s.run(60 * sec)
	s.expect("从 UDP 起", s.has(`^0 启动，走 UDP（主入口）$`) && s.firstCall(`udp#0`) == 0)
	s.expect("启动后快探：10 秒内判出断线并换端口", s.firstCall(`udp#0`) == 0 && secondCall(s, `udp#0`) <= 10)
	s.expect("换端口仍不通进 TCP", s.has(`切到 TCP`))
	s.expect("进 TCP 在 25 秒内", s.firstCall(`enter-tcp`) <= 25)
}

// v9 roamtcp：试切回 UDP 时 UDP 仍不通，VPS 经 TCP 回的包让 AWG 漫游回 TCP（字节、握手照样新鲜）→ 不能当成切回了。
func TestV9_RoamTCP(t *testing.T) {
	both(t, func(t *testing.T, ex machine.Exec) {
		s := newSim(t, ex)
		s.downFrom, s.peerNo, s.roamTCP = fromStart, true, true
		s.run(60 * mn)
		if ex == machine.ExecEndpoint {
			s.expect("场景确实发生了（漫游回 TCP）", s.tcpRoams > 0)
		}
		s.expect("试过切回 UDP", s.has(`试切回 UDP`))
		s.expect("没记成切回 UDP", !s.has(`^\d+ 切回 UDP（`))
		s.expect("每次试切回都记 UDP 仍不通、切回 TCP", s.count(`试切回 UDP`) == s.count(`UDP 仍不通，切回 TCP`))
		s.expect("没为切回 UDP 停 wstunnel", s.ncalls(`stop-tcp`) == 0)
	})
}

// v9 tcpinitfail：启动时 AWG 在走 TCP、UDP 仍不通 → 试切失败后改回 TCP（v9 要先重拉读回 UDP endpoint，现在不用重拉）。
func TestV9_TCPInitFail(t *testing.T) {
	s := newSim(t, machine.ExecEndpoint)
	s.initEP, s.downFrom = s.cfg.TCPAddr, fromStart
	s.run(4 * mn)
	s.expect("记 UDP 仍不通", s.has(`UDP 仍不通，切回 TCP`))
	s.expect("没重拉", s.ncalls(`pull`) == 0)
	s.expect("改回 TCP 并经 TCP 发包", s.ncalls(`back-tcp`) == 1 && s.ep == s.cfg.TCPAddr && s.vps == "tcp")
}

// v9 udpback_stopped：wstunnel 被人停了时，切回 UDP 不把它拉起来。现在 wstunnel 归守护进程管；
// 观察期里它自己退出了，观察期满照常收尾，不再拉起。
func TestV9_UDPBackWSTGone(t *testing.T) {
	both(t, func(t *testing.T, ex machine.Exec) {
		s := newSim(t, ex)
		s.downFrom, s.udpBack = fromStart, 90*sec
		s.run(4 * mn) // 先跑到试切成功、进观察期
		back := numIn(s, `^(\d+) 切回 UDP`)
		if back < 0 {
			t.Fatalf("没切回 UDP：%v", s.logs)
		}
		s2 := newSim(t, ex)
		s2.downFrom, s2.udpBack, s2.wstDie = fromStart, 90*sec, time.Duration(back+5)*sec
		s2.run(6 * mn)
		s2.expect("切回了 UDP", s2.has(`切回 UDP（主入口）$`))
		s2.expect("没重启 wstunnel", s2.ncalls(`restart-wstunnel`) == 0)
		s2.expect("观察期满收尾", s2.ncalls(`stop-tcp`) == 1)
	})
}

// v9 noping：发不了 ping → 退回握手判断。
func TestV9_NoPing(t *testing.T) {
	both(t, func(t *testing.T, ex machine.Exec) {
		s := newSim(t, ex)
		s.noPing, s.downFrom, s.heal = true, 30*sec, "port:1"
		s.run(150 * sec)
		s.expect("记退回握手（一行）", s.count(`不能发 ping，退回握手判断（握手超过 150 秒没更新算断）$`) == 1)
		s.expect("没 ping 过", len(s.pings) == 0)
		s.expect("记断线（握手 200s）", s.has(`断线（握手 200s）$`))
		s.expect("换 1 次端口后恢复", s.has(`已恢复，用时 \d+ 秒，换了 1 次端口、重拉 0 次、重启 0 次$`))
		ok := newSim(t, ex)
		ok.noPing = true
		ok.run(60 * sec)
		ok.expect("握手新鲜时不动手", !ok.has(`断线|换端口`))
	})
}

// v9 peernoping：VPS 不回 ping、收的字节会涨（v7）→ 改看字节，不乱动手。
func TestV9_PeerNoPing(t *testing.T) {
	both(t, func(t *testing.T, ex machine.Exec) {
		s := newSim(t, ex)
		s.peerNo = true
		s.run(80 * sec)
		s.expect("记改看收到的字节（一行）", s.count(`VPS 不回 ping，改看收到的字节（每轮 ping 一下 VPS 让它回 keepalive，超过 30 秒没涨算断）$`) == 1)
		s.expect("探出来以后不再 ping 着等（探模式时 ping 两次：开头一次，过 12 秒再一次）", len(s.pings) == 2)
		s.expect("每轮 ping 一下 VPS", len(s.pokes) >= 5)
		s.expect("没有断线、没动手", !s.has(`断线|换端口|重拉|重启|TCP`))
	})
}

// v9 rxdown：字节模式下断了，约 40 秒内判出，换 1 次端口恢复。
func TestV9_RxDown(t *testing.T) {
	both(t, func(t *testing.T, ex machine.Exec) {
		s := newSim(t, ex)
		s.peerNo, s.downFrom, s.heal, s.hsDown = true, 60*sec, "port:1", realHS
		s.run(150 * sec)
		s.expect("记断线（收的字节 30–50 秒没涨）", s.has(`断线（收的字节 (3[0-9]|4[0-9]|50)s 没涨，握手 \d+s）$`))
		s.expect("只记一次断线", s.count(`断线`) == 1)
		s.expect("换 1 次端口后恢复", s.has(`已恢复，用时 \d+ 秒，换了 1 次端口、重拉 0 次、重启 0 次$`))
		port := secondCallOr(s, ex, `udp#0`)
		poked := false
		for _, p := range s.pokes {
			if int(p/sec) >= port && int(p/sec) <= port+1 {
				poked = true
			}
		}
		s.expect("换端口后马上 ping 了一下 VPS", poked)
	})
}

// v9 oneway：字节模式下单向断（v8）：收的字节照涨、握手不更新，也算断。
func TestV9_OneWay(t *testing.T) {
	both(t, func(t *testing.T, ex machine.Exec) {
		s := newSim(t, ex)
		s.peerNo, s.oneway, s.downFrom, s.heal, s.hsDown, s.tcpAvail = true, true, 60*sec, "port:1", realHS, false
		s.run(6 * mn)
		s.expect("记断线（字节在涨、握手旧）", s.has(`断线（收的字节在涨，但握手 \d+s 没更新：发的包 VPS 收不到）$`))
		s.expect("只记一次断线", s.count(`断线`) == 1)
		s.expect("换 1 次端口后恢复", s.has(`已恢复，用时 \d+ 秒，换了 1 次端口、重拉 0 次、重启 0 次$`))
		n := newSim(t, ex)
		n.peerNo, n.oneway, n.downFrom, n.hsDown = true, true, 60*sec, realHS
		n.run(6 * mn)
		n.expect("换端口救不回就切 TCP", n.has(`切到 TCP（经 wstunnel，127\.0\.0\.1:51821）$`))
	})
}

// v9 rxpull：字节模式下重拉后计数归零只换基数，重拉一次就恢复，不误报。
func TestV9_RxPull(t *testing.T) {
	both(t, func(t *testing.T, ex machine.Exec) {
		s := newSim(t, ex)
		s.peerNo, s.downFrom, s.heal, s.hsDown, s.tcpAvail = true, 60*sec, "pull", realHS, false
		s.run(4 * mn)
		s.expect("重拉 1 次后恢复", s.has(`已恢复，用时 \d+ 秒，换了 1 次端口、重拉 1 次、重启 0 次$`))
		s.expect("没记重拉后仍不通", !s.has(`仍不通（握手`))
	})
}

// v9 rxnone：VPS 不回 ping、字节也不涨（握手新鲜）→ 改用握手判断。
func TestV9_RxNone(t *testing.T) {
	both(t, func(t *testing.T, ex machine.Exec) {
		s := newSim(t, ex)
		s.peerNo, s.rxNone = true, true
		s.run(80 * sec)
		s.expect("记改用握手判断（一行）", s.count(`握手新鲜但 ping 不通 10\.20\.0\.1、收的字节也不涨，改用握手判断（握手超过 150 秒没更新算断）$`) == 1)
		s.expect("没有断线、没动手", !s.has(`断线|换端口|重拉|重启|TCP`))
		s.expect("握手模式不 ping VPS（探模式时那两次除外）", len(s.pokes) == 0 && len(s.pings) == 2)
	})
}

// v9 peernoping_down：一开始就断，先不下结论、按握手判断出断线并恢复；恢复后再探，改看字节。
func TestV9_PeerNoPingDown(t *testing.T) {
	both(t, func(t *testing.T, ex machine.Exec) {
		s := newSim(t, ex)
		s.peerNo, s.downFrom, s.heal = true, fromStart, "port:1"
		s.run(2 * mn)
		s.expect("按握手判断出断线并恢复", s.has(`断线（握手 200s）$`) && s.has(`已恢复`))
		s.expect("恢复后再探，改看收到的字节", s.has(`改看收到的字节`))
	})
}

// v9「测试开关：不给 WD_ROUNDS 就一直循环」：主循环一直跑，到 ctx 取消才退出。
func TestV9_Forever(t *testing.T) {
	s := newSim(t, machine.ExecRelay)
	s.run(24 * time.Hour)
	s.expect("一天里一直在探", len(s.pings) > 8000)
	s.expect("档案每 6 小时刷新一次", s.ncalls(`refresh-profile`) == 4)
}

// v9「watchdog.sh 冷却变量 RESTART_COOLDOWN=1800」等常量：默认参数照设计。
func TestV9_Defaults(t *testing.T) {
	c := machine.Defaults()
	if c.Cooldown != 1800*sec || c.Hard != 600*sec || c.Stale != 150*sec || c.RxStale != 30*sec || c.Interval != 10*sec || c.Fails != 2 {
		t.Errorf("v9 沿用的参数变了：%+v", c)
	}
	if c.PortTries != 1 || c.TryWin > 5*sec || c.Observe != 60*sec || c.FlapMax != 3 || c.LockFor != time.Hour {
		t.Errorf("设计 5.2 的参数变了：%+v", c)
	}
}

// 11-17 测试机上碰到的：刚起来时隧道还没握完手，第一次 ping 不通、过一会儿收的字节涨了，
// 旧写法就此认定「VPS 不回 ping」改看字节（还存了盘），窗口全变 15 秒。现在过 RxWait 再 ping 一次，通了就是 ping 模式。
func TestStartupBeforeHandshake(t *testing.T) {
	both(t, func(t *testing.T, ex machine.Exec) {
		s := newSim(t, ex)
		s.upAt = 2 * sec
		s.run(60 * sec)
		s.expect("没被探成看字节", !s.has(`改看收到的字节|改用握手判断`))
		s.expect("没断线、没动手", !s.has(`断线|换端口`))
		s.expect("平时是 ping 着等", len(s.pings) >= 4 && len(s.pokes) == 0)
	})
}

// 看字节时每轮发的 ping 有了回包（VPS 后来回 ping 了）：改回 ping 判断。
func TestRxUpgradesToPing(t *testing.T) {
	s := newSim(t, machine.ExecRelay)
	s.restore.Mode = machine.ModeRx // 上次存的是看字节
	s.run(60 * sec)
	s.expect("改回 ping 判断", s.count(`^\d+ VPS 回 ping 了，改用 ping 判断$`) == 1)
	s.expect("之后 ping 着等", len(s.pings) >= 3)
}

// moonsage path 经主循环（SetPin → EvPin）：走 UDP 时钉 TCP 马上进 TCP、到点不试切；改回自动后马上试切回 UDP；
// 走 TCP 时钉 UDP 马上换回、停 wstunnel。
func TestPathPins(t *testing.T) {
	both(t, func(t *testing.T, ex machine.Exec) {
		s := newSim(t, ex)
		s.pins = []timedPin{{30 * sec, machine.PinTCP}, {4 * mn, machine.PinAuto}, {7 * mn, machine.PinTCP}, {8 * mn, machine.PinUDP}}
		s.run(9 * mn)
		s.expect("30 秒时钉 TCP、马上进 TCP", s.has(`^30 线路钉在 TCP$`) && s.firstCall(`enter-tcp`) == 30)
		tries := times(s, `试切回 UDP`)
		s.expect("钉着时不试切", len(tries) > 0 && tries[0] >= 4*mn)
		s.expect("改回自动后马上试切、切回 UDP", s.has(`^240 线路改回自动$`) && tries[0] <= 4*mn+15*sec && s.has(`^\d+ 切回 UDP（主入口）$`))
		s.expect("观察期满停了 wstunnel", s.ncalls(`stop-tcp`) >= 1)
		s.expect("钉 UDP 时马上换回 UDP、停 wstunnel", s.has(`^480 线路钉在 UDP$`) && s.cur() == "udp" && !s.wst)
		s.expect("钉住引起的切换不算掉回、不锁", !s.has(`锁定`))
		s.expect("没断过线", !s.has(`断线`))
	})
}
