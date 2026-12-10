package daemon

import (
	"testing"
	"time"

	"moonsage/client/internal/machine"
)

// 89：内嵌驱动重拉换掉 peer 以后握手读回「从没握过手」。「握手不到 Hard 不重启」那道门要按重拉前最近一次真握手算，
// 不能一重拉就当成握手超过 600 秒、约一分钟就重启（Z9d 上机查到）。
func TestZ89_HardGateAcrossPull(t *testing.T) {
	both(t, func(t *testing.T, ex machine.Exec) {
		s := newSim(t, ex)
		s.downFrom, s.hsDown, s.pullNever, s.tcpAvail = 60*time.Second, realHS, true, false
		s.run(200 * time.Second)
		s.expect("重拉过", s.ncalls(`pull`) >= 1)
		s.expect("没重启", len(s.restarts) == 0)
		s.expect("记不重启的原因（握手按重拉前算）", s.has(`仍不通（握手 \d+s，不到 600s 不重启），下轮继续$`))
	})
}

// 握手跨重拉算，到了 Hard 照样重启：一直不通时，重启发生在上次真握手 600 秒以后，不早于它。
func TestZ89_HardGateAcrossPullStillRestarts(t *testing.T) {
	both(t, func(t *testing.T, ex machine.Exec) {
		s := newSim(t, ex)
		s.downFrom, s.hsDown, s.pullNever, s.tcpAvail = 60*time.Second, realHS, true, false
		s.run(15 * time.Minute)
		s.expect("重启了一次（冷却 30 分钟）", len(s.restarts) == 1)
		s.expect("重启在上次握手 600 秒以后", len(s.restarts) == 1 && s.restarts[0]+10*time.Second >= 600*time.Second)
		s.expect("记重启时的握手时长不是「从没有」", s.has(`仍不通且握手 6\d\ds 未更新，重启 AWG`))
	})
}
