package doctor

import (
	"context"
	"strings"
	"testing"
	"time"

	"moonsage/client/internal/ctl"
	"moonsage/client/internal/profile"
)

// 手动断开（moonsage link down，Z8c）时：网卡不在、探测口 ping 不通是故意的，不报红叉，写明是手动断开的。
// 电脑版 App 的「诊断」就在「连接内网」开关旁边，断开以后一点诊断满屏红叉会吓人。
func TestLinkDownIsNotAFailure(t *testing.T) {
	now := time.Date(2026, 11, 17, 12, 0, 0, 0, time.UTC)
	e := &Env{
		Now: func() time.Time { return now },
		Status: func() (*ctl.Status, error) {
			return &ctl.Status{Version: "test", Node: "z8c-test", Path: "udp", Pin: "auto", Phase: "paused", ProbeMode: "ping",
				LinkDown: true, LinkSince: now.Add(-5 * time.Minute), Iface: "utun4", Started: now.Add(-time.Hour)}, nil
		},
		Ping: func(string) bool { return false },
	}
	r := &report{}
	s, err := e.Status()
	e.daemonState(r, now, s, err)
	e.tunnel(context.Background(), r, &profile.Profile{}, s)
	out := r.b.String()
	if r.bad != 0 || strings.Contains(out, "✗") {
		t.Errorf("手动断开时不该有 ✗：\n%s", out)
	}
	if !strings.Contains(out, "手动断开了（5 分钟前起") {
		t.Errorf("要写明是手动断开的：\n%s", out)
	}
}
