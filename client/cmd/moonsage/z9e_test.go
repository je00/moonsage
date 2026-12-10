package main

import (
	"runtime"
	"strings"
	"testing"
	"time"

	"moonsage/client/internal/ctl"
)

// Z9e（方案 E6 第 4 条「对外」）：网卡没起来时头一行写「内网：网卡没起来（原因）：先在 AmneziaWG 里断开它」，不写「已连接」，
// 也不写「正在抢救」；手动断开时由「手动断开」顶替（daemon 的 markPaused 清掉 iface_busy）。
func TestFormatStatusIfaceBusy(t *testing.T) {
	now := time.Date(2026, 11, 20, 9, 0, 0, 0, time.UTC)
	s := &ctl.Status{Path: "udp", Phase: "udp", Down: true, DownSince: now.Add(-40 * time.Second), Pin: "auto", ProbeMode: "ping",
		UDPEntry: "主入口", Iface: "MoonSage", IfaceBusy: "10.99.0.2 被网卡 awgA 占着", Exec: "relay", Started: now.Add(-time.Hour)}
	out := FormatStatus(s, now)
	head := strings.SplitN(out, "\n", 2)[0]
	if head != "内网：网卡没起来（10.99.0.2 被网卡 awgA 占着）：先在 AmneziaWG 里断开它" {
		t.Errorf("头一行：%q\n%s", head, out)
	}
	if strings.Contains(out, "正在抢救") || strings.Contains(out, "已连接") {
		t.Errorf("不写「正在抢救」「已连接」：\n%s", out)
	}
	s.IfaceBusy = ""
	if out := FormatStatus(s, now); !strings.HasPrefix(out, "内网：断了（40 秒前起），正在抢救") {
		t.Errorf("没有 iface_busy 照旧：\n%s", out)
	}
}

// 「黑洞：」那一行按平台换说法：Windows 上是「内网被占：」（没有黑洞路由，是别人的路由占着网段）。
func TestTakenLabel(t *testing.T) {
	if warnLabel("windows") != "内网被占：" || warnLabel("darwin") != "黑洞：" || warnLabel("linux") != "黑洞：" {
		t.Errorf("%q %q %q", warnLabel("windows"), warnLabel("darwin"), warnLabel("linux"))
	}
	now := time.Now()
	out := FormatStatus(&ctl.Status{Path: "udp", BlackholeWarn: "内网 10.99.0.0/24 被网卡 awgB 占着", Started: now}, now)
	if !strings.Contains(out, warnLabel(runtime.GOOS)+"内网 10.99.0.0/24 被网卡 awgB 占着") {
		t.Errorf("\n%s", out)
	}
}
