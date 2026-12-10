package main

import (
	"flag"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"

	"moonsage/client/internal/ctl"
)

// 102 给 Linux 加说法时，macOS、Windows 那一屏要一字不变：在改之前的代码上生成金样本（-update-ks-golden），之后逐字比。
var updateKSGolden = flag.Bool("update-ks-golden", false, "重写 testdata/killswitch_screen_*.txt")

func ksGoldenStatuses(now time.Time) []*ctl.KillswitchStatus {
	core := &ctl.KSCore{PID: 9, Name: "verge-mihomo", Since: now.Add(-time.Minute)}
	ex := []ctl.KSException{{Source: "auto", Domain: "front.example.com", Port: 443, Proto: "tcp", Addrs: []string{"203.0.113.5"}, From: "seed"},
		{Source: "manual", Domain: "git.example.com", Port: 22, Proto: "tcp", Addrs: []string{}, From: "seed"}}
	return []*ctl.KillswitchStatus{
		nil,
		{State: ctl.KSOff, Rules: ctl.KSRulesNone, CoreNames: []string{"verge-mihomo"}, Tunnels: []string{}, Exceptions: ex},
		{State: ctl.KSOn, Rules: ctl.KSRulesCore, PFEnabled: true, Core: core, Tunnels: []string{"utun4"}, Egress: &ctl.KSEgress{Iface: "utun4", Tunnel: true},
			Physical: "en0", AWGCIDRs: []string{"10.20.0.0/24"}, Exceptions: ex, Checked: now.Add(-3 * time.Second)},
		{State: ctl.KSOn, Rules: ctl.KSRulesBlocked, PFEnabled: true, Egress: &ctl.KSEgress{Iface: "en0"}, Physical: "en0", CoreNames: []string{"verge-mihomo"}},
		{State: ctl.KSOn, Rules: ctl.KSRulesBlocked, PFEnabled: true, Core: core, Error: "加载失败"},
		{State: ctl.KSOn, Rules: ctl.KSRulesBlocked, PFEnabled: true, Fallback: 1, Error: "完整的加不上"},
		{State: ctl.KSOn, Rules: ctl.KSRulesBlocked, PFEnabled: false, Fallback: 2, Error: "完整的加不上；内网也断了"},
		{State: ctl.KSPaused, PausedUntil: now.Add(5 * time.Minute), Rules: ctl.KSRulesNone, PFEnabled: true},
		{State: ctl.KSOff, Rules: ctl.KSRulesBlocked, Error: "撤断网保护的规则失败", OtherAnchor: "com.apple/100.clash-killswitch"},
	}
}

func TestKillswitchScreenGolden(t *testing.T) {
	now := time.Date(2026, 11, 20, 9, 0, 0, 0, time.Local)
	defer func() { ksWin, ksLinux = runtime.GOOS == "windows", runtime.GOOS == "linux" }()
	for _, plat := range []string{"darwin", "windows"} {
		ksWin, ksLinux = plat == "windows", false // 在 Linux 上跑这道题也照 macOS、Windows 的说法比（审查一轮低 1）
		var b strings.Builder
		for i, k := range ksGoldenStatuses(now) {
			b.WriteString("== " + string(rune('a'+i)) + "\n" + FormatKillswitch(k, now) + "-- status\n" + ksLine(k))
		}
		path := filepath.Join("testdata", "killswitch_screen_"+plat+".txt")
		if *updateKSGolden {
			os.MkdirAll("testdata", 0o755)
			os.WriteFile(path, []byte(b.String()), 0o644)
			continue
		}
		want, err := os.ReadFile(path)
		if err != nil {
			t.Fatal(err)
		}
		if b.String() != string(want) {
			t.Errorf("%s 的一屏变了：\n%s", plat, b.String())
		}
	}
}
