package doctor

import (
	"flag"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"moonsage/client/internal/ctl"
)

// 102 给 Linux 加断网保护一节时，macOS、Windows 那一节要一字不变：在改之前的代码上生成金样本（-update-ks-golden），之后逐字比。
var updateKSGolden = flag.Bool("update-ks-golden", false, "重写 testdata/killswitch_doctor_*.txt")

func TestKillswitchDoctorGolden(t *testing.T) {
	now := time.Date(2026, 11, 20, 9, 0, 0, 0, time.Local)
	core := &ctl.KSCore{PID: 9, Name: "verge-mihomo", Since: now}
	sts := []*ctl.KillswitchStatus{
		nil,
		{State: ctl.KSOff, Rules: ctl.KSRulesNone},
		{State: ctl.KSOff, Rules: ctl.KSRulesBlocked, Error: "撤不掉"},
		{State: ctl.KSOff, Rules: ctl.KSRulesNone, Error: "表不合格"},
		{State: ctl.KSPaused, PausedUntil: now.Add(5 * time.Minute)},
		{State: ctl.KSOn, Rules: ctl.KSRulesCore, PFEnabled: true, Core: core, Egress: &ctl.KSEgress{Iface: "en0"}},
		{State: ctl.KSOn, Rules: ctl.KSRulesNone, PFEnabled: false},
		{State: ctl.KSOn, Rules: ctl.KSRulesBlocked, PFEnabled: true, Core: core, Error: "加载失败"},
		{State: ctl.KSOn, Rules: ctl.KSRulesBlocked, PFEnabled: true, Fallback: 1, Error: "x"},
		{State: ctl.KSOn, Rules: ctl.KSRulesBlocked, PFEnabled: true, Fallback: 2, Error: "x"},
		{State: ctl.KSOn, Rules: ctl.KSRulesBlocked, PFEnabled: true, OtherAnchor: "com.apple/100.clash-killswitch",
			Exceptions: []ctl.KSException{{Source: "auto", Domain: "a.example.com", Port: 443, Proto: "tcp"}, {Source: "manual", Domain: "b.example.com", Port: 22, Proto: "tcp"}}},
	}
	for _, plat := range []string{"darwin", "windows"} {
		var b strings.Builder
		b.WriteString("== nil-status\n")
		r := &report{}
		(&Env{}).killswitchMac(r, nil, now, plat == "windows")
		b.WriteString(r.b.String())
		for i, k := range sts {
			r := &report{}
			(&Env{}).killswitchMac(r, &ctl.Status{Killswitch: k}, now, plat == "windows")
			b.WriteString("== " + string(rune('a'+i)) + "\n" + r.b.String())
		}
		path := filepath.Join("testdata", "killswitch_doctor_"+plat+".txt")
		if *updateKSGolden {
			os.WriteFile(path, []byte(b.String()), 0o644)
			continue
		}
		want, err := os.ReadFile(path)
		if err != nil {
			t.Fatal(err)
		}
		if b.String() != string(want) {
			t.Errorf("%s 的断网保护一节变了：\n%s", plat, b.String())
		}
	}
}
