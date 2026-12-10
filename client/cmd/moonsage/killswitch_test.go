package main

import (
	"bytes"
	"runtime"
	"strings"
	"testing"
	"time"

	"moonsage/client/internal/ctl"
)

// moonsage killswitch：命令行换成控制口请求（金样本里那几种），并照实打印应答。
func TestKillswitchCommand(t *testing.T) {
	now := time.Now()
	st := &ctl.KillswitchStatus{State: ctl.KSOn, Rules: ctl.KSRulesBlocked, CoreNames: []string{"verge-mihomo"}, PFEnabled: true,
		Tunnels: []string{"utun4"}, Egress: &ctl.KSEgress{Iface: "en0"}, Physical: "en0", AWGCIDRs: []string{"10.99.0.0/24"},
		Exceptions:  []ctl.KSException{{Source: "manual", Domain: "rescue.moonsage.test", Port: 2222, Proto: "tcp", Addrs: []string{}, From: "seed"}},
		OtherAnchor: "com.apple/100.clash-killswitch", Checked: now}
	var got []ctl.Request
	sock := serve(t, func(r ctl.Request) ctl.Response {
		got = append(got, r)
		if r.KS == "off" {
			return ctl.Response{Err: "改断网保护要管理员认证：sudo moonsage killswitch off"}
		}
		if r.KS != "" {
			return ctl.Response{Killswitch: st, Msg: "好了"}
		}
		return ctl.Response{Killswitch: st}
	})
	run := func(args ...string) (int, string, string) {
		var out, errw bytes.Buffer
		code := run(append([]string{"killswitch", "-socket", sock}, args...), &out, &errw)
		return code, out.String(), errw.String()
	}
	code, out, _ := run()
	for _, want := range []string{"断网保护：开", "上网内核：没认出（名单 verge-mihomo）", "规则：内核不在", "外网出口：en0（不是隧道网卡，会被拦",
		"内网网段只许走隧道：10.99.0.0/24", "直连例外（手写）：rescue.moonsage.test:2222 → 还没有地址", "已有其他断网保护规则"} {
		if code != 0 || !strings.Contains(out, want) {
			t.Errorf("现状里要有 %q：\n%s", want, out)
		}
	}
	if code, _, errw := run("off"); code != 1 || !strings.Contains(errw, "sudo moonsage killswitch off") {
		t.Errorf("非 root 关不掉：%d %s", code, errw)
	}
	if code, out, _ := run("pause", "5"); code != 0 || out != "好了\n" {
		t.Errorf("临时直连：%d %q", code, out)
	}
	// Z8b 审查中3：改的那一下现状里带着错（加载失败、撤不掉、存不进盘）就是没全办成：退 1、照实说；--json 也退 1
	st.Error = "加载 pf 规则失败（5 秒后再试）：pfctl 5s 没退"
	if code, out, errw := run("on"); code != 1 || out != "好了\n" || !strings.Contains(errw, "没全办成：加载 pf 规则失败") {
		t.Errorf("开了却没加载上：%d %q %q", code, out, errw)
	}
	if code, _, _ := run("-json", "on"); code != 1 {
		t.Errorf("--json 也要退 1：%d", code)
	}
	if code, _, _ := run(); code != 0 {
		t.Errorf("只看现状不算失败：%d", code)
	}
	st.Error = ""
	got = got[:3] // 只核下面那几问
	run("allow", "add", "rescue.moonsage.test", "2222")
	run("allow", "del", "www.moonsage.test", "443/udp")
	want := []ctl.Request{{Cmd: "killswitch"}, {Cmd: "killswitch", KS: "off"}, {Cmd: "killswitch", KS: "pause", Minutes: 5},
		{Cmd: "killswitch", KS: "allow-add", Allow: &ctl.KSAllow{Domain: "rescue.moonsage.test", Port: 2222, Proto: "tcp"}},
		{Cmd: "killswitch", KS: "allow-del", Allow: &ctl.KSAllow{Domain: "www.moonsage.test", Port: 443, Proto: "udp"}}}
	for i := range want {
		got[i].PeerUID = 0
		if got[i].Cmd != want[i].Cmd || got[i].KS != want[i].KS || got[i].Minutes != want[i].Minutes ||
			(want[i].Allow != nil && (got[i].Allow == nil || *got[i].Allow != *want[i].Allow)) {
			t.Errorf("第 %d 问：%+v，要 %+v", i, got[i], want[i])
		}
	}
	if code, _, _ := run("pause"); code != 2 {
		t.Error("pause 不带分钟数是用法错")
	}
	// moonsage status 里一行
	if l := ksLine(st); l != "断网保护：开 · 上网内核不在，外网已断\n" {
		t.Errorf("%q", l)
	}
	if ksLine(nil) != "" {
		t.Error("Linux 上没有这一行")
	}
	// Z8b 审查中1：关了却没撤掉规则：status 那一行、moonsage killswitch 那一屏都看得见错和手工命令
	stuck := &ctl.KillswitchStatus{State: ctl.KSOff, Rules: ctl.KSRulesBlocked,
		Error: "撤断网保护的规则失败，外网可能还断着（5 秒后再撤；急用：sudo pfctl -a com.apple/100.moonsage -F rules）：pfctl 超时"}
	if l := ksLine(stuck); !strings.Contains(l, "断网保护：关 · 撤断网保护的规则失败") {
		t.Errorf("%q", l)
	}
	if s := FormatKillswitch(stuck, now); !strings.Contains(s, "规则：内核不在：外网已断") || !strings.Contains(s, "出错：撤断网保护的规则失败") ||
		!strings.Contains(s, "sudo pfctl -a com.apple/100.moonsage -F rules") {
		t.Errorf("%s", s)
	}
}

// Z9b：Windows 上现状那一屏不出 macOS 的说法（sudo、pf、utun、root），虚拟网卡只列名字。
func TestKillswitchWindowsWords(t *testing.T) {
	ksWin, ksLinux = true, false // 在 Linux 上跑也照 Windows 的说法（102：Linux 的说法排在前面）
	defer func() { ksWin, ksLinux = runtime.GOOS == "windows", runtime.GOOS == "linux" }()
	now := time.Now()
	for _, k := range []*ctl.KillswitchStatus{
		{State: ctl.KSOff, Rules: ctl.KSRulesNone, CoreNames: []string{"verge-mihomo.exe"}, Tunnels: []string{}},
		{State: ctl.KSOn, Rules: ctl.KSRulesCore, PFEnabled: true, Core: &ctl.KSCore{PID: 9, Name: "verge-mihomo.exe", Since: now},
			Tunnels: []string{"Meta#0x6000000a000000", "MoonSage#0x35000000300000"}, Egress: &ctl.KSEgress{Iface: "Meta", Tunnel: true}},
		{State: ctl.KSOn, Rules: ctl.KSRulesBlocked, PFEnabled: false},
	} {
		out := FormatKillswitch(k, now)
		for _, bad := range []string{"sudo", "pf：", "utun", "root", "#0x"} {
			if strings.Contains(out, bad) {
				t.Errorf("Windows 的一屏里有 %q：\n%s", bad, out)
			}
		}
		if k.State == ctl.KSOn && k.Rules == ctl.KSRulesCore && !strings.Contains(out, "放行的虚拟网卡：Meta MoonSage") {
			t.Errorf("虚拟网卡：\n%s", out)
		}
	}
}

// 退成只拦的那份（Windows 兜底）时内核可能正在跑：现状不该写「内核不在」，要说内核在跑、没放它。
func TestKillswitchBlockOnlyWithCore(t *testing.T) {
	k := &ctl.KillswitchStatus{State: ctl.KSOn, Rules: ctl.KSRulesBlocked, PFEnabled: true,
		Core: &ctl.KSCore{PID: 9, Name: "verge-mihomo.exe", Since: time.Now()}, Error: "完整的 WFP 规则加不上，退成了只拦的一份"}
	out := FormatKillswitch(k, time.Now())
	if !strings.Contains(out, "上网内核在跑，可规则里还没放行它") || strings.Contains(out, "内核不在：") || strings.Contains(out, "规则：只拦") {
		t.Fatalf("\n%s", out)
	}
	// Windows 兜底：按档说，第 2 档带「内网也断了」，不说「直连例外照通」
	k.Fallback = 2
	out = FormatKillswitch(k, time.Now())
	if !strings.Contains(out, "只拦（第 2 档）") || !strings.Contains(out, "内网也断了") || strings.Contains(out, "照通") {
		t.Fatalf("\n%s", out)
	}
}
