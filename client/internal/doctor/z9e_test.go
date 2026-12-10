package doctor

import (
	"context"
	"strings"
	"testing"
	"time"

	"moonsage/client/internal/ctl"
	"moonsage/client/internal/killswitch"
	"moonsage/client/internal/wfp"
)

// Z9e（方案 E6 第 5 条，审查 B1、第二轮中 3）：我们的子层权重不是 0xFFFF 就报，不管上面现在有没有人；列出比我们高的，给办法。
func TestSubLayerRankWin(t *testing.T) {
	good := WinFacts{Elevated: true, Service: true, Running: true, AutoStart: true, SidUnrestrict: true, WFPPersistent: 18}
	ours := wfp.SubLayer{Name: "MoonSage", Weight: 0xFFFF, Ours: true}
	others := []wfp.SubLayer{{Name: "ClawNet SubLayer", Weight: 0xE000}, {Name: "Some", Weight: 0x8000}}

	f := good
	f.SubLayers = append([]wfp.SubLayer{ours}, others...)
	out := Run(context.Background(), winEnv(t, f))
	if !strings.Contains(out, "✓ 我们的子层排在最前（0xFFFF）") || strings.Contains(out, "排在 0xFFFE") {
		t.Errorf("0xFFFF 不报：\n%s", out)
	}

	second := ours
	second.Weight = 0xFFFE
	advice := []string{"托盘退出 MoonSage App", "AmneziaWG 里断开", "退出 Clash Verge", "sc stop MoonSage", "moonsage wfp-clear", "sc start MoonSage",
		"同一个节点的 AmneziaWG 不要再连", "内网不外泄那层是空的"}
	for _, c := range []struct {
		name  string
		subs  []wfp.SubLayer
		lists string
	}{
		{"AmneziaWG 占着", append([]wfp.SubLayer{second, {Name: "WireGuard filters", Weight: 0xFFFF}}, others...), "现在排在前面的：WireGuard filters（0xFFFF）"},
		{"占着的走了：照报", append([]wfp.SubLayer{second}, others...), "现在没有排在前面的"},
	} {
		f := good
		f.SubLayers = c.subs
		out := Run(context.Background(), winEnv(t, f))
		for _, want := range append([]string{"✗ 我们的子层排在 0xFFFE：以后新建的子层（AmneziaWG、Clash Verge 或 App 的内核开 TUN）会排在我们前面", c.lists}, advice...) {
			if !strings.Contains(out, want) {
				t.Errorf("%s：报告里没有 %q：\n%s", c.name, want, out)
			}
		}
		if strings.Contains(out, "ClawNet") {
			t.Errorf("%s：比我们低的不列：\n%s", c.name, out)
		}
	}

	f = good
	f.SubLayers = others
	if out := Run(context.Background(), winEnv(t, f)); !strings.Contains(out, "✗ WFP 里没有我们的子层") {
		t.Errorf("没有我们的子层要报：\n%s", out)
	}
	f = good
	f.SubLayersErr = "拒绝访问"
	if out := Run(context.Background(), winEnv(t, f)); !strings.Contains(out, "读不了 WFP 的子层：拒绝访问") {
		t.Errorf("读不了子层要说：\n%s", out)
	}
}

// Z9e（方案 E6 第 3、4 条）：网卡没起来（地址被占）、内网被别的网卡占着，doctor 都说清是谁、怎么办；两句不一起出。
func TestIfaceBusyAndTakenWin(t *testing.T) {
	good := WinFacts{Elevated: true, Service: true, Running: true, AutoStart: true, SidUnrestrict: true, WFPPersistent: 18,
		SubLayers: []wfp.SubLayer{{Name: "MoonSage", Weight: 0xFFFF, Ours: true}}}
	e := winEnv(t, good)
	status := e.Status
	e.Status = func() (*ctl.Status, error) {
		s, err := status()
		s.Down, s.DownSince, s.AWGOK, s.Iface = true, time.Now().Add(-time.Minute), false, "MoonSage"
		s.IfaceBusy = "10.99.0.2 被网卡 awgA 占着"
		return s, err
	}
	out := Run(context.Background(), e)
	if !strings.Contains(out, "✗ 网卡 MoonSage 没起来：10.99.0.2 被网卡 awgA 占着：先在 AmneziaWG 里断开它") || strings.Contains(out, "读不到") {
		t.Errorf("网卡没起来要说原因，不说「读不到」：\n%s", out)
	}
	taken := "内网 10.99.0.0/24 被网卡 awgB 占着（多半是 AmneziaWG 或别的 WireGuard 隧道开着）：先在 AmneziaWG 里断开它"
	e.Status = func() (*ctl.Status, error) {
		s, err := status()
		s.BlackholeWarn = taken
		return s, err
	}
	if out := Run(context.Background(), e); !strings.Contains(out, "✗ "+taken) {
		t.Errorf("内网被占要报：\n%s", out)
	}
}

// Z9e（方案 E6 第 5 条最后）：现成的两句 wfp-clear 提示加「先托盘退出 App」（App 内核开着时照原话做，正好把我们排到第二）。
func TestWFPClearHintQuitsApp(t *testing.T) {
	if h := killswitch.WindowsWords.FlushHelp; !strings.Contains(h, "先托盘退出 MoonSage App") || !strings.Contains(h, "moonsage wfp-clear") {
		t.Errorf("断网保护撤不掉时的提示：%q", h)
	}
	r := &report{}
	st := &ctl.Status{Killswitch: &ctl.KillswitchStatus{State: ctl.KSOff, Rules: ctl.KSRulesBlocked}}
	(&Env{}).killswitchMac(r, st, time.Now(), true)
	if out := r.b.String(); !strings.Contains(out, "先托盘退出 MoonSage App") || !strings.Contains(out, "moonsage wfp-clear") {
		t.Errorf("doctor 的那句：\n%s", out)
	}
	r = &report{}
	(&Env{}).killswitchMac(r, st, time.Now(), false)
	if out := r.b.String(); strings.Contains(out, "托盘退出") {
		t.Errorf("macOS 的不变：\n%s", out)
	}
}

// 主线 11-20：Windows 的自动例外也出 K7（任何进程按地址放），没地址时要报：App 直连前门刷订阅这时不通；
// moonsaged、wstunnel 自己照通（S1），说法里写明。手写的照旧报。
func TestWinAutoExceptionNoAddr(t *testing.T) {
	st := &ctl.Status{Killswitch: &ctl.KillswitchStatus{State: ctl.KSOn, Rules: ctl.KSRulesCore, PFEnabled: true,
		Exceptions: []ctl.KSException{
			{Source: "auto", Domain: "vps.example.test", Port: 443, Proto: "tcp", Addrs: []string{}},
			{Source: "manual", Domain: "rescue.example.test", Port: 2222, Proto: "tcp", Addrs: []string{}},
		}}}
	r := &report{}
	(&Env{}).killswitchMac(r, st, time.Now(), true)
	out := r.b.String()
	for _, want := range []string{
		"! 直连例外 vps.example.test:443/tcp 还没有地址：别的程序（App 刷订阅）直连这条暂时不通，moonsaged 自己照通",
		"! 手写的直连例外 rescue.example.test:2222/tcp 还没有地址",
	} {
		if !strings.Contains(out, want) {
			t.Errorf("没有 %q：\n%s", want, out)
		}
	}
	r = &report{}
	(&Env{}).killswitchMac(r, st, time.Now(), false)
	if out := r.b.String(); !strings.Contains(out, "! 直连例外 vps.example.test:443/tcp 还没有地址：这条暂时不通") {
		t.Errorf("macOS 的不变：\n%s", out)
	}
}
