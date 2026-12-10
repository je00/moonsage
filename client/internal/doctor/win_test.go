package doctor

import (
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"moonsage/client/internal/ctl"
	"moonsage/client/internal/setup"
)

// Windows 那几节（Z9a）：事实是假的，只核判得对、写得清楚。环境照 macEnv 搭（档案、配置、hosts 都在）。
func winEnv(t *testing.T, f WinFacts) *Env {
	mac := macRun(true, false)
	e := macEnv(t, func(ctx context.Context, name string, args ...string) ([]byte, error) {
		if name+" "+strings.Join(args, " ") == "ping -n 2 -f -l 1252 -w 2000 10.99.0.1" {
			return nil, nil
		}
		return mac(ctx, name, args...)
	})
	e.OS = "windows"
	p := e.Paths
	p.Win = true
	e.Paths = p
	os.WriteFile(p.Config(), []byte(`{"interface":"MoonSage","awg_conf":"`+p.Conf()+`","state_dir":"`+p.State+`","hosts_file":"`+p.Hosts+
		`","hooks_dir":"","wstunnel":"`+filepath.Join(filepath.Dir(p.Etc), "wstunnel.exe")+`"}`), 0o600)
	os.WriteFile(filepath.Join(filepath.Dir(p.Etc), "wstunnel.exe"), []byte("bin"), 0o755)
	os.Chmod(p.Conf(), 0o644) // Windows 上读出来的权限位是 0666 这类：不该按权限位报
	os.Chmod(p.Profile(), 0o644)
	e.Win = func() WinFacts { return f }
	return e
}

func TestReportWin(t *testing.T) {
	good := WinFacts{Elevated: true, Service: true, Running: true, AutoStart: true, SidUnrestrict: true, WFPPersistent: 18}
	out := Run(context.Background(), winEnv(t, good))
	for _, want := range []string{"Windows，moonsage test", "✓ 服务 MoonSage 在跑", "✓ 数据目录只有 SYSTEM、管理员改得了",
		"✓ G、S 两组 18 条都在", "共 0 处 ✗"} {
		if !strings.Contains(out, want) {
			t.Errorf("报告里没有 %q：\n%s", want, out)
		}
	}
	for _, bad := range []string{"launchd", "黑洞", "uname", "sudo"} {
		if strings.Contains(out, bad) {
			t.Errorf("Windows 的报告里不该有 %q：\n%s", bad, out)
		}
	}
	cases := map[string]func(*WinFacts){
		"没有服务 MoonSage":         func(f *WinFacts) { f.Service, f.Running = false, false },
		"服务 MoonSage 没在跑":       func(f *WinFacts) { f.Running = false },
		"不是自动启动":                func(f *WinFacts) { f.AutoStart = false },
		"SID 类型不是 unrestricted": func(f *WinFacts) { f.SidUnrestrict = false },
		"不依赖 BFE":               func(f *WinFacts) { f.NoBFEDep = true },
		"进站规则「MoonSage P2P」不对：没有这条规则":           func(f *WinFacts) { f.FirewallBad = "没有这条规则" },
		"程序目录的权限不对":                             func(f *WinFacts) { f.ServiceDirBad = "S-1-5-32-545 能写" },
		"G、S 两组应有 18 条（网卡起过还多 2 条转发放行），现在 4 条":  func(f *WinFacts) { f.WFPPersistent = 4 },
		"G、S 两组应有 18 条（网卡起过还多 2 条转发放行），现在 21 条": func(f *WinFacts) { f.WFPPersistent = 21 },
		"读不了 WFP 规则": func(f *WinFacts) { f.WFPErr = "BFE 没跑" },
	}
	for want, mut := range cases {
		f := good
		mut(&f)
		out := Run(context.Background(), winEnv(t, f))
		if !strings.Contains(out, "✗ "+want) && !strings.Contains(out, want) || strings.Contains(out, "共 0 处 ✗") {
			t.Errorf("%s：报告没报出来：\n%s", want, out)
		}
	}
	f12 := good
	f22 := good
	f22.WFPPersistent = 22 // 打洞直连那张（awg1）也在：按 LUID 的放行再多两条
	if out := Run(context.Background(), winEnv(t, f22)); !strings.Contains(out, "✓ G、S 两组 22 条都在") {
		t.Errorf("22 条（awg0、awg1 都在）也该认：\n%s", out)
	}
	f12.WFPPersistent = 20 // 网卡起过：转发层多两条按 LUID 的放行（G1、G2 各一条），服务停了也留着
	if out := Run(context.Background(), winEnv(t, f12)); !strings.Contains(out, "✓ G、S 两组 20 条都在") {
		t.Errorf("20 条（带转发放行）也该认：\n%s", out)
	}
	f := good
	f.Elevated = false
	p := winEnv(t, f)
	pp := p.Paths
	pp.SkipRoot = false
	p.Paths = pp
	if out := Run(context.Background(), p); !strings.Contains(out, "管理员终端") {
		t.Errorf("没提权跑的没提醒：\n%s", out)
	}
	_ = setup.WinIface
}

// 审查第二轮中 2：Windows 兜底按档说；不说「直连例外照通」。macOS 上内核在跑、规则没跟上的说法里没有 Windows 的「只拦」。
func TestKillswitchFallbackWords(t *testing.T) {
	r := &report{}
	st := &ctl.Status{Killswitch: &ctl.KillswitchStatus{State: ctl.KSOn, Rules: ctl.KSRulesBlocked, PFEnabled: true, Fallback: 2, Error: "x"}}
	(&Env{}).killswitchMac(r, st, time.Now(), true)
	out := r.b.String()
	if !strings.Contains(out, "第 2 档") || !strings.Contains(out, "内网也断了") || strings.Contains(out, "照通") {
		t.Fatalf("\n%s", out)
	}
	r = &report{}
	st.Killswitch = &ctl.KillswitchStatus{State: ctl.KSOn, Rules: ctl.KSRulesBlocked, PFEnabled: true, Core: &ctl.KSCore{PID: 9, Name: "verge-mihomo"}}
	(&Env{}).killswitchMac(r, st, time.Now(), false)
	if out := r.b.String(); strings.Contains(out, "只拦") || !strings.Contains(out, "还没放行它") {
		t.Fatalf("\n%s", out)
	}
}
