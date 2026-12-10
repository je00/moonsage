package setup

// Z9d（打洞直连上 Windows，方案 D11）装、卸要多办的：Defender 进站规则、直连网卡的设备节点。

import (
	"context"
	"errors"
	"strings"
	"testing"

	"moonsage/client/internal/direct/punch"
	"moonsage/client/internal/winpaths"
)

// Defender 规则放的端口段和打洞套接字的一样（Z9d）。
func TestFirewallPorts(t *testing.T) {
	if punchPortLo != punch.PortLo || punchPortHi != punch.PortHi {
		t.Fatalf("Defender 规则放 %d–%d，打洞套接字用 %d–%d", punchPortLo, punchPortHi, punch.PortLo, punch.PortHi)
	}
}

// Z9d（D11）：装上加 Defender 进站规则（程序是 moonsaged.exe），卸载删掉；两张网卡的设备节点都删。加不上只警告，不挡装。
func TestWinFirewallRuleAndDevices(t *testing.T) {
	w, f := newWinWorld(t)
	ctx := context.Background()
	if err := WinImport(ctx, w.winEnv(f, true), w.opts(t)); err != nil {
		t.Fatal(err)
	}
	if f.fwRule != w.p.Sbin {
		t.Fatalf("装完 Defender 规则的程序是 %q，要 %q", f.fwRule, w.p.Sbin)
	}
	if err := WinUninstall(ctx, w.winEnv(f, true), UninstallOpts{}); err != nil {
		t.Fatal(err)
	}
	if f.fwRule != "" {
		t.Fatalf("卸完 Defender 规则还在")
	}
	if got, want := strings.Join(f.rmdevs, ","), winpaths.TunnelInstanceID()+","+winpaths.P2PInstanceID(); got != want {
		t.Errorf("卸载删的设备节点：%s，要 %s", got, want)
	}

	w2, f2 := newWinWorld(t)
	f2.fwErr = errors.New("netsh 回 1")
	if err := WinImport(ctx, w2.winEnv(f2, true), w2.opts(t)); err != nil {
		t.Fatalf("Defender 规则加不上不该挡装：%v", err)
	}
	if !f2.running || !strings.Contains(w2.out.String(), winpaths.FirewallRule) {
		t.Fatalf("要照样起服务、报一句加不上：running=%v\n%s", f2.running, w2.out.String())
	}
}

// TestFwRuleProblem（Z9d，主线 11-19）：读回来的「MoonSage P2P」哪儿不对都报出来。
func TestFwRuleProblem(t *testing.T) {
	exe := `C:\Program Files\MoonSage\service\moonsaged.exe`
	good := FwRule{Enabled: "True", Direction: "Inbound", Action: "Allow", Profile: "Any", Program: exe, Protocol: "UDP", LocalPort: "41000-41999"}
	with := func(f func(*FwRule)) []FwRule { r := good; f(&r); return []FwRule{r} }
	cases := []struct {
		name string
		rs   []FwRule
		want string // 原因里要有的字样；空是对
	}{
		{"对", []FwRule{good}, ""},
		{"程序路径大小写不同也对", with(func(r *FwRule) { r.Program = strings.ToUpper(exe) }), ""},
		{"没有", nil, "没有"},
		{"同名两条", []FwRule{good, good}, "2 条"},
		{"关着", with(func(r *FwRule) { r.Enabled = "False" }), "开没开"},
		{"出站", with(func(r *FwRule) { r.Direction = "Outbound" }), "方向"},
		{"拦", with(func(r *FwRule) { r.Action = "Block" }), "动作"},
		{"只放公用", with(func(r *FwRule) { r.Profile = "Public" }), "配置文件"},
		{"TCP", with(func(r *FwRule) { r.Protocol = "TCP" }), "协议"},
		{"端口不对", with(func(r *FwRule) { r.LocalPort = "41000-41100" }), "本地端口"},
		{"别的程序", with(func(r *FwRule) { r.Program = `C:\evil.exe` }), "程序"},
	}
	for _, c := range cases {
		got := FwRuleProblem(c.rs, exe)
		if (c.want == "") != (got == "") || !strings.Contains(got, c.want) {
			t.Errorf("%s：得 %q，要有 %q", c.name, got, c.want)
		}
	}
}

// TestParseFwRules：PowerShell 5.1 那段的输出：数组、空数组、空输出、单个对象（带 BOM）都认。
func TestParseFwRules(t *testing.T) {
	one := `{"Enabled":"True","Direction":"Inbound","Action":"Allow","Profile":"Any","Program":"C:\\a.exe","Protocol":"UDP","LocalPort":"41000-41999"}`
	for _, c := range []struct {
		in   string
		want int
	}{{"[" + one + "]", 1}, {"[" + one + "," + one + "]", 2}, {"[]", 0}, {"", 0}, {"\xef\xbb\xbf" + one + "\r\n", 1}} {
		rs, err := parseFwRules([]byte(c.in))
		if err != nil || len(rs) != c.want {
			t.Errorf("%q：%d 条 %v，要 %d 条", c.in, len(rs), err, c.want)
		}
	}
	if rs, _ := parseFwRules([]byte("[" + one + "]")); rs[0].Program != `C:\a.exe` || rs[0].LocalPort != "41000-41999" {
		t.Errorf("字段读错：%+v", rs)
	}
	if _, err := parseFwRules([]byte("警告：什么什么")); err == nil {
		t.Error("读不懂的该回错")
	}
}

// TestWinUpgradeFixesFirewall（主线 11-19）：升级换程序时核「MoonSage P2P」，缺了补上；对的不动；补不上只警告、不挡升级。
func TestWinUpgradeFixesFirewall(t *testing.T) {
	ctx := context.Background()
	w, f := newWinWorld(t)
	if err := WinImport(ctx, w.winEnv(f, true), w.opts(t)); err != nil {
		t.Fatal(err)
	}
	f.fwRule = "" // 被人删了（或 Z9d 以前装的）
	w.out.Reset()
	if err := WinRefresh(ctx, w.winEnv(f, true)); err != nil {
		t.Fatalf("%v\n%s", err, w.out.String())
	}
	if f.fwRule != w.p.Sbin || !strings.Contains(w.out.String(), "补好了") {
		t.Fatalf("refresh 该补上规则：%q\n%s", f.fwRule, w.out.String())
	}
	f.log = nil
	if err := WinRefresh(ctx, w.winEnv(f, true)); err != nil {
		t.Fatal(err)
	}
	if strings.Contains(strings.Join(f.log, ","), "fw add") {
		t.Fatalf("对的不该重加：%v", f.log)
	}
	f.fwRule, f.fwErr = "", errors.New("BFE 不在")
	w.out.Reset()
	if err := WinRefresh(ctx, w.winEnv(f, true)); err != nil {
		t.Fatalf("规则补不上不该挡：%v", err)
	}
	if !strings.Contains(w.out.String(), winpaths.FirewallRule) {
		t.Fatalf("要警告一句：\n%s", w.out.String())
	}
}
