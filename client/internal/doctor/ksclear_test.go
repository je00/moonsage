package doctor

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"moonsage/client/internal/ctl"
	"moonsage/client/internal/desktop"
	"moonsage/client/internal/setup"
)

// 102 A16：doctor 尽力看谁会清掉断网保护的表（方案 E8「别人清表」）。只看 enabled 或 active 的单元的 ExecStart*、ExecReload：
// 直接写着 nft flush ruleset 的；nft -f <文件>，文件里（跟着 include）有 flush ruleset 的。nftables.service enabled 了也报。

func TestNFTClearers(t *testing.T) {
	d := t.TempDir()
	write := func(name, body string) string {
		p := filepath.Join(d, name)
		os.WriteFile(p, []byte(body), 0o644)
		return p
	}
	flat := write("flat.nft", "#!/usr/sbin/nft -f\n\nflush ruleset\ntable inet x {}\n")
	inc := write("inc.nft", "table inet y {}\ninclude \""+filepath.Join(d, "sub", "*.nft")+"\"\n")
	os.MkdirAll(filepath.Join(d, "sub"), 0o755)
	write("sub/deep.nft", "  flush   ruleset  # 清掉\n")
	own := write("own.nft", "table inet rdp_limit {}\ndelete table inet rdp_limit\n# flush ruleset 写在注释里不算\ntable inet rdp_limit { chain input { type filter hook input priority -10; } }\n")
	units := []svcUnit{
		{Name: "a.service", Enabled: true, Exec: [][]string{{"/usr/sbin/nft", "flush", "ruleset"}}},
		{Name: "b.service", Enabled: true, Exec: [][]string{{"/usr/sbin/nft", "-f", flat}}},
		{Name: "c.service", Active: true, Exec: [][]string{{"/usr/bin/true"}, {"nft", "--file", inc}}},
		{Name: "rdp-limit.service", Enabled: true, Exec: [][]string{{"/usr/sbin/nft", "-f", own}}},
		{Name: "off.service", Exec: [][]string{{"/usr/sbin/nft", "flush", "ruleset"}}},                // 没 enabled、没在跑
		{Name: "nftables.service", Exec: [][]string{{"/usr/sbin/nft", "-f", flat}}},                   // 装着没开：不报
		{Name: "script.service", Enabled: true, Exec: [][]string{{"/bin/sh", "-c", "nft $(cat /x)"}}}, // 脚本里拼的：看不见
	}
	got, _ := nftClearers(units, os.ReadFile)
	want := []string{"a.service", "b.service", "c.service"}
	if len(got) != len(want) {
		t.Fatalf("%v", got)
	}
	for i, w := range want {
		if !strings.HasPrefix(got[i], w) {
			t.Errorf("第 %d 个：%q，要 %s", i, got[i], w)
		}
	}
	units[5].Enabled = true
	got, _ = nftClearers(units, os.ReadFile)
	if len(got) != 4 || !strings.HasPrefix(got[3], "nftables.service") {
		t.Fatalf("nftables.service enabled 了要报：%v", got)
	}
	// nftables.service enabled 了，配置里没有 flush ruleset 也报（开机以后谁 restart 它，它的 ExecStop 也是 flush ruleset）
	plain := write("plain.nft", "table inet x {}\n")
	if got, _ := nftClearers([]svcUnit{{Name: "nftables.service", Enabled: true, Exec: [][]string{{"/usr/sbin/nft", "-f", plain}}}}, os.ReadFile); len(got) != 1 {
		t.Fatalf("nftables.service enabled 要报：%v", got)
	}
	if got, _ := nftClearers([]svcUnit{{Name: "nftables.service", Active: true, Exec: [][]string{{"/usr/sbin/nft", "-f", plain}}}}, os.ReadFile); len(got) != 0 {
		t.Fatalf("只在跑、没开机自启、配置里没有 flush：不报：%v", got)
	}
	// 读不了的文件、include 绕圈：不死循环、不报错
	loop := write("loop.nft", "include \""+filepath.Join(d, "loop.nft")+"\"\n")
	if got, _ := nftClearers([]svcUnit{{Name: "l.service", Enabled: true, Exec: [][]string{{"nft", "-f", loop}}}}, os.ReadFile); len(got) != 0 {
		t.Fatalf("%v", got)
	}
	if got, sk := nftClearers([]svcUnit{{Name: "m.service", Enabled: true, Exec: [][]string{{"nft", "-f", "/nonexistent"}}}},
		func(string) ([]byte, error) { return nil, errors.New("no") }); len(got) != 0 || len(sk) != 1 {
		t.Fatalf("%v", got)
	}
}

// systemctl show 的 ExecStart 那种样子拆成 argv。
func TestParseExecProp(t *testing.T) {
	s := "{ path=/usr/sbin/nft ; argv[]=/usr/sbin/nft -f /etc/nftables.conf ; ignore_errors=no ; start_time=[n/a] ; stop_time=[n/a] ; pid=0 ; code=(null) ; status=0/0 }\n" +
		"{ path=/bin/true ; argv[]=/bin/true ; ignore_errors=yes ; start_time=[n/a] ; stop_time=[n/a] ; pid=0 ; code=(null) ; status=0/0 }"
	got := parseExecProp(s)
	if len(got) != 2 || strings.Join(got[0], " ") != "/usr/sbin/nft -f /etc/nftables.conf" || got[1][0] != "/bin/true" {
		t.Fatalf("%q", got)
	}
}

// systemctl show 多个单元：单元之间空一行，Id= 在每段最后（Lima 7.0.0-38、systemd 255 上看到的样子）。
func TestParseShowBlocks(t *testing.T) {
	out := "ExecStart={ path=/usr/sbin/sshd ; argv[]=/usr/sbin/sshd -D $SSHD_OPTS ; ignore_errors=no ; start_time=[n/a] ; stop_time=[n/a] ; pid=0 ; code=(null) ; status=0/0 }\n" +
		"ExecReload={ path=/bin/kill ; argv[]=/bin/kill -HUP $MAINPID ; ignore_errors=no ; start_time=[n/a] ; stop_time=[n/a] ; pid=0 ; code=(null) ; status=0/0 }\n" +
		"Id=ssh.service\n\n" +
		"ExecStart={ path=/usr/sbin/nft ; argv[]=/usr/sbin/nft -f /etc/z.nft ; ignore_errors=no ; start_time=[n/a] ; stop_time=[n/a] ; pid=0 ; code=(null) ; status=0/0 }\n" +
		"Id=z.service\n"
	got := parseShowBlocks(out)
	if len(got["ssh.service"]) != 2 || strings.Join(got["z.service"][0], " ") != "/usr/sbin/nft -f /etc/z.nft" || len(got["z.service"]) != 1 {
		t.Fatalf("%q", got)
	}
}

// Linux 电脑版的断网保护一节：说法是 nft、--offline；有 desktop.json 才查；desktop.json 读不懂、没有 sudo 或 wheel 组报「!」；
// 报「谁会清表」时写明是尽力看；第一档说例外照放。
func TestKillswitchLinuxSection(t *testing.T) {
	now := time.Date(2026, 11, 20, 9, 0, 0, 0, time.Local)
	lf := linuxKSFacts{Desktop: desktop.Info{Present: true, Problem: "坏 JSON", CoreCgroups: desktop.Defaults},
		Clearers: []string{"rdp-limit.service：ExecStart 的 nft -f /etc/rdp-limit.nft 里有 flush ruleset"}}
	r := &report{}
	st := &ctl.Status{Killswitch: &ctl.KillswitchStatus{State: ctl.KSOn, Rules: ctl.KSRulesBlocked, PFEnabled: true, Fallback: 1, Error: "x"}}
	(&Env{}).killswitchLinux(r, st, now, lf)
	out := r.b.String()
	for _, need := range []string{"desktop.json", "坏 JSON", "sudo 或 wheel 组", "尽力看", "rdp-limit.service", "第 1 档", "直连例外照放"} {
		if !strings.Contains(out, need) {
			t.Errorf("没有 %q：\n%s", need, out)
		}
	}
	for _, bad := range []string{"pf", "pfctl", "WFP", "utun"} {
		if strings.Contains(out, bad) {
			t.Errorf("有 %q：\n%s", bad, out)
		}
	}
	r = &report{}
	st.Killswitch = &ctl.KillswitchStatus{State: ctl.KSOff, Rules: ctl.KSRulesBlocked, Error: "撤断网保护的规则失败"}
	(&Env{}).killswitchLinux(r, st, now, linuxKSFacts{Desktop: desktop.Info{Present: true}, AdminGroup: "wheel"})
	if out := r.b.String(); !strings.Contains(out, "sudo moonsage killswitch off --offline") || strings.Contains(out, "nft delete table") {
		t.Fatalf("撤不掉时的急用办法是 --offline，不给手工删表：\n%s", out)
	}
	r = &report{}
	(&Env{}).killswitchLinux(r, &ctl.Status{}, now, linuxKSFacts{})
	if out := r.b.String(); out != "" {
		t.Fatalf("没有 desktop.json（服务器、NAS）：这一节不出：\n%s", out)
	}
}

// 审查一轮低 6：Linux 电脑版的断网保护一节不靠档案：档案读不了（坏了、待登记）时照样出。
func TestKillswitchLinuxWithoutProfile(t *testing.T) {
	root := t.TempDir()
	p := setup.DefaultPaths().Under(root)
	os.MkdirAll(p.Etc, 0o755)
	os.WriteFile(filepath.Join(p.Etc, "desktop.json"), desktop.Marshal(desktop.Defaults), 0o644)
	e := &Env{Paths: p, OS: "linux", Version: "test", CABundle: "/nonexistent", Boot: filepath.Join(root, "boot"), Modules: filepath.Join(root, "mod"),
		Run:    func(context.Context, string, ...string) ([]byte, error) { return nil, nil },
		Status: func() (*ctl.Status, error) { return nil, errors.New("连不上") },
		Logs:   func(int) ([]string, error) { return nil, nil }}
	out := Run(context.Background(), e)
	if !strings.Contains(out, "【断网保护】") {
		t.Fatalf("档案读不了也要出断网保护一节：\n%s", out)
	}
}
