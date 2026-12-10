package setup

// 90 的验收题（docs/client/home-client-install-方案.md）：B4 卸载撤 TUN 旁路规则、B9 import --no-direct、
// ThinkPad 那样摆着三份旧配置（backup1、backup2 的 Endpoint 是换机房前的旧 IP）时只取钥匙和地址、第三份不认不动。

import (
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// withRules 在 fakeSys 外面包一层 ip rule（show、add、del），装好的 moonsaged 会加的旁路规则由 connect 时放进去。
type withRules struct {
	*fakeSys
	rules []string
}

func (f *withRules) run(ctx context.Context, name string, args ...string) ([]byte, error) {
	c := strings.Join(args, " ")
	if name == "ip" && strings.HasPrefix(c, "-4 rule ") {
		f.cmds = append(f.cmds, "ip "+c)
		switch {
		case strings.HasPrefix(c, "-4 rule show"):
			return []byte(strings.Join(f.rules, "\n") + "\n"), nil
		case strings.HasPrefix(c, "-4 rule del to "):
			want := "8990:\tfrom all to " + strings.TrimSuffix(args[4], "/32") + " lookup main"
			for i, r := range f.rules {
				if r == want {
					f.rules = append(f.rules[:i], f.rules[i+1:]...)
					break
				}
			}
		}
		return nil, nil
	}
	return f.fakeSys.run(ctx, name, args...)
}

func TestUninstallClearsBypass(t *testing.T) {
	w := newWorld(t, "127.0.0.1 localhost\n")
	wr := &withRules{fakeSys: w.fake, rules: []string{"0:\tfrom all lookup local", "9000:\tfrom all to 198.18.0.0/30 lookup 2022"}}
	e := w.env(true)
	e.Run = wr.run
	ctx := context.Background()
	if err := Import(ctx, e, ImportOpts{ProfileFile: w.profileFile(t, pub), Version: "test"}); err != nil {
		t.Fatalf("%v\n%s", err, w.out.String())
	}
	// 装好的 moonsaged 加的旁路规则
	wr.rules = append(wr.rules, "8990:\tfrom all to 203.0.113.10 lookup main")
	if err := Uninstall(ctx, e, UninstallOpts{}); err != nil {
		t.Fatalf("%v\n%s", err, w.out.String())
	}
	if len(wr.rules) != 2 || strings.Contains(strings.Join(wr.rules, "\n"), "8990") {
		t.Errorf("卸载要撤旁路规则、别的不动：%v", wr.rules)
	}
	if !strings.Contains(w.out.String(), "撤了 TUN 旁路规则 203.0.113.10") {
		t.Errorf("要说撤了哪条：\n%s", w.out.String())
	}
}

func TestImportNoDirect(t *testing.T) {
	for _, no := range []bool{false, true} {
		w := newWorld(t, "127.0.0.1 localhost\n")
		if err := Import(context.Background(), w.env(true), ImportOpts{ProfileFile: w.profileFile(t, pub), Version: "test", NoDirect: no}); err != nil {
			t.Fatalf("%v\n%s", err, w.out.String())
		}
		b, _ := os.ReadFile(w.p.Config())
		var cfg map[string]any
		if err := json.Unmarshal(b, &cfg); err != nil {
			t.Fatal(err)
		}
		v, has := cfg["direct"]
		switch {
		case no && (!has || v != false):
			t.Errorf("--no-direct 要写 \"direct\": false：%s", b)
		case !no && has:
			t.Errorf("没给 --no-direct 不写这一项（默认开）：%s", b)
		}
		if cfg["interface"] != Iface {
			t.Errorf("别的照旧：%s", b)
		}
	}
}

// ThinkPad 上是三份：sk-awg-main（10-08，Endpoint 写名字）、sk-awg-backup1 和 sk-awg-backup2（08-18，Endpoint 写换机房前的旧 IP）。
// import 只用 main、backup1 的钥匙和地址，合成的 Endpoint 是本地中转口；backup2 不认、不动，卸载后三份和单元状态一字不差。
func TestImportThreeOldConfs(t *testing.T) {
	w := newWorld(t, "127.0.0.1 localhost\n")
	for op, ep := range map[string]string{"main": "www.example.test:443", "backup1": "192.0.2.50:51821", "backup2": "192.0.2.51:51822"} {
		path := filepath.Join(w.p.AWGDir, OldIface(op)+".conf")
		os.WriteFile(path, []byte(conf(ep)), 0o600)
		w.files[path], _ = os.ReadFile(path)
	}
	w.fake.units[OldUnit("backup2")] = &unit{"disabled", false}
	ctx := context.Background()
	if err := Import(ctx, w.env(true), ImportOpts{ProfileFile: w.profileFile(t, pub), Version: "test"}); err != nil {
		t.Fatalf("%v\n%s", err, w.out.String())
	}
	merged, _ := os.ReadFile(w.p.Conf())
	for _, old := range []string{"www.example.test", "192.0.2.50", "192.0.2.51"} {
		if strings.Contains(string(merged), old) {
			t.Errorf("合成的配置不该带旧 Endpoint %s：\n%s", old, merged)
		}
	}
	if !strings.Contains(string(merged), "Endpoint = 127.0.0.1:51900") {
		t.Errorf("Endpoint 要是本地中转口：\n%s", merged)
	}
	for _, c := range w.fake.cmds {
		if strings.Contains(c, "backup2") && !strings.HasPrefix(c, "systemctl is-") {
			t.Errorf("backup2 只看不动：%s", c)
		}
	}
	if err := Uninstall(ctx, w.env(true), UninstallOpts{}); err != nil {
		t.Fatalf("%v\n%s", err, w.out.String())
	}
	for path, want := range w.files {
		if got, _ := os.ReadFile(path); string(got) != string(want) {
			t.Errorf("%s 变了", path)
		}
	}
	if x := w.fake.units[OldUnit("backup2")]; x.enabled != "disabled" || x.active {
		t.Errorf("backup2 的单元被动了：%+v", *x)
	}
	if x := w.fake.units[OldUnit("main")]; x.enabled != "enabled" || !x.active {
		t.Errorf("旧主入口没恢复：%+v", *x)
	}
}

// B9：升级（安装脚本见到装过时跑 moonsage refresh）只重写单元，--no-direct 写的 "direct": false 不丢。
func TestRefreshKeepsDirectOff(t *testing.T) {
	w := newWorld(t, "127.0.0.1 localhost\n")
	ctx := context.Background()
	if err := Import(ctx, w.env(true), ImportOpts{ProfileFile: w.profileFile(t, pub), Version: "test", NoDirect: true}); err != nil {
		t.Fatalf("%v\n%s", err, w.out.String())
	}
	before, _ := os.ReadFile(w.p.Config())
	if err := Refresh(ctx, w.env(true)); err != nil {
		t.Fatalf("%v\n%s", err, w.out.String())
	}
	after, _ := os.ReadFile(w.p.Config())
	if string(before) != string(after) || !strings.Contains(string(after), `"direct": false`) {
		t.Errorf("升级动了配置：\n%s\n→\n%s", before, after)
	}
}
