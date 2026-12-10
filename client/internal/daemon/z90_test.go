package daemon

// 90（docs/client/home-client-install-方案.md）的验收题：B3 TUN 旁路接线、B5 入口被 fake-ip 解析成假地址、B9 直连开关。

import (
	"context"
	"net"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"moonsage/client/internal/bypass"
	"moonsage/client/internal/profile"
)

// fakeRules 是假的 ip 命令里的 rule 那几条（同 bypass 包题里的写法）。
type fakeRules struct{ rules []string }

func (f *fakeRules) run(_ context.Context, name string, args ...string) ([]byte, error) {
	cmd := name + " " + strings.Join(args, " ")
	switch {
	case strings.HasPrefix(cmd, "ip -4 rule show"):
		return []byte(strings.Join(f.rules, "\n") + "\n"), nil
	case strings.HasPrefix(cmd, "ip -4 rule add to "):
		f.rules = append(f.rules, "8990:\tfrom all to "+strings.TrimSuffix(args[4], "/32")+" lookup main")
	case strings.HasPrefix(cmd, "ip -4 rule del to "):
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

func (f *fakeRules) ours() []string {
	var out []string
	for _, r := range f.rules {
		if strings.HasPrefix(r, "8990:") {
			out = append(out, r)
		}
	}
	return out
}

func z90Profile(t *testing.T, tunExclude string) *profile.Profile {
	t.Helper()
	p, err := profile.Parse([]byte(`{"schema":1,"node":"n1","awg":{"allowed_ips":["10.20.0.0/24"],"endpoints":[{"profile":"main","host":"www.example.test","port":443}]},"probe":{"target":"10.20.0.1"},"tun":{"route-exclude-address":[` + tunExclude + `]}}`))
	if err != nil {
		t.Fatal(err)
	}
	return p
}

// B3：哪些机器开旁路：Linux 默认开；tun_bypass:false 关；别的平台不开。
func TestBypassFor(t *testing.T) {
	c := Defaults()
	if bypassFor(c, "linux") == nil {
		t.Error("Linux 默认要开")
	}
	for _, goos := range []string{"darwin", "windows"} {
		if bypassFor(c, goos) != nil {
			t.Errorf("%s 不开（电脑版的 App 自己把 VPS 地址写进 TUN 的排除）", goos)
		}
	}
	off := false
	c.TunBypass = &off
	if bypassFor(c, "linux") != nil {
		t.Error("tun_bypass:false 要关")
	}
}

// B3：起来时按档案加；档案换了 VPS 地址跟着换；被人删了核一次补回；关了（tun_bypass:false）的机器上把留下的撤掉。
func TestSystemBypassFollowsProfile(t *testing.T) {
	c := Defaults()
	c.HostsFile, c.HooksDir = "", ""
	f := false
	c.Blackhole = &f
	fr := &fakeRules{rules: []string{"0:\tfrom all lookup local", "9000:\tfrom all to 198.18.0.0/30 lookup 2022", "32766:\tfrom all lookup main"}}
	var logs []string
	s := newSystem(c, "n1", nil, func(m string) { logs = append(logs, m) })
	s.bypass = &bypass.Guard{Run: fr.run}

	s.apply(context.Background(), z90Profile(t, `"192.168.0.0/16","10.20.0.0/24","203.0.113.10/32"`))
	if got := fr.ours(); len(got) != 1 || !strings.Contains(got[0], "203.0.113.10") {
		t.Fatalf("起来时要加：%v", fr.rules)
	}
	if !strings.Contains(strings.Join(logs, "\n"), "203.0.113.10") {
		t.Errorf("加了要记一行：%v", logs)
	}
	s.apply(context.Background(), z90Profile(t, `"192.168.0.0/16","198.51.100.7/32"`))
	if got := fr.ours(); len(got) != 1 || !strings.Contains(got[0], "198.51.100.7") {
		t.Fatalf("VPS 换地址要跟着换：%v", fr.rules)
	}
	fr.rules = fr.rules[:3] // 被人删了（ip rule flush、networkd 清外来规则）
	s.syncRoutes(context.Background())
	if len(fr.ours()) != 1 {
		t.Fatalf("核一次要补回：%v", fr.rules)
	}
	// 档案里没有 tun 段（旧服务端）：撤掉，不留旧地址
	s.apply(context.Background(), z90Profile(t, ``))
	if len(fr.ours()) != 0 {
		t.Fatalf("档案里没有 VPS 地址了要撤：%v", fr.rules)
	}
	if len(fr.rules) != 3 {
		t.Errorf("别的规则一条不动：%v", fr.rules)
	}
}

// B3：关了的机器上，以前加过的旁路规则撤掉（从开改成关）。
func TestSystemBypassOffClears(t *testing.T) {
	fr := &fakeRules{rules: []string{"8990:\tfrom all to 203.0.113.10 lookup main", "32766:\tfrom all lookup main"}}
	c := Defaults()
	off := false
	c.TunBypass = &off
	if err := clearBypassIfOff(context.Background(), c, "linux", &bypass.Guard{Run: fr.run}, func(string) {}); err != nil {
		t.Fatal(err)
	}
	if len(fr.ours()) != 0 || len(fr.rules) != 1 {
		t.Fatalf("关了要撤自己的：%v", fr.rules)
	}
	// 开着的不撤
	fr.rules = []string{"8990:\tfrom all to 203.0.113.10 lookup main"}
	clearBypassIfOff(context.Background(), Defaults(), "linux", &bypass.Guard{Run: fr.run}, func(string) {})
	if len(fr.ours()) != 1 {
		t.Fatalf("开着的不该撤：%v", fr.rules)
	}
}

// B5：UDP 入口名字被解析成 fake-ip 假地址时，用档案里的 VPS 地址，记一行（同一件事不刷屏）。
func TestResolveFakeIP(t *testing.T) {
	p := z90Profile(t, `"203.0.113.10/32"`)
	pp := filepath.Join(t.TempDir(), "profile.json")
	os.WriteFile(pp, p.Raw(), 0o600)
	store, err := profile.Open(pp, nil)
	if err != nil {
		t.Fatal(err)
	}
	var logs []string
	w := &RealWorld{Store: store, Log: func(m string) { logs = append(logs, m) }}
	w.Lookup = func(context.Context, string, string) ([]net.IP, error) {
		return []net.IP{net.ParseIP("198.18.0.4")}, nil
	}
	a, err := w.resolve(0)
	if err != nil || a.IP.String() != "203.0.113.10" || a.Port != 443 {
		t.Fatalf("要用档案里的 VPS 地址：%v %v", a, err)
	}
	w.resolve(0)
	if n := strings.Count(strings.Join(logs, "\n"), "假地址"); n != 1 {
		t.Errorf("要记一行、不刷屏：%v", logs)
	}
	// 真地址照用
	w.Lookup = func(context.Context, string, string) ([]net.IP, error) {
		return []net.IP{net.ParseIP("203.0.113.11")}, nil
	}
	if a, _ := w.resolve(0); a.IP.String() != "203.0.113.11" {
		t.Errorf("真地址照用：%v", a)
	}
}

// B9：direct:false 不起直连；默认开。旧配置（没有这一项）照旧开。
func TestDirectSwitch(t *testing.T) {
	p := filepath.Join(t.TempDir(), "c.json")
	c, _ := LoadConfig(p)
	if !c.DirectOn() || !c.TunBypassOn() {
		t.Fatalf("默认都开：%+v", c)
	}
	os.WriteFile(p, []byte(`{"interface": "moonsage", "direct": false, "tun_bypass": false}`), 0o600)
	c, err := LoadConfig(p)
	if err != nil {
		t.Fatal(err)
	}
	if c.DirectOn() || c.TunBypassOn() {
		t.Fatalf("关掉以后：%+v", c)
	}
}
