package doctor

// 90 的验收题 B6：doctor 的「Clash 的 TUN 旁路」一节、入口被 fake-ip 解析成假地址（docs/client/home-client-install-方案.md）。

import (
	"context"
	"errors"
	"strings"
	"testing"
	"time"

	"moonsage/client/internal/daemon"
	"moonsage/client/internal/profile"
)

// mihomo（gvisor、auto-route、strict-route）加的规则，同 bypass 包题里的那份（Lima 实测原样）。
const mihomoRules = "0:\tfrom all lookup local\n" +
	"9000:\tfrom all to 198.18.0.0/30 lookup 2022\n" +
	"9001:\tnot from all dport 53 lookup main suppress_prefixlength 0\n" +
	"9001:\tfrom all iif Mihomo goto 9010\n" +
	"9002:\tnot from all iif lo lookup 2022\n" +
	"9002:\tfrom 0.0.0.0 iif lo lookup 2022\n" +
	"9002:\tfrom 198.18.0.0/30 iif lo lookup 2022\n" +
	"9010:\tfrom all nop\n" +
	"32766:\tfrom all lookup main\n" +
	"32767:\tfrom all lookup default\n"

const ours = "8990:\tfrom all to 203.0.113.10 lookup main\n"

func bypassReport(t *testing.T, cfg daemon.Config, rules, routeGet string) string {
	t.Helper()
	p, err := profile.Parse([]byte(`{"schema":1,"node":"n1","awg":{"allowed_ips":["10.20.0.0/24"],"endpoints":[{"profile":"main","host":"www.example.test","port":443}]},"probe":{"target":"10.20.0.1"},"tun":{"route-exclude-address":["192.168.0.0/16","10.20.0.0/24","203.0.113.10/32"]}}`))
	if err != nil {
		t.Fatal(err)
	}
	e := &Env{OS: "linux", Run: func(_ context.Context, name string, args ...string) ([]byte, error) {
		c := name + " " + strings.Join(args, " ")
		switch {
		case c == "ip -4 rule show":
			return []byte(rules), nil
		case c == "ip -4 route get 203.0.113.10":
			return []byte(routeGet), nil
		}
		return nil, errors.New("没想到的命令 " + c)
	}}
	r := &report{}
	e.tunBypass(context.Background(), r, cfg, p)
	return r.b.String()
}

const viaMain = "203.0.113.10 via 192.168.0.1 dev enp0s31f6 src 192.168.0.111 uid 0 \n    cache \n"
const viaTun = "203.0.113.10 via 198.18.0.2 dev Mihomo table 2022 src 198.18.0.1 uid 0 \n    cache \n"

func TestDoctorBypass(t *testing.T) {
	c := daemon.Defaults()
	// 正常：规则在、越过了 mihomo 的几条（列出来）、去 VPS 查 main 表
	out := bypassReport(t, c, ours+mihomoRules, viaMain)
	for _, want := range []string{"✓ 旁路规则在：去 203.0.113.10 的包查 main 表（pref 8990）", "· 越过了 5 条", "lookup 2022",
		"✓ 去 203.0.113.10 的包走 enp0s31f6，不进 TUN"} {
		if !strings.Contains(out, want) {
			t.Errorf("没有 %q：\n%s", want, out)
		}
	}
	if strings.Contains(out, "✗") {
		t.Errorf("正常时不该有 ✗：\n%s", out)
	}
	// 规则不在、去 VPS 的包进了 TUN
	out = bypassReport(t, c, mihomoRules, viaTun)
	for _, want := range []string{"✗ 旁路规则不在：去 203.0.113.10 的包会进 Clash 的 TUN", "✗ 去 203.0.113.10 的包走 Mihomo（table 2022）"} {
		if !strings.Contains(out, want) {
			t.Errorf("没有 %q：\n%s", want, out)
		}
	}
	// 前面有别的规则先接走：点名是哪条
	out = bypassReport(t, c, "8000:\tfrom all lookup 2022\n"+ours+mihomoRules, viaTun)
	if !strings.Contains(out, "✗ 规则 8000（from all lookup 2022）排在旁路前面") {
		t.Errorf("要点名排在前面的规则：\n%s", out)
	}
	// 关了
	off := false
	c.TunBypass = &off
	out = bypassReport(t, c, mihomoRules, viaTun)
	if !strings.Contains(out, "· 配置里关了（tun_bypass: false）") || strings.Contains(out, "✗") {
		t.Errorf("关了只说一句：\n%s", out)
	}
}

// B6：UDP 入口被解析成 fake-ip 假地址：标「!」，说改用档案里的 VPS 地址、怎么修。
func TestDoctorFakeIP(t *testing.T) {
	p, _ := profile.Parse([]byte(`{"schema":1,"node":"n1","awg":{"allowed_ips":["10.20.0.0/24"],"endpoints":[{"profile":"main","host":"www.example.test","port":443}]},"probe":{"target":"10.20.0.1"},"tun":{"route-exclude-address":["203.0.113.10/32"]}}`))
	e := &Env{OS: "linux", CABundle: "/nonexistent", Resolve: func(context.Context, string) ([]string, error) { return []string{"198.18.0.4"}, nil }}
	r := &report{}
	e.front(context.Background(), r, daemon.Defaults(), p, time.Now())
	out := r.b.String()
	if !strings.Contains(out, "! UDP 入口 www.example.test 被解析成假地址 198.18.0.4（Clash 的 fake-ip）：moonsaged 改用档案里的 VPS 地址 203.0.113.10") {
		t.Errorf("要标出假地址：\n%s", out)
	}
}
