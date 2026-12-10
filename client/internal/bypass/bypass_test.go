package bypass

import (
	"context"
	"errors"
	"net"
	"reflect"
	"strings"
	"testing"
)

// fakeIP 是假的 ip 命令：rule show 回 rules 拼出来的输出，rule add/del 记下来并改 rules（同真内核：add 加一行、del 删一行）。
type fakeIP struct {
	rules []string // 「8990:\tfrom all to 203.0.113.10 lookup main」这样的行
	calls []string
	fail  string // 命令里有这个子串就报错

	routeGet string // ip -4 route get 的输出
}

func (f *fakeIP) run(_ context.Context, name string, args ...string) ([]byte, error) {
	cmd := name + " " + strings.Join(args, " ")
	f.calls = append(f.calls, cmd)
	if f.fail != "" && strings.Contains(cmd, f.fail) {
		return nil, errors.New("RTNETLINK answers: Operation not permitted")
	}
	switch {
	case strings.HasPrefix(cmd, "ip -4 rule show"):
		return []byte(strings.Join(f.rules, "\n") + "\n"), nil
	case strings.HasPrefix(cmd, "ip -4 rule add to "):
		// ip -4 rule add to X/32 lookup main pref 8990
		f.rules = append(f.rules, "8990:\tfrom all to "+strings.TrimSuffix(args[4], "/32")+" lookup main")
	case strings.HasPrefix(cmd, "ip -4 rule del to "):
		want := "8990:\tfrom all to " + strings.TrimSuffix(args[4], "/32") + " lookup main"
		for i, r := range f.rules {
			if r == want {
				f.rules = append(f.rules[:i], f.rules[i+1:]...)
				break
			}
		}
	case strings.HasPrefix(cmd, "ip -4 route get "):
		return []byte(f.routeGet), nil
	}
	return nil, nil
}

// mihomo（v1.19.34，gvisor、auto-route、strict-route）在 Ubuntu 24.04 上加的规则，照 Lima 实测原样（方案 P1）。
var mihomoRules = []string{
	"0:\tfrom all lookup local",
	"9000:\tfrom all to 198.18.0.0/30 lookup 2022",
	"9001:\tnot from all dport 53 lookup main suppress_prefixlength 0",
	"9001:\tfrom all iif Mihomo goto 9010",
	"9002:\tnot from all iif lo lookup 2022",
	"9002:\tfrom 0.0.0.0 iif lo lookup 2022",
	"9002:\tfrom 198.18.0.0/30 iif lo lookup 2022",
	"9010:\tfrom all nop",
	"32766:\tfrom all lookup main",
	"32767:\tfrom all lookup default",
}

func guard(f *fakeIP) *Guard { return &Guard{Run: f.run} }

// B1：只收公网 IPv4 单个地址；私网、回环、fake-ip 段、IPv6、读不懂的都挑出去；去重、排序。
func TestHosts(t *testing.T) {
	ok, skipped := Hosts([]string{"203.0.113.10", "198.51.100.7", "203.0.113.10", "10.20.0.1", "192.168.0.1",
		"127.0.0.1", "198.18.0.5", "2001:db8::1", "not-an-ip", "100.64.0.1"})
	if want := []string{"198.51.100.7", "203.0.113.10"}; !reflect.DeepEqual(ok, want) {
		t.Errorf("收的：%v，要 %v", ok, want)
	}
	if len(skipped) != 7 {
		t.Errorf("挑出去的：%v（要 7 个）", skipped)
	}
}

// B1：照「要的」和现状加、删；只认 pref 8990 加 from all to x 加 lookup main，别的规则（mihomo 的、pref 8990 但查别的表的）不删。
func TestSync(t *testing.T) {
	f := &fakeIP{rules: append(append([]string(nil), mihomoRules...),
		"8990:\tfrom all to 192.0.2.99 lookup 100",         // pref 一样、查别的表：不是我们的
		"8990:\tfrom 10.0.0.0/8 to 192.0.2.98 lookup main", // 带了 from：不是我们的
	)}
	g := guard(f)
	added, removed, err := g.Sync(context.Background(), []string{"203.0.113.10"})
	if err != nil || !reflect.DeepEqual(added, []string{"203.0.113.10"}) || len(removed) != 0 {
		t.Fatalf("第一次：加 %v 删 %v 错 %v", added, removed, err)
	}
	if got := f.calls[len(f.calls)-1]; got != "ip -4 rule add to 203.0.113.10/32 lookup main pref 8990" {
		t.Errorf("加的命令：%s", got)
	}
	// 再核一次：什么都不做
	f.calls = nil
	added, removed, _ = g.Sync(context.Background(), []string{"203.0.113.10"})
	if len(added)+len(removed) != 0 || len(f.calls) != 1 {
		t.Errorf("没变化时只读一次：%v", f.calls)
	}
	// VPS 换了地址：加新的、删旧的
	added, removed, err = g.Sync(context.Background(), []string{"198.51.100.7"})
	if err != nil || !reflect.DeepEqual(added, []string{"198.51.100.7"}) || !reflect.DeepEqual(removed, []string{"203.0.113.10"}) {
		t.Fatalf("换地址：加 %v 删 %v 错 %v", added, removed, err)
	}
	cur, _ := g.Current(context.Background())
	if !reflect.DeepEqual(cur, []string{"198.51.100.7"}) {
		t.Errorf("换完：%v", cur)
	}
	for _, keep := range []string{"lookup 100", "from 10.0.0.0/8", "lookup 2022"} {
		if !strings.Contains(strings.Join(f.rules, "\n"), keep) {
			t.Errorf("不是我们的规则（%s）被删了", keep)
		}
	}
	// 同一个地址只一条：现状里重复了两条（别人手加的同样一条），删掉多的
	f.rules = append(f.rules, "8990:\tfrom all to 198.51.100.7 lookup main")
	cur, _ = g.Current(context.Background())
	if len(cur) != 1 {
		t.Errorf("Current 要去重：%v", cur)
	}
}

// B1：老版 iproute2 打成 to 203.0.113.10/32 也认。
func TestCurrentSlash32(t *testing.T) {
	f := &fakeIP{rules: []string{"8990:\tfrom all to 203.0.113.10/32 lookup main"}}
	cur, err := guard(f).Current(context.Background())
	if err != nil || !reflect.DeepEqual(cur, []string{"203.0.113.10"}) {
		t.Fatalf("%v %v", cur, err)
	}
}

// B1：加不上照实报错，加了几条算几条。
func TestSyncError(t *testing.T) {
	f := &fakeIP{fail: "rule add"}
	added, _, err := guard(f).Sync(context.Background(), []string{"203.0.113.10"})
	if err == nil || len(added) != 0 {
		t.Fatalf("加不上要报错：%v %v", added, err)
	}
}

// B2：Clear 只撤自己的。
func TestClear(t *testing.T) {
	f := &fakeIP{rules: append(append([]string(nil), mihomoRules...),
		"8990:\tfrom all to 203.0.113.10 lookup main", "8990:\tfrom all to 198.51.100.7 lookup main",
		"8990:\tfrom all to 192.0.2.99 lookup 100")}
	removed, err := guard(f).Clear(context.Background())
	if err != nil || len(removed) != 2 {
		t.Fatalf("撤了 %v 错 %v", removed, err)
	}
	if len(f.rules) != len(mihomoRules)+1 {
		t.Errorf("别的规则要一条不动：%v", f.rules)
	}
}

// B6 要的：排在旁路前面、可能先接走去 VPS 的包的规则（查的不是 local、main），和被旁路越过的规则。
func TestAheadAndOverridden(t *testing.T) {
	rules, err := ParseRules(strings.Join(append([]string{"8000:\tfrom all lookup 2022", "8500:\tfrom all lookup main", "8600:\tfrom all nop"},
		mihomoRules...), "\n"))
	if err != nil {
		t.Fatal(err)
	}
	ahead := Ahead(rules)
	if len(ahead) != 1 || ahead[0].Pref != 8000 {
		t.Errorf("排在前面的：%v（只该有 8000 那条）", ahead)
	}
	over := Overridden(rules)
	if len(over) != 5 { // 9000、9001 iif、9002 三条：查 2022 或跳走的；suppress_prefixlength 那条查 main，nop 不算
		t.Errorf("被越过的：%v", over)
	}
	none, _ := ParseRules(strings.Join(mihomoRules, "\n"))
	if len(Ahead(none)) != 0 {
		t.Errorf("只有 mihomo 的规则时前面没有别的：%v", Ahead(none))
	}
}

// B5：入口名字被 fake-ip 解析成假地址时，档案里只有一个 VPS 地址就用它，没有唯一的照旧用假地址（经 Clash 代发，以前就通）；
// IP 字面量的入口照用（z4 的假 VPS 198.18.4.2）。
func TestRealAddr(t *testing.T) {
	ip := func(s string) net.IP { return net.ParseIP(s) }
	cases := []struct {
		host string
		ips  []net.IP
		vps  []string
		want string
		fake bool
	}{
		{"www.example.test", []net.IP{ip("203.0.113.10")}, []string{"203.0.113.10"}, "203.0.113.10", false},
		{"www.example.test", []net.IP{ip("198.18.0.4")}, []string{"203.0.113.10"}, "203.0.113.10", true},
		{"www.example.test", []net.IP{ip("198.19.255.1")}, []string{"203.0.113.10"}, "203.0.113.10", true},
		{"www.example.test", []net.IP{ip("198.18.0.4"), ip("203.0.113.11")}, []string{"203.0.113.10"}, "203.0.113.11", false},
		{"www.example.test", []net.IP{ip("198.18.0.4")}, []string{"203.0.113.10", "198.51.100.7"}, "198.18.0.4", true}, // 没有唯一的：照旧用它
		{"www.example.test", []net.IP{ip("198.18.0.4")}, nil, "198.18.0.4", true},
		{"198.18.4.2", []net.IP{ip("198.18.4.2")}, []string{"203.0.113.10"}, "198.18.4.2", false},
	}
	for _, c := range cases {
		got, fake := RealAddr(c.host, c.ips, c.vps)
		gs := ""
		if got != nil {
			gs = got.String()
		}
		if gs != c.want || fake != c.fake {
			t.Errorf("%s %v %v：得 %q %v，要 %q %v", c.host, c.ips, c.vps, gs, fake, c.want, c.fake)
		}
	}
}

// B6 的 route get：查的是 main 表（输出里没有 table，或 table main）才算绕开了 TUN；不是时说出是哪张表。
func TestViaMain(t *testing.T) {
	f := &fakeIP{}
	g := guard(f)
	f.routeGet = "203.0.113.10 via 192.168.0.1 dev enp0s31f6 src 192.168.0.111 uid 0 \n    cache \n"
	if dev, table, err := g.RouteGet(context.Background(), "203.0.113.10"); err != nil || table != "" || dev != "enp0s31f6" {
		t.Errorf("走 main：%s %q %v", dev, table, err)
	}
	f.routeGet = "203.0.113.10 via 198.18.0.2 dev Mihomo table 2022 src 198.18.0.1 uid 0 \n    cache \n"
	if dev, table, _ := g.RouteGet(context.Background(), "203.0.113.10"); table != "2022" || dev != "Mihomo" {
		t.Errorf("进 TUN 要认出来：%s %q", dev, table)
	}
}
