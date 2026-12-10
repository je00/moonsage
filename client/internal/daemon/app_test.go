package daemon

import (
	"encoding/json"
	"net"
	"reflect"
	"strings"
	"testing"

	"moonsage/client/internal/ctl"
	"moonsage/client/internal/profile"
)

// app 命令（Z8d 验收题 15）：电脑版 App 合配置要的几样，只给这几样。地址、名字都是测试值。
const appProfile = `{"schema":1,"node":"z8d-test",
 "awg":{"address":"10.99.0.2/32","allowed_ips":["10.99.0.0/24"],
  "endpoints":[{"profile":"main","host":"www.moonsage.test","port":443},{"profile":"backup1","host":"203.0.113.20","port":51821}]},
 "tcp":{"url":"wss://front.moonsage.test:443","path_prefix":"0123456789abcdef0123456789abcdef","remote":"127.0.0.1:443",
  "wstunnel":{"version":"11.0.0","sha256":{}}},
 "probe":{"target":"10.99.0.1","mode":"auto"},
 "tun":{"enable":true,"stack":"mixed","route-exclude-address":["192.168.0.0/16","10.99.0.0/24","203.0.113.10/32"]},
 "clash_subscription":"https://www.moonsage.test/` + tok + `/clash-z8d-test.yaml",
 "profile_url":"https://sub.moonsage.test/` + tok + `/moonsage-z8d-test.json",
 "hosts":{"git.moonsage.test":"10.99.0.3","vps.moonsage.test":"10.99.0.1"},
 "home":{"networks":[{"name":"家里","cidr":"192.168.104.0/24","gateway":"192.168.104.2","gateway_mac":"00:00:5e:00:53:01",
  "anchor":{"host":"git.moonsage.test","address":"192.168.104.1","port":8443},
  "names":{"git.moonsage.test":"192.168.104.1"}}],"register":"http://10.99.0.1:9081/client/v1/home/gateway"}}`

const tok = "abababababababababababababababababababababababababababababababab"

func mustProfile(t *testing.T, s string) *profile.Profile {
	t.Helper()
	p, err := profile.Parse([]byte(s))
	if err != nil {
		t.Fatal(err)
	}
	return p
}

func TestBuildApp(t *testing.T) {
	p := mustProfile(t, appProfile)
	home := &ctl.HomeStatus{State: ctl.HomeIn, Network: "家里"}
	a := BuildApp(p, "utun4", net.ParseIP("203.0.113.7"), home)

	if a.Node != "z8d-test" || a.Iface != "utun4" {
		t.Errorf("节点、网卡：%q %q", a.Node, a.Iface)
	}
	if a.Subscription != "https://www.moonsage.test/"+tok+"/clash-z8d-test.yaml" {
		t.Errorf("订阅地址：%q", a.Subscription)
	}
	if !reflect.DeepEqual(a.AWGCIDRs, []string{"10.99.0.0/24"}) {
		t.Errorf("AWG 网段：%v", a.AWGCIDRs)
	}
	// 解析到的加档案 tun 排除里的 /32，去重、排好序；/24、/16 不算
	if !reflect.DeepEqual(a.VPS, []string{"203.0.113.10", "203.0.113.7"}) {
		t.Errorf("VPS：%v", a.VPS)
	}
	// 入口、TCP 线路、订阅、档案的主机名；入口是 IP 的不算
	if want := []string{"front.moonsage.test", "sub.moonsage.test", "www.moonsage.test"}; !reflect.DeepEqual(a.FrontDomains, want) {
		t.Errorf("前门名字：%v，要 %v", a.FrontDomains, want)
	}
	if !reflect.DeepEqual(a.Hosts, p.Hosts) {
		t.Errorf("hosts：%v", a.Hosts)
	}
	if !reflect.DeepEqual(a.HomeNames, map[string]string{"git.moonsage.test": "192.168.104.1"}) {
		t.Errorf("在家名字：%v", a.HomeNames)
	}
	var tun map[string]any
	if err := json.Unmarshal(a.Tun, &tun); err != nil || tun["stack"] != "mixed" {
		t.Errorf("tun 段原样：%s（%v）", a.Tun, err)
	}
}

// 回话里只有那几样：档案地址、wstunnel 路径密钥、混淆参数、上报口都不给（决定 1）。
func TestBuildAppNoSecretsBeyondSubscription(t *testing.T) {
	p := mustProfile(t, appProfile)
	b, err := json.Marshal(BuildApp(p, "utun4", nil, nil))
	if err != nil {
		t.Fatal(err)
	}
	for _, s := range []string{"moonsage-z8d-test.json", "0123456789abcdef0123456789abcdef", "9081", "register", "gateway_mac"} {
		if strings.Contains(string(b), s) {
			t.Errorf("app 回话里有 %q：%s", s, b)
		}
	}
}

func TestBuildAppHomeNamesOnlyAtHome(t *testing.T) {
	p := mustProfile(t, appProfile)
	for _, st := range []string{ctl.HomeAway, ctl.HomeAsk, ctl.HomePending, ctl.HomeOff, ctl.HomeNone} {
		if a := BuildApp(p, "utun4", nil, &ctl.HomeStatus{State: st, Network: "家里"}); a.HomeNames != nil {
			t.Errorf("%s 时不该有在家名字：%v", st, a.HomeNames)
		}
	}
	// 在家，可网络名对不上档案（档案刚换过）：不给，等下一轮
	if a := BuildApp(p, "utun4", nil, &ctl.HomeStatus{State: ctl.HomeIn, Network: "别处"}); a.HomeNames != nil {
		t.Errorf("网络名对不上也给了：%v", a.HomeNames)
	}
	if a := BuildApp(p, "utun4", nil, nil); a.HomeNames != nil {
		t.Errorf("没有在家直连也给了：%v", a.HomeNames)
	}
}

// 边界：档案里没有 tun、hosts、home，没解析过 VPS。列表给空的，不给 null。
func TestBuildAppMinimal(t *testing.T) {
	p := mustProfile(t, `{"schema":1,"node":"n1","awg":{"allowed_ips":["10.99.0.0/24"],"endpoints":[{"profile":"main","host":"203.0.113.10","port":1}]},"probe":{"target":"10.99.0.1"},"panel_url":"http://10.99.0.1:19080"}`)
	a := BuildApp(p, "utun4", nil, nil)
	raw, err := json.Marshal(a)
	if err != nil || !strings.Contains(string(raw), `"panel_url":"http://10.99.0.1:19080"`) || a.Subscription != "" {
		t.Errorf("第一层控制口应带面板地址和空订阅：%s（%v）", raw, err)
	}
	if a.Tun != nil || a.Hosts != nil || a.HomeNames != nil {
		t.Errorf("没有的不该带：%+v", a)
	}
	if a.VPS == nil || len(a.VPS) != 0 || a.FrontDomains == nil || len(a.FrontDomains) != 0 {
		t.Errorf("列表要是空的：vps %v，前门 %v", a.VPS, a.FrontDomains)
	}
	// IPv6、解析出的地址重复：只给 IPv4、不重复
	a = BuildApp(mustProfile(t, appProfile), "utun4", net.ParseIP("203.0.113.10"), nil)
	if !reflect.DeepEqual(a.VPS, []string{"203.0.113.10"}) {
		t.Errorf("重复的：%v", a.VPS)
	}
	if a = BuildApp(p, "utun4", net.ParseIP("2001:db8::1"), nil); len(a.VPS) != 0 {
		t.Errorf("IPv6 不给：%v", a.VPS)
	}
}

// 网卡名：驱动报得出真名用它，报不出用配置里写的。
func TestDriverName(t *testing.T) {
	if got := driverName(namedDriver{name: "utun7"}, "utun4"); got != "utun7" {
		t.Errorf("真名：%q", got)
	}
	if got := driverName(namedDriver{}, "utun4"); got != "utun4" {
		t.Errorf("报空用配置的：%q", got)
	}
	if got := driverName(nil, "awg0"); got != "awg0" {
		t.Errorf("驱动没有 Name（外挂驱动）：%q", got)
	}
}

type namedDriver struct{ name string }

func (d namedDriver) Name() string { return d.name }
