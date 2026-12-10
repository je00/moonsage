package killswitch

import (
	"reflect"
	"testing"

	"moonsage/client/internal/profile"
)

// K4：手写表兼容旧版 allow.conf：注释、空行跳过；坏行跳过并报出来（不影响别的行的编号）。
func TestParseAllow(t *testing.T) {
	conf := []byte(`# 注释
www.moonsage.test 2222 203.0.113.10

www.moonsage.test 443/udp 203.0.113.10
bad.moonsage.test 70000
zero.moonsage.test 0
private.moonsage.test 22 10.0.0.1
sctp.moonsage.test 443/sctp
-dash.moonsage.test 443
noseed.moonsage.test 8443
203.0.113.30 51820/udp
`)
	got, bad := ParseAllow(conf)
	want := []Entry{
		{Domain: "www.moonsage.test", Port: 2222, Proto: "tcp", Seeds: []string{"203.0.113.10"}},
		{Domain: "www.moonsage.test", Port: 443, Proto: "udp", Seeds: []string{"203.0.113.10"}},
		{Domain: "noseed.moonsage.test", Port: 8443, Proto: "tcp"},
		{Domain: "203.0.113.30", Port: 51820, Proto: "udp"},
	}
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("解析：\n%+v\n要\n%+v", got, want)
	}
	if len(bad) != 5 {
		t.Fatalf("坏行要报 5 条：%q", bad)
	}
	if e, b := ParseAllow(nil); len(e) != 0 || len(b) != 0 {
		t.Fatal("空文件就是没有例外")
	}
}

// K4：写回手写表（allow-add、allow-del 之后）读回来一样；格式和 allow.conf 一样能直接拷。
func TestFormatAllowRoundTrip(t *testing.T) {
	in := []Entry{
		{Domain: "www.moonsage.test", Port: 2222, Proto: "tcp", Seeds: []string{"203.0.113.10"}},
		{Domain: "www.moonsage.test", Port: 443, Proto: "udp"},
	}
	out, bad := ParseAllow(FormatAllow(in))
	if len(bad) != 0 || !reflect.DeepEqual(out, in) {
		t.Fatalf("读回来：%+v %q\n%s", out, bad, FormatAllow(in))
	}
}

// K4：公网 IPv4 判定沿用旧版外部断网保护脚本的地址边界。
func TestGlobalIPv4(t *testing.T) {
	for s, want := range map[string]bool{
		"203.0.113.10": true, "1.1.1.1": true, "8.8.8.8": true, "9.255.255.255": true, "11.0.0.0": true,
		"0.1.2.3": false, "10.0.0.1": false, "127.0.0.1": false, "169.254.1.1": false, "169.253.1.1": true,
		"172.15.0.1": true, "172.16.0.1": false, "172.31.255.255": false, "172.32.0.1": true,
		"192.168.1.1": false, "192.169.1.1": true, "100.63.0.1": true, "100.64.0.1": false, "100.127.0.1": false, "100.128.0.1": true,
		"198.17.0.1": true, "198.18.0.1": false, "198.19.0.1": false, "198.20.0.1": true,
		"223.255.255.255": true, "224.0.0.1": false, "255.255.255.255": false,
		"256.1.1.1": false, "1.2.3": false, "::1": false, "a.b.c.d": false, "": false,
	} {
		if GlobalIPv4(s) != want {
			t.Errorf("%s 要 %v", s, want)
		}
	}
}

// K4：自动例外来自档案：每个 UDP 入口、TCP 线路、刷档案的地址；同一个（主机、口、协议）只留一条；
// 名字的初始地址是档案 tun 排除里的 /32（VPS 地址），主机本身是 IP 的不要初始地址。
func TestAutoEntries(t *testing.T) {
	p, err := profile.Parse([]byte(`{"schema":1,"node":"z8b-test","awg":{"address":"10.99.0.7/32","server_public_key":"sErverPubKeyCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCC=",` +
		`"allowed_ips":["10.99.0.0/24"],"mtu":1280,` +
		`"endpoints":[{"profile":"main","host":"www.moonsage.test","port":443},{"profile":"backup1","host":"203.0.113.11","port":51820},{"profile":"backup2","host":"www.moonsage.test","port":443}]},` +
		`"tcp":{"url":"wss://www.moonsage.test:443","path_prefix":"0123456789abcdef0123456789abcdef","remote":"127.0.0.1:51820",` +
		`"wstunnel":{"version":"11.0.0","sha256":{}}},"probe":{"target":"10.99.0.1","mode":"auto"},` +
		`"tun":{"enable":true,"route-exclude-address":["192.168.0.0/16","10.99.0.0/24","203.0.113.10/32"]},` +
		`"clash_subscription":"https://www.moonsage.test/` + tok + `/clash-z8b-test.yaml",` +
		`"profile_url":"https://www.moonsage.test/` + tok + `/moonsage-z8b-test.json","report":"http://10.99.0.1:9081/client/v1/report","hosts":{}}`))
	if err != nil {
		t.Fatal(err)
	}
	got := AutoEntries(p)
	seed := []string{"203.0.113.10"}
	want := []Entry{
		{Domain: "www.moonsage.test", Port: 443, Proto: "udp", Seeds: seed},
		{Domain: "203.0.113.11", Port: 51820, Proto: "udp"},
		{Domain: "www.moonsage.test", Port: 443, Proto: "tcp", Seeds: seed},
	}
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("自动例外：\n%+v\n要\n%+v", got, want)
	}
	if AutoEntries(nil) != nil {
		t.Fatal("没有档案就没有自动例外")
	}
}

const tok = "abababababababababababababababababababababababababababababababab"

// K4：例外的地址：主机是 IP 就用它；有存下的解析结果用它；没有用初始地址；都没有是空（这条暂时不通）。
func TestEntryAddrs(t *testing.T) {
	cache := map[string]Cached{"www.moonsage.test": {Addrs: []string{"203.0.113.12"}}} // 按名字存：同一个名字不管口和协议，地址一样
	for _, c := range []struct {
		e        Entry
		want     []string
		wantFrom string
	}{
		{Entry{Domain: "203.0.113.11", Port: 51820, Proto: "udp", Seeds: []string{"203.0.113.99"}}, []string{"203.0.113.11"}, "ip"},
		{Entry{Domain: "www.moonsage.test", Port: 443, Proto: "udp", Seeds: []string{"203.0.113.10"}}, []string{"203.0.113.12"}, "cache"},
		{Entry{Domain: "www.moonsage.test", Port: 443, Proto: "tcp", Seeds: []string{"203.0.113.10"}}, []string{"203.0.113.12"}, "cache"},
		{Entry{Domain: "other.moonsage.test", Port: 443, Proto: "tcp", Seeds: []string{"203.0.113.10"}}, []string{"203.0.113.10"}, "seed"},
		{Entry{Domain: "noseed.moonsage.test", Port: 8443, Proto: "tcp"}, nil, "seed"},
	} {
		got, from := c.e.addrs(cache)
		if !reflect.DeepEqual(got, c.want) || from != c.wantFrom {
			t.Errorf("%+v：%v %s，要 %v %s", c.e, got, from, c.want, c.wantFrom)
		}
	}
}
