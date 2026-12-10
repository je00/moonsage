package direct

// 验收题 C1（方案 docs/client/z13-p2p-方案.md）：名单的字段核对、取名单的三种结果、租期（墙上钟、单调钟哪个先到算哪个）。

import (
	"context"
	"encoding/base64"
	"fmt"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"strings"
	"sync"
	"testing"
	"time"
)

var self = Self{
	Address: netip.MustParseAddr("10.20.0.105"),
	Network: netip.MustParsePrefix("10.20.0.0/24"),
	VPS:     netip.MustParseAddr("10.20.0.1"),
}

func key(b byte) string {
	return base64.StdEncoding.EncodeToString([]byte(strings.Repeat(string([]byte{b}), 32)))
}

// good 是一份照接口一写的名单（服务端回 200 时的样子）。
func good() string {
	return `{"schema": 1, "node": "macbook", "address": "10.20.0.105", "now": 1763460000,
 "lease": 3600, "poll": 15,
 "stun": ["111.206.174.2:3478", "111.206.174.3:3478"],
 "peers": [{"name": "test-nas", "address": "10.20.0.103", "public_key": "` + key(1) + `"},
           {"name": "pi", "address": "10.20.0.110", "public_key": "` + key(2) + `"}]}`
}

func TestParseGood(t *testing.T) {
	l, err := Parse([]byte(good()), self)
	if err != nil {
		t.Fatal(err)
	}
	if l.Node != "macbook" || l.Address != self.Address || l.Lease != time.Hour || l.Poll != 15*time.Second {
		t.Fatalf("读错了：%+v", l)
	}
	if len(l.STUN) != 2 || l.STUN[0] != netip.MustParseAddrPort("111.206.174.2:3478") {
		t.Fatalf("STUN 读错了：%v", l.STUN)
	}
	if len(l.Peers) != 2 || l.Peers[0].Name != "test-nas" || l.Peers[0].Address != netip.MustParseAddr("10.20.0.103") ||
		l.Peers[0].PublicKey != [32]byte(func() []byte { b, _ := base64.StdEncoding.DecodeString(key(1)); return b }()) {
		t.Fatalf("对端读错了：%+v", l.Peers)
	}
}

func TestParseCapsAndDefaults(t *testing.T) {
	// 租期超过 1 小时按 1 小时（I11）；poll 没写用 15 秒，太小、太大夹到 5 秒、5 分钟
	cases := []struct {
		edit        func(string) string
		lease, poll time.Duration
	}{
		{func(s string) string { return strings.Replace(s, `"lease": 3600`, `"lease": 7200`, 1) }, time.Hour, 15 * time.Second},
		{func(s string) string { return strings.Replace(s, `"lease": 3600`, `"lease": 600`, 1) }, 10 * time.Minute, 15 * time.Second},
		{func(s string) string { return strings.Replace(s, `"poll": 15,`, ``, 1) }, time.Hour, 15 * time.Second},
		{func(s string) string { return strings.Replace(s, `"poll": 15`, `"poll": 1`, 1) }, time.Hour, 5 * time.Second},
		{func(s string) string { return strings.Replace(s, `"poll": 15`, `"poll": 86400`, 1) }, time.Hour, 5 * time.Minute},
	}
	for i, c := range cases {
		l, err := Parse([]byte(c.edit(good())), self)
		if err != nil {
			t.Fatalf("%d：%v", i, err)
		}
		if l.Lease != c.lease || l.Poll != c.poll {
			t.Fatalf("%d：租期 %v、poll %v，要 %v、%v", i, l.Lease, l.Poll, c.lease, c.poll)
		}
	}
}

func TestParseEmptyPeersIsAList(t *testing.T) {
	s := strings.Replace(good(), good()[strings.Index(good(), `"peers"`):], `"peers": []}`, 1)
	l, err := Parse([]byte(s), self)
	if err != nil || l == nil || len(l.Peers) != 0 {
		t.Fatalf("空名单也是一份名单：%v %v", l, err)
	}
}

func TestParseRejects(t *testing.T) {
	peer := func(name, addr, k string) string {
		return fmt.Sprintf(`{"name": %q, "address": %q, "public_key": %q}`, name, addr, k)
	}
	withPeers := func(ps ...string) string {
		s := good()
		return s[:strings.Index(s, `"peers"`)] + `"peers": [` + strings.Join(ps, ",") + `]}`
	}
	many := make([]string, MaxPeers+1)
	for i := range many {
		many[i] = peer(fmt.Sprintf("n%d", i), fmt.Sprintf("10.20.0.%d", 10+i), key(byte(10+i)))
	}
	cases := map[string]string{
		"不是 JSON":          `{`,
		"版本不认识":            strings.Replace(good(), `"schema": 1`, `"schema": 2`, 1),
		"不是本机的名单":          strings.Replace(good(), `"address": "10.20.0.105"`, `"address": "10.20.0.106"`, 1),
		"没有节点名":            strings.Replace(good(), `"node": "macbook"`, `"node": ""`, 1),
		"租期是 0":            strings.Replace(good(), `"lease": 3600`, `"lease": 0`, 1),
		"租期是负的":            strings.Replace(good(), `"lease": 3600`, `"lease": -5`, 1),
		"租期是小数":            strings.Replace(good(), `"lease": 3600`, `"lease": 1.5`, 1),
		"STUN 是名字":         strings.Replace(good(), `"111.206.174.2:3478"`, `"stun.miwifi.com:3478"`, 1),
		"STUN 是 IPv6":      strings.Replace(good(), `"111.206.174.2:3478"`, `"[2001:db8::1]:3478"`, 1),
		"STUN 是私网地址":       strings.Replace(good(), `"111.206.174.2:3478"`, `"192.168.0.1:3478"`, 1),
		"STUN 是回环":         strings.Replace(good(), `"111.206.174.2:3478"`, `"127.0.0.1:3478"`, 1),
		"STUN 端口是 0":       strings.Replace(good(), `"111.206.174.2:3478"`, `"111.206.174.2:0"`, 1),
		"STUN 在 0/8":       strings.Replace(good(), `"111.206.174.2:3478"`, `"0.1.2.3:3478"`, 1),
		"STUN 在运营商 NAT 段":  strings.Replace(good(), `"111.206.174.2:3478"`, `"100.64.0.1:3478"`, 1),
		"STUN 在 198.18/15": strings.Replace(good(), `"111.206.174.2:3478"`, `"198.19.0.1:3478"`, 1),
		"STUN 在 240/4":     strings.Replace(good(), `"111.206.174.2:3478"`, `"240.0.0.1:3478"`, 1),
		"STUN 是 VPS 的公网地址": strings.Replace(good(), `"111.206.174.2:3478"`, `"203.0.113.50:3478"`, 1),
		"STUN 太多":          strings.Replace(good(), `"stun": [`, `"stun": ["1.1.1.1:1","1.1.1.2:1","1.1.1.3:1","1.1.1.4:1","1.1.1.5:1","1.1.1.6:1","1.1.1.7:1",`, 1),
		"对端是自己":            withPeers(peer("me", "10.20.0.105", key(1))),
		"对端是 VPS":          withPeers(peer("vps", "10.20.0.1", key(1))),
		"对端不在网段里":          withPeers(peer("x", "10.21.0.3", key(1))),
		"对端地址是网段地址":        withPeers(peer("x", "10.20.0.0", key(1))),
		"对端地址是广播地址":        withPeers(peer("x", "10.20.0.255", key(1))),
		"对端地址是 IPv6":       withPeers(peer("x", "2001:db8::3", key(1))),
		"两个对端同地址":          withPeers(peer("a", "10.20.0.3", key(1)), peer("b", "10.20.0.3", key(2))),
		"两个对端同钥匙":          withPeers(peer("a", "10.20.0.3", key(1)), peer("b", "10.20.0.4", key(1))),
		"两个对端同名":           withPeers(peer("a", "10.20.0.3", key(1)), peer("a", "10.20.0.4", key(2))),
		"钥匙不是 base64":      withPeers(peer("a", "10.20.0.3", "not-a-key!")),
		"钥匙不是 32 字节":       withPeers(peer("a", "10.20.0.3", base64.StdEncoding.EncodeToString(make([]byte, 31)))),
		"钥匙全是 0":           withPeers(peer("a", "10.20.0.3", base64.StdEncoding.EncodeToString(make([]byte, 32)))),
		"名字带换行":            withPeers(peer("a\nb", "10.20.0.3", key(1))),
		"对端超过 16 个":        withPeers(many...),
	}
	s := self
	s.Avoid = []netip.Addr{netip.MustParseAddr("203.0.113.50")} // VPS 的公网地址（审查低 8）
	for name, body := range cases {
		if l, err := Parse([]byte(body), s); err == nil {
			t.Errorf("%s：该拒，却读成了 %+v", name, l)
		}
	}
}

func TestListURL(t *testing.T) {
	u, err := ListURL("http://10.20.0.1:9081/client/v1/report?x=1#y")
	if err != nil || u != "http://10.20.0.1:9081/client/v1/direct" {
		t.Fatalf("%q %v", u, err)
	}
	if _, err := ListURL("ftp://10.20.0.1/"); err == nil {
		t.Fatal("ftp 该拒")
	}
}

// TestFetchOutcomes：200 且读得懂是续上；429、5xx、连不上、超时是没续上；别的（404、403、400、200 读不懂）是撤（I11）。
func TestFetchOutcomes(t *testing.T) {
	// 假服务端和测试主体共用这几个变量，要锁：超时那一项的处理函数在客户端放弃以后还在跑
	var mu sync.Mutex
	var status int
	var body string
	var sawOrigin, sawMethod string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		sawOrigin, sawMethod = r.Header.Get("Origin"), r.Method
		st, b := status, body
		mu.Unlock()
		if r.URL.Path == "/slow" {
			time.Sleep(300 * time.Millisecond)
		}
		w.WriteHeader(st)
		fmt.Fprint(w, b)
	}))
	defer srv.Close()
	c := &http.Client{Timeout: 100 * time.Millisecond}
	cases := []struct {
		status int
		body   string
		path   string
		want   Kind
	}{
		{200, good(), "/client/v1/direct", Renewed},
		{200, `{"schema":1}`, "/client/v1/direct", Withdrawn},
		{200, `<html>`, "/client/v1/direct", Withdrawn},
		{404, `{"error":"not_found"}`, "/client/v1/direct", Withdrawn},
		{403, `{"error":"unknown_source"}`, "/client/v1/direct", Withdrawn},
		{400, ``, "/client/v1/direct", Withdrawn},
		{429, `{"error":"rate"}`, "/client/v1/direct", NotRenewed},
		{503, `{"error":"agent"}`, "/client/v1/direct", NotRenewed},
		{500, ``, "/client/v1/direct", NotRenewed},
		{200, good(), "/slow", NotRenewed},
	}
	for _, x := range cases {
		mu.Lock()
		status, body = x.status, x.body
		mu.Unlock()
		o := Fetch(context.Background(), c, srv.URL+x.path, self)
		if o.Kind != x.want {
			t.Errorf("%d %q：结果 %v（%s），要 %v", x.status, x.path, o.Kind, o.Why, x.want)
		}
		if o.Why == "" {
			t.Errorf("%d：没写原因", x.status)
		}
		if (o.Kind == Renewed) != (o.List != nil) {
			t.Errorf("%d：续上才带名单", x.status)
		}
		mu.Lock()
		if sawOrigin != "" || sawMethod != http.MethodGet {
			t.Errorf("请求不对：Origin %q、方法 %q", sawOrigin, sawMethod)
		}
		mu.Unlock()
	}
	// 连不上
	ln, _ := net.Listen("tcp", "127.0.0.1:0")
	addr := ln.Addr().String()
	ln.Close()
	if o := Fetch(context.Background(), c, "http://"+addr+"/client/v1/direct", self); o.Kind != NotRenewed {
		t.Fatalf("连不上：%v", o.Kind)
	}
}

type fakeClock struct {
	wall time.Time
	mono time.Duration
}

func (f *fakeClock) Wall() time.Time     { return f.wall }
func (f *fakeClock) Mono() time.Duration { return f.mono }
func (f *fakeClock) step(wall, mono time.Duration) {
	f.wall = f.wall.Add(wall)
	f.mono += mono
}

func renewed(t *testing.T) Outcome {
	l, err := Parse([]byte(good()), self)
	if err != nil {
		t.Fatal(err)
	}
	return Outcome{Kind: Renewed, List: l, Why: "取到了"}
}

// TestLease（I11，主线 11-18）：从上次续上起最多 5 分钟（服务端给的租期更短就按它），墙上钟、单调钟各自算，
// 哪个先到算哪个；没续上不延期，撤了马上没有。
func TestLease(t *testing.T) {
	t0 := time.Date(2026, 11, 18, 12, 0, 0, 0, time.UTC)
	type step struct {
		wall, mono time.Duration
		apply      *Outcome
		want       int // 此刻有几个对端
	}
	nr := Outcome{Kind: NotRenewed, Why: "VPS 回了 503（agent）"}
	wd := Outcome{Kind: Withdrawn, Why: "404"}
	cases := map[string][]step{
		"5 分钟内一直在": {{0, 0, nil, 2}, {299 * time.Second, 299 * time.Second, nil, 2}},
		"满 5 分钟撤":  {{5 * time.Minute, 5 * time.Minute, nil, 0}},
		// macOS 睡着时单调钟不走：睡了 10 分钟，墙上钟先到
		"睡过 5 分钟": {{10 * time.Minute, time.Minute, nil, 0}},
		"墙上钟往前拨":  {{10 * time.Minute, 0, nil, 0}},
		// 墙上钟往后拨：照单调钟，5 分钟到了照样撤
		"墙上钟往后拨": {{-2 * time.Hour, 3 * time.Minute, nil, 2}, {0, 2 * time.Minute, nil, 0}},
		// 一直 503：没续上不延期，到第 5 分钟撤
		"一直 503": {{time.Minute, time.Minute, &nr, 2}, {3 * time.Minute, 3 * time.Minute, &nr, 2},
			{59 * time.Second, 59 * time.Second, &nr, 2}, {time.Second, time.Second, &nr, 0}},
		"续上了重新算": {{4 * time.Minute, 4 * time.Minute, nil, 2}, {0, 0, ptr(renewedFor(t)), 2}, {4 * time.Minute, 4 * time.Minute, nil, 2}},
		"撤了马上没有": {{time.Minute, time.Minute, &wd, 0}, {0, 0, &nr, 0}},
	}
	for name, steps := range cases {
		c := &fakeClock{wall: t0, mono: 5 * time.Second}
		b := &Book{}
		if b.Peers(c) != nil {
			t.Fatalf("%s：还没取过名单就有对端", name)
		}
		b.Apply(renewed(t), c)
		for i, s := range steps {
			c.step(s.wall, s.mono)
			if s.apply != nil {
				b.Apply(*s.apply, c)
			}
			if got := len(b.Peers(c)); got != s.want {
				t.Errorf("%s 第 %d 步：%d 个对端，要 %d", name, i, got, s.want)
			}
		}
	}
	// 服务端给的租期比 5 分钟短：按它
	l, err := Parse([]byte(strings.Replace(good(), `"lease": 3600`, `"lease": 120`, 1)), self)
	if err != nil {
		t.Fatal(err)
	}
	c := &fakeClock{wall: t0, mono: time.Second}
	b := &Book{}
	b.Apply(Outcome{Kind: Renewed, List: l}, c)
	c.step(119*time.Second, 119*time.Second)
	if len(b.Peers(c)) != 2 {
		t.Fatal("租期 2 分钟：1 分 59 秒还在")
	}
	c.step(time.Second, time.Second)
	if b.Peers(c) != nil {
		t.Fatal("租期 2 分钟：满了要撤")
	}
}

func renewedFor(t *testing.T) Outcome { return renewed(t) }
func ptr(o Outcome) *Outcome          { return &o }

// TestParseStrict（审查低 1）：JSON 后面跟着别的、同一个对象里重复的键（Go 读键不分大小写）都整份不认。
func TestParseStrict(t *testing.T) {
	cases := map[string]string{
		"后面跟着垃圾":   good() + ` {"x":1}`,
		"顶层重复的键":   strings.Replace(good(), `"lease": 3600`, `"lease": 3600, "LEASE": 60`, 1),
		"peers 重复": strings.Replace(good(), `"stun": [`, `"PEERS": [], "stun": [`, 1),
		"对端里重复的键":  strings.Replace(good(), `{"name": "pi",`, `{"name": "pi", "Name": "x",`, 1),
	}
	for name, body := range cases {
		if l, err := Parse([]byte(body), self); err == nil {
			t.Errorf("%s：该拒，却读成了 %+v", name, l)
		}
	}
}

// TestFetchNoRedirect（审查中 3）：名单口回 3xx 不跟着走（不查 DNS、不连别的主机），按撤。
func TestFetchNoRedirect(t *testing.T) {
	hit := false
	other := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { hit = true; fmt.Fprint(w, good()) }))
	defer other.Close()
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, other.URL+"/client/v1/direct", http.StatusFound)
	}))
	defer srv.Close()
	o := Fetch(context.Background(), Client(), srv.URL+"/client/v1/direct", self)
	if o.Kind != Withdrawn || hit {
		t.Fatalf("3xx：结果 %v（%s），跟过去了 %v", o.Kind, o.Why, hit)
	}
}

// TestFetchStatusBeatsBody（审查低 2）：非 200 照状态码判，正文读到一半断了也一样：404 就是撤。
func TestFetchStatusBeatsBody(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Length", "500")
		w.WriteHeader(http.StatusNotFound)
		fmt.Fprint(w, `{"error":`) // 说了 500 字节只给几个，连接一关客户端读到一半出错
	}))
	defer srv.Close()
	if o := Fetch(context.Background(), Client(), srv.URL+"/client/v1/direct", self); o.Kind != Withdrawn {
		t.Fatalf("404 正文读不全也是撤：%v（%s）", o.Kind, o.Why)
	}
}

// TestBookFetchedLocks（审查低 10）：读「哪一刻取到的」走 Book 自己的锁，和 Apply 同时跑不出竞争（-race 下跑）。
func TestBookFetchedLocks(t *testing.T) {
	var b Book
	c := &fakeClock{wall: time.Date(2026, 11, 18, 12, 0, 0, 0, time.UTC), mono: time.Second}
	l := &List{Lease: time.Hour}
	if !b.Fetched(c).IsZero() {
		t.Fatal("没取到过是零值")
	}
	var wg sync.WaitGroup
	wg.Add(1)
	go func() {
		defer wg.Done()
		for i := 0; i < 200; i++ {
			b.Apply(Outcome{Kind: Renewed, List: l}, c)
		}
	}()
	for i := 0; i < 200; i++ {
		b.Fetched(c)
	}
	wg.Wait()
	if got := b.Fetched(c); !got.Equal(c.wall) {
		t.Fatalf("取到的时刻是 %v", got)
	}
}
