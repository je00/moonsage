package devices

import (
	"context"
	"encoding/json"
	"errors"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"sync"
	"syscall"
	"testing"
	"time"

	"moonsage/client/internal/ctl"
)

const now = 1_800_000_000

func i64(v int64) *int64 { return &v }

// view 照服务端 lib/server_kit_client_peers.py 的回应写：nas 双向、端口 22 和 3389 加一段；lab 离线；VPS 全范围；
// phone 是 VLESS，只能访问本机；laptop 在线、只能访问本机。
func view() *View {
	tcp := func(text string, r ...[2]int) Scope { return Scope{Protocol: "tcp", Ports: r, Text: text} }
	all := Scope{Protocol: "all", Ports: [][2]int{}, Text: "全部协议 · 全部端口"}
	nas := Grant{Name: "nas", Kind: "awg", Address: "10.20.0.12", Relation: "mutual", Access: "partial",
		Scopes:  []Scope{tcp("TCP · 22, 3389, 8000-8010", [2]int{22, 22}, [2]int{3389, 3389}, [2]int{8000, 8010})},
		Domains: []string{"nas.example.test"}, Online: Online{State: "recent", LastHandshake: i64(now - 12)}}
	nasIn := nas
	nasIn.Access, nasIn.Scopes = "full", []Scope{all}
	return &View{Schema: 1, Node: "desk", Address: "10.20.0.10", Now: now, OnlineAvailable: true,
		Outbound: []Grant{
			{Name: "VPS", Kind: "vps", Address: "10.20.0.1", Relation: "one_way", Access: "full", Scopes: []Scope{all}, Online: Online{State: "hub"}},
			{Name: "lab", Kind: "awg", Address: "10.20.0.14", Relation: "one_way", Access: "partial", Scopes: []Scope{tcp("TCP · 22", [2]int{22, 22})},
				Online: Online{State: "idle", LastHandshake: i64(now - 7200)}},
			nas,
		},
		Inbound: []Grant{
			{Name: "laptop", Kind: "awg", Address: "10.20.0.15", Relation: "one_way", Access: "partial", Scopes: []Scope{tcp("TCP · 22", [2]int{22, 22})},
				Online: Online{State: "recent", LastHandshake: i64(now - 30)}},
			nasIn,
			{Name: "phone", Kind: "vless", Relation: "one_way", Access: "partial", Scopes: []Scope{tcp("TCP · 22", [2]int{22, 22})}, Online: Online{State: "quiet"}},
		}}
}

type fake struct {
	mu      sync.Mutex
	status  ctl.Status
	view    *View
	fetch   error
	ping    map[string]error
	refused map[int]bool
	dialed  []string
	conns   map[string][]Conn
	nets    []string
	warned  []string
}

func (f *fake) env(t *testing.T) Env {
	dir := t.TempDir()
	return Env{
		Status: func() (*ctl.Status, error) { s := f.status; return &s, nil },
		Profile: func() (ProfileFacts, error) {
			return ProfileFacts{Report: "http://10.20.0.1:9081/client/v1/report", Networks: f.nets}, nil
		},
		Fetch: func(_ context.Context, url string) (*View, error) {
			if url != "http://10.20.0.1:9081/client/v1/peers" {
				t.Errorf("地址 %s", url)
			}
			return f.view, f.fetch
		},
		Ping: func(_ context.Context, ip net.IP) (time.Duration, error) {
			if err := f.ping[ip.String()]; err != nil {
				return 0, err
			}
			return 3 * time.Millisecond, nil
		},
		Dial: func(_ context.Context, addr string) error {
			f.mu.Lock()
			f.dialed = append(f.dialed, addr)
			f.mu.Unlock()
			if _, port, _ := net.SplitHostPort(addr); port == "3389" && f.refused[3389] {
				return &net.OpError{Op: "dial", Err: os.NewSyscallError("connect", syscall.ECONNREFUSED)}
			}
			return nil
		},
		Conns:     func(context.Context) (map[string][]Conn, error) { return f.conns, nil },
		CachePath: filepath.Join(dir, "cache.json"),
		PinsPath:  filepath.Join(dir, "devices.json"),
		Warn:      func(s string) { f.warned = append(f.warned, s) },
	}
}

func newFake() *fake {
	return &fake{status: ctl.Status{Node: "desk", Path: "udp", UDPEntry: "main", Target: "10.20.0.1"}, view: view(),
		ping: map[string]error{}, refused: map[int]bool{}, nets: []string{"10.20.0.0/24"}}
}

func TestPlanFollowsTheProbeRules(t *testing.T) {
	_, awg, _ := net.ParseCIDR("10.20.0.0/24")
	nets := []*net.IPNet{awg}
	online := Online{State: "recent"}
	entry := func(on Online, out []Scope) *Entry {
		e := &Entry{Grant: Grant{Name: "x", Kind: "awg", Address: "10.20.0.9", Online: on}}
		if out != nil {
			e.Out = &Grant{Scopes: out}
		}
		return e
	}
	single := func(ports ...int) Scope {
		s := Scope{Protocol: "tcp"}
		for _, p := range ports {
			s.Ports = append(s.Ports, [2]int{p, p})
		}
		return s
	}
	for _, c := range []struct {
		name string
		e    *Entry
		want Plan
	}{
		{"单个端口加一段", entry(online, []Scope{{Protocol: "tcp", Ports: [][2]int{{22, 22}, {8000, 8010}}}}), Plan{Ports: []int{22}, Ranges: true}},
		{"每台最多 5 个", entry(online, []Scope{single(1, 2, 3, 4, 5, 6, 7)}), Plan{Ports: []int{1, 2, 3, 4, 5}, Skipped: 2}},
		{"全范围只 ping", entry(online, []Scope{{Protocol: "all"}}), Plan{Ping: true}},
		// X11：临时端口拦截开着时不受限的一对是「全部协议 · 1-49151」：照样 ping，端口段照 TCP 的规则
		{"全部协议带长段：ping，段不逐个探", entry(online, []Scope{{Protocol: "all", Ports: [][2]int{{1, 49151}}}}), Plan{Ping: true, Ranges: true}},
		{"全部协议带短段：ping，短段逐个探", entry(online, []Scope{{Protocol: "all", Ports: [][2]int{{22, 23}}}}), Plan{Ping: true, Ports: []int{22, 23}}},
		{"另有不带段的全部协议：只 ping", entry(online, []Scope{{Protocol: "all", Ports: [][2]int{{1, 49151}}}, {Protocol: "all"}}), Plan{Ping: true}},
		{"端口段不逐个探", entry(online, []Scope{{Protocol: "tcp", Ports: [][2]int{{1, 65535}}}}), Plan{Ranges: true, Why: "范围授权，不逐个探", Reason: "ranges"}},
		{"UDP 不探", entry(online, []Scope{{Protocol: "udp", Ports: [][2]int{{53, 53}}}}), Plan{UDP: true, Why: "只授权了 UDP 端口，不探", Reason: "udp_only"}},
		{"看不懂的不探", entry(online, []Scope{{Protocol: "unknown"}}), Plan{Why: "授权范围看不懂，不探", Reason: "unknown_scope"}},
		{"离线不探", entry(Online{State: "idle"}, []Scope{single(22)}), Plan{Why: "离线，不探", Reason: "offline"}},
		{"看不出在线不探", entry(Online{State: "unknown"}, []Scope{single(22)}), Plan{Why: "看不出在不在线，不探", Reason: "online_unknown"}},
		{"只能它访问本机", entry(online, nil), Plan{Why: "只能它访问本机，不探", Reason: "inbound_only"}},
	} {
		if got := MakePlan(c.e, nets); !reflect.DeepEqual(got, c.want) {
			t.Errorf("%s：%+v，要 %+v", c.name, got, c.want)
		}
	}
	noAddr := entry(Online{State: "hub"}, []Scope{single(22)})
	noAddr.Address = ""
	if got := MakePlan(noAddr, nets); got.Why != "没有内网地址，不探" {
		t.Errorf("没有地址：%+v", got)
	}
	// VPS 给的地址不在档案的内网网段里（回环、公网），或档案里没有网段：都不探
	for _, addr := range []string{"127.0.0.1", "203.0.113.7", "10.20.1.5"} {
		e := entry(online, []Scope{single(22)})
		e.Address = addr
		if got := MakePlan(e, nets); got.Why != "地址不在内网网段，不探" {
			t.Errorf("%s：%+v", addr, got)
		}
	}
	if got := MakePlan(entry(online, []Scope{single(22)}), nil); got.Why != "地址不在内网网段，不探" {
		t.Errorf("没有网段：%+v", got)
	}
}

// 老板 11-17 定（Z10b）：连号、不超过 5 个端口的短段当单个端口逐个探，更长的段照旧不探；每台最多 5 个照旧。
func TestShortRangesAreProbedPortByPort(t *testing.T) {
	_, awg, _ := net.ParseCIDR("10.20.0.0/24")
	nets := []*net.IPNet{awg}
	tcp := func(r ...[2]int) Scope { return Scope{Protocol: "tcp", Ports: r} }
	one := func(p int) [2]int { return [2]int{p, p} }
	tooLong := "范围授权，不逐个探"
	for _, c := range []struct {
		name   string
		scopes []Scope
		want   Plan
	}{
		{"单个端口", []Scope{tcp(one(22))}, Plan{Ports: []int{22}}},
		{"2 个的短段", []Scope{tcp([2]int{8022, 8023})}, Plan{Ports: []int{8022, 8023}}},
		{"正好 5 个", []Scope{tcp([2]int{8000, 8004})}, Plan{Ports: []int{8000, 8001, 8002, 8003, 8004}}},
		{"6 个的段不探", []Scope{tcp([2]int{8000, 8005})}, Plan{Ranges: true, Why: tooLong, Reason: "ranges"}},
		{"不连号的单个端口和短段混排，照授权的顺序", []Scope{tcp(one(3389), [2]int{8022, 8023}, one(22), [2]int{9000, 9010})},
			Plan{Ports: []int{3389, 8022, 8023, 22}, Ranges: true}},
		{"段和单个端口重叠去重", []Scope{tcp(one(22), [2]int{20, 24}, one(23))}, Plan{Ports: []int{22, 20, 21, 23, 24}}},
		{"跨两条授权重叠也去重", []Scope{tcp(one(22)), tcp([2]int{21, 23}), tcp(one(22))}, Plan{Ports: []int{22, 21, 23}}},
		{"短段展开后照样每台最多 5 个", []Scope{tcp(one(22), [2]int{8000, 8004})}, Plan{Ports: []int{22, 8000, 8001, 8002, 8003}, Skipped: 1}},
		{"重复的不占名额、不算没探", []Scope{tcp([2]int{1, 5}, [2]int{3, 4}, one(6), one(6), one(2))}, Plan{Ports: []int{1, 2, 3, 4, 5}, Skipped: 1}},
		{"长段里有单个端口：单个的照探", []Scope{tcp(one(8005), [2]int{8000, 8010})}, Plan{Ports: []int{8005}, Ranges: true}},
		{"端口号不对的不探", []Scope{tcp(one(0), [2]int{30, 20}, [2]int{65534, 65536})}, Plan{Why: "授权范围看不懂，不探", Reason: "unknown_scope"}},
	} {
		e := &Entry{Grant: Grant{Name: "x", Kind: "awg", Address: "10.20.0.9", Online: Online{State: "recent"}}, Out: &Grant{Scopes: c.scopes}}
		if got := MakePlan(e, nets); !reflect.DeepEqual(got, c.want) {
			t.Errorf("%s：%+v，要 %+v", c.name, got, c.want)
		}
	}
	// 短段也只探档案 awg.allowed_ips 网段里的地址
	for _, addr := range []string{"127.0.0.1", "203.0.113.7", "10.20.1.5"} {
		e := &Entry{Grant: Grant{Name: "x", Kind: "awg", Address: addr, Online: Online{State: "recent"}},
			Out: &Grant{Scopes: []Scope{tcp([2]int{8022, 8023})}}}
		if got := MakePlan(e, nets); !reflect.DeepEqual(got, Plan{Why: "地址不在内网网段，不探", Reason: "outside_network"}) {
			t.Errorf("%s：%+v", addr, got)
		}
	}
}

// X11：全部协议带端口段（「全部协议 · 1-49151」）照样 ping，端口段不逐个探；端口一栏不说「全范围授权，只 ping」
func TestAllProtocolsWithRangesPingsAndSaysSo(t *testing.T) {
	f := newFake()
	f.view.Outbound[2].Scopes = []Scope{{Protocol: "all", Ports: [][2]int{{1, 49151}}, Text: "全部协议 · 1-49151"}}
	r, err := Collect(context.Background(), f.env(t), "nas")
	if err != nil {
		t.Fatal(err)
	}
	if len(f.dialed) != 0 {
		t.Fatalf("端口段不该逐个探，探了 %v", f.dialed)
	}
	nas := Find(r.Entries, "nas")[0]
	if s := r.PortText(nas); !strings.HasPrefix(s, "ping 通") || strings.Contains(s, "只 ping") || !strings.HasSuffix(s, "；端口段不逐个探") {
		t.Errorf("端口实测 %q", s)
	}
	if s := GrantText(nas); !strings.HasPrefix(s, "我→它 全部协议 · 1-49151；") {
		t.Errorf("授权一栏 %q", s)
	}
}

func TestShortRangeIsDialedAndShownPortByPort(t *testing.T) {
	f := newFake()
	f.view.Outbound[2].Scopes = []Scope{{Protocol: "tcp", Ports: [][2]int{{22, 22}, {8022, 8023}, {9000, 9010}},
		Text: "TCP · 22, 8022-8023, 9000-9010"}}
	r, err := Collect(context.Background(), f.env(t), "nas")
	if err != nil {
		t.Fatal(err)
	}
	if want := []string{"10.20.0.12:22", "10.20.0.12:8022", "10.20.0.12:8023"}; !reflect.DeepEqual(sortStrings(f.dialed), want) {
		t.Fatalf("探了 %v", f.dialed)
	}
	nas := Find(r.Entries, "nas")[0]
	if s := r.PortText(nas); !strings.Contains(s, "8022 通") || !strings.Contains(s, "8023 通") || !strings.HasSuffix(s, "；端口段不逐个探") {
		t.Errorf("端口实测 %q", s)
	}
}

func TestListSortsBadFirstAndOnlyProbesOnlineOutbound(t *testing.T) {
	f := newFake()
	f.refused[3389] = true
	f.conns = map[string][]Conn{"10.20.0.15": {{Port: 22, Inbound: true}}}
	env := f.env(t)
	os.WriteFile(env.PinsPath, []byte(`{"pinned": ["lab"]}`), 0o644)
	r, err := Collect(context.Background(), env, "")
	if err != nil {
		t.Fatal(err)
	}
	var order []string
	for _, e := range r.Entries {
		order = append(order, e.Name+"="+r.State(e))
	}
	// 端口不通 → 正在连 → 置顶 → 在线 → 其余；离线的 lab 不标红；phone（VLESS）没流量，排在在线的 VPS 后面
	if want := []string{"nas=bad", "laptop=ok", "lab=off", "VPS=ok", "phone=quiet"}; !reflect.DeepEqual(order, want) {
		t.Fatalf("顺序 %v", order)
	}
	// 只探在线、本机可访问的：nas 的 22、3389（端口段不探），VPS 全范围只 ping；lab 离线、laptop 只能访问本机
	if want := []string{"10.20.0.12:22", "10.20.0.12:3389"}; !reflect.DeepEqual(sortStrings(f.dialed), want) {
		t.Fatalf("探了 %v", f.dialed)
	}
	out := r.List()
	for _, want := range []string{"本机 desk → VPS：UDP 主入口 · 3 毫秒", "设备 5 台：我可访问 3 · 可访问我 3",
		"22 通 不到 1 毫秒；3389 拒绝；端口段不逐个探", "ping 通 3 毫秒（全范围授权，只 ping）", "离线 · 上次握手 2 小时前",
		"lab ★", "它→本机 :22", "我→它 TCP · 22, 3389, 8000-8010；它→我 全部协议 · 全部端口", "VLESS · 没流量"} {
		if !strings.Contains(out, want) {
			t.Errorf("列表里没有 %q：\n%s", want, out)
		}
	}
	nas := Find(r.Entries, "NAS")[0]
	if c := r.Conclusion(nas); !strings.HasPrefix(c, "断在第 3 段：3389 拒绝连接") {
		t.Errorf("结论 %q", c)
	}
	detail := r.Detail(nas)
	for _, want := range []string{"nas（AWG · 10.20.0.12 · nas.example.test） ↔ 双向", "1. 本机 → VPS：UDP 主入口 · 3 毫秒",
		"2. VPS → 对方：在线，握手 12 秒前", "3. 对方的端口：22 通", "我可访问它：TCP · 22, 3389, 8000-8010"} {
		if !strings.Contains(detail, want) {
			t.Errorf("路径里没有 %q：\n%s", want, detail)
		}
	}
	lab := Find(r.Entries, "lab")[0]
	if c := r.Conclusion(lab); !strings.HasPrefix(c, "断在第 2 段：对方离线（上次握手 2 小时前）") {
		t.Errorf("离线的结论 %q", c)
	}
	if b, err := json.Marshal(r.JSON("nas")); err != nil || !strings.Contains(string(b), `"state":"bad"`) {
		t.Errorf("JSON %s %v", b, err)
	}
}

func TestBrokenPinsOrForeignAddressesDoNotStopTheCommand(t *testing.T) {
	f := newFake()
	f.view.Outbound[2].Address = "127.0.0.1" // VPS 给错了：nas 指到回环上
	env := f.env(t)
	os.WriteFile(env.PinsPath, []byte("{坏了"), 0o644)
	r, err := Collect(context.Background(), env, "")
	if err != nil || len(f.warned) != 1 || !strings.Contains(f.warned[0], "当作没置顶") || len(r.Pins) != 0 {
		t.Fatalf("%v 记了 %v", err, f.warned)
	}
	if len(f.dialed) != 0 || r.Plans["awg:nas"].Why != "地址不在内网网段，不探" {
		t.Fatalf("探了 %v，计划 %+v", f.dialed, r.Plans["awg:nas"])
	}
}

func TestSelectedDeviceIsTheOnlyOneProbed(t *testing.T) {
	f := newFake()
	r, err := Collect(context.Background(), f.env(t), "nas")
	if err != nil || len(f.dialed) != 2 || r.Measured["vps:VPS"] != nil {
		t.Fatalf("%v 探了 %v，VPS %v", err, f.dialed, r.Measured["vps:VPS"])
	}
	if c := r.Conclusion(Find(r.Entries, "nas")[0]); c != "三段都通（探过的端口都通；端口段、UDP、多出来的端口没逐个探）。" {
		t.Errorf("结论 %q", c)
	}
}

func TestLineDownIsReportedOnceAndNothingIsRed(t *testing.T) {
	f := newFake()
	env := f.env(t)
	if _, err := Collect(context.Background(), env, ""); err != nil { // 先取到一次，留下缓存
		t.Fatal(err)
	}
	f.dialed = nil
	f.status.Down = true
	r, err := Collect(context.Background(), env, "")
	if err != nil {
		t.Fatal(err)
	}
	out := r.List()
	if strings.Count(out, "本机到 VPS 断了") != 1 || strings.Contains(out, "端口不通") || strings.Contains(out, "离线") ||
		strings.Count(out, "暂时看不到") < 5 || len(f.dialed) != 0 {
		t.Fatalf("断线时：\n%s\n探了 %v", out, f.dialed)
	}
	if c := r.Conclusion(Find(r.Entries, "nas")[0]); !strings.HasPrefix(c, "断在第 1 段") {
		t.Errorf("结论 %q", c)
	}
	// moonsaged 还没判出来：设备接口连不上、探测口也不回，同样当断了
	f.status.Down, f.fetch, f.ping["10.20.0.1"] = false, errors.New("i/o timeout"), ErrNoReply
	if r, err := Collect(context.Background(), env, ""); err != nil || !r.Line.Down || !r.Stale {
		t.Fatalf("%v %+v", err, r)
	}
	// 探测口通、只是设备接口连不上：不是线路的事，照实报错
	delete(f.ping, "10.20.0.1")
	if _, err := Collect(context.Background(), env, ""); err == nil || !strings.Contains(err.Error(), "上报口没在跑") {
		t.Fatalf("要报错：%v", err)
	}
	// 没有缓存时只有那一句
	os.Remove(env.CachePath)
	f.status.Down = true
	r, _ = Collect(context.Background(), env, "")
	if out := r.List(); !strings.Contains(out, "还没取到过设备列表") || strings.Contains(out, "设备 ") {
		t.Errorf("没缓存：\n%s", out)
	}
}

func TestFetchGoesDirectAndExplainsRefusals(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != PeersPath || r.Header.Get("Origin") != "" {
			t.Errorf("请求 %s %v", r.URL, r.Header)
		}
		if r.URL.Query().Get("x") == "403" {
			w.WriteHeader(http.StatusForbidden)
			w.Write([]byte(`{"error": "unknown_source"}`))
			return
		}
		json.NewEncoder(w).Encode(view())
	}))
	defer srv.Close()
	t.Setenv("HTTP_PROXY", "http://127.0.0.1:1") // 走了代理就连不上
	v, err := Fetch(context.Background(), Client(), srv.URL+PeersPath)
	if err != nil || len(v.Outbound) != 3 || *v.Outbound[2].Online.LastHandshake != now-12 {
		t.Fatalf("%v %+v", err, v)
	}
	_, err = Fetch(context.Background(), Client(), srv.URL+PeersPath+"?x=403")
	var he *HTTPError
	if !errors.As(err, &he) || !strings.Contains(err.Error(), "认不出这台设备") {
		t.Fatalf("%v", err)
	}
	if u, err := PeersURL("http://10.20.0.1:9081/client/v1/report?a=1"); err != nil || u != "http://10.20.0.1:9081/client/v1/peers" {
		t.Errorf("%s %v", u, err)
	}
	if _, err := PeersURL("ftp://x/"); err == nil {
		t.Error("ftp 也认了")
	}
}

func TestConnectionTableSeparatesInboundAndOutbound(t *testing.T) {
	dir := t.TempDir()
	os.MkdirAll(filepath.Join(dir, "net"), 0o755)
	head := "  sl  local_address rem_address   st tx_queue rx_queue tr tm->when retrnsmt   uid  timeout inode\n"
	// 本机听 22；10.20.0.12 连着本机的 22；本机连着 10.20.0.13 的 445
	tcp := head + "   0: 00000000:0016 00000000:0000 0A 00000000:00000000 00:00000000 00000000     0        0 1\n" +
		"   1: 0A00140A:0016 0C00140A:D431 01 00000000:00000000 00:00000000 00000000     0        0 2\n" +
		"   2: 0A00140A:C350 0D00140A:01BD 01 00000000:00000000 00:00000000 00000000     0        0 3\n"
	// 听在 :: 上的 8080 收的 IPv4 连接（::ffff:10.20.0.14）
	tcp6 := head + "   0: 00000000000000000000000000000000:1F90 00000000000000000000000000000000:0000 0A 0 0 0 0 0 4\n" +
		"   1: 0000000000000000FFFF00000A00140A:1F90 0000000000000000FFFF00000E00140A:9C40 01 0 0 0 0 0 5\n"
	os.WriteFile(filepath.Join(dir, "net", "tcp"), []byte(tcp), 0o644)
	os.WriteFile(filepath.Join(dir, "net", "tcp6"), []byte(tcp6), 0o644)
	got, err := Connections(dir)
	want := map[string][]Conn{"10.20.0.12": {{Port: 22, Inbound: true}}, "10.20.0.13": {{Port: 445}},
		"10.20.0.14": {{Port: 8080, Inbound: true}}}
	if err != nil || !reflect.DeepEqual(got, want) {
		t.Fatalf("%v %v", got, err)
	}
	if _, err := Connections(filepath.Join(dir, "none")); !errors.Is(err, ErrNoConnTable) {
		t.Errorf("读不到时 %v", err)
	}
}

func TestPinsAndTableWidth(t *testing.T) {
	path := filepath.Join(t.TempDir(), "etc", "devices.json")
	if err := SavePins(path, Pins{"nas": true, "lab": false}); err != nil {
		t.Fatal(err)
	}
	if p, err := LoadPins(path); err != nil || !reflect.DeepEqual(p, Pins{"nas": true}) {
		t.Fatalf("%v %v", p, err)
	}
	out := table([][]string{{"状态", "设备"}, {"可用", "nas"}, {"端口不通", "x"}})
	lines := strings.Split(out, "\n")
	if width(lines[1][:strings.Index(lines[1], "nas")]) != width(lines[0][:strings.Index(lines[0], "设备")]) {
		t.Errorf("没对齐：\n%s", out)
	}
}

func sortStrings(s []string) []string {
	c := append([]string(nil), s...)
	for i := range c {
		for j := i + 1; j < len(c); j++ {
			if c[j] < c[i] {
				c[i], c[j] = c[j], c[i]
			}
		}
	}
	return c
}

// TestClientDoesNotFollowRedirect（Z13c 审查中 3）：设备视图回 3xx 不跟着走。
func TestClientDoesNotFollowRedirect(t *testing.T) {
	hit := false
	other := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { hit = true }))
	defer other.Close()
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, other.URL+"/client/v1/peers", http.StatusFound)
	}))
	defer srv.Close()
	_, err := Fetch(context.Background(), Client(), srv.URL+"/client/v1/peers")
	var he *HTTPError
	if !errors.As(err, &he) || he.Status != http.StatusFound || hit {
		t.Fatalf("3xx 不跟：%v，跟过去了 %v", err, hit)
	}
}
