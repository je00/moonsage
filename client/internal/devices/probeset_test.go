package devices

import (
	"context"
	"encoding/json"
	"errors"
	"net"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"syscall"
	"testing"
	"time"

	"moonsage/client/internal/asadmin"
)

// 电脑版「设备」页签（Z8f，设计 6.6「探测守规矩」）：打开页签时只探正在连的、置顶的、选中的，其余点「重测」才探；
// 开着时定时刷只看不探。探什么还是 MakePlan，这里只管探谁。
func TestProbeSetChoosesWhoIsDialed(t *testing.T) {
	// 视图里能探的：nas（22、3389）、VPS（全范围，只 ping）；新加一台 box（在线、TCP 80）
	box := Grant{Name: "box", Kind: "awg", Address: "10.20.0.16", Relation: "one_way", Access: "partial",
		Scopes: []Scope{{Protocol: "tcp", Ports: [][2]int{{80, 80}}, Text: "TCP · 80"}}, Online: Online{State: "recent", LastHandshake: i64(now - 5)}}
	pinged := func(f *fake) bool { return f.ping["10.20.0.1"] == nil }
	for _, c := range []struct {
		name   string
		o      Options
		conns  map[string][]Conn
		pins   string
		dialed []string
		vps    bool // VPS 有没有实测（ping）
	}{
		{"none 不探", Options{Probe: ProbeNone}, nil, "", nil, false},
		{"all 全探（同命令行）", Options{Probe: ProbeAll}, nil, "", []string{"10.20.0.12:22", "10.20.0.12:3389", "10.20.0.16:80"}, true},
		{"零值同命令行", Options{}, nil, "", []string{"10.20.0.12:22", "10.20.0.12:3389", "10.20.0.16:80"}, true},
		{"one 只探选中的，不分大小写", Options{Probe: ProbeOne, Name: "BOX"}, nil, "", []string{"10.20.0.16:80"}, false},
		{"open：正在连的", Options{Probe: ProbeOpen}, map[string][]Conn{"10.20.0.12": {{Port: 22}}}, "", []string{"10.20.0.12:22", "10.20.0.12:3389"}, false},
		{"open：置顶的", Options{Probe: ProbeOpen}, nil, `{"pinned": ["box"]}`, []string{"10.20.0.16:80"}, false},
		{"open：选中的", Options{Probe: ProbeOpen, Name: "VPS"}, nil, "", nil, true},
		{"open：都没有就不探", Options{Probe: ProbeOpen}, nil, "", nil, false},
	} {
		t.Run(c.name, func(t *testing.T) {
			f := newFake()
			f.view.Outbound = append(f.view.Outbound, box)
			f.conns = c.conns
			env := f.env(t)
			if c.pins != "" {
				os.WriteFile(env.PinsPath, []byte(c.pins), 0o644)
			}
			r, err := CollectWith(context.Background(), env, c.o)
			if err != nil {
				t.Fatal(err)
			}
			if !reflect.DeepEqual(sortStrings(f.dialed), c.dialed) {
				t.Errorf("探了 %v，要 %v", f.dialed, c.dialed)
			}
			if got := r.Measured["vps:VPS"] != nil; got != c.vps || !pinged(f) {
				t.Errorf("VPS 实测 %v，要 %v", got, c.vps)
			}
			// 计划照旧给每一台：App 要写没探的为什么
			if len(r.Plans) != len(r.Entries) {
				t.Errorf("计划 %d 台，设备 %d 台", len(r.Plans), len(r.Entries))
			}
		})
	}
}

func TestParseProbe(t *testing.T) {
	for in, want := range map[string]Probe{"": ProbeNone, "none": ProbeNone, "open": ProbeOpen, "all": ProbeAll, "one": ProbeOne} {
		if got, ok := ParseProbe(in); !ok || got != want {
			t.Errorf("%q → %q %v", in, got, ok)
		}
	}
	if _, ok := ParseProbe("everything"); ok {
		t.Error("不认识的探法要拒")
	}
}

// moonsaged 记着上次的实测（主线 11-18 认可）：没探的那一轮照它给，状态、排序、结论照旧由 Report 判；
// 计划变了、离线了、过了 10 分钟就作废。
func TestMemoryKeepsTheLastMeasurement(t *testing.T) {
	f := newFake()
	f.refused[3389] = true
	env := f.env(t)
	clock := time.Now()
	mem := &Memory{Now: func() time.Time { return clock }}
	collect := func(o Options) *Report {
		t.Helper()
		o.Memory = mem
		r, err := CollectWith(context.Background(), env, o)
		if err != nil {
			t.Fatal(err)
		}
		return r
	}
	state := func(r *Report, name string) string { return r.State(Find(r.Entries, name)[0]) }

	r := collect(Options{Probe: ProbeOne, Name: "nas"})
	if state(r, "nas") != "bad" || r.Entries[0].Name != "nas" {
		t.Fatalf("先测出 3389 不通：%s", state(r, "nas"))
	}
	at := r.Measured["awg:nas"].At

	// 定时刷：不探，nas 照旧端口不通、排最前，结论照旧断在第 3 段
	f.dialed = nil
	r = collect(Options{Probe: ProbeNone})
	nas := Find(r.Entries, "nas")[0]
	if len(f.dialed) != 0 || state(r, "nas") != "bad" || r.Entries[0].Name != "nas" || !r.Measured["awg:nas"].At.Equal(at) {
		t.Fatalf("没探的那一轮：探了 %v，状态 %s，顺序 %s", f.dialed, state(r, "nas"), r.Entries[0].Name)
	}
	if v := r.Conclude(nas); v.Segment != 3 || v.Code != "ports_refused" || !reflect.DeepEqual(v.Ports, []int{3389}) {
		t.Errorf("结论 %+v", v)
	}
	// 9 分钟后还在
	clock = clock.Add(9 * time.Minute)
	if r = collect(Options{Probe: ProbeNone}); state(r, "nas") != "bad" {
		t.Errorf("9 分钟：%s", state(r, "nas"))
	}
	// 过了 10 分钟作废：在线、没探
	clock = clock.Add(2 * time.Minute)
	r = collect(Options{Probe: ProbeNone})
	if state(r, "nas") != "ok" || r.Measured["awg:nas"] != nil || r.Conclude(Find(r.Entries, "nas")[0]).Code != "not_probed" {
		t.Errorf("过期：%s %v", state(r, "nas"), r.Measured["awg:nas"])
	}

	// 计划变了（面板把 3389 撤了）：上次的作废
	clock = time.Now()
	collect(Options{Probe: ProbeOne, Name: "nas"})
	f.view.Outbound[2].Scopes = []Scope{{Protocol: "tcp", Ports: [][2]int{{22, 22}}, Text: "TCP · 22"}}
	if r = collect(Options{Probe: ProbeNone}); r.Measured["awg:nas"] != nil {
		t.Errorf("计划变了还留着：%+v", r.Measured["awg:nas"])
	}
	// 离线了：作废，回来以后也不再拿出来
	collect(Options{Probe: ProbeOne, Name: "nas"})
	f.view.Outbound[2].Online = Online{State: "idle", LastHandshake: i64(now - 600)}
	if r = collect(Options{Probe: ProbeNone}); r.Measured["awg:nas"] != nil || state(r, "nas") != "off" {
		t.Errorf("离线：%s", state(r, "nas"))
	}
	f.view.Outbound[2].Online = Online{State: "recent", LastHandshake: i64(now - 5)}
	if r = collect(Options{Probe: ProbeNone}); r.Measured["awg:nas"] != nil {
		t.Errorf("离线过的又拿出来了")
	}
}

// 手动断开（moonsage link down）不是线路断了：不问 VPS、不列旧的，不说「不是这些设备的问题」（Z8f）。
func TestLinkDownIsNotALineFault(t *testing.T) {
	f := newFake()
	env := f.env(t)
	if _, err := Collect(context.Background(), env, ""); err != nil { // 留一份缓存
		t.Fatal(err)
	}
	f.dialed = nil
	f.status.LinkDown, f.status.Down = true, true
	fetched := false
	env.Fetch = func(context.Context, string) (*View, error) { fetched = true; return nil, nil }
	r, err := Collect(context.Background(), env, "")
	if err != nil || fetched || r.View != nil || r.Line.Reason != "link_down" || len(f.dialed) != 0 {
		t.Fatalf("%v 问了 VPS %v，视图 %v，%+v", err, fetched, r.View, r.Line)
	}
	if out := r.List(); out != "内网手动断开了：连上以后再看设备（"+asadmin.Cmd("link up")+"）。\n" {
		t.Errorf("列表：%q", out)
	}
	f.status.LinkDown = false
	if r, _ := Collect(context.Background(), env, ""); r.Line.Reason != "daemon" {
		t.Errorf("隧道断了：%+v", r.Line)
	}
}

func TestConcludeCodes(t *testing.T) {
	f := newFake()
	f.refused[3389] = true
	r, err := Collect(context.Background(), f.env(t), "")
	if err != nil {
		t.Fatal(err)
	}
	for name, want := range map[string]Verdict{
		"nas":    {Segment: 3, Code: "ports_refused", Ports: []int{3389}, Refused: []int{3389}},
		"lab":    {Segment: 2, Code: "offline"},
		"laptop": {Code: "inbound_only"},
		"phone":  {Code: "vless"},
		"VPS":    {Code: "ok"},
	} {
		if got := r.Conclude(Find(r.Entries, name)[0]); !reflect.DeepEqual(got, want) {
			t.Errorf("%s：%+v，要 %+v", name, got, want)
		}
	}
	// JSON 里带上码（App 照它出字）
	b, _ := json.Marshal(r.JSON(""))
	for _, want := range []string{`"conclusion":{"segment":3,"code":"ports_refused","ports":[3389],"refused":[3389]}`, `"reason":"offline"`, `"at":"`} {
		if !strings.Contains(string(b), want) {
			t.Errorf("JSON 里没有 %s：%s", want, b)
		}
	}
	r.ProbeLimited = true
	if b, _ := json.Marshal(r.JSON("")); !strings.Contains(string(b), `"probe_limited":true`) {
		t.Errorf("限频没标出来")
	}
}

// macOS 的连接表（Z8f）：netstat -an -p tcp。地址写成「a.b.c.d.端口」，IPv6 带网卡后缀，tcp46 听在 * 上。
func TestParseNetstat(t *testing.T) {
	out := `Active Internet connections (including servers)
Proto Recv-Q Send-Q  Local Address          Foreign Address        (state)
tcp4       0      0  10.20.0.10.22          10.20.0.15.52011       ESTABLISHED
tcp4       0      0  10.20.0.10.61000       10.20.0.12.3389        ESTABLISHED
tcp4       0      0  10.20.0.10.61001       10.20.0.12.22          ESTABLISHED
tcp4       0      0  10.20.0.10.61002       10.20.0.12.22          TIME_WAIT
tcp6       0      0  ::ffff:10.20.0.10.8080 ::ffff:10.20.0.14.40000 ESTABLISHED
tcp6       0      0  fe80::1%lo0.5000       fe80::1%lo0.60000      ESTABLISHED
tcp46      0      0  *.22                   *.*                    LISTEN
tcp46      0      0  *.8080                 *.*                    LISTEN
tcp4       0      0  127.0.0.1.631          *.*                    LISTEN
`
	got, skipped := ParseNetstat(strings.NewReader(out))
	want := map[string][]Conn{
		"10.20.0.15": {{Port: 22, Inbound: true}},
		"10.20.0.12": {{Port: 3389}, {Port: 22}},
		"10.20.0.14": {{Port: 8080, Inbound: true}},
		"fe80::1":    {{Port: 60000}},
	}
	if !reflect.DeepEqual(got, want) || skipped != 0 {
		t.Fatalf("%v 跳过 %d 行", got, skipped)
	}
}

// 独立审查中 1：netstat -an 默认把长的 IPv6 地址截断（这台 Mac 上真见过「fe80::252b:d83a:.1024」），以前一行解不出就把整张
// 表作废，正在连整组没了。现在加 -l 不截断；万一还有解不出的行，只跳过那一行、记个数，别的照用。
func TestTruncatedIPv6LineOnlySkipsItself(t *testing.T) {
	out := `Active Internet connections (including servers)
Proto Recv-Q Send-Q  Local Address          Foreign Address        (state)
tcp4       0      0  10.20.0.10.61001       10.20.0.12.22          ESTABLISHED
tcp6       0      0  fe80::252b:d83a:.1024  fe80::aede:48ff:.49152 ESTABLISHED
tcp6       0      0  fe80::3c7d:9bff:fe12:4a01%utun4.1024 fe80::aede:48ff:fe00:1122%utun4.49153 ESTABLISHED
tcp4       0      0  10.20.0.10.22          10.20.0.15.52011       ESTABLISHED
tcp46      0      0  *.22                   *.*                    LISTEN
`
	got, skipped := ParseNetstat(strings.NewReader(out))
	want := map[string][]Conn{
		"10.20.0.12":                {{Port: 22}},
		"fe80::aede:48ff:fe00:1122": {{Port: 49153}},
		"10.20.0.15":                {{Port: 22, Inbound: true}},
	}
	if !reflect.DeepEqual(got, want) || skipped != 1 {
		t.Fatalf("%v 跳过 %d 行", got, skipped)
	}
	// 记个数、不带原文（独立审查低 4：原文里有本机和对方的地址）
	if msg := (&SkippedLines{N: skipped}).Error(); strings.Contains(msg, "fe80") || !strings.Contains(msg, "1 行") {
		t.Errorf("说法 %q", msg)
	}
	f := newFake()
	env := f.env(t)
	env.Conns = func(context.Context) (map[string][]Conn, error) { return got, &SkippedLines{N: skipped} }
	r, err := Collect(context.Background(), env, "")
	if err != nil || r.ConnErr != "" || r.ConnSkipped != 1 || len(r.Conns["10.20.0.12"]) != 1 {
		t.Fatalf("表照用、只记个数：%v %q %d %v", err, r.ConnErr, r.ConnSkipped, r.Conns)
	}
}

// 畸形输入（主线 11-18 定）：解不了的不报错、不卡住，读不懂的行跳过，整份读不懂就当没有正在连的。
func TestParseNetstatMalformed(t *testing.T) {
	head := "Proto Recv-Q Send-Q  Local Address          Foreign Address        (state)\n"
	good := "tcp4       0      0  10.20.0.10.61000       10.20.0.12.22          ESTABLISHED\n"
	want := map[string][]Conn{"10.20.0.12": {{Port: 22}}}
	for name, c := range map[string]struct {
		in   string
		want map[string][]Conn
	}{
		"空的":         {"", map[string][]Conn{}},
		"只有报错":       {"netstat: sysctl: net.inet.tcp.pcblist_n: Operation not permitted\n", map[string][]Conn{}},
		"没有表头的好行":    {good, map[string][]Conn{}},
		"只有表头":       {head, map[string][]Conn{}},
		"栏数不够":       {head + "tcp4 0 0 10.20.0.10.22\n" + good, want},
		"地址没有端口":     {head + "tcp4 0 0 10.20.0.10 10.20.0.13 ESTABLISHED\n" + good, want},
		"端口不是数":      {head + "tcp4 0 0 10.20.0.10.ssh 10.20.0.13.x ESTABLISHED\n" + good, want},
		"端口太大":       {head + "tcp4 0 0 10.20.0.10.70000 10.20.0.13.22 ESTABLISHED\n" + good, want},
		"地址读不懂":      {head + "tcp4 0 0 坏.22 10.20.0.13.22 ESTABLISHED\n" + good, want},
		"对方是通配":      {head + "tcp4 0 0 10.20.0.10.22 *.* ESTABLISHED\n" + good, want},
		"不是 tcp 的行":  {head + "udp4 0 0 10.20.0.10.53 10.20.0.13.53\n" + good, want},
		"不认识的状态":     {head + "tcp4 0 0 10.20.0.10.61001 10.20.0.13.22 SYN_SENT\n" + good, want},
		"二进制乱码":      {head + "\x00\xff\xfe tcp4 \x01\n" + good, want},
		"超长的一行读不下去":  {head + good + strings.Repeat("x", 200<<10) + "\n" + good, map[string][]Conn{}},
		"表头之前的好行不算":  {good + head, map[string][]Conn{}},
		"两次表头照常":     {head + good + head + good, map[string][]Conn{"10.20.0.12": {{Port: 22}, {Port: 22}}}},
		"IPv6 带网卡后缀": {head + "tcp6 0 0 fe80::1%en0.5000 fe80::2%en0.443 ESTABLISHED\n", map[string][]Conn{"fe80::2": {{Port: 443}}}},
	} {
		done := make(chan map[string][]Conn, 1)
		go func() { m, _ := ParseNetstat(strings.NewReader(c.in)); done <- m }()
		select {
		case got := <-done:
			if !reflect.DeepEqual(got, c.want) {
				t.Errorf("%s：%v，要 %v", name, got, c.want)
			}
		case <-time.After(2 * time.Second):
			t.Fatalf("%s：卡住了", name)
		}
	}
}

// 线路刚断、moonsaged 还没判出来时（Z8f 审查）：第 1 段用的是别人给的旧往返、视图来自缓存，探设备全超时。
// 不能把设备标红、也不能记下来：先现 ping 探测口，不回就是本机线路的事。
func TestTimeoutsWhileTheLineIsSilentAreNotDeviceFaults(t *testing.T) {
	f := newFake()
	env := f.env(t)
	env.LineRTT = func() (time.Duration, bool) { return 3 * time.Millisecond, true }
	mem := &Memory{}
	// 先正常测一轮，记下 nas 的实测
	if _, err := CollectWith(context.Background(), env, Options{Probe: ProbeOne, Name: "nas", Memory: mem}); err != nil {
		t.Fatal(err)
	}
	if len(mem.m) == 0 {
		t.Fatal("没记下")
	}
	// 线路断了：拨号全超时、探测口不回；视图照给（moonsaged 留着的那份）
	env.Dial = func(context.Context, string) error { return context.DeadlineExceeded }
	f.ping["10.20.0.1"] = ErrNoReply
	r, err := CollectWith(context.Background(), env, Options{Probe: ProbeAll, Memory: mem})
	if err != nil {
		t.Fatal(err)
	}
	for _, e := range r.Entries {
		if s := r.State(e); s == "bad" {
			t.Errorf("%s 标红了", e.Name)
		}
	}
	if !r.Line.Down || r.Line.Reason != "unreachable" || len(r.Measured) != 0 {
		t.Fatalf("线路 %+v，实测 %d 台", r.Line, len(r.Measured))
	}
	// 这一轮的超时不记；上次正常测的那份还留着（只在拿到新视图、计划变了或离线了时才清，独立审查低 3）
	if m := mem.m["awg:nas"].m; m == nil || len(m.Failed()) != 0 {
		t.Fatalf("记着的该是上次通的那份：%+v", m)
	}
	// 视图也取不到了：第 1 段是旧往返，不能说「线路看着是通的」，现 ping 一次再下结论
	f.fetch = errors.New("i/o timeout")
	r, err = CollectWith(context.Background(), env, Options{Probe: ProbeNone, Memory: mem})
	if err != nil || !r.Line.Down || r.Line.Reason != "unreachable" || !r.Stale {
		t.Fatalf("%v %+v", err, r.Line)
	}
	// 探测口通（真的是上报口没在跑）：照实报错
	delete(f.ping, "10.20.0.1")
	if _, err := CollectWith(context.Background(), env, Options{Probe: ProbeNone, Memory: mem}); err == nil || !strings.Contains(err.Error(), "上报口没在跑") {
		t.Fatalf("要报错：%v", err)
	}
}

// 有的探测口本来就不回 ping：这一轮第 1 段没有往返时不核，超时照算端口不通（命令行原来的样子）。
func TestTimeoutsAreDeviceFaultsWhenTheLineWasNeverPingable(t *testing.T) {
	f := newFake()
	env := f.env(t)
	f.ping["10.20.0.1"] = ErrNoReply
	env.Dial = func(_ context.Context, addr string) error {
		if strings.HasSuffix(addr, ":3389") {
			return context.DeadlineExceeded
		}
		return nil
	}
	r, err := CollectWith(context.Background(), env, Options{Probe: ProbeOne, Name: "nas"})
	if err != nil || r.Line.Down || r.State(Find(r.Entries, "nas")[0]) != "bad" {
		t.Fatalf("%v %+v", err, r.Line)
	}
}

// 限频的令牌只在真要探的时候问：open 时没有正在连、置顶、选中的，就不问。
func TestAllowIsOnlyAskedWhenSomethingWillBeProbed(t *testing.T) {
	f := newFake()
	asked := 0
	allow := func() bool { asked++; return false }
	if r, _ := CollectWith(context.Background(), f.env(t), Options{Probe: ProbeOpen, Allow: allow}); asked != 0 || r.ProbeLimited {
		t.Fatalf("没要探的也问了：%d", asked)
	}
	r, _ := CollectWith(context.Background(), f.env(t), Options{Probe: ProbeOne, Name: "nas", Allow: allow})
	if asked != 1 || !r.ProbeLimited || len(f.dialed) != 0 {
		t.Fatalf("问了 %d 次，限了 %v，探了 %v", asked, r.ProbeLimited, f.dialed)
	}
}

// 上次测的结果过了 10 分钟就作废（主线 11-18 定，钉住这个数）。
func TestMemoryExpiresAfterTenMinutes(t *testing.T) {
	if MemoryTTL != 10*time.Minute {
		t.Fatalf("MemoryTTL 是 %v，主线定的是 10 分钟", MemoryTTL)
	}
	f := newFake()
	env := f.env(t)
	measured := time.Now()
	clock := measured
	mem := &Memory{Now: func() time.Time { return clock }}
	if _, err := CollectWith(context.Background(), env, Options{Probe: ProbeOne, Name: "nas", Memory: mem}); err != nil {
		t.Fatal(err)
	}
	at := func(d time.Duration) bool {
		clock = measured.Add(d)
		r, err := CollectWith(context.Background(), env, Options{Probe: ProbeNone, Memory: mem})
		if err != nil {
			t.Fatal(err)
		}
		return r.Measured["awg:nas"] != nil
	}
	if !at(MemoryTTL - 2*time.Second) {
		t.Error("不到 10 分钟就作废了")
	}
	if at(MemoryTTL + time.Second) {
		t.Error("过了 10 分钟还给")
	}
}

// 置顶、断线缓存不跟符号链接（主线 11-18 定）：是链接当坏文件（置顶当空、照跑；缓存当没有）；写的时候换掉的是链接本身。
func TestStateFilesDoNotFollowSymlinks(t *testing.T) {
	dir := t.TempDir()
	target := filepath.Join(dir, "elsewhere.json")
	os.WriteFile(target, []byte(`{"pinned": ["nas"]}`), 0o644)
	pins := filepath.Join(dir, "pinned-devices.json")
	if err := os.Symlink(target, pins); err != nil {
		t.Skip(err)
	}
	if p, err := LoadPins(pins); err == nil || p != nil {
		t.Fatalf("链接该当坏文件：%v %v", p, err)
	}
	f := newFake()
	env := f.env(t)
	env.PinsPath = pins
	if r, err := Collect(context.Background(), env, ""); err != nil || len(r.Pins) != 0 || len(f.warned) != 1 {
		t.Fatalf("坏文件当空、记一行：%v %v %v", err, r.Pins, f.warned)
	}
	if err := SavePins(pins, Pins{"lab": true}); err != nil {
		t.Fatal(err)
	}
	if b, _ := os.ReadFile(target); string(b) != `{"pinned": ["nas"]}` {
		t.Errorf("跟着链接写到了别处：%s", b)
	}
	if fi, err := os.Lstat(pins); err != nil || !fi.Mode().IsRegular() || fi.Mode().Perm() != 0o644 {
		t.Errorf("该换成 0644 的普通文件：%v %v", fi.Mode(), err)
	}
	if p, err := LoadPins(pins); err != nil || !p["lab"] {
		t.Errorf("换上以后读得到：%v %v", p, err)
	}
	cache := filepath.Join(dir, "devices-cache.json")
	SaveCache(target, view())
	os.Symlink(target, cache)
	if LoadCache(cache) != nil {
		t.Error("缓存是链接也该当没有")
	}
}

// 拒绝连接和没有应答各有一句，两种都有时分开说（主线 11-18 看截图）；命令行和 App 是同一套码。
func TestRefusedAndSilentAreTwoThings(t *testing.T) {
	f := newFake()
	env := f.env(t)
	timeout := map[string]bool{}
	env.Dial = func(_ context.Context, addr string) error {
		if timeout[addr] {
			return context.DeadlineExceeded
		}
		if strings.HasSuffix(addr, ":3389") {
			return &net.OpError{Op: "dial", Err: os.NewSyscallError("connect", syscall.ECONNREFUSED)}
		}
		return nil
	}
	conclude := func() (Verdict, string) {
		r, err := Collect(context.Background(), env, "nas")
		if err != nil {
			t.Fatal(err)
		}
		e := Find(r.Entries, "nas")[0]
		return r.Conclude(e), r.Conclusion(e)
	}
	v, text := conclude()
	if v.Code != "ports_refused" || text != "断在第 3 段：3389 拒绝连接：对方在，端口上没有服务在听。" {
		t.Errorf("拒绝：%+v %q", v, text)
	}
	timeout["10.20.0.12:3389"], timeout["10.20.0.12:22"] = true, true
	v, text = conclude()
	if v.Code != "ports_silent" || !reflect.DeepEqual(v.Silent, []int{22, 3389}) ||
		text != "断在第 3 段：22、3389 没有应答：多半是对方防火墙没放行。" {
		t.Errorf("没应答：%+v %q", v, text)
	}
	timeout["10.20.0.12:3389"] = false
	v, text = conclude()
	if v.Code != "ports_mixed" || !reflect.DeepEqual(v.Refused, []int{3389}) || !reflect.DeepEqual(v.Silent, []int{22}) ||
		!strings.Contains(text, "3389 拒绝连接") || !strings.Contains(text, "22 没有应答") {
		t.Errorf("两种都有：%+v %q", v, text)
	}
}

// VPS 回错（429、503）不清记着的实测：撞一次限流就把上次的全清了不对（独立审查低 3）。
func TestHTTPErrorKeepsTheMemory(t *testing.T) {
	f := newFake()
	env := f.env(t)
	mem := &Memory{}
	if _, err := CollectWith(context.Background(), env, Options{Probe: ProbeOne, Name: "nas", Memory: mem}); err != nil {
		t.Fatal(err)
	}
	f.fetch = &HTTPError{Status: 429}
	if _, err := CollectWith(context.Background(), env, Options{Probe: ProbeNone, Memory: mem}); err == nil {
		t.Fatal("429 要报错")
	}
	f.fetch = nil
	r, err := CollectWith(context.Background(), env, Options{Probe: ProbeNone, Memory: mem})
	if err != nil || r.Measured["awg:nas"] == nil {
		t.Fatalf("429 以后记着的没了：%v %v", err, r.Measured)
	}
}

// 期限到了还没探完：这一轮测的都不算、不记，照记着的上次给，标 ProbeCut（独立审查中 2）。
func TestProbesCutByTheDeadlineAreNotRecorded(t *testing.T) {
	f := newFake()
	env := f.env(t)
	mem := &Memory{}
	if _, err := CollectWith(context.Background(), env, Options{Probe: ProbeOne, Name: "nas", Memory: mem}); err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 50*time.Millisecond)
	defer cancel()
	env.Dial = func(ctx context.Context, _ string) error { <-ctx.Done(); return ctx.Err() }
	r, err := CollectWith(ctx, env, Options{Probe: ProbeOne, Name: "nas", Memory: mem})
	if err != nil {
		t.Fatal(err)
	}
	nas := Find(r.Entries, "nas")[0]
	if !r.ProbeCut || r.State(nas) == "bad" || r.Line.Down {
		t.Fatalf("期限掐掉的不算：cut=%v 状态 %s 线路 %+v", r.ProbeCut, r.State(nas), r.Line)
	}
	if m := mem.m["awg:nas"].m; m == nil || len(m.Failed()) != 0 {
		t.Fatalf("记着的该是上次通的那份：%+v", m)
	}
	if b, _ := json.Marshal(r.JSON("")); !strings.Contains(string(b), `"probe_cut":true`) {
		t.Error("JSON 里没标 probe_cut")
	}
}
