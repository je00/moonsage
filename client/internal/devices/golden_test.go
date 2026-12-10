package devices

import (
	"bytes"
	"context"
	"encoding/json"
	"flag"
	"fmt"
	"net"
	"os"
	"path/filepath"
	"testing"
	"time"

	"moonsage/client/internal/ctl"
)

// 电脑版 App（moonsage-app 仓库，Z8f）的「设备」页签照控制口 devices 的回话画。这里把 moonsaged 真正发出去的那一行
// （ctl.Response{Devices: Report.JSON} 经 json.Encoder）存成样本，App 的测试、假控制口读同一批文件，两边不手敲。
// 字段改了：go test ./internal/devices -run Golden -update 重出，再拷到 App 仓库的 src-tauri/src/moonsage/testdata/。
// 名字、地址都是测试值（App 的源码包要公开）。
var update = flag.Bool("update", false, "重写 testdata 里的样本")

// 样本里 VPS 的钟、本机的钟（同 ctl 的 golden_test.go 的 t0）
var goldenT0 = time.Date(2026, 11, 17, 9, 31, 0, 0, time.UTC)

func goldenView() *View {
	now := goldenT0.Unix()
	hs := func(ago time.Duration) *int64 { v := now - int64(ago/time.Second); return &v }
	tcp := func(text string, ports ...int) Scope {
		s := Scope{Protocol: "tcp", Text: text}
		for _, p := range ports {
			s.Ports = append(s.Ports, [2]int{p, p})
		}
		return s
	}
	rng := func(text string, lo, hi int) Scope {
		return Scope{Protocol: "tcp", Ports: [][2]int{{lo, hi}}, Text: text}
	}
	all := Scope{Protocol: "all", Ports: [][2]int{}, Text: "全部协议 · 全部端口"}
	awg := func(name, addr string, on Online, scopes ...Scope) Grant {
		return Grant{Name: name, Kind: "awg", Address: addr, Relation: "one_way", Access: "partial", Scopes: scopes, Online: on}
	}
	recent := func(ago time.Duration) Online { return Online{State: "recent", LastHandshake: hs(ago)} }
	idle := func(ago time.Duration) Online { return Online{State: "idle", LastHandshake: hs(ago)} }

	desk := awg("test-desktop", "10.99.0.21", recent(20*time.Second), tcp("TCP · 22, 3389", 22, 3389))
	desk.Relation = "mutual"
	deskIn := desk
	deskIn.Scopes = []Scope{tcp("TCP · 22", 22)}
	desk.Domains = []string{"desk.moonsage.test"}
	deskIn.Domains = desk.Domains
	book := awg("mallory-macbook", "10.99.0.22", idle(2*time.Hour), tcp("TCP · 22", 22))
	book.Relation = "mutual"
	out := []Grant{
		{Name: "VPS", Kind: "vps", Address: "10.99.0.1", Relation: "one_way", Access: "full", Scopes: []Scope{all}, Online: Online{State: "hub"}},
		desk,
		awg("test-nas", "10.99.0.3", recent(2*time.Second), tcp("TCP · 22, 443", 22, 443)),
		awg("build-server", "10.99.0.24", recent(time.Minute), tcp("TCP · 22", 22)),
		awg("office-pc", "10.99.0.25", recent(40*time.Second), tcp("TCP · 22, 5900", 22, 5900)),
		awg("dev-box", "10.99.0.26", recent(5*time.Second), all),
		book,
		awg("test-vm", "10.99.0.28", idle(72*time.Hour), tcp("TCP · 22, 8080", 22, 8080)),
		awg("printer", "10.99.0.29", recent(30*time.Second), rng("TCP · 9100-9200", 9100, 9200)),
		awg("media", "10.99.0.30", recent(15*time.Second), rng("TCP · 8000-8004", 8000, 8004)),
		awg("win-srv", "10.99.0.31", recent(50*time.Second), tcp("TCP · 3389", 3389)),
		awg("old-laptop", "10.99.0.32", Online{State: "never"}, tcp("TCP · 22", 22)),
	}
	for i := 1; i <= 6; i++ {
		out = append(out, awg(fmt.Sprintf("cam-%02d", i), fmt.Sprintf("10.99.0.%d", 40+i), recent(time.Duration(10*i)*time.Second), tcp("TCP · 554", 554)))
	}
	out[0].Domains = []string{"vps.moonsage.test"}
	in := []Grant{
		deskIn,
		book,
		awg("laptop2", "10.99.0.33", recent(8*time.Second), tcp("TCP · 22", 22)),
		awg("watcher", "10.99.0.34", idle(26*time.Hour), tcp("TCP · 22", 22)),
		{Name: "phone", Kind: "vless", Relation: "one_way", Access: "partial", Scopes: []Scope{tcp("TCP · 22", 22)}, Online: Online{State: "traffic"}},
		{Name: "tablet", Kind: "vless", Relation: "one_way", Access: "partial", Scopes: []Scope{tcp("TCP · 22", 22)}, Online: Online{State: "quiet"}},
	}
	return &View{Schema: 1, Node: "z8f-test", Address: "10.99.0.2", Now: now, OnlineAvailable: true, Outbound: out, Inbound: in}
}

// goldenReport 照真的流程取一次（不探），再把实测填成固定的值：哪些这一轮测的、哪些是 moonsaged 记着的上次。
func goldenReport(t *testing.T, v *View, st ctl.Status) *Report {
	t.Helper()
	dir := t.TempDir()
	os.WriteFile(filepath.Join(dir, "pins.json"), []byte(`{"pinned": ["office-pc"]}`), 0o644)
	cache := filepath.Join(dir, "cache.json")
	SaveCache(cache, goldenView())
	env := Env{
		Status: func() (*ctl.Status, error) { return &st, nil },
		Profile: func() (ProfileFacts, error) {
			return ProfileFacts{Report: "http://10.99.0.1:9081/client/v1/report", Networks: []string{"10.99.0.0/24"}}, nil
		},
		Fetch: func(context.Context, string) (*View, error) {
			if v == nil {
				return nil, fmt.Errorf("i/o timeout")
			}
			return v, nil
		},
		Ping: func(_ context.Context, ip net.IP) (time.Duration, error) {
			if v == nil {
				return 0, ErrNoReply
			}
			return 38 * time.Millisecond, nil
		},
		Dial: func(context.Context, string) error { return nil },
		Conns: func(context.Context) (map[string][]Conn, error) {
			return map[string][]Conn{"10.99.0.3": {{Port: 22}}, "10.99.0.33": {{Port: 22, Inbound: true}}, "10.99.0.1": {{Port: 9081}}}, nil
		},
		CachePath: cache,
		PinsPath:  filepath.Join(dir, "pins.json"),
	}
	r, err := CollectWith(context.Background(), env, Options{Probe: ProbeNone})
	if err != nil {
		t.Fatal(err)
	}
	if r.View == nil || r.Stale {
		return r
	}
	ms := func(n int) time.Duration { return time.Duration(n) * time.Millisecond }
	ok := func(port, rtt int) PortResult { return PortResult{Port: port, OK: true, RTT: ms(rtt)} }
	now, before := goldenT0, goldenT0.Add(-3*time.Minute)
	set := map[string]*Measured{
		"vps:VPS":          {Ping: &PingResult{OK: true, RTT: ms(3)}, At: now},
		"awg:test-desktop": {Ports: []PortResult{ok(22, 12), {Port: 3389, Fail: "timeout"}}, At: now},
		"awg:test-nas":     {Ports: []PortResult{ok(22, 41), ok(443, 43)}, At: now},
		"awg:build-server": {Ports: []PortResult{ok(22, 63)}, At: before}, // 上次测的（moonsaged 记着）
		"awg:dev-box":      {Ping: &PingResult{OK: true, RTT: ms(8)}, At: now},
		"awg:media":        {Ports: []PortResult{ok(8000, 21), ok(8001, 22), ok(8002, 21), ok(8003, 23), ok(8004, 22)}, At: before},
		"awg:win-srv":      {Ports: []PortResult{{Port: 3389, Fail: "refused"}}, At: now},
	}
	for id, m := range set {
		if r.Plans[id].Probes() {
			r.Measured[id] = m
		}
	}
	r.Sort()
	return r
}

func goldenSamples(t *testing.T) map[string]any {
	up := ctl.Status{Node: "z8f-test", Path: "udp", UDPEntry: "主入口", Target: "10.99.0.1"}
	many := goldenReport(t, goldenView(), up)

	few := goldenView() // 设备不多：VPS 加 4 台，图上不收
	few.Outbound = few.Outbound[:5]
	few.Inbound = few.Inbound[:1]
	fewR := goldenReport(t, few, up)

	limited := goldenView() // VPS 读不到在线状态，这一轮又被限频
	for _, g := range [][]Grant{limited.Outbound, limited.Inbound} {
		for i := range g {
			if g[i].Kind != "vps" {
				g[i].Online = Online{State: "unknown"}
			}
		}
	}
	limited.OnlineAvailable = false
	limR := goldenReport(t, limited, up)
	limR.ProbeLimited = true

	tcp := up
	tcp.Path = "tcp"
	tcpR := goldenReport(t, few, tcp)

	down := up // moonsaged 判出断了：照缓存列，都写暂时看不到
	down.Down = true
	downR := goldenReport(t, goldenView(), down)

	unreachable := up // 还没判出来：设备接口连不上、探测口也不回
	unR := goldenReport(t, nil, unreachable)

	link := up
	link.LinkDown, link.Down = true, true
	linkR := goldenReport(t, goldenView(), link)

	ephemeral := goldenView() // X11：VPS 开着临时端口拦截，不受限的 dev-box 是「全部协议 · 1-49151」：ping 了，端口段不逐个探
	for _, g := range ephemeral.Outbound {
		if g.Name == "dev-box" {
			g.Scopes = []Scope{{Protocol: "all", Ports: [][2]int{{1, 49151}}, Text: "全部协议 · 1-49151"}}
			ephemeral.Outbound = []Grant{ephemeral.Outbound[0], g}
			break
		}
	}
	ephemeral.Inbound = []Grant{}
	ephR := goldenReport(t, ephemeral, up)

	empty := goldenView() // 面板上没有和本机有关的授权
	empty.Outbound, empty.Inbound = []Grant{}, []Grant{}
	emptyR := goldenReport(t, empty, up)

	reply := func(r *Report) ctl.Response {
		b, err := json.Marshal(r.JSON(""))
		if err != nil {
			t.Fatal(err)
		}
		return ctl.Response{Devices: b}
	}
	return map[string]any{
		"devices-many.json":         reply(many),
		"devices-few.json":          reply(fewR),
		"devices-tcp.json":          reply(tcpR),
		"devices-limited.json":      reply(limR),
		"devices-down.json":         reply(downR),
		"devices-unreachable.json":  reply(unR),
		"devices-link-down.json":    reply(linkR),
		"devices-empty.json":        reply(emptyR),
		"devices-ephemeral.json":    reply(ephR),
		"devices-err.json":          ctl.Response{Err: "读不到设备：VPS 回了 429（rate_limited）"},
		"devices-star.json":         ctl.Response{Msg: "已置顶：office-pc"},
		"request-devices-open.json": ctl.Request{Cmd: "devices", Probe: "open", Name: "test-desktop"},
		"request-devices-one.json":  ctl.Request{Cmd: "devices", Probe: "one", Name: "win-srv"},
		"request-devices-star.json": ctl.Request{Cmd: "devices", Star: "pin", Name: "office-pc"},
	}
}

func TestGolden(t *testing.T) {
	dir := "testdata"
	if *update {
		if err := os.MkdirAll(dir, 0o755); err != nil {
			t.Fatal(err)
		}
	}
	for name, v := range goldenSamples(t) {
		var b bytes.Buffer
		if err := json.NewEncoder(&b).Encode(v); err != nil { // 和 ctl.Serve 发的一样：一行 JSON 加换行
			t.Fatal(err)
		}
		p := filepath.Join(dir, name)
		if *update {
			if err := os.WriteFile(p, b.Bytes(), 0o644); err != nil {
				t.Fatal(err)
			}
			continue
		}
		want, err := os.ReadFile(p)
		if err != nil {
			t.Fatalf("%s：%v（先跑 go test -run Golden -update）", name, err)
		}
		if !bytes.Equal(b.Bytes(), want) {
			t.Errorf("%s 和样本不一样，字段改了就 -update 重出、再拷到 App 仓库：\n现在 %s样本 %s", name, b.Bytes(), want)
		}
	}
}

// 样本自己要说得通：很多设备那份图上要收、有端口不通、有正在连、有离线；断线那份全是暂时看不到。
func TestGoldenSamplesCoverThePage(t *testing.T) {
	s := goldenSamples(t)
	read := func(name string) map[string]any {
		var m struct {
			Devices map[string]any `json:"devices"`
		}
		b, _ := json.Marshal(s[name])
		json.Unmarshal(b, &m)
		return m.Devices
	}
	states := func(name string) map[string]int {
		n := map[string]int{}
		for _, d := range read(name)["devices"].([]any) {
			n[d.(map[string]any)["state"].(string)]++
		}
		return n
	}
	many := states("devices-many.json")
	if many["bad"] != 2 || many["off"] < 3 || many["ok"] < 10 || many["quiet"] != 1 {
		t.Errorf("很多设备：%v", many)
	}
	if d := read("devices-many.json")["devices"].([]any); d[0].(map[string]any)["name"] != "test-desktop" || d[1].(map[string]any)["name"] != "win-srv" {
		t.Errorf("端口不通的排最前：%v %v", d[0], d[1])
	}
	if down := states("devices-down.json"); down["unseen"] < 20 || len(down) != 1 {
		t.Errorf("断线：%v", down)
	}
	if l := read("devices-link-down.json"); l["line"].(map[string]any)["reason"] != "link_down" || len(l["devices"].([]any)) != 0 {
		t.Errorf("手动断开：%v", l)
	}
	if u := read("devices-unreachable.json"); u["line"].(map[string]any)["reason"] != "unreachable" || u["stale"] != true {
		t.Errorf("连不上：%v", u)
	}
}
