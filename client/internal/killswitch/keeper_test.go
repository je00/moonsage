package killswitch

import (
	"errors"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
	"time"

	"moonsage/client/internal/ctl"
)

// 假的系统那头：pf、进程表、网卡都在内存里，记下每次调了什么。照 sys_darwin.go 的真件回（pfctl 成功不出声、失败回错）。
type fakeSys struct {
	calls    []string
	rules    string // anchor 里现在的规则（Load 设、Flush 清；被人清了就是空）
	pfOn     bool
	anchorPt bool
	loadErr  error
	flushErr error // 撤不掉（pfctl 超时、失败）：规则照留
	stErr    error // 清不了状态表
	relErr   error // 还不了令牌
	procs    []Proc
	tunnels  []string
	other    string
	tokens   int
	tables   map[string][]string // pf 表里现在的地址（Load 时照规则里的定义清空）
	tableErr error
}

func (f *fakeSys) SetTable(name string, addrs []string) error {
	f.call("table " + name + " " + strings.Join(addrs, ","))
	if f.tableErr != nil {
		return f.tableErr
	}
	if f.tables == nil {
		f.tables = map[string][]string{}
	}
	f.tables[name] = addrs
	return nil
}

func (f *fakeSys) call(s string)          { f.calls = append(f.calls, s) }
func (f *fakeSys) Render(in Input) string { return Rules(in) }
func (f *fakeSys) Load(in Input) error {
	f.call("load")
	if f.loadErr != nil {
		return f.loadErr
	}
	f.rules, f.tables = Rules(in), nil // 规则里定义的表照定义清空（<direct> 定义成空的）
	return nil
}
func (f *fakeSys) Flush() error {
	f.call("flush")
	if f.flushErr != nil {
		return f.flushErr
	}
	f.rules = ""
	return nil
}
func (f *fakeSys) FlushStates() error { f.call("flush-states"); return f.stErr }
func (f *fakeSys) PFEnabled() (bool, error) {
	return f.pfOn, nil
}
func (f *fakeSys) EnablePF() (string, error) {
	f.call("enable-pf")
	f.pfOn = true
	f.tokens++
	return "tok" + strings.Repeat("1", f.tokens), nil
}
func (f *fakeSys) ReleasePF(t string) error   { f.call("release " + t); return f.relErr }
func (f *fakeSys) AnchorPoint() (bool, error) { return f.anchorPt, nil }
func (f *fakeSys) ReloadMain() error          { f.call("reload-main"); f.anchorPt = true; return nil }
func (f *fakeSys) Present() (bool, error) {
	return strings.HasSuffix(strings.TrimSpace(f.rules), "block return out quick all"), nil
}
func (f *fakeSys) Other() string               { return f.other }
func (f *fakeSys) Tunnels() ([]string, error)  { return f.tunnels, nil }
func (f *fakeSys) Procs(names []string) []Proc { return f.procs }
func (f *fakeSys) Proc(pid int) (Proc, bool) {
	for _, p := range f.procs {
		if p.PID == pid {
			return p, true
		}
	}
	return Proc{}, false
}
func (f *fakeSys) Egress() string   { return "utun1024" }
func (f *fakeSys) Physical() string { return "en0" }

func (f *fakeSys) take() string { s := strings.Join(f.calls, " "); f.calls = nil; return s }

var (
	k0   = time.Date(2026, 11, 18, 9, 0, 0, 0, time.UTC)
	core = Proc{PID: 4321, Comm: "verge-mihomo", Path: "/Applications/MoonSage.app/Contents/MacOS/verge-mihomo", Start: k0.Add(-time.Hour)}
	root = ctl.Request{Cmd: "killswitch", PeerUID: 0}
	user = ctl.Request{Cmd: "killswitch", PeerUID: 501}
)

type rig struct {
	t    *testing.T
	sys  *fakeSys
	k    *Keeper
	dir  string
	logs []string
	pins []map[string]string
}

func newRig(t *testing.T, state string) *rig {
	r := &rig{t: t, sys: &fakeSys{pfOn: true, anchorPt: true, tunnels: []string{"utun0", "utun3", "utun1025"}}, dir: t.TempDir()}
	if state != "" {
		os.WriteFile(filepath.Join(r.dir, "killswitch.json"), []byte(state), 0o600)
	}
	r.k = &Keeper{Sys: r.sys, StatePath: filepath.Join(r.dir, "killswitch.json"), AllowPath: filepath.Join(r.dir, "killswitch-allow.conf"),
		Names: []string{"verge-mihomo", "verge-mihomo-alpha"}, AWG: []string{"10.99.0.0/24"},
		Log: func(s string) { r.logs = append(r.logs, s) }, OnPins: func(m map[string]string) { r.pins = append(r.pins, m) }}
	return r
}

func (r *rig) logged(sub string) bool {
	for _, l := range r.logs {
		if strings.Contains(l, sub) {
			return true
		}
	}
	return false
}

func (r *rig) disk() Disk {
	d, _ := loadDisk(r.k.StatePath)
	return d
}

const on = `{"enabled":true}`

// K3：起来时照状态文件。没有文件就是关着：不加载规则（anchor 清一次，以防上次留下的）；读不懂当开着、记一行。
func TestKeeperStart(t *testing.T) {
	r := newRig(t, "")
	r.k.Start(k0)
	if got := r.sys.take(); got != "flush" || r.sys.rules != "" {
		t.Fatalf("没有状态文件：%q", got)
	}
	if s := r.k.Status(k0); s.State != ctl.KSOff || s.Rules != ctl.KSRulesNone {
		t.Fatalf("%+v", s)
	}

	r = newRig(t, "{坏的")
	r.k.Start(k0)
	if !strings.Contains(r.sys.rules, "block return out quick all") || !r.logged("读不懂") {
		t.Fatalf("读不懂要当开着：%q %q", r.sys.rules, r.logs)
	}

	r = newRig(t, on) // 开着、内核不在：B，清状态表
	r.k.Start(k0)
	if got := r.sys.take(); got != "load flush-states" || strings.Contains(r.sys.rules, "user root") {
		t.Fatalf("内核不在：%q\n%s", got, r.sys.rules)
	}
	r = newRig(t, on) // 开着、内核在：A
	r.sys.procs = []Proc{core}
	r.k.Start(k0)
	if got := r.sys.take(); got != "load" || !strings.Contains(r.sys.rules, "user root keep state") {
		t.Fatalf("内核在：%q\n%s", got, r.sys.rules)
	}
	// 规则里有 utun0–15 以外的网卡、内网网段那两行
	if !strings.Contains(r.sys.rules, "utun15 utun1025 }") || !strings.Contains(r.sys.rules, "table <awg> persist { 10.99.0.0/24 }") {
		t.Fatalf("规则：\n%s", r.sys.rules)
	}
}

// K3：内核没了，同一轮换成 B 并清状态表；PID 被复用（起始时刻变了）也算没了；之后又起来就换回 A。
func TestKeeperCoreComesAndGoes(t *testing.T) {
	r := newRig(t, on)
	r.sys.procs = []Proc{core}
	r.k.Start(k0)
	r.sys.take()
	r.k.Tick(k0.Add(500 * time.Millisecond))
	if got := r.sys.take(); got != "" {
		t.Fatalf("没变不重载：%q", got)
	}
	r.sys.procs = nil
	r.k.Tick(k0.Add(time.Second))
	if got := r.sys.take(); got != "load flush-states" || strings.Contains(r.sys.rules, "user root") {
		t.Fatalf("内核没了：%q", got)
	}
	r.sys.procs = []Proc{core}
	r.k.Tick(k0.Add(1500 * time.Millisecond))
	if got := r.sys.take(); got != "load" || !strings.Contains(r.sys.rules, "user root") {
		t.Fatalf("内核又起来：%q", got)
	}
	reused := core
	reused.Start = k0.Add(time.Second) // 同一个 PID，起始时刻变了：不是原来那个
	reused.Comm, reused.Path = "bash", "/bin/bash"
	r.sys.procs = []Proc{reused}
	r.k.Tick(k0.Add(2 * time.Second))
	if got := r.sys.take(); got != "load flush-states" {
		t.Fatalf("PID 被复用：%q", got)
	}
}

// K3：认内核：real uid、euid 都要是 0；p_comm 前缀对得上名单，还要真路径最后一段对得上（名字长的 p_comm 放不下）。
func TestPickCore(t *testing.T) {
	names := []string{"verge-mihomo", "verge-mihomo-alpha"}
	alpha := Proc{PID: 7, Comm: "verge-mihomo-alp", Path: "/x/verge-mihomo-alpha", Start: k0}
	setuid := Proc{PID: 8, Ruid: 501, Comm: "verge-mihomo", Path: "/usr/bin/sudo", Start: k0}       // 普通用户把名字链到 sudo
	setuidSame := Proc{PID: 9, Ruid: 501, Comm: "verge-mihomo", Path: "/x/verge-mihomo", Start: k0} // 路径也对，可 real uid 不是 0
	euid := Proc{PID: 10, Euid: 501, Comm: "verge-mihomo", Path: "/x/verge-mihomo", Start: k0}
	link := Proc{PID: 11, Comm: "verge-mihomo", Path: "/usr/bin/sudo", Start: k0} // root 跑的、名字对、真路径不对
	other := Proc{PID: 12, Comm: "mihomo", Path: "/x/mihomo", Start: k0}
	for _, c := range []struct {
		name  string
		procs []Proc
		want  int
	}{
		{"名字长的比真路径", []Proc{alpha}, 7},
		{"setuid 冒充", []Proc{setuid}, 0},
		{"real uid 不是 0", []Proc{setuidSame}, 0},
		{"euid 不是 0", []Proc{euid}, 0},
		{"真路径不对", []Proc{link}, 0},
		{"不在名单", []Proc{other}, 0},
		{"挑出对的那个", []Proc{setuid, link, core}, 4321},
	} {
		got := pickCore(c.procs, names)
		if (got == nil && c.want != 0) || (got != nil && got.PID != c.want) {
			t.Errorf("%s：%+v", c.name, got)
		}
	}
}

// K3：utun0–15 以外的网卡出现、消失就重载。
func TestKeeperTunnels(t *testing.T) {
	r := newRig(t, on)
	r.k.Start(k0)
	r.sys.take()
	r.sys.tunnels = []string{"utun0", "utun1024", "utun1025"}
	r.k.Tick(k0.Add(500 * time.Millisecond))
	if got := r.sys.take(); got != "load" || !strings.Contains(r.sys.rules, "utun15 utun1024 utun1025 }") {
		t.Fatalf("多了一张：%q\n%s", got, r.sys.rules)
	}
	r.sys.tunnels = []string{"utun1025"}
	r.k.Tick(k0.Add(time.Second))
	if got := r.sys.take(); got != "load" || strings.Contains(r.sys.rules, "utun1024") {
		t.Fatalf("少了一张：%q", got)
	}
}

// K3：5 秒那次核对：pf 被关了就开、记下自己拿的令牌；规则被清了就重载；main 里没了 com.apple 锚点就重载 pf.conf。
func TestKeeperCheck(t *testing.T) {
	r := newRig(t, on)
	r.k.Start(k0)
	r.sys.take()
	r.sys.pfOn, r.sys.rules, r.sys.anchorPt = false, "", false
	r.k.Check(k0.Add(5 * time.Second))
	got := r.sys.take()
	for _, want := range []string{"enable-pf", "reload-main", "load"} {
		if !strings.Contains(got, want) {
			t.Fatalf("要 %s：%q", want, got)
		}
	}
	if d := r.disk(); !reflect.DeepEqual(d.Tokens, []string{"tok1"}) {
		t.Fatalf("令牌要存下：%+v", d)
	}
	r.k.Check(k0.Add(10 * time.Second))
	if got := r.sys.take(); got != "" {
		t.Fatalf("都好着就不动：%q", got)
	}
}

// K3：加载失败：留着上一份、记错（status 带上），不每 0.5 秒重试，5 秒那次再试。
func TestKeeperLoadError(t *testing.T) {
	r := newRig(t, on)
	r.sys.loadErr = errors.New("pfctl: DIOCADDRULE: Device busy")
	r.k.Start(k0)
	if s := r.k.Status(k0); s.Rules != ctl.KSRulesNone || !strings.Contains(s.Error, "Device busy") {
		t.Fatalf("%+v", s)
	}
	r.sys.take()
	r.k.Tick(k0.Add(500 * time.Millisecond))
	if got := r.sys.take(); got != "" {
		t.Fatalf("0.5 秒那轮不重试：%q", got)
	}
	r.sys.loadErr = nil
	r.k.Check(k0.Add(5 * time.Second))
	if got := r.sys.take(); !strings.Contains(got, "load") {
		t.Fatalf("5 秒那次再试：%q", got)
	}
	if s := r.k.Status(k0); s.Error != "" || s.Rules != ctl.KSRulesBlocked {
		t.Fatalf("好了要清掉错：%+v", s)
	}
}

// K3、K7：临时直连：anchor 撤空；到点恢复；重启以后照存下的到点时刻等；到点时刻比现在加 120 分钟还远就当到了。
func TestKeeperPause(t *testing.T) {
	r := newRig(t, on)
	r.k.Start(k0)
	r.sys.take()
	resp := r.k.Handle(ctl.Request{Cmd: "killswitch", KS: "pause", Minutes: 5}, k0)
	if resp.Err != "" || resp.Killswitch.State != ctl.KSPaused || !resp.Killswitch.PausedUntil.Equal(k0.Add(5*time.Minute)) {
		t.Fatalf("%+v", resp)
	}
	if got := r.sys.take(); got != "flush" || r.sys.rules != "" {
		t.Fatalf("临时直连撤空：%q", got)
	}
	r.k.Tick(k0.Add(4 * time.Minute))
	if got := r.sys.take(); got != "" {
		t.Fatalf("没到点不动：%q", got)
	}
	// 中途重启：照存下的到点时刻
	r2 := newRig(t, "")
	r2.k.StatePath = r.k.StatePath
	r2.k.Start(k0.Add(4 * time.Minute))
	if got := r2.sys.take(); got != "flush" {
		t.Fatalf("重启后照旧临时直连：%q", got)
	}
	r2.k.Tick(k0.Add(5 * time.Minute))
	if got := r2.sys.take(); !strings.Contains(got, "load") || !r2.logged("恢复") {
		t.Fatalf("到点恢复：%q %q", got, r2.logs)
	}
	if d := r2.disk(); !d.PausedUntil.IsZero() || !d.Enabled {
		t.Fatalf("到点以后存盘：%+v", d)
	}
	// 时钟往回跳：到点时刻离现在超过 120 分钟，当到了
	r3 := newRig(t, `{"enabled":true,"paused_until":"2026-11-18T12:00:00Z"}`)
	r3.k.Start(k0)
	if !strings.Contains(r3.sys.rules, "block return out quick all") {
		t.Fatalf("到点时刻离谱要当到了：%q", r3.sys.take())
	}
}

// K7：改的只认 root；非 root 被拒、状态不变。关着时不能临时直连；不认识的 ks 回错。
func TestKeeperHandleRoot(t *testing.T) {
	r := newRig(t, on)
	r.k.Start(k0)
	r.sys.take()
	before := r.disk()
	for ks, word := range map[string]string{"on": "on", "off": "off", "pause": "pause 5", "allow-add": "allow add", "allow-del": "allow del"} {
		req := user
		req.KS, req.Minutes, req.Allow = ks, 5, &ctl.KSAllow{Domain: "www.moonsage.test", Port: 2222, Proto: "tcp"}
		resp := r.k.Handle(req, k0)
		if resp.Err != "改断网保护要管理员认证：sudo moonsage killswitch "+word {
			t.Errorf("%s：%q", ks, resp.Err)
		}
	}
	if got := r.sys.take(); got != "" || !reflect.DeepEqual(r.disk(), before) {
		t.Fatalf("非 root 不能改任何东西：%q", got)
	}
	if _, err := os.Stat(r.k.AllowPath); err == nil {
		t.Fatal("非 root 不能写手写表")
	}
	if resp := r.k.Handle(user, k0); resp.Err != "" || resp.Killswitch == nil || resp.Killswitch.State != ctl.KSOn {
		t.Fatalf("只看的 admin 组能看：%+v", resp)
	}
	if resp := r.k.Handle(ctl.Request{Cmd: "killswitch", KS: "core", PeerUID: 0}, k0); resp.Err == "" {
		t.Fatal("不认识的要回错（控制口不收 PID）")
	}
	if resp := r.k.Handle(ctl.Request{Cmd: "killswitch", KS: "pause", Minutes: 500, PeerUID: 0}, k0); resp.Err == "" {
		t.Fatal("分钟数要在 1–120")
	}
	off := r.k.Handle(ctl.Request{Cmd: "killswitch", KS: "off", PeerUID: 0}, k0)
	if off.Err != "" || off.Killswitch.State != ctl.KSOff || r.sys.rules != "" {
		t.Fatalf("关：%+v", off)
	}
	if resp := r.k.Handle(ctl.Request{Cmd: "killswitch", KS: "pause", Minutes: 5, PeerUID: 0}, k0); resp.Err != "断网保护是关着的，不用临时直连" {
		t.Fatalf("关着时临时直连：%q", resp.Err)
	}
}

// K3、K7：关掉要撤规则、还自己拿的 pf 令牌、撤 hosts 那层；开回来照常。
func TestKeeperOffReleases(t *testing.T) {
	r := newRig(t, `{"enabled":true,"pf_tokens":["tokA"]}`)
	r.k.Start(k0)
	r.sys.take()
	r.k.Handle(ctl.Request{Cmd: "killswitch", KS: "off", PeerUID: 0}, k0)
	if got := r.sys.take(); got != "flush release tokA" {
		t.Fatalf("关：%q", got)
	}
	if d := r.disk(); d.Enabled || len(d.Tokens) != 0 {
		t.Fatalf("存盘：%+v", d)
	}
	if n := len(r.pins); n == 0 || r.pins[n-1] != nil {
		t.Fatalf("hosts 那层要撤：%v", r.pins)
	}
	resp := r.k.Handle(ctl.Request{Cmd: "killswitch", KS: "on", PeerUID: 0}, k0)
	if resp.Err != "" || !strings.Contains(r.sys.rules, "block return out quick all") || !r.disk().Enabled {
		t.Fatalf("开：%+v", resp)
	}
}

// K4、K6、K7：手写例外改了马上进规则、进 hosts 那层（最低一层，见 hostsfile）；自动例外跟着档案换。
func TestKeeperExceptions(t *testing.T) {
	r := newRig(t, on)
	r.k.Start(k0)
	r.k.SetAuto([]Entry{{Domain: "www.moonsage.test", Port: 443, Proto: "udp", Seeds: []string{"203.0.113.10"}}})
	if !strings.Contains(r.sys.rules, "table <allow_0> persist { 203.0.113.10 }") ||
		!strings.Contains(r.sys.rules, "pass out quick inet proto udp to <allow_0> port 443 no state") {
		t.Fatalf("自动例外：\n%s", r.sys.rules)
	}
	resp := r.k.Handle(ctl.Request{Cmd: "killswitch", KS: "allow-add", PeerUID: 0,
		Allow: &ctl.KSAllow{Domain: "rescue.moonsage.test", Port: 2222, Proto: "tcp"}}, k0)
	if resp.Err != "" || !strings.Contains(r.sys.rules, "pass out quick inet proto tcp to <allow_1> port 2222 no state") {
		t.Fatalf("手写例外：%+v\n%s", resp, r.sys.rules)
	}
	if b, _ := os.ReadFile(r.k.AllowPath); !strings.Contains(string(b), "rescue.moonsage.test 2222") {
		t.Fatalf("手写表：%q", b)
	}
	if n := len(r.pins); n == 0 || r.pins[n-1]["www.moonsage.test"] != "203.0.113.10" {
		t.Fatalf("hosts 那层：%v", r.pins)
	}
	// DoH 解析到新地址：进 pf 表、hosts 那层、存盘
	r.k.Resolved("www.moonsage.test", []string{"203.0.113.12"}, k0.Add(time.Minute))
	if !strings.Contains(r.sys.rules, "table <allow_0> persist { 203.0.113.12 }") || r.pins[len(r.pins)-1]["www.moonsage.test"] != "203.0.113.12" {
		t.Fatalf("解析结果：\n%s %v", r.sys.rules, r.pins)
	}
	if c := r.disk().Cache["www.moonsage.test"]; !reflect.DeepEqual(c.Addrs, []string{"203.0.113.12"}) {
		t.Fatalf("存盘：%+v", c)
	}
	if bad := r.k.Handle(ctl.Request{Cmd: "killswitch", KS: "allow-add", PeerUID: 0, Allow: &ctl.KSAllow{Domain: "x", Port: 0, Proto: "tcp"}}, k0); bad.Err == "" {
		t.Fatal("口是 0 要回错")
	}
	del := r.k.Handle(ctl.Request{Cmd: "killswitch", KS: "allow-del", PeerUID: 0, Allow: &ctl.KSAllow{Domain: "rescue.moonsage.test", Port: 2222, Proto: "tcp"}}, k0)
	if del.Err != "" || strings.Contains(r.sys.rules, "port 2222") {
		t.Fatalf("删：%+v", del)
	}
	// 只在内核在时才要解析；关着时不解析
	if len(r.k.Lookups()) != 0 {
		t.Fatal("内核不在时不解析（root 直连只在内核在时放行）")
	}
	r.sys.procs = []Proc{core}
	r.k.Tick(k0.Add(2 * time.Minute))
	if got := r.k.Lookups(); !reflect.DeepEqual(got, []string{"www.moonsage.test"}) {
		t.Fatalf("要解析的：%v", got)
	}
}

// K7：现状里有内核、隧道网卡、外网出口（是不是隧道）、物理网卡；其他规则加载时提示。
// 正常退出不动规则（moonsaged 不在时规则留在 pf 里，N6）：Keeper 没有撤规则的退出路径。
func TestKeeperStatus(t *testing.T) {
	r := newRig(t, on)
	r.sys.other = "com.apple/100.clash-killswitch"
	r.sys.procs = []Proc{core}
	r.sys.tunnels = []string{"utun2", "utun1024", "utun1025"}
	r.k.Start(k0)
	s := r.k.Status(k0)
	if s.OtherAnchor != "com.apple/100.clash-killswitch" || s.Core == nil || s.Core.PID != 4321 || s.Egress == nil || !s.Egress.Tunnel ||
		!reflect.DeepEqual(s.Tunnels, []string{"utun1024", "utun1025"}) || s.Physical != "en0" {
		t.Fatalf("%+v", s)
	}
	if resp := r.k.Handle(ctl.Request{Cmd: "killswitch", KS: "on", PeerUID: 0}, k0); !strings.Contains(resp.Msg, "其他断网保护规则") {
		t.Fatalf("开的时候提示其他规则还在：%q", resp.Msg)
	}
}

// 顾问审 11-18：pf 关着时，起来、开那一刻就要当场打开 pf、记下令牌，不等 5 秒后的核对（规则进了 anchor 不等于管事）。
func TestKeeperEnablesPFRightAway(t *testing.T) {
	r := newRig(t, on)
	r.sys.pfOn = false
	r.k.Start(k0)
	if got := r.sys.take(); !strings.Contains(got, "enable-pf") || !reflect.DeepEqual(r.disk().Tokens, []string{"tok1"}) {
		t.Fatalf("起来时：%q %+v", got, r.disk())
	}
	r = newRig(t, "")
	r.k.Start(k0)
	r.sys.pfOn = false
	r.sys.take()
	r.k.Handle(ctl.Request{Cmd: "killswitch", KS: "on", PeerUID: 0}, k0)
	if got := r.sys.take(); !strings.Contains(got, "enable-pf load") || len(r.disk().Tokens) != 1 {
		t.Fatalf("开的时候：%q %+v", got, r.disk())
	}
}

// 顾问审 11-18：Status 不起子进程（外网出口、物理网卡用 Check 存下的）：非 root 一直问 status 也拖不慢撤规则。
func TestKeeperStatusNoSubprocess(t *testing.T) {
	r := newRig(t, on)
	cs := &countSys{fakeSys: r.sys}
	r.k.Sys = cs
	r.k.Start(k0)
	cs.n = 0
	for i := 0; i < 5; i++ {
		r.k.Status(k0)
	}
	if cs.n != 0 {
		t.Fatalf("Status 起了 %d 次子进程", cs.n)
	}
}

// countSys 数起子进程的那几样（Egress、Physical、Other、Present、Flush）被调了几次。
type countSys struct {
	*fakeSys
	n, present, flush int
}

func (c *countSys) Present() (bool, error) { c.present++; return c.fakeSys.Present() }
func (c *countSys) Flush() error           { c.flush++; return c.fakeSys.Flush() }

func (c *countSys) Egress() string   { c.n++; return c.fakeSys.Egress() }
func (c *countSys) Physical() string { c.n++; return c.fakeSys.Physical() }
func (c *countSys) Other() string    { c.n++; return c.fakeSys.Other() }

// z8-mac 实测 11-18：pf 被 pfctl -d 关过、机器重启过，以前拿的令牌在 pf 那边已经作废。pf 关着、我们去打开时，
// 存下的只留新拿的这一个（不攒作废的，卸载时就不会去还一堆无效的）。
func TestKeeperReplacesStaleTokens(t *testing.T) {
	r := newRig(t, `{"enabled":true,"pf_tokens":["old1","old2"]}`)
	r.sys.pfOn = false
	r.k.Start(k0)
	if got := r.disk().Tokens; !reflect.DeepEqual(got, []string{"tok1"}) {
		t.Fatalf("%v", got)
	}
}

// 顾问审 11-18：关着（默认）时 5 秒那次核对不起 route、netstat；从没开过的不碰 pf（主线 11-18：不然默认关着的机器
// 永远每 5 秒碰一次 pf），开过又关了的每 5 秒起一个 pfctl 核 anchor 撤干净没有（审查中1）；关掉以后 status 里 pf 开没开照实写。
func TestKeeperOffIsQuiet(t *testing.T) {
	r := newRig(t, "")
	cs := &countSys{fakeSys: r.sys}
	r.k.Sys = cs
	r.k.Start(k0)
	if cs.flush != 1 {
		t.Fatalf("起来时撤一次（上次留下的）：撤了 %d 次", cs.flush)
	}
	cs.n, cs.present, cs.flush = 0, 0, 0
	for i := 1; i <= 3; i++ {
		r.k.Tick(k0.Add(time.Duration(i) * 5 * time.Second))
		r.k.Check(k0.Add(time.Duration(i) * 5 * time.Second))
	}
	if cs.n != 0 || cs.present != 0 || cs.flush != 0 {
		t.Fatalf("从没开过就不碰 pf：起了 %d 次 route、netstat 这类，核 anchor %d 次，撤 %d 次", cs.n, cs.present, cs.flush)
	}
	r.k.Handle(ctl.Request{Cmd: "killswitch", KS: "on", PeerUID: 0}, k0)
	r.k.Handle(ctl.Request{Cmd: "killswitch", KS: "off", PeerUID: 0}, k0)
	cs.n, cs.present = 0, 0
	r.k.Check(k0.Add(10 * time.Second))
	if cs.n != 0 || cs.present != 1 {
		t.Fatalf("开过又关了：起了 %d 次 route、netstat 这类，核 anchor %d 次", cs.n, cs.present)
	}
	r = newRig(t, "")
	cs = &countSys{fakeSys: r.sys}
	r.k.Sys = cs
	r.sys.flushErr = errors.New("pfctl 超时")
	r.k.Start(k0) // 起来时撤不掉：之后关着也核
	r.sys.flushErr = nil
	r.k.Check(k0.Add(5 * time.Second))
	cs.present = 0
	r.k.Check(k0.Add(10 * time.Second))
	if cs.present != 1 {
		t.Fatalf("撤规则失败过：核 anchor %d 次", cs.present)
	}
	r = newRig(t, on)
	r.k.Start(k0)
	r.sys.pfOn = false // 还了令牌以后 pf 关了（没人再要它）
	r.k.Handle(ctl.Request{Cmd: "killswitch", KS: "off", PeerUID: 0}, k0)
	if r.k.Status(k0).PFEnabled {
		t.Fatal("关掉以后 pf 关了，status 不能还写开着")
	}
}

// TestKeeperDirectTable（Z13d，D16；Z13e 起两张表）：开着时，直连交来的地址只换 <direct>、<direct_wan> 表，不重载规则；
// 规则重载过（内核起停、换网卡）表会被清空，重载以后再写一遍；关着时不碰 pf。
func TestKeeperDirectTable(t *testing.T) {
	r := newRig(t, on)
	r.k.Direct = true
	r.k.Start(k0)
	if !strings.Contains(r.sys.rules, "to <direct>") || !strings.Contains(r.sys.rules, "to <direct_wan>") {
		t.Fatalf("开着直连：规则里有那几行：\n%s", r.sys.rules)
	}
	r.sys.take()
	lan, wan := []string{"2001:db8:9::9", "192.168.1.9"}, []string{"203.0.113.7", "111.206.174.2"}
	both := "table direct 2001:db8:9::9,192.168.1.9 table direct_wan 203.0.113.7,111.206.174.2"
	if !r.k.SetDirect(lan, wan) {
		t.Fatal("换好了回 true（直连那头等它才问 STUN，审查低）")
	}
	if got := r.sys.take(); got != both {
		t.Fatalf("只换表：%q", got)
	}
	r.k.SetDirect(lan, wan)
	if got := r.sys.take(); got != "" {
		t.Fatalf("没变不碰 pf：%q", got)
	}
	r.k.SetDirect(lan, nil)
	if got := r.sys.take(); got != "table direct_wan " {
		t.Fatalf("只有一张变了只换那一张：%q", got)
	}
	r.k.SetDirect(lan, wan)
	r.sys.take()
	r.sys.procs = []Proc{core} // 内核起来：规则重载
	r.k.Tick(k0.Add(time.Second))
	if got := r.sys.take(); !strings.Contains(got, "load") || !strings.HasSuffix(got, both) {
		t.Fatalf("重载以后再写一遍表：%q", got)
	}
	r.sys.tableErr = errors.New("pfctl: 超时")
	if r.k.SetDirect([]string{"192.168.1.9"}, nil) {
		t.Fatal("没换成回 false")
	}
	if !r.logged("超时") {
		t.Fatal("换不了表记一行")
	}
	r.sys.tableErr = nil
	r.k.Check(k0.Add(10 * time.Second))
	if got := r.sys.take(); !strings.Contains(got, "table direct 192.168.1.9") {
		t.Fatalf("没换成的 5 秒那次再换：%q", got)
	}

	r = newRig(t, "")
	r.k.Direct = true
	r.k.Start(k0)
	r.sys.take()
	if !r.k.SetDirect([]string{"192.168.1.9"}, []string{"203.0.113.7"}) {
		t.Fatal("关着：不拦，回 true")
	}
	if got := r.sys.take(); got != "" {
		t.Fatalf("关着不碰 pf：%q", got)
	}
}

// TestKeeperStartFlushesDirect（Z13d 审查低 4）：起来时（开着断网保护）先清空两张直连的表：上次被 kill -9 留下的旧地址不留着。
func TestKeeperStartFlushesDirect(t *testing.T) {
	r := newRig(t, on)
	r.k.Direct = true
	r.sys.tables = map[string][]string{"direct": {"203.0.113.30"}, "direct_wan": {"203.0.113.31"}} // 上一个进程留下的
	r.k.Start(k0)
	if got := r.sys.take(); !strings.HasSuffix(got, "table direct  table direct_wan ") {
		t.Fatalf("起来时清空两张表：%q", got)
	}
	if len(r.sys.tables["direct"]) != 0 || len(r.sys.tables["direct_wan"]) != 0 {
		t.Fatalf("表里还有：%v", r.sys.tables)
	}
}
