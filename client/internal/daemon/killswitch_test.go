package daemon

import (
	"go/ast"
	"go/parser"
	"go/token"
	"net/netip"
	"path/filepath"
	"runtime"
	"strings"
	"sync"
	"testing"
	"time"

	"moonsage/client/internal/ctl"
	"moonsage/client/internal/killswitch"
)

// K8（Z8b 方案 D9、N5）：moonsaged 起来的头两件事是黑洞、断网保护，都在读档案之前，黑洞还在建状态目录之前：
// 档案读不了、状态目录建不了时 moonsaged 退出，退出前这两样已经摆好。钉住 Run 里这几处调用的先后。
func TestRunGuardsBeforeProfile(t *testing.T) {
	fs := token.NewFileSet()
	f, err := parser.ParseFile(fs, "run.go", nil, 0)
	if err != nil {
		t.Fatal(err)
	}
	pos := map[string]token.Pos{}
	for _, d := range f.Decls {
		fn, ok := d.(*ast.FuncDecl)
		if !ok || fn.Name.Name != "Run" {
			continue
		}
		ast.Inspect(fn.Body, func(n ast.Node) bool {
			c, ok := n.(*ast.CallExpr)
			if !ok {
				return true
			}
			name := ""
			switch f := c.Fun.(type) {
			case *ast.Ident:
				name = f.Name
			case *ast.SelectorExpr:
				if x, ok := f.X.(*ast.Ident); ok {
					name = x.Name + "." + f.Sel.Name
				}
			}
			if _, seen := pos[name]; name != "" && !seen {
				pos[name] = c.Pos()
			}
			return true
		})
	}
	for _, n := range []string{"guardAtStart", "os.MkdirAll", "startKillswitch", "profile.Open"} {
		if pos[n] == 0 {
			t.Fatalf("Run 里没有 %s", n)
		}
	}
	if !(pos["guardAtStart"] < pos["os.MkdirAll"] && pos["os.MkdirAll"] < pos["startKillswitch"] && pos["startKillswitch"] < pos["profile.Open"]) {
		t.Fatalf("先后要是：黑洞 → 建状态目录 → 断网保护 → 读档案：%v", pos)
	}
}

// K7：没装电脑版的 Linux（NAS、服务器，没有 desktop.json）没有断网保护，问了回固定的一句（金样本
// killswitch-err-platform.json）；106 起照实说「没装电脑版」，不再说「只在 macOS 上有」（Windows、Linux 电脑版也有了）。
// Mac 上没配 awg_conf 的（不是电脑版的装法）也没有，说清是缺 awg_conf（Z8b 审查低）。
func TestKillswitchOtherPlatforms(t *testing.T) {
	var ks *ksHandle
	resp := ks.handle(ctl.Request{Cmd: "killswitch", PeerUID: 0})
	want := "这台没装电脑版，没有断网保护"
	if runtime.GOOS == "darwin" {
		want = "这台的 moonsaged.json 没配 awg_conf（不是电脑版的装法），没有断网保护"
	}
	if resp.Err != want {
		t.Fatalf("%+v", resp)
	}
}

// Z8b 审查待核4：pfctl 卡着时，sudo moonsage killswitch on 在控制口断开（10 秒）之前回「还在加载」；
// 只看的那一问照样马上答；放开以后这一下照常办完。
func TestKillswitchReplyWhilePFHangs(t *testing.T) {
	old := ksWait
	ksWait = 50 * time.Millisecond
	t.Cleanup(func() { ksWait = old })
	sys := &hangPF{gate: make(chan struct{})}
	dir := t.TempDir()
	h := &ksHandle{k: &killswitch.Keeper{Sys: sys, StatePath: filepath.Join(dir, "killswitch.json"),
		AllowPath: filepath.Join(dir, "allow.conf"), Names: []string{"verge-mihomo"}, Log: func(string) {}}}
	h.k.Start(time.Now())
	var once sync.Once
	release := func() { once.Do(func() { close(sys.gate) }) }
	waitOn := func() { // 后台那一下办完（写完状态文件）再让 TempDir 收拾
		for deadline := time.Now().Add(2 * time.Second); h.status().State != ctl.KSOn && time.Now().Before(deadline); {
			time.Sleep(time.Millisecond)
		}
	}
	t.Cleanup(func() { release(); waitOn() })
	start := time.Now()
	resp := h.handle(ctl.Request{Cmd: "killswitch", KS: "on", PeerUID: 0})
	if !strings.Contains(resp.Err, "还在加载") || time.Since(start) > time.Second {
		t.Fatalf("要到点回还在加载：%+v（%v）", resp, time.Since(start))
	}
	start = time.Now()
	if look := h.handle(ctl.Request{Cmd: "killswitch", PeerUID: 501}); look.Killswitch == nil || time.Since(start) > 100*time.Millisecond {
		t.Fatalf("只看的要马上答：%+v（%v）", look, time.Since(start))
	}
	release()
	waitOn()
	if s := h.status(); s.State != ctl.KSOn || s.Rules != ctl.KSRulesBlocked {
		t.Fatalf("放开以后办完：%+v", s)
	}
}

// hangPF 是 Load 卡住的假 pf（同 pfctl 卡在内核里）：gate 关了才回；别的都照「成功、什么都没有」回。
type hangPF struct {
	gate  chan struct{}
	mu    sync.Mutex
	rules string
}

func (p *hangPF) Render(in killswitch.Input) string { return killswitch.Rules(in) }
func (p *hangPF) Load(in killswitch.Input) error {
	<-p.gate
	p.mu.Lock()
	p.rules = killswitch.Rules(in)
	p.mu.Unlock()
	return nil
}
func (p *hangPF) Flush() error                     { return nil }
func (p *hangPF) SetTable(string, []string) error  { return nil }
func (p *hangPF) FlushStates() error               { return nil }
func (p *hangPF) PFEnabled() (bool, error)         { return true, nil }
func (p *hangPF) EnablePF() (string, error)        { return "tok", nil }
func (p *hangPF) ReleasePF(string) error           { return nil }
func (p *hangPF) AnchorPoint() (bool, error)       { return true, nil }
func (p *hangPF) ReloadMain() error                { return nil }
func (p *hangPF) Present() (bool, error)           { return false, nil }
func (p *hangPF) Other() string                    { return "" }
func (p *hangPF) Tunnels() ([]string, error)       { return nil, nil }
func (p *hangPF) Procs([]string) []killswitch.Proc { return nil }
func (p *hangPF) Proc(int) (killswitch.Proc, bool) { return killswitch.Proc{}, false }
func (p *hangPF) Egress() string                   { return "en0" }
func (p *hangPF) Physical() string                 { return "en0" }

// 顾问审 11-18：内网网段那条只收私有网段（同黑洞）。AllowedIPs 写宽了照收的话，物理网卡上就全断了。
func TestKSCIDRsPrivateOnly(t *testing.T) {
	got := ksCIDRs(routesOnly{r: []string{"10.99.0.5/24", "0.0.0.0/0", "8.8.8.0/24", "10.99.0.7/32", "192.168.50.0/24"}})
	if strings.Join(got, " ") != "10.99.0.0/24 192.168.50.0/24" {
		t.Fatalf("%v", got)
	}
}

// routesOnly 是只会报 AllowedIPs 的驱动（内嵌驱动的 Routes）；AWG 的别的方法不会被调到。
type routesOnly struct {
	AWG
	r []string
}

func (d routesOnly) Routes() ([]netip.Prefix, error) {
	var out []netip.Prefix
	for _, s := range d.r {
		out = append(out, netip.MustParsePrefix(s))
	}
	return out, nil
}

// TestLatestWorker（Z13d 复审低 5）：<direct> 表的更新按先后办：正在办的旧一份不会在后交的清空之后才写进去；清空等办完再回。
func TestLatestWorker(t *testing.T) {
	var mu sync.Mutex
	var got [][]string
	slow := make(chan struct{})
	set := latestWorker(func(v []string) {
		if len(got) == 0 {
			<-slow // 第一份办得慢（pfctl 卡着）
		}
		mu.Lock()
		got = append(got, v)
		mu.Unlock()
	}, func(v []string) bool { return len(v) == 0 }, 2*time.Second)
	set([]string{"192.0.2.1"})
	time.Sleep(20 * time.Millisecond) // 那个 goroutine 已经拿走第一份、卡在 pfctl 上
	set([]string{"192.0.2.2"})        // 排着
	go func() { time.Sleep(50 * time.Millisecond); close(slow) }()
	set(nil) // 清空：顶掉排着的那份，等办完
	mu.Lock()
	defer mu.Unlock()
	if len(got) == 0 || len(got[len(got)-1]) != 0 {
		t.Fatalf("最后生效的要是清空：%v", got)
	}
	for _, v := range got {
		if len(v) == 1 && v[0] == "192.0.2.2" {
			t.Fatalf("被清空顶掉的那份不该办：%v", got)
		}
	}
}

// TestDirectWorkerApplied（Z13e 审查低）：交给断网保护的两张表换好了（SetDirect 回 true）才调 applied，没换成不调；
// 直连那头等它才开一轮问 STUN。
func TestDirectWorkerApplied(t *testing.T) {
	ok := true
	var got [][2][]string
	set := directWorker(func(lan, wan []string) bool {
		got = append(got, [2][]string{lan, wan})
		return ok
	})
	done := make(chan struct{}, 2)
	set([]netip.Addr{netip.MustParseAddr("192.168.1.9")}, []netip.Addr{netip.MustParseAddr("111.206.174.2")}, func() { done <- struct{}{} })
	select {
	case <-done:
	case <-time.After(time.Second):
		t.Fatal("换好了要调 applied")
	}
	if len(got) != 1 || got[0][1][0] != "111.206.174.2" {
		t.Fatalf("交给 SetDirect 的：%v", got)
	}
	ok = false
	set(nil, []netip.Addr{netip.MustParseAddr("111.206.174.3")}, func() { done <- struct{}{} })
	select {
	case <-done:
		t.Fatal("没换成不调 applied")
	case <-time.After(200 * time.Millisecond):
	}
}

// Z9b：Windows 的 K3 只放内核目录里名单上的程序；名单里带路径分隔符、盘符、「..」的不收（配置写歪了也放不到别处的程序）。
func TestCoreApps(t *testing.T) {
	dir := `C:\ProgramData\moonsage-service\cores`
	got := coreApps(dir, []string{"verge-mihomo.exe", `..\..\Windows\evil.exe`, `sub\x.exe`, "a/b.exe", `C:x.exe`, "..", "", "mihomo-2.exe"})
	want := []string{dir + `\verge-mihomo.exe`, dir + `\mihomo-2.exe`}
	if strings.Join(got, "|") != strings.Join(want, "|") {
		t.Fatalf("得 %q，要 %q", got, want)
	}
}
