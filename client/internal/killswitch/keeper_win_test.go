package killswitch

import (
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"moonsage/client/internal/ctl"
	"moonsage/client/internal/wfp"
)

// WK2：Keeper 在假的 Windows Sys 上（方案 Z9b）。照 sys_windows.go 的真件回：规则是 WFPRules 出的 K 组，内核在不在规则不变；
// 没有 pf 的令牌、状态表、锚点；「引擎开没开」是 BFE 在不在跑，开不了（要管理员 sc start BFE）。
type fakeWin struct {
	calls    []string
	rules    string // 我们子层里现在的静态规则（Dump）；空是没有
	bfe      bool
	loadErr  error
	flushErr error
	// rejectFull：带 K3 或 K7 的那份加不上（某一条的条件取不到），只拦的那份加得上
	rejectFull bool
	rejectK2   bool // 带 ALE 那四条 K2 的份加不上（WFP 不认下一跳、到达网卡类型这类条件）
	procs      []Proc
	tunnels    []string
}

func (f *fakeWin) call(s string) { f.calls = append(f.calls, s) }
func (f *fakeWin) take() string  { s := strings.Join(f.calls, " "); f.calls = nil; return s }
func (f *fakeWin) Render(in Input) string {
	fs, err := WFPRules(in)
	if err != nil {
		return "!" + err.Error()
	}
	return wfp.Dump(fs)
}
func (f *fakeWin) Load(in Input) error {
	f.call("load")
	if f.loadErr != nil {
		return f.loadErr
	}
	fs, err := WFPRules(in)
	if err != nil {
		return err
	}
	if f.rejectFull && (len(in.CoreApps) > 0 || len(in.Allow) > 0) {
		return errors.New("FWP_E_INVALID_CONDITION")
	}
	if f.rejectK2 && strings.Contains(wfp.Dump(fs), "\"MoonSage K2 虚拟网卡（") {
		return errors.New("FWP_E_CONDITION_NOT_FOUND")
	}
	f.rules = wfp.Dump(fs)
	return nil
}
func (f *fakeWin) Flush() error {
	f.call("flush")
	if f.flushErr != nil {
		return f.flushErr
	}
	f.rules = ""
	return nil
}
func (f *fakeWin) FlushStates() error              { return nil }
func (f *fakeWin) PFEnabled() (bool, error)        { return f.bfe, nil }
func (f *fakeWin) EnablePF() (string, error)       { f.call("enable"); return "", errors.New("BFE 停着") }
func (f *fakeWin) ReleasePF(string) error          { return nil }
func (f *fakeWin) AnchorPoint() (bool, error)      { return true, nil }
func (f *fakeWin) ReloadMain() error               { return nil }
func (f *fakeWin) Present() (bool, error)          { return f.rules != "", nil }
func (f *fakeWin) Other() string                   { return "" }
func (f *fakeWin) Tunnels() ([]string, error)      { return f.tunnels, nil }
func (f *fakeWin) Procs([]string) []Proc           { return f.procs }
func (f *fakeWin) SetTable(string, []string) error { f.call("table"); return nil }
func (f *fakeWin) Egress() string                  { return "Meta" }
func (f *fakeWin) Physical() string                { return "以太网" }
func (f *fakeWin) Proc(pid int) (Proc, bool) {
	for _, p := range f.procs {
		if p.PID == pid {
			return p, true
		}
	}
	return Proc{}, false
}

var winCoreProc = Proc{PID: 7788, Comm: "verge-mihomo.exe", Path: winCore, Start: k0.Add(-time.Hour)}

type winRig struct {
	sys  *fakeWin
	k    *Keeper
	dir  string
	logs []string
}

func newWinRig(t *testing.T, state string) *winRig {
	r := &winRig{sys: &fakeWin{bfe: true, tunnels: []string{meta}}, dir: t.TempDir()}
	if state != "" {
		os.WriteFile(filepath.Join(r.dir, "killswitch.json"), []byte(state), 0o600)
	}
	r.k = r.keeper()
	return r
}

// keeper 是同一份状态文件上的一个新 Keeper（moonsaged 重启）。
func (r *winRig) keeper() *Keeper {
	return &Keeper{Sys: r.sys, StatePath: filepath.Join(r.dir, "killswitch.json"), AllowPath: filepath.Join(r.dir, "killswitch-allow.conf"),
		Names: []string{"verge-mihomo.exe"}, CoreApps: []string{winCore}, AWG: []string{"10.99.0.0/24"},
		Platform: &Platform{StaticCore: true, RawTunnels: true, BlockOnlyFallback: true, Words: WindowsWords},
		Log:      func(s string) { r.logs = append(r.logs, s) }}
}

// 起来时照状态文件：关着撤一次（以防上次留下的）；开着加载 K 组，内核不在时「外网已断」；读不懂当开着。
func TestWinKeeperStart(t *testing.T) {
	r := newWinRig(t, "")
	r.k.Start(k0)
	if got := r.sys.take(); got != "flush" || r.sys.rules != "" {
		t.Fatalf("没有状态文件：%q", got)
	}
	r = newWinRig(t, "{坏的")
	r.k.Start(k0)
	if !strings.Contains(r.sys.rules, "MoonSage K8") {
		t.Fatalf("读不懂要当开着：%q", r.sys.rules)
	}
	r = newWinRig(t, on)
	r.k.Start(k0)
	if got := r.sys.take(); got != "load" {
		t.Fatalf("开着：%q", got)
	}
	s := r.k.Status(k0)
	if s.State != ctl.KSOn || s.Rules != ctl.KSRulesBlocked || s.Core != nil {
		t.Fatalf("%+v", s)
	}
	if !s.Egress.Tunnel || s.Tunnels[0] != meta {
		t.Fatalf("出口经 Meta 算隧道：%+v %v", s.Egress, s.Tunnels)
	}
}

// 内核来去：规则不变，不重载（重载会让已有的连接重新授权，V17）；现状照此刻认没认出内核写。
func TestWinKeeperCoreComesAndGoes(t *testing.T) {
	r := newWinRig(t, on)
	r.k.Start(k0)
	r.sys.take()
	loaded := r.sys.rules
	r.sys.procs = []Proc{winCoreProc}
	r.k.Tick(k0.Add(500 * time.Millisecond))
	if got := r.sys.take(); got != "" || r.sys.rules != loaded {
		t.Fatalf("内核起来不该重载：%q", got)
	}
	if s := r.k.Status(k0); s.Core == nil || s.Rules != ctl.KSRulesCore {
		t.Fatalf("内核在：%+v", s)
	}
	if len(r.k.Lookups()) != 0 { // 没有例外的名字
		t.Fatal(r.k.Lookups())
	}
	r.sys.procs = nil
	r.k.Tick(k0.Add(time.Second))
	if got := r.sys.take(); got != "" {
		t.Fatalf("内核没了也不该重载：%q", got)
	}
	if s := r.k.Status(k0); s.Core != nil || s.Rules != ctl.KSRulesBlocked {
		t.Fatalf("内核不在：%+v", s)
	}
	// 内核在跑时重载过一次（它的 Meta 出现了，虚拟网卡变了）：走了以后现状照样是「内核不在」，不看加载那一刻的
	r.sys.procs = []Proc{winCoreProc}
	r.sys.tunnels = []string{meta, ours}
	r.k.Tick(k0.Add(1500 * time.Millisecond))
	if got := r.sys.take(); got != "load" || r.k.Status(k0).Rules != ctl.KSRulesCore {
		t.Fatalf("内核在、网卡变了：%q %+v", got, r.k.Status(k0))
	}
	r.sys.procs = nil
	r.k.Tick(k0.Add(2 * time.Second))
	if s := r.k.Status(k0); s.Core != nil || s.Rules != ctl.KSRulesBlocked {
		t.Fatalf("内核走了（网卡还没变）：%+v", s)
	}
}

// 临时直连：撤 K 组；到点加回；暂停中 moonsaged 重启照样接着等、到点恢复；时钟往回跳（到点时刻比现在加两小时还远）当到了。
func TestWinKeeperPause(t *testing.T) {
	r := newWinRig(t, on)
	r.k.Start(k0)
	r.sys.take()
	resp := r.k.Handle(ctl.Request{Cmd: "killswitch", KS: "pause", Minutes: 1, PeerUID: 0}, k0)
	if resp.Err != "" || r.sys.take() != "flush" || r.sys.rules != "" {
		t.Fatalf("暂停：%+v", resp)
	}
	r.k.Tick(k0.Add(30 * time.Second))
	if got := r.sys.take(); got != "" {
		t.Fatalf("没到点：%q", got)
	}
	// moonsaged 重启（暂停中）：起来时撤一次（本来就是空的），不加载
	r.k = r.keeper()
	r.k.Start(k0.Add(40 * time.Second))
	if got := r.sys.take(); got != "flush" || r.sys.rules != "" {
		t.Fatalf("暂停中重启：%q", got)
	}
	r.k.Tick(k0.Add(61 * time.Second))
	if got := r.sys.take(); got != "load" || r.sys.rules == "" {
		t.Fatalf("到点：%q", got)
	}
	// 时钟往回跳：暂停到 k0+3h1m，「现在」跳回 k0：比现在加两小时还远，当到了
	r.k.Handle(ctl.Request{Cmd: "killswitch", KS: "pause", Minutes: 1, PeerUID: 0}, k0.Add(3*time.Hour))
	r.sys.take()
	r.k.Tick(k0)
	if got := r.sys.take(); got != "load" {
		t.Fatalf("时钟往回跳：%q", got)
	}
}

// 加载失败留旧的（WFP 一个事务：没提交就是原来那份）；5 秒那次再试。
func TestWinKeeperLoadFailKeepsOld(t *testing.T) {
	r := newWinRig(t, on)
	r.k.Start(k0)
	old := r.sys.rules
	r.sys.take()
	r.sys.loadErr = errors.New("FWP_E_TXN_ABORTED")
	r.sys.tunnels = []string{meta, ours} // 多了一张虚拟网卡：要重载
	r.k.Tick(k0.Add(500 * time.Millisecond))
	if got := r.sys.take(); got != "load" || r.sys.rules != old {
		t.Fatalf("加载失败：%q", got)
	}
	if s := r.k.Status(k0); !strings.Contains(s.Error, "加载 WFP 规则失败") || s.Rules != ctl.KSRulesBlocked {
		t.Fatalf("%+v", s)
	}
	r.k.Tick(k0.Add(time.Second)) // 0.5 秒那轮不重试
	if got := r.sys.take(); got != "" {
		t.Fatalf("0.5 秒那轮不该重试：%q", got)
	}
	r.sys.loadErr = nil
	r.k.Check(k0.Add(5 * time.Second))
	if got := r.sys.take(); got != "load" || !strings.Contains(r.sys.rules, "转发到虚拟网卡 MoonSage 0x") || r.k.Status(k0).Error != "" {
		t.Fatalf("5 秒那次再试：%q %q", got, r.k.Status(k0).Error)
	}
}

// 5 秒一次的核对：规则少了（被人删了）就整份重加；BFE 停了照实报（补不回来，要管理员）。
func TestWinKeeperCheck(t *testing.T) {
	r := newWinRig(t, on)
	r.k.Start(k0)
	r.sys.take()
	r.sys.rules = "" // 被人删了
	r.k.Check(k0.Add(5 * time.Second))
	if got := r.sys.take(); got != "load" || r.sys.rules == "" {
		t.Fatalf("删了要补回：%q", got)
	}
	r.sys.bfe = false
	r.k.Check(k0.Add(10 * time.Second))
	if s := r.k.Status(k0); !strings.Contains(s.Error, "BFE 服务没在跑") || s.PFEnabled {
		t.Fatalf("BFE 停了：%+v", s)
	}
	r.sys.bfe = true
	r.k.Check(k0.Add(15 * time.Second))
	if s := r.k.Status(k0); s.Error != "" || !s.PFEnabled {
		t.Fatalf("BFE 又起来：%+v", s)
	}
}

// 关：撤 K 组；之后核对发现子层里还有它的（撤了又冒出来、上次没撤成）就再撤；没提权的改不了，回 Windows 的说法。
func TestWinKeeperOffAndDenied(t *testing.T) {
	r := newWinRig(t, on)
	r.k.Start(k0)
	r.sys.take()
	resp := r.k.Handle(ctl.Request{Cmd: "killswitch", KS: "off", PeerUID: 1}, k0)
	if !strings.Contains(resp.Err, "管理员终端里 moonsage killswitch off") || strings.Contains(resp.Err, "sudo") || r.sys.rules == "" {
		t.Fatalf("没提权：%+v", resp)
	}
	resp = r.k.Handle(ctl.Request{Cmd: "killswitch", KS: "off", PeerUID: 0}, k0)
	if resp.Err != "" || r.sys.take() != "flush" || r.sys.rules != "" || strings.Contains(resp.Msg, "sudo") {
		t.Fatalf("关：%+v", resp)
	}
	r.sys.rules = "残留"
	r.k.Check(k0.Add(5 * time.Second))
	if got := r.sys.take(); got != "flush" || r.sys.rules != "" {
		t.Fatalf("关着还有规则要再撤：%q", got)
	}
	r.sys.flushErr = errors.New("拒绝访问")
	r.sys.rules = "残留"
	r.k.Check(k0.Add(10 * time.Second))
	if s := r.k.Status(k0); !strings.Contains(s.Error, "moonsage wfp-clear") || s.Rules != ctl.KSRulesBlocked {
		t.Fatalf("撤不掉：%+v", s)
	}
}

// 手写例外：加一条马上进 K 组（V13 的后一半）；自动的（来自档案）也进 K 组、任何进程都放（主线 11-20：原来这里是「不出规则」，
// App 刷本机订阅直连前门被拦），hosts 那层照给。
func TestWinKeeperAllow(t *testing.T) {
	r := newWinRig(t, on)
	r.k.Start(k0)
	r.k.SetAuto([]Entry{{Domain: "vps.example.com", Port: 443, Proto: "tcp", Seeds: []string{"203.0.113.7"}}})
	r.sys.take()
	if !strings.Contains(r.sys.rules, "K7 直连例外 tcp/443 203.0.113.7") {
		t.Fatalf("自动的例外要进 K 组：\n%s", r.sys.rules)
	}
	resp := r.k.Handle(ctl.Request{Cmd: "killswitch", KS: "allow-add", PeerUID: 0, Allow: &ctl.KSAllow{Domain: "198.51.100.9", Port: 8443, Proto: "tcp"}}, k0)
	if resp.Err != "" || r.sys.take() != "load" || !strings.Contains(r.sys.rules, "198.51.100.9/32") {
		t.Fatalf("加例外：%+v\n%s", resp, r.sys.rules)
	}
}

// 审查 B1：完整那份出不来（规则重名这类）或加不上（某一条的条件取不到）时，退成只拦的一份（不带 K3、K7，K8 照在），
// 现状里报错（status、doctor 看得到）：宁可断，不可漏。原来是整份放弃，重启后 WFP 里一条 K 都没有。
func TestWinKeeperFallsBackToBlockOnly(t *testing.T) {
	// 起来时出不来：内核名单里一条不是完整路径（WFPRules 回错）
	r := newWinRig(t, on)
	r.k.CoreApps = []string{winCore, "verge-mihomo.exe"}
	r.k.Start(k0)
	if !strings.Contains(r.sys.rules, "MoonSage K8") || strings.Contains(r.sys.rules, "K3 ") {
		t.Fatalf("出不来时要退成只拦的那份：\n%s", r.sys.rules)
	}
	s := r.k.Status(k0)
	if !strings.Contains(s.Error, "只拦") || s.Rules != ctl.KSRulesBlocked {
		t.Fatalf("要报出来：%+v", s)
	}
	// 加不上：WFP 拒了完整那份（K3、K7 那几条），只拦的那份加得上
	r = newWinRig(t, on)
	r.sys.rejectFull = true
	r.k.SetAuto(nil)
	os.WriteFile(r.k.AllowPath, []byte("198.51.100.9 443\n"), 0o644)
	r.k.Start(k0)
	if !strings.Contains(r.sys.rules, "MoonSage K8") || strings.Contains(r.sys.rules, "K7 ") || strings.Contains(r.sys.rules, "K3 ") {
		t.Fatalf("加不上时要退成只拦的那份：\n%s", r.sys.rules)
	}
	if s := r.k.Status(k0); !strings.Contains(s.Error, "只拦") {
		t.Fatalf("要报出来：%+v", s)
	}
	// 5 秒那次再试完整的；还是加不上就留着只拦的那份，不来回重载
	r.sys.take()
	r.k.Check(k0.Add(5 * time.Second))
	if got := r.sys.take(); got != "load" {
		t.Fatalf("5 秒那次该再试一次完整的（只拦的那份已经在，不用重载）：%q", got)
	}
	// 好了以后换回完整的、错清掉
	r.sys.rejectFull = false
	r.k.Check(k0.Add(10 * time.Second))
	if !strings.Contains(r.sys.rules, "K7 ") || r.k.Status(k0).Error != "" {
		t.Fatalf("好了要换回完整的：%q\n%s", r.k.Status(k0).Error, r.sys.rules)
	}
}

// 审查 B1 的原样：两条手写例外解析到同一个地址，重启以后 K 组照样在（原来 rules=none、之后核对 20 次都是空的）。
func TestWinKeeperDupAllowAfterRestart(t *testing.T) {
	r := newWinRig(t, on)
	os.WriteFile(r.k.AllowPath, []byte("198.51.100.2 443\n198.51.100.2 443\n"), 0o644)
	r.k.Start(k0)
	if s := r.k.Status(k0); s.Rules != ctl.KSRulesBlocked || s.Error != "" || !strings.Contains(r.sys.rules, "K7 ") {
		t.Fatalf("%+v\n%s", s, r.sys.rules)
	}
}

// 审查 L1：只改了表（或它的目录）的权限，修改时间、大小都不变，也要当成变了重读（Windows 上属主、DACL 算进 aclSig）。
func TestAllowFileACLChangeRereads(t *testing.T) {
	r := newWinRig(t, on)
	os.WriteFile(r.k.AllowPath, []byte("198.51.100.9 443\n"), 0o644)
	acl := "O:BUG:BUD:(A;;FA;;;BU)"
	old := aclSig
	aclSig = func(string) string { return acl }
	defer func() { aclSig = old }()
	r.k.Start(k0)
	if r.k.readAllow(false) {
		t.Fatal("什么都没变不该重读")
	}
	acl = "O:SYG:SYD:(A;;FA;;;SY)(A;;FA;;;BA)"
	if !r.k.readAllow(false) {
		t.Fatal("只改了权限也要重读")
	}
}

// 兜底的最后一档：只拦的那份里还有 K2（下一跳、到达网卡类型这两个条件是这一轮新加的），WFP 要是不认它们，只拦的那份也加不上。
// 再退一档：连 ALE 的 K2 也不带（回环、DHCP 和 NDP、拦 53、局域网、K8 这些条件真机上都加载成过），K8 照在。
func TestWinKeeperFallsBackWithoutK2(t *testing.T) {
	r := newWinRig(t, on)
	r.sys.rejectK2 = true
	r.k.Start(k0)
	if !strings.Contains(r.sys.rules, "MoonSage K8") || strings.Contains(r.sys.rules, "\"MoonSage K2 虚拟网卡（") {
		t.Fatalf("带 K2 的都加不上时要退到不带 K2 的那份：\n%s", r.sys.rules)
	}
	if s := r.k.Status(k0); !strings.Contains(s.Error, "只拦") || s.Rules != ctl.KSRulesBlocked {
		t.Fatalf("要报出来：%+v", s)
	}
	r.sys.rejectK2 = false
	r.k.Check(k0.Add(5 * time.Second))
	if !strings.Contains(r.sys.rules, "\"MoonSage K2 虚拟网卡（") || r.k.Status(k0).Error != "" {
		t.Fatalf("好了要换回完整的：%q", r.k.Status(k0).Error)
	}
}

// 审查第二轮中 2：停在第二档时，5 秒那次报错照样带「内网也断了」、现状写第 2 档；第一档加得上了就先换到第一档；
// 换回完整那份记一行日志。
func TestWinKeeperFallbackTiers(t *testing.T) {
	r := newWinRig(t, on)
	r.sys.rejectK2, r.sys.rejectFull = true, true
	r.k.Start(k0)
	s := r.k.Status(k0)
	if s.Fallback != 2 || !strings.Contains(s.Error, "内网也断了") {
		t.Fatalf("起来退到第二档：%+v", s)
	}
	r.k.Check(k0.Add(5 * time.Second)) // 完整、第一档都还加不上
	if s := r.k.Status(k0); s.Fallback != 2 || !strings.Contains(s.Error, "内网也断了") {
		t.Fatalf("5 秒后还在第二档，报错要照样说内网也断了：%+v", s)
	}
	r.sys.rejectK2 = false // 第一档加得上了，完整的还加不上（K3、K7）
	r.k.Check(k0.Add(10 * time.Second))
	s = r.k.Status(k0)
	if s.Fallback != 1 || strings.Contains(s.Error, "内网也断了") || !strings.Contains(r.sys.rules, "K2 虚拟网卡（") || strings.Contains(r.sys.rules, "K3 ") {
		t.Fatalf("第一档加得上就换到第一档：%+v\n%s", s, r.sys.rules)
	}
	r.sys.rejectFull = false
	r.k.Check(k0.Add(15 * time.Second))
	if s := r.k.Status(k0); s.Fallback != 0 || s.Error != "" || !r.logged("换回") {
		t.Fatalf("好了换回完整的，记一行日志：%+v %q", s, r.logs)
	}
}

func (r *winRig) logged(sub string) bool {
	for _, l := range r.logs {
		if strings.Contains(l, sub) {
			return true
		}
	}
	return false
}

// 审查第三轮低 4：停在兜底档时，5 秒一次的核对每次都重试完整的、失败，但日志只在头一回记（档位那句、加上了那句），
// 之后一分钟（12 次）一行不多；原来「加载失败」和档位那句来回换，一分钟 24 行。
func TestWinKeeperFallbackQuietLog(t *testing.T) {
	for _, tier := range []int{1, 2} {
		r := newWinRig(t, on)
		r.sys.rejectFull, r.sys.rejectK2 = true, tier == 2
		r.k.Start(k0)
		if s := r.k.Status(k0); s.Fallback != tier {
			t.Fatalf("起来要在第 %d 档：%+v", tier, s)
		}
		n := len(r.logs)
		for i := 1; i <= 12; i++ {
			r.k.Check(k0.Add(time.Duration(i) * 5 * time.Second))
		}
		if extra := r.logs[n:]; len(extra) != 0 {
			t.Errorf("第 %d 档停一分钟又记了 %d 行：%q", tier, len(extra), extra)
		}
		if s := r.k.Status(k0); s.Fallback != tier || s.Error == "" {
			t.Errorf("第 %d 档停一分钟后的现状：%+v", tier, s)
		}
	}
}
