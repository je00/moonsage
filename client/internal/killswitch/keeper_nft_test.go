package killswitch

import (
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"moonsage/client/internal/ctl"
)

// 102：Keeper 在假的 Linux Sys 上。照 sys_linux.go 的真件回：Load 一个事务（失败时旧表原样留着）；集合元素随事务带进去；
// Present 看表的 comment hash 是不是上次加成的那份、最后一条是不是其余拦。

const (
	ourCG    = "system.slice/moonsage-service.service"
	vergeCG  = "system.slice/clash-verge-service.service"
	ourCore  = "/var/lib/moonsage-service/cores/moonsage-mihomo"
	vergeBin = "/var/lib/clash-verge-service/cores/verge-mihomo"
)

var linuxNames = []string{"moonsage-mihomo", "moonsage-mihomo-alpha", "verge-mihomo", "verge-mihomo-alpha"}

type fakeNFT struct {
	calls   []string
	table   string // 内核里现在的那份（NFTScript）；空是没有
	hash    string // 现在那份表 comment 里的 hash
	want    string // 上次加成的 hash（真件记在 linuxSys 里）
	loadErr error
	reject  func(Input) bool // 这份加不上（cgroup 刚没了这类）
	cores   []CoreCG
	self    *Cgroup
	sets    map[string][]string
	loaded  []Input
}

func (f *fakeNFT) call(s string) { f.calls = append(f.calls, s) }
func (f *fakeNFT) take() string  { s := strings.Join(f.calls, " "); f.calls = nil; return s }

func (f *fakeNFT) Render(in Input) string { return NFTRender(in) }
func (f *fakeNFT) Load(in Input) error {
	f.call("load")
	if f.loadErr != nil {
		return f.loadErr
	}
	if f.reject != nil && f.reject(in) {
		return errors.New("Error: cgroupv2 path fails: No such file or directory")
	}
	f.table, f.hash, f.want = NFTScript(in), NFTHash(in), NFTHash(in)
	f.sets = map[string][]string{DirectTable: in.DirectAddrs[0], DirectWANTable: in.DirectAddrs[1]}
	f.loaded = append(f.loaded, in)
	return nil
}
func (f *fakeNFT) Flush() error {
	f.call("flush")
	f.table, f.hash, f.want = "", "", ""
	return nil
}
func (f *fakeNFT) SetTable(name string, addrs []string) error {
	f.call("set " + name + " " + strings.Join(addrs, ","))
	if f.sets == nil {
		f.sets = map[string][]string{}
	}
	f.sets[name] = addrs
	return nil
}
func (f *fakeNFT) FlushStates() error         { return nil } // Linux 不用 ct state，没有状态表要清
func (f *fakeNFT) PFEnabled() (bool, error)   { return true, nil }
func (f *fakeNFT) EnablePF() (string, error)  { return "", nil }
func (f *fakeNFT) ReleasePF(string) error     { return nil }
func (f *fakeNFT) AnchorPoint() (bool, error) { return true, nil }
func (f *fakeNFT) ReloadMain() error          { return nil }
func (f *fakeNFT) Present() (bool, error) {
	if f.want == "" {
		return f.table != "", nil
	}
	return f.table != "" && f.hash == f.want, nil
}
func (f *fakeNFT) Other() string                                { return "" }
func (f *fakeNFT) Tunnels() ([]string, error)                   { return []string{"moonsage", "moontun"}, nil }
func (f *fakeNFT) Procs([]string) []Proc                        { return nil }
func (f *fakeNFT) Proc(int) (Proc, bool)                        { return Proc{}, false }
func (f *fakeNFT) Egress() string                               { return "moontun" }
func (f *fakeNFT) Physical() string                             { return "enp0s31f6" }
func (f *fakeNFT) CoreCgroups(cgroups, names []string) []CoreCG { return f.cores }
func (f *fakeNFT) Self() *Cgroup                                { return f.self }

var (
	nftCore   = CoreCG{Cgroup: Cgroup{Path: ourCG, ID: 6129}, Proc: Proc{PID: 900, Comm: "moonsage-mihomo", Path: ourCore, Start: k0}}
	nftSelfCG = &Cgroup{Path: "system.slice/moonsage.service", ID: 5000}
)

type linRig struct {
	sys  *fakeNFT
	k    *Keeper
	dir  string
	logs []string
}

func newLinRig(t *testing.T, state string) *linRig {
	r := &linRig{sys: &fakeNFT{self: nftSelfCG}, dir: t.TempDir()}
	if state != "" {
		os.WriteFile(filepath.Join(r.dir, "killswitch.json"), []byte(state), 0o600)
	}
	r.k = &Keeper{Sys: r.sys, StatePath: filepath.Join(r.dir, "killswitch.json"), AllowPath: filepath.Join(r.dir, "killswitch-allow.conf"),
		Names: linuxNames, Cgroups: []string{ourCG, vergeCG}, AWG: []string{"10.20.0.0/24"}, Direct: true, Platform: LinuxPlatform,
		Log: func(s string) { r.logs = append(r.logs, s) }}
	return r
}

func (r *linRig) logged(sub string) bool {
	for _, l := range r.logs {
		if strings.Contains(l, sub) {
			return true
		}
	}
	return false
}

func TestProfileGatesEnableAndReplacesDoH(t *testing.T) {
	r := newLinRig(t, `{"enabled":false}`)
	r.sys.cores = []CoreCG{nftCore}
	r.k.Start(k0)
	r.k.SetProfile(nil, nil, false)
	cmd := func(ks string) ctl.Response {
		return r.k.Handle(ctl.Request{KS: ks, PeerUID: 0, Minutes: 2}, k0)
	}
	if res := cmd("on"); res.Err == "" || StateOn(r.k.StatePath) || r.k.Status(k0).Gate != ctl.KSGateNoProxy {
		t.Fatal("无代理时不能新开启断网保护")
	}
	r.k.SetProfile(nil, testDoH, true)
	if res := cmd("on"); res.Err != "" || !strings.Contains(r.sys.table, "1.1.1.1 tcp dport 443") {
		t.Fatal("有代理时能打开并放行当前 DoH")
	}
	r.k.SetProfile(nil, []string{"https://8.8.8.8:8443/resolve"}, false)
	st := r.k.Status(k0)
	if st.State != ctl.KSOn || st.Gate != ctl.KSGateNoProxy || strings.Contains(r.sys.table, "1.1.1.1") ||
		!strings.Contains(r.sys.table, "8.8.8.8 tcp dport 8443") {
		t.Fatal("去掉订阅后规则仍应生效，DoH 放行地址和端口应随档案更新")
	}
	if a, b, c := cmd("pause"), cmd("on"), cmd("off"); a.Err != "" || b.Err != "" || c.Err != "" || StateOn(r.k.StatePath) {
		t.Fatal("已开启时仍能暂停、恢复、关闭")
	}
}

// 起来：开着、内核在 → 加完整那份（带内核的 cgroup、DoH、打洞）；现状里内核认出来、规则是 core。
func TestLinuxKeeperStart(t *testing.T) {
	r := newLinRig(t, on)
	r.sys.cores = []CoreCG{nftCore}
	r.k.doh = testDoH
	r.k.Start(k0)
	// 起来时照旧把两张打洞表清一遍（共用的 Start，Z13d 审查低 4；nft 的事务已经换过，多两次空换不碍事）
	if got := r.sys.take(); got != "load set direct  set direct_wan " {
		t.Fatalf("%q", got)
	}
	if !strings.Contains(r.sys.table, `"system.slice/moonsage-service.service" accept comment "core id 6129"`) || !strings.Contains(r.sys.table, "1.1.1.1") {
		t.Fatalf("\n%s", r.sys.table)
	}
	s := r.k.Status(k0)
	if s.Rules != ctl.KSRulesCore || s.Core == nil || s.Core.PID != 900 || s.Core.Name != "moonsage-mihomo" || s.Fallback != 0 {
		t.Fatalf("%+v", s)
	}
	if !s.Egress.Tunnel {
		t.Fatalf("出口经 moontun 算隧道：%+v", s.Egress)
	}
}

// 服务重启（cgroup id 换了）：0.5 秒那轮重载；内核没了：重载成不带内核的那份（外网断）；再来又重载。
func TestLinuxKeeperCgroupIDChange(t *testing.T) {
	r := newLinRig(t, on)
	r.sys.cores = []CoreCG{nftCore}
	r.k.Start(k0)
	r.sys.take()
	r.k.Tick(k0.Add(500 * time.Millisecond))
	if got := r.sys.take(); got != "" {
		t.Fatalf("没变不该重载：%q", got)
	}
	c2 := nftCore
	c2.Cgroup.ID, c2.Proc.PID = 6171, 901
	r.sys.cores = []CoreCG{c2}
	r.k.Tick(k0.Add(time.Second))
	if got := r.sys.take(); got != "load" || !strings.Contains(r.sys.table, "core id 6171") {
		t.Fatalf("id 换了要重载：%q\n%s", got, r.sys.table)
	}
	r.sys.cores = nil
	r.k.Tick(k0.Add(1500 * time.Millisecond))
	if got := r.sys.take(); !strings.HasPrefix(got, "load") || strings.Contains(r.sys.table, "cgroupv2 level 2 \"system.slice/moonsage-service") ||
		strings.Contains(r.sys.table, "1.1.1.1") {
		t.Fatalf("内核没了：%q\n%s", got, r.sys.table)
	}
	if s := r.k.Status(k0); s.Rules != ctl.KSRulesBlocked || s.Core != nil {
		t.Fatalf("%+v", s)
	}
}

// 加载失败（cgroup 恰好刚没了）：事务失败、旧表原样留着；loaded 不动，不退档（完整的旧表留着，审查二轮中 2）；status 照实写。
func TestLinuxKeeperLoadFailKeepsOld(t *testing.T) {
	r := newLinRig(t, on)
	r.sys.cores = []CoreCG{nftCore}
	r.k.Start(k0)
	old := r.sys.table
	c2 := nftCore
	c2.Cgroup.ID = 6200
	r.sys.cores = []CoreCG{c2}
	r.sys.reject = func(in Input) bool { return len(in.Cgroups) > 0 && in.Cgroups[0].ID == 6200 }
	r.k.Tick(k0.Add(time.Second))
	if r.sys.table != old {
		t.Fatal("事务失败，旧表要原样留着")
	}
	s := r.k.Status(k0)
	if s.Fallback != 0 || s.Error == "" || s.Rules != ctl.KSRulesCore {
		t.Fatalf("旧的完整那份留着：%+v", s)
	}
	if ok, _ := r.sys.Present(); !ok {
		t.Fatal("旧表在，Present 要为真（跟上次加成的那份比，不跟此刻的渲染文本比）")
	}
	r.k.Check(k0.Add(5 * time.Second))
	if s := r.k.Status(k0); s.Fallback != 0 {
		t.Fatalf("5 秒那次也不退档：%+v", s)
	}
}

// 完整那份加不上、又没有完整的旧表：退第一档——去掉按 cgroup 认的，例外留着（Linux 的 tierInput，审查二轮低 1）；
// 第一档也加不上退第二档（例外也去掉）；都加不上照实写、5 秒后再试。
func TestLinuxKeeperFallbackTiers(t *testing.T) {
	r := newLinRig(t, on)
	r.k.SetAuto([]Entry{{Domain: "front.example.com", Port: 443, Proto: "tcp", Seeds: []string{"203.0.113.5"}}})
	r.sys.cores = []CoreCG{nftCore}
	r.sys.reject = func(in Input) bool { return len(in.Cgroups) > 0 || in.Self != nil }
	r.k.Start(k0)
	s := r.k.Status(k0)
	if s.Fallback != 1 || !strings.Contains(r.sys.table, "@allow4_0 tcp dport 443 accept") || strings.Contains(r.sys.table, "cgroupv2") {
		t.Fatalf("第一档：%+v\n%s", s, r.sys.table)
	}
	if !strings.Contains(s.Error, "直连例外照放") || strings.Contains(s.Error, "直连例外都不放") {
		t.Fatalf("Linux 第一档的说法：%q", s.Error)
	}
	r.sys.reject = func(in Input) bool { return len(in.Cgroups) > 0 || in.Self != nil || len(in.Allow) > 0 }
	r.sys.table = "" // 被清了
	r.k.Check(k0.Add(5 * time.Second))
	s = r.k.Status(k0)
	if s.Fallback != 2 || strings.Contains(r.sys.table, "@allow4_0 tcp") || !strings.Contains(s.Error, "中转") {
		t.Fatalf("第二档：%+v\n%s", s, r.sys.table)
	}
	r.sys.reject = nil
	r.k.Check(k0.Add(10 * time.Second))
	if s := r.k.Status(k0); s.Fallback != 0 || s.Error != "" || !r.logged("换回") {
		t.Fatalf("好了换回完整的：%+v", s)
	}
}

// 打洞集合：事务里带上集合此刻的元素（重载不开空窗）；候选变了只换集合、不重载；在兜底档里（没有打洞那条）SetDirect 不报「生效了」。
func TestLinuxKeeperDirectSets(t *testing.T) {
	r := newLinRig(t, on)
	r.sys.cores = []CoreCG{nftCore}
	r.k.Start(k0)
	if !r.k.SetDirect([]string{"192.0.2.7"}, []string{"198.51.100.9"}) {
		t.Fatal("换好了要报生效")
	}
	r.sys.take()
	c2 := nftCore
	c2.Cgroup.ID = 6300
	r.sys.cores = []CoreCG{c2}
	r.k.Tick(k0.Add(time.Second)) // 整张表重载
	last := r.sys.loaded[len(r.sys.loaded)-1]
	if strings.Join(last.DirectAddrs[0], ",") != "192.0.2.7" || strings.Join(last.DirectAddrs[1], ",") != "198.51.100.9" ||
		!strings.Contains(r.sys.table, "elements = { 192.0.2.7 }") {
		t.Fatalf("重载要带上集合的元素：%+v\n%s", last.DirectAddrs, r.sys.table)
	}
	if got := r.sys.take(); got != "load" {
		t.Fatalf("重载带了元素，不用再换一次集合：%q", got)
	}
	r.k.SetDirect([]string{"192.0.2.8"}, nil)
	if got := r.sys.take(); got != "set direct 192.0.2.8 set direct_wan " {
		t.Fatalf("候选变了只换集合：%q", got)
	}
	r.sys.reject = func(in Input) bool { return len(in.Cgroups) > 0 || in.Self != nil }
	r.sys.table = ""
	r.k.Check(k0.Add(5 * time.Second))
	if r.k.Status(k0).Fallback != 1 {
		t.Fatal("要在第一档")
	}
	if r.k.SetDirect([]string{"192.0.2.9"}, nil) {
		t.Fatal("兜底档里没有打洞那条：不能报生效")
	}
}

// 被清（A9 的 Keeper 那半）：Present 为假（表没了、被别人换了一份）5 秒那次整份补回。
func TestLinuxKeeperCleared(t *testing.T) {
	r := newLinRig(t, on)
	r.k.Start(k0)
	r.sys.take()
	r.sys.hash = "别人的"
	r.k.Check(k0.Add(5 * time.Second))
	if got := r.sys.take(); got != "load" || !r.logged("被清了") {
		t.Fatalf("hash 对不上要整份重载：%q", got)
	}
	r.sys.table = ""
	r.k.Check(k0.Add(10 * time.Second))
	if got := r.sys.take(); got != "load" {
		t.Fatalf("表没了要整份重载：%q", got)
	}
}

// 关：撤表；关着时每 5 秒核一次表真没了（开过以后），还在就再撤。
func TestLinuxKeeperOff(t *testing.T) {
	r := newLinRig(t, on)
	r.k.Start(k0)
	resp := r.k.Handle(ctl.Request{Cmd: "killswitch", KS: "off", PeerUID: 0}, k0)
	if resp.Err != "" || r.sys.table != "" || !strings.Contains(resp.Msg, "sudo moonsage killswitch on") {
		t.Fatalf("%+v", resp)
	}
	if d, _ := loadDisk(r.k.StatePath); d.Enabled {
		t.Fatal("状态文件要写成关")
	}
	r.sys.table = "又有了"
	r.sys.take()
	r.k.Check(k0.Add(5 * time.Second))
	if got := r.sys.take(); got != "flush" {
		t.Fatalf("关着时表还在要再撤：%q", got)
	}
	resp = r.k.Handle(ctl.Request{Cmd: "killswitch", KS: "on", PeerUID: 1000}, k0)
	if !strings.Contains(resp.Err, "sudo moonsage killswitch on") {
		t.Fatalf("非 root：%+v", resp)
	}
}

// Linux 的说法：撤不掉时的急用办法是 --offline（不靠守护进程、关了就持久），不是手工删表。
func TestLinuxWords(t *testing.T) {
	w := LinuxPlatform.Words
	if w.FlushHelp != "sudo moonsage killswitch off --offline" || w.Engine != "nft" || w.Admin != "sudo " {
		t.Fatalf("%+v", w)
	}
	if !LinuxPlatform.BlockOnlyFallback || !LinuxPlatform.RawTunnels || !LinuxPlatform.Cgroups || LinuxPlatform.StaticCore {
		t.Fatalf("%+v", LinuxPlatform)
	}
}
