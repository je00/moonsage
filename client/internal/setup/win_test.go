package setup

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"moonsage/client/internal/wfp"
	"moonsage/client/internal/winpaths"
	"moonsage/client/internal/winsec"
)

// fakeWin 是假的 SCM、WFP、ACL：记下做了什么。目录的权限记在 tree 里（路径 → 那一项的属主、DACL、是不是链接），
// 可不可信用和真的同一份纯判断（winsec.CheckInstalled）判，不是「调过设权限就当可信」（审查 B1、复审 L1）。
type fakeWin struct {
	preflightErr, proxyErr error
	check                  func(context.Context, Paths, daemonHealth) error
	tree                   map[string]winsec.Entry
	exists, running        bool
	created                []string // exe、config
	base                   []wfp.Filter
	baseCalls              int
	cleared                bool
	stopErr, clearErr      error
	stopWait               time.Duration
	lastStart              time.Time
	clearOnce              error    // ClearWFP 只有下一次回这个错（审查 L4：重试一次）
	devErr                 error    // RemoveTunnelDevice 回的错
	rmdevs                 []string // RemoveTunnelDevice 删过的实例 ID
	fwRule                 string   // Defender 进站规则的程序（空是没有）
	fwErr                  error    // SetFirewallRule、RemoveFirewallRule 回的错
	log                    []string
	deps                   []string // 服务现在的依赖（CreateService 照 ServiceDeps 设）
}

func newFakeWin() *fakeWin { return &fakeWin{tree: map[string]winsec.Entry{}} }

func mustSD(s string) winsec.SD {
	sd, err := winsec.ParseSDDL(s)
	if err != nil {
		panic(err)
	}
	return sd
}

// under 是 root 和它下面记着的每一项。
func (f *fakeWin) under(root string) []winsec.Entry {
	var out []winsec.Entry
	for p, e := range f.tree {
		if p == root || strings.HasPrefix(p, root+string(filepath.Separator)) {
			out = append(out, e)
		}
	}
	return out
}

// put 摆一项（测试里摆「装之前就有的」用）：也在盘上建出来。
func (f *fakeWin) put(path string, dir, reparse bool, sddl string) {
	if dir {
		os.MkdirAll(path, 0o755)
	} else {
		os.MkdirAll(filepath.Dir(path), 0o755)
		os.WriteFile(path, []byte("x"), 0o644)
	}
	f.tree[path] = winsec.Entry{Path: path, Dir: dir, Reparse: reparse, SD: mustSD(sddl)}
}

func (f *fakeWin) SecureTree(root, dirSDDL, fileSDDL string) error {
	es := f.under(root)
	if why := winsec.CheckTree(es, winsec.CheckInstalled); why != "" {
		return errors.New(root + " 装之前就有、不是装好的样子，不能接着用（" + why + "）")
	}
	f.log = append(f.log, "secure")
	if len(es) == 0 {
		f.put(root, true, false, dirSDDL)
		return nil
	}
	for _, e := range es {
		sddl := fileSDDL
		if e.Dir {
			sddl = dirSDDL
		}
		e.SD = mustSD(sddl)
		f.tree[e.Path] = e
	}
	return nil
}

func (f *fakeWin) MkdirSecure(p, sddl string) error {
	if e, ok := f.tree[p]; ok {
		if why := winsec.CheckInstalled(e); why != "" {
			return errors.New(p + " 已经有了、不能用（" + why + "）")
		}
		return nil
	}
	f.put(p, true, false, sddl)
	return nil
}

func (f *fakeWin) CheckDir(p string) string {
	es := f.under(p)
	if len(es) == 0 {
		return p + " 不在"
	}
	return winsec.CheckTree(es, winsec.CheckInstalled)
}
func (f *fakeWin) ServiceState() (bool, bool, error) { return f.exists, f.running, nil }
func (f *fakeWin) InstalledPID(p Paths) (int, error) {
	if !slices.Equal(f.created, []string{p.Sbin, p.Config()}) || !slices.Equal(f.deps, ServiceDeps) {
		return 0, nil
	}
	return os.Getpid(), nil
}
func (f *fakeWin) FixServiceConfig(p Paths) (bool, error) {
	if f.exists {
		f.created = []string{p.Sbin, p.Config()}
	}
	if !f.exists || strings.Join(f.deps, ",") == strings.Join(ServiceDeps, ",") {
		return false, nil
	}
	f.deps = append([]string(nil), ServiceDeps...)
	f.log = append(f.log, "fix-deps")
	return true, nil
}
func (f *fakeWin) CreateService(exe, cfg string) error {
	f.exists, f.created = true, []string{exe, cfg}
	f.deps = append([]string(nil), ServiceDeps...)
	f.log = append(f.log, "create")
	return nil
}
func (f *fakeWin) StartService() error {
	f.running = true
	f.log = append(f.log, "start")
	f.lastStart = time.Now()
	return nil
}
func (f *fakeWin) StopService(wait time.Duration) error {
	f.stopWait = wait
	f.log = append(f.log, "stop")
	if f.stopErr != nil {
		return f.stopErr
	}
	f.running = false
	return nil
}
func (f *fakeWin) DeleteService() error {
	f.exists = false
	f.log = append(f.log, "delete")
	return nil
}
func (f *fakeWin) ReplaceBase(fs []wfp.Filter) error {
	f.base, f.cleared = fs, false
	f.baseCalls++
	f.log = append(f.log, "wfp")
	return nil
}
func (f *fakeWin) ClearWFP() error {
	f.log = append(f.log, "clear")
	if f.clearOnce != nil {
		err := f.clearOnce
		f.clearOnce = nil
		return err
	}
	if f.clearErr != nil {
		return f.clearErr
	}
	f.base, f.cleared = nil, true
	return nil
}
func (f *fakeWin) WFPCount() (int, int, error) { return len(f.base), 0, nil }
func (f *fakeWin) FlushDNS()                   { f.log = append(f.log, "flushdns") }
func (f *fakeWin) RemoveTunnelDevice(id string) (bool, error) {
	f.log = append(f.log, "rmdev")
	f.rmdevs = append(f.rmdevs, id)
	return f.devErr == nil, f.devErr
}
func (f *fakeWin) ForgetP2PIface() error {
	f.log = append(f.log, "forget p2p")
	return nil
}
func (f *fakeWin) SetFirewallRule(exe string) error {
	f.log = append(f.log, "fw add")
	if f.fwErr != nil {
		return f.fwErr
	}
	f.fwRule = exe
	return nil
}
func (f *fakeWin) FirewallRules() ([]FwRule, error) {
	f.log = append(f.log, "fw read")
	if f.fwErr != nil {
		return nil, f.fwErr
	}
	if f.fwRule == "" {
		return nil, nil
	}
	return []FwRule{{Enabled: "True", Direction: "Inbound", Action: "Allow", Profile: "Any", Program: f.fwRule, Protocol: "UDP", LocalPort: "41000-41999"}}, nil
}
func (f *fakeWin) RemoveFirewallRule() (bool, error) {
	f.log = append(f.log, "fw rm")
	if f.fwErr != nil {
		return false, f.fwErr
	}
	had := f.fwRule != ""
	f.fwRule = ""
	return had, nil
}

// winWorld：Windows 的布局挪到临时目录（mac 上拼出的是正斜杠路径，流程一样）。
func newWinWorld(t *testing.T) (*macWorld, *fakeWin) {
	w := newMacWorld(t)
	l := winpaths.Layout{ProgramData: filepath.Join(w.root, "ProgramData"), ProgramFiles: filepath.Join(w.root, "Program Files"),
		System: filepath.Join(w.root, "System32")}
	p := WindowsPaths(l)
	// winpaths 用反斜杠拼；测试在 mac 上跑，换成本机的分隔符
	fix := func(s string) string { return strings.ReplaceAll(s, `\`, string(filepath.Separator)) }
	p.AWGDir, p.Etc, p.State, p.Hosts, p.Bin, p.Sbin, p.Lib = fix(p.AWGDir), fix(p.Etc), fix(p.State), fix(p.Hosts), fix(p.Bin), fix(p.Sbin), fix(p.Lib)
	p.SkipRoot = true
	w.p = p
	os.MkdirAll(filepath.Dir(p.Hosts), 0o755)
	os.WriteFile(p.Hosts, []byte("127.0.0.1 localhost\n"), 0o644)
	// 装过程序（moonsage install）：两个目录设了权限
	f := newFakeWin()
	f.put(p.Lib, true, false, winsec.ServiceDirSDDL)
	f.put(p.Data(), true, false, winsec.DataDirSDDL)
	return w, f
}

// newFreshWinWorld：还没装过（数据目录、程序目录都不在），install 的题用。包里两个 DLL 的哈希换成假包的。
func newFreshWinWorld(t *testing.T) (*macWorld, *fakeWin) {
	w, _ := newWinWorld(t)
	old := installedDLLHashes
	t.Cleanup(func() { installedDLLHashes = old })
	installedDLLHashes = func(string) (map[string][]string, error) {
		pins := make(map[string][]string)
		for _, n := range []string{"wintun.dll", "vcruntime140.dll"} {
			h := sha256.Sum256([]byte("new " + n))
			pins[n] = []string{hex.EncodeToString(h[:])}
		}
		return pins, nil
	}
	return w, newFakeWin()
}

func (w *macWorld) winEnv(f *fakeWin, connect bool) *Env {
	e := w.env(connect)
	e.Win = f
	return e
}

// 包：WinPkgFiles 加 SHA256SUMS。
func winPkg(t *testing.T, root string, corrupt string) string {
	dir := filepath.Join(root, "pkg")
	os.MkdirAll(dir, 0o755)
	var sums bytes.Buffer
	for _, f := range WinPkgFiles {
		b := []byte("new " + f)
		os.WriteFile(filepath.Join(dir, f), b, 0o755)
		h := sha256.Sum256(b)
		if f == corrupt {
			h[0] ^= 1
		}
		sums.WriteString(hex.EncodeToString(h[:]) + "  " + f + "\n")
	}
	os.WriteFile(filepath.Join(dir, "SHA256SUMS"), sums.Bytes(), 0o644)
	return dir
}

// D1：放程序、设两个目录的受保护 DACL；服务在跑（升级）就停、换、起。
func TestWinInstall(t *testing.T) {
	w, f := newFreshWinWorld(t)
	pkg := winPkg(t, w.root, "")
	if err := WinInstall(context.Background(), w.winEnv(f, true), WinInstallOpts{PkgDir: pkg}); err != nil {
		t.Fatalf("%v\n%s", err, w.out.String())
	}
	for _, d := range []string{w.p.Data(), w.p.Lib, w.p.Etc, w.p.AWGDir, w.p.State} {
		if why := f.CheckDir(d); why != "" {
			t.Errorf("%s 装完不可信：%s", d, why)
		}
	}
	for _, n := range WinPkgFiles {
		if b, _ := os.ReadFile(filepath.Join(w.p.Lib, n)); string(b) != "new "+n {
			t.Errorf("%s 没放好：%q", n, b)
		}
	}
	for _, d := range []string{w.p.Etc, w.p.AWGDir, w.p.State} {
		if !exists(d) {
			t.Errorf("%s 没建", d)
		}
	}
	if strings.Join(f.log, ",") != "secure,secure" {
		t.Errorf("服务没在跑时不该停、起：%v", f.log)
	}
	// 升级：服务在跑
	f.exists, f.running, f.log = true, true, nil
	if err := WinInstall(context.Background(), w.winEnv(f, true), WinInstallOpts{PkgDir: pkg}); err != nil {
		t.Fatal(err)
	}
	// 假服务没设依赖：升级时改成 ServiceDeps（Z9b）；也没有 Defender 规则：升级时补上（Z9d，主线 11-19）
	if strings.Join(f.log, ",") != "secure,secure,stop,fix-deps,start,fw read,fw add" {
		t.Errorf("升级要先停再起：%v", f.log)
	}
}

// 审查 B1：别的账户抢先建的、带显式写权限的、链接的，install 都拒，程序目录、数据目录一样都不动。
func TestWinInstallRejectsHijack(t *testing.T) {
	const user = "S-1-5-21-1-2-3-1002"
	inherited := "O:BAD:AI(A;OICIID;FA;;;SY)(A;OICIID;FA;;;BA)(A;CIID;0x116;;;BU)"
	cases := map[string]func(f *fakeWin, p Paths){
		"普通账户抢先建了 etc": func(f *fakeWin, p Paths) {
			f.put(p.Data(), true, false, inherited)
			f.put(p.Etc, true, false, "O:"+user+"D:AI(A;OICI;FA;;;"+user+")(A;OICIID;FA;;;SY)")
		},
		"管理员建的目录上有一条显式给普通账户的完全控制": func(f *fakeWin, p Paths) {
			f.put(p.Data(), true, false, "O:BAD:AI(A;OICI;FA;;;"+user+")(A;OICIID;FA;;;SY)")
		},
		"state 是个目录联接": func(f *fakeWin, p Paths) {
			f.put(p.Data(), true, false, inherited)
			f.put(p.State, true, true, inherited)
		},
		"整个 MoonSage 是普通账户建的": func(f *fakeWin, p Paths) {
			f.put(p.Data(), true, false, "O:"+user+"D:AI(A;OICIID;FA;;;SY)")
		},
		"里面一个文件是普通账户放的": func(f *fakeWin, p Paths) {
			f.put(p.Data(), true, false, inherited)
			f.put(filepath.Join(p.Data(), "etc", "moonsaged.json"), false, false, "O:"+user+"D:(A;;FA;;;"+user+")")
		},
		"管理员手建过、只继承了 ProgramData 的写权限（复审 L1）": func(f *fakeWin, p Paths) {
			f.put(p.Data(), true, false, inherited)
			f.put(p.Etc, true, false, inherited)
		},
		"受保护的目录里一个文件有两个硬链接（复审 L1）": func(f *fakeWin, p Paths) {
			f.put(p.Data(), true, false, winsec.DataDirSDDL)
			f.put(filepath.Join(p.Data(), "state", "x"), false, false, winsec.DataFileSDDL)
			e := f.tree[filepath.Join(p.Data(), "state", "x")]
			e.Links = 2
			f.tree[e.Path] = e
		},
	}
	for name, setup := range cases {
		w, f := newFreshWinWorld(t)
		setup(f, w.p)
		before := map[string]winsec.Entry{}
		for k, v := range f.tree {
			before[k] = v
		}
		err := WinInstall(context.Background(), w.winEnv(f, true), WinInstallOpts{PkgDir: winPkg(t, w.root, "")})
		if err == nil || !strings.Contains(err.Error(), "装之前就有") {
			t.Errorf("%s：应当拒装，得 %v", name, err)
			continue
		}
		for k, v := range before {
			if got := f.tree[k]; got.SD.Owner != v.SD.Owner || len(got.SD.DACL) != len(v.SD.DACL) {
				t.Errorf("%s：拒装前改了 %s 的权限", name, k)
			}
		}
		if exists(filepath.Join(w.p.Lib, "moonsaged.exe")) {
			t.Errorf("%s：拒装了还放了程序", name)
		}
	}
}

// 上次装好的（受保护、文件只有一个名字）：install 照用（升级）。
func TestWinInstallReusesInstalled(t *testing.T) {
	w, f := newFreshWinWorld(t)
	f.put(w.p.Data(), true, false, winsec.DataDirSDDL)
	f.put(w.p.Etc, true, false, winsec.DataDirSDDL)
	f.put(filepath.Join(w.p.Etc, "moonsaged.json"), false, false, winsec.DataFileSDDL)
	if err := WinInstall(context.Background(), w.winEnv(f, true), WinInstallOpts{PkgDir: winPkg(t, w.root, "")}); err != nil {
		t.Fatal(err)
	}
}

// 审查低：SHA256SUMS 和程序在一个包里，两个第三方 DLL 另外核 moonsage.exe 里钉的哈希。
func TestWinInstallPins(t *testing.T) {
	w, f := newFreshWinWorld(t)
	fake := installedDLLHashes
	installedDLLHashes = func(arch string) (map[string][]string, error) {
		pins, err := fake(arch)
		pins["vcruntime140.dll"] = []string{strings.Repeat("0", 64)}
		return pins, err
	}
	err := WinInstall(context.Background(), w.winEnv(f, true), WinInstallOpts{PkgDir: winPkg(t, w.root, "")})
	if err == nil || !strings.Contains(err.Error(), "vcruntime140.dll") || len(f.log) != 0 {
		t.Fatalf("换了 DLL 的包应当拒装，什么都不动：%v %v", err, f.log)
	}
}

func TestWinInstallRejectsBadSum(t *testing.T) {
	w, f := newFreshWinWorld(t)
	f.put(w.p.Lib, true, false, winsec.ServiceDirSDDL)
	f.exists, f.running = true, true
	os.WriteFile(filepath.Join(w.p.Lib, "wstunnel.exe"), []byte("old"), 0o755)
	err := WinInstall(context.Background(), w.winEnv(f, true), WinInstallOpts{PkgDir: winPkg(t, w.root, "wstunnel.exe")})
	if err == nil || !strings.Contains(err.Error(), "wstunnel.exe") {
		t.Fatalf("应当报 sha256 不对：%v", err)
	}
	if b, _ := os.ReadFile(filepath.Join(w.p.Lib, "wstunnel.exe")); string(b) != "old" {
		t.Fatalf("坏的盖掉了旧的：%q", b)
	}
	if strings.Contains(strings.Join(f.log, ","), "stop") || !f.running {
		t.Fatalf("包没核过就停了服务（审查低：要先全拷好、核过再停）：%v", f.log)
	}
	ents, _ := os.ReadDir(w.p.Lib)
	for _, e := range ents {
		if strings.HasSuffix(e.Name(), ".tmp") {
			t.Errorf("留下了临时文件 %s", e.Name())
		}
	}
	os.Remove(filepath.Join(w.root, "pkg", "SHA256SUMS"))
	if err := WinInstall(context.Background(), w.winEnv(f, true), WinInstallOpts{PkgDir: filepath.Join(w.root, "pkg")}); err == nil {
		t.Fatal("没有 SHA256SUMS 也装了")
	}
}

// import 到卸载（WA-5 的离线那一半）：配置写对、注册服务、WFP 的 G、S 两组按 awg 配置的网段加；卸载照 D7 的次序，
// 删干净，面板下载的两份、hosts 一字不差。
func TestWinImportThenUninstall(t *testing.T) {
	w, f := newWinWorld(t)
	ctx := context.Background()
	if err := WinImport(ctx, w.winEnv(f, true), w.opts(t)); err != nil {
		t.Fatalf("%v\n%s", err, w.out.String())
	}
	var cfg map[string]any
	b, _ := os.ReadFile(w.p.Config())
	json.Unmarshal(b, &cfg)
	if cfg["interface"] != WinIface || cfg["awg_conf"] != w.p.Conf() || cfg["socket"] != winpaths.Pipe || cfg["hooks_dir"] != "" ||
		!strings.HasSuffix(cfg["wstunnel"].(string), "wstunnel.exe") {
		t.Errorf("moonsaged.json：%s", b)
	}
	if len(f.created) != 2 || f.created[0] != w.p.Sbin || f.created[1] != w.p.Config() || !f.running {
		t.Errorf("服务：%v running=%v", f.created, f.running)
	}
	if strings.Join(f.log, ",") != "create,wfp,fw add,start" {
		t.Errorf("次序：注册服务、加 WFP、加 Defender 规则、起服务：%v", f.log)
	}
	if !strings.Contains(wfp.Dump(f.base), "G1 内网只走虚拟网卡 10.99.0.0/24") || !strings.Contains(wfp.Dump(f.base), w.p.Wstunnel()) {
		t.Errorf("G、S 两组：\n%s", wfp.Dump(f.base))
	}
	if strings.Contains(w.out.String(), "sudo") || strings.Contains(w.out.String(), "launchd") {
		t.Errorf("Windows 的提示里有 macOS 的说法：\n%s", w.out.String())
	}
	if err := WinImport(ctx, w.winEnv(f, true), w.opts(t)); err == nil || !strings.Contains(err.Error(), "已经装过") {
		t.Errorf("装两遍：%v", err)
	}
	f.log = nil
	w.out.Reset()
	if err := WinUninstall(ctx, w.winEnv(f, true), UninstallOpts{}); err != nil {
		t.Fatalf("%v\n%s", err, w.out.String())
	}
	if got := strings.Join(f.log, ","); got != "stop,clear,flushdns,delete,rmdev,rmdev,forget p2p,fw rm" {
		t.Errorf("卸载的次序（D7，最后删 Wintun 的设备节点）：%s", got)
	}
	for path, want := range w.files {
		if got, _ := os.ReadFile(path); !bytes.Equal(got, want) {
			t.Errorf("%s 变了", path)
		}
	}
	if got, _ := os.ReadFile(w.p.Hosts); string(got) != "127.0.0.1 localhost\n" {
		t.Errorf("hosts：%q", got)
	}
	for _, p := range []string{w.p.Conf(), w.p.Config(), w.p.State, w.p.Etc, w.p.Data()} {
		if exists(p) {
			t.Errorf("%s 还在", p)
		}
	}
}

// 没连上：退回原样（服务删了、规则撤了），程序留着好再试。
func TestWinImportRollsBack(t *testing.T) {
	w, f := newWinWorld(t)
	os.MkdirAll(w.p.Lib, 0o755)
	os.WriteFile(w.p.Sbin, []byte("bin"), 0o755)
	if err := WinImport(context.Background(), w.winEnv(f, false), w.opts(t)); err == nil {
		t.Fatal("没连上应当报错")
	}
	if f.exists || !f.cleared || exists(w.p.Conf()) || exists(w.p.State) {
		t.Fatalf("没退回干净：%v\n%s", f.log, w.out.String())
	}
	if !exists(w.p.Sbin) || !exists(w.p.Data()) {
		t.Fatal("程序、数据目录不该删（好再试）")
	}
}

// 没先 moonsage install（程序目录没设权限）：不装，什么都不写。
func TestWinImportNeedsInstall(t *testing.T) {
	w, f := newWinWorld(t)
	delete(f.tree, w.p.Data())
	err := WinImport(context.Background(), w.winEnv(f, true), w.opts(t))
	if err == nil || !strings.Contains(err.Error(), "moonsage-install.ps1") || exists(w.p.Config()) || exists(w.p.Manifest()) {
		t.Fatalf("应当拒装：%v", err)
	}
	now := time.Date(2026, 11, 19, 12, 0, 0, 0, time.UTC)
	if _, err := WinEnroll(context.Background(), w.winEnv(f, true), enrollOpts(&now)); err == nil || exists(w.p.Manifest()) {
		t.Fatalf("登记也应当拒：%v", err)
	}
}

// 服务已经在、又没有清单（别的办法装过）：不装。
func TestWinImportRefusesForeignService(t *testing.T) {
	w, f := newWinWorld(t)
	f.exists = true
	err := WinImport(context.Background(), w.winEnv(f, true), w.opts(t))
	if err == nil || !strings.Contains(err.Error(), "--force") || exists(w.p.Config()) {
		t.Fatalf("应当拒装：%v", err)
	}
}

// 登记（还没有 AWG 配置）：注册、起服务，WFP 里只有 S 组（G 组等 moonsaged 取到档案、起网卡时按网段加）。
func TestWinEnroll(t *testing.T) {
	w, f := newWinWorld(t)
	now := time.Date(2026, 11, 19, 12, 0, 0, 0, time.UTC)
	if _, err := WinEnroll(context.Background(), w.winEnv(f, true), enrollOpts(&now)); err != nil {
		t.Fatalf("%v\n%s", err, w.out.String())
	}
	if !f.running || !exists(w.p.EnrollState()) {
		t.Fatalf("服务没起或没写登记状态：%v", f.log)
	}
	d := wfp.Dump(f.base)
	if strings.Contains(d, "G1") || !strings.Contains(d, "S1") {
		t.Fatalf("登记时 WFP：\n%s", d)
	}
}

// 复审 L6：测试 CA 拷进 etc\test-ca.pem，配置指那份（moonsaged 只认 etc 这一层的）；卸载删掉拷的那份，原文件不动。
func TestWinImportCopiesTestCA(t *testing.T) {
	w, f := newWinWorld(t)
	ctx := context.Background()
	o := w.opts(t)
	o.TestCAFile = filepath.Join(w.dl, "gcp-ca.pem")
	os.WriteFile(o.TestCAFile, []byte("ca"), 0o644)
	o.HTTP = &http.Client{} // 档案从文件读，不连前门
	if err := WinImport(ctx, w.winEnv(f, true), o); err != nil {
		t.Fatalf("%v\n%s", err, w.out.String())
	}
	var cfg map[string]any
	b, _ := os.ReadFile(w.p.Config())
	json.Unmarshal(b, &cfg)
	if cfg["test_ca_file"] != w.p.TestCA() || filepath.Dir(w.p.TestCA()) != w.p.Etc {
		t.Errorf("test_ca_file 应当指 etc 下拷的那份：%s", b)
	}
	if got, _ := os.ReadFile(w.p.TestCA()); string(got) != "ca" {
		t.Errorf("拷的 CA：%q", got)
	}
	if err := WinUninstall(ctx, w.winEnv(f, true), UninstallOpts{}); err != nil {
		t.Fatal(err)
	}
	if exists(w.p.TestCA()) {
		t.Error("卸载没删拷的 CA")
	}
	if got, _ := os.ReadFile(o.TestCAFile); string(got) != "ca" {
		t.Error("原来那份 CA 被动了")
	}
}

// 待登记（带测试 CA）再 import：作废登记走 Windows 的卸载（停服务、撤 WFP，不是 launchd），作废以后才拷 CA
// （待登记的清单也记着 test-ca.pem：先拷会被作废删掉）。
func TestWinImportTakesOverPending(t *testing.T) {
	w, f := newWinWorld(t)
	ctx := context.Background()
	now := time.Date(2026, 11, 19, 12, 0, 0, 0, time.UTC)
	eo := enrollOpts(&now)
	eo.TestCAFile = filepath.Join(w.dl, "gcp-ca.pem")
	os.WriteFile(eo.TestCAFile, []byte("ca"), 0o644)
	if _, err := WinEnroll(ctx, w.winEnv(f, true), eo); err != nil {
		t.Fatalf("%v\n%s", err, w.out.String())
	}
	if got, _ := os.ReadFile(w.p.TestCA()); string(got) != "ca" {
		t.Fatalf("登记时拷的 CA：%q", got)
	}
	f.log, w.cmds = nil, nil
	w.out.Reset()
	o := w.opts(t)
	o.TestCAFile, o.HTTP = eo.TestCAFile, &http.Client{}
	if err := WinImport(ctx, w.winEnv(f, true), o); err != nil {
		t.Fatalf("%v\n%s", err, w.out.String())
	}
	if got := strings.Join(f.log, ","); got != "stop,clear,delete,rmdev,rmdev,forget p2p,fw rm,create,wfp,fw add,start" {
		t.Errorf("作废登记再装的次序：%s", got)
	}
	if len(w.cmds) != 0 {
		t.Errorf("Windows 上跑了别的平台的命令：%v", w.cmds)
	}
	if exists(w.p.EnrollState()) || !strings.Contains(w.out.String(), "作废") {
		t.Errorf("登记没作废：\n%s", w.out.String())
	}
	if got, _ := os.ReadFile(w.p.TestCA()); string(got) != "ca" {
		t.Errorf("作废登记把 import 拷的 CA 删了：%q", got)
	}
}

// 审查低：refresh 时读不到 awg_conf，先用安装清单里的网段；清单也没有，就不动 WFP 里现有的规则（不许把 G1 整份换掉）。
func TestWinRefreshKeepsG1(t *testing.T) {
	w, f := newWinWorld(t)
	ctx := context.Background()
	if err := WinImport(ctx, w.winEnv(f, true), w.opts(t)); err != nil {
		t.Fatal(err)
	}
	g1 := func() bool { return strings.Contains(wfp.Dump(f.base), "G1 内网只走虚拟网卡 10.99.0.0/24") }
	if !g1() {
		t.Fatal("import 以后没有 G1")
	}
	os.Remove(w.p.Conf())
	if err := WinRefresh(ctx, w.winEnv(f, true)); err != nil {
		t.Fatal(err)
	}
	if !g1() {
		t.Fatalf("awg_conf 不在时 G1 被换掉了（应当用清单里的网段）：\n%s", wfp.Dump(f.base))
	}
	m, _ := loadManifest(w.p.Manifest())
	m.Routes = nil
	saveManifest(w.p.Manifest(), m)
	calls := f.baseCalls
	w.out.Reset()
	if err := WinRefresh(ctx, w.winEnv(f, true)); err != nil {
		t.Fatal(err)
	}
	if f.baseCalls != calls || !g1() || !strings.Contains(w.out.String(), "不动") {
		t.Fatalf("网段哪儿都读不到时应当不动现有规则：调了 %d 次\n%s", f.baseCalls-calls, w.out.String())
	}
}

// 复审 L3：升级换到一半失败，全部改回去：程序目录还是一整套旧的，服务照样起回来，不留临时文件、挪开的旧文件。
func TestWinInstallSwapRollback(t *testing.T) {
	w, f := newFreshWinWorld(t)
	f.put(w.p.Lib, true, false, winsec.ServiceDirSDDL)
	for _, n := range WinPkgFiles {
		os.WriteFile(filepath.Join(w.p.Lib, n), []byte("old "+n), 0o755)
	}
	f.exists, f.running = true, true
	old := renameFile
	t.Cleanup(func() { renameFile = old })
	renameFile = func(from, to string) error {
		if filepath.Base(to) == "wstunnel.exe" && strings.Contains(filepath.Base(from), ".tmp") {
			return errors.New("拒绝访问")
		}
		return os.Rename(from, to)
	}
	err := WinInstall(context.Background(), w.winEnv(f, true), WinInstallOpts{PkgDir: winPkg(t, w.root, "")})
	if err == nil || !strings.Contains(err.Error(), "改回去") {
		t.Fatalf("应当报换不成、改回去了：%v", err)
	}
	for _, n := range WinPkgFiles {
		if b, _ := os.ReadFile(filepath.Join(w.p.Lib, n)); string(b) != "old "+n {
			t.Errorf("%s 不是旧的（新旧混着）：%q", n, b)
		}
	}
	ents, _ := os.ReadDir(w.p.Lib)
	for _, e := range ents {
		if strings.HasSuffix(e.Name(), ".tmp") || strings.HasPrefix(e.Name(), stalePrefix) {
			t.Errorf("留下了 %s", e.Name())
		}
	}
	if strings.Join(f.log, ",") != "secure,secure,stop,fix-deps,start,fw read,fw add" || !f.running {
		t.Errorf("换不成也要把服务起回来：%v", f.log)
	}
}

// 换成了：新的进来，挪开的旧文件删掉；上次删不掉留下的旧文件，这次装时清掉。
func TestWinInstallSwapClean(t *testing.T) {
	w, f := newFreshWinWorld(t)
	f.put(w.p.Lib, true, false, winsec.ServiceDirSDDL)
	for _, n := range WinPkgFiles {
		os.WriteFile(filepath.Join(w.p.Lib, n), []byte("old "+n), 0o755)
	}
	os.WriteFile(filepath.Join(w.p.Lib, stalePrefix+"moonsage.exe.abc"), []byte("上次的"), 0o755)
	if err := WinInstall(context.Background(), w.winEnv(f, true), WinInstallOpts{PkgDir: winPkg(t, w.root, "")}); err != nil {
		t.Fatal(err)
	}
	ents, _ := os.ReadDir(w.p.Lib)
	if len(ents) != len(WinPkgFiles) {
		var names []string
		for _, e := range ents {
			names = append(names, e.Name())
		}
		t.Fatalf("程序目录里应当只有新的那几个：%v", names)
	}
}

// Z9b（主线 11-19）：服务依赖 BFE（断网保护的 K 组起来时要开 WFP 会话；开机时 BFE 没好，头一次加载会失败）。
// 新装照 ServiceDeps 注册；已装的（Z9a 装的只依赖 Nsi、TcpIp）在 refresh、install 换程序、import 起服务以前改过来，改完再起。
func TestServiceDepsHaveBFE(t *testing.T) {
	for _, d := range []string{"Nsi", "TcpIp", "BFE"} {
		if !strings.Contains(","+strings.Join(ServiceDeps, ",")+",", ","+d+",") {
			t.Errorf("服务依赖里没有 %s：%v", d, ServiceDeps)
		}
	}
	w, f := newWinWorld(t)
	ctx := context.Background()
	if err := WinImport(ctx, w.winEnv(f, true), w.opts(t)); err != nil {
		t.Fatal(err)
	}
	if strings.Join(f.deps, ",") != strings.Join(ServiceDeps, ",") {
		t.Fatalf("新装的依赖：%v", f.deps)
	}
	last := func() string { // fix-deps 要在最后一次 start 之前
		fix, start := -1, -1
		for i, l := range f.log {
			switch l {
			case "fix-deps":
				fix = i
			case "start":
				start = i
			}
		}
		return fmt.Sprint(fix >= 0 && fix < start)
	}
	f.deps, f.log = []string{"Nsi", "TcpIp"}, nil // Z9a 装的
	if err := WinRefresh(ctx, w.winEnv(f, true)); err != nil {
		t.Fatal(err)
	}
	if strings.Join(f.deps, ",") != strings.Join(ServiceDeps, ",") || last() != "true" {
		t.Fatalf("refresh 没先改依赖再起：%v %v", f.deps, f.log)
	}
}

func TestWinInstallFixesDeps(t *testing.T) {
	w, f := newFreshWinWorld(t)
	f.put(w.p.Lib, true, false, winsec.ServiceDirSDDL)
	f.exists, f.running, f.deps = true, true, []string{"Nsi", "TcpIp"}
	if err := WinInstall(context.Background(), w.winEnv(f, true), WinInstallOpts{PkgDir: winPkg(t, w.root, "")}); err != nil {
		t.Fatal(err)
	}
	if strings.Join(f.deps, ",") != strings.Join(ServiceDeps, ",") {
		t.Fatalf("升级时没改服务依赖：%v %v", f.deps, f.log)
	}
}

// Z9c C11：安装脚本见到已有清单时，只有「待登记、找得到面板下载的那两份」才接着 import（接管待登记），别的照旧 refresh。
func TestCanTakeOverPending(t *testing.T) {
	w, f := newWinWorld(t)
	ctx := context.Background()
	dirs := []string{w.dl}
	if CanTakeOverPending(w.p, "", dirs) {
		t.Fatal("没装过不算")
	}
	now := time.Date(2026, 11, 19, 12, 0, 0, 0, time.UTC)
	if _, err := WinEnroll(ctx, w.winEnv(f, true), enrollOpts(&now)); err != nil {
		t.Fatalf("%v\n%s", err, w.out.String())
	}
	if !CanTakeOverPending(w.p, "", dirs) {
		t.Fatal("待登记、下载目录里有那两份：要接管")
	}
	if CanTakeOverPending(w.p, "", []string{t.TempDir()}) {
		t.Fatal("找不到面板配置不接管")
	}
	if err := WinImport(ctx, w.winEnv(f, true), w.opts(t)); err != nil {
		t.Fatalf("%v\n%s", err, w.out.String())
	}
	if CanTakeOverPending(w.p, "", dirs) {
		t.Fatal("import 装好的（不是待登记）不接管：照旧 refresh")
	}
}
