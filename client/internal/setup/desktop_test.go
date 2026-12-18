package setup

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"

	desk "moonsage/client/internal/desktop"
	"moonsage/client/internal/enroll"
)

// 102 A7：moonsage desktop-setup（方案 E3 的接口，给 92b 的 App 调）。固定路径换到测试目录，特权服务的安装器是假的
// （一个 sh 脚本，把收到的参数、环境写进文件：核 env -i 以后只剩那几个），moonsaged 的安装脚本、systemctl 由假的 Run 接。

type dsFake struct {
	cmds       []string
	active     map[string]string // systemctl is-active 的回答
	load       map[string]string // systemctl show -p LoadState --value
	unitFile   map[string]string // systemctl show -p UnitFileState --value
	pid        int
	needReload bool
	version    string // moonsaged -version；空是没装
	failOn     string // 这条命令（前缀）失败
	onInstall  func(args []string)
	onRestart  func() error
}

func (f *dsFake) run(_ context.Context, name string, args ...string) ([]byte, error) {
	line := name + " " + strings.Join(args, " ")
	f.cmds = append(f.cmds, line)
	if f.failOn != "" && strings.HasPrefix(line, f.failOn) {
		return []byte("坏了"), errors.New("exit status 1")
	}
	switch {
	case strings.HasSuffix(name, "moonsaged") && len(args) == 1 && args[0] == "-version":
		if f.version == "" {
			return nil, errors.New("no such file")
		}
		return []byte(f.version + "\n"), nil
	case name == "sh" && strings.HasSuffix(args[0], "moonsage-install.sh"):
		if f.onInstall != nil {
			f.onInstall(args[1:])
		}
	case name == "systemctl" && args[0] == "daemon-reload":
		f.needReload = false
	case name == "systemctl" && args[0] == "start":
		f.active[args[1]] = "active"
	case name == "systemctl" && args[0] == "enable":
		f.unitFile[args[1]] = "enabled"
	case name == "systemctl" && args[0] == "restart" && args[1] == UnitMain && f.onRestart != nil:
		return nil, f.onRestart()
	case name == "systemctl" && args[0] == "is-active":
		if a := f.active[args[1]]; a != "" {
			return []byte(a + "\n"), nil
		}
		return []byte("inactive\n"), errors.New("exit status 3")
	case strings.HasSuffix(name, "moonsage-service-install"):
		// The read-only helper renders the unit with the caller's group.
		b, _ := os.ReadFile(filepath.Join(filepath.Dir(filepath.Dir(filepath.Dir(name))), "etc/systemd/system", ServiceUnit))
		if !strings.Contains(string(b), "\nGroup="+args[1]+"\n") {
			return nil, errors.New("wrong group")
		}
		return []byte("current\n"), nil
	case name == "systemctl" && args[0] == "show":
		switch args[2] {
		case "NeedDaemonReload":
			if args[4] == UnitMain && f.needReload {
				return []byte("yes\n"), nil
			}
			return []byte("no\n"), nil
		case "MainPID":
			return []byte(itoaS(f.pid)), nil
		case "ActiveState":
			return []byte(f.active[args[4]]), nil
		}
		m := f.load
		if args[2] == "UnitFileState" {
			m = f.unitFile
		}
		v := m[args[len(args)-1]]
		if v == "" && args[2] == "LoadState" {
			v = "not-found"
		}
		return []byte(v + "\n"), nil
	}
	return nil, nil
}

func (f *dsFake) ran(prefix string) int {
	n := 0
	for _, c := range f.cmds {
		if strings.HasPrefix(c, prefix) {
			n++
		}
	}
	return n
}

type dsWorld struct {
	root string
	p    Paths
	l    DesktopLayout
	fake *dsFake
	out  bytes.Buffer
	env  map[string]string
}

const fakeInstaller = `#!/bin/sh
# 假的特权服务安装器：记下参数和环境，照参数放服务程序、内核、单元
# （PWD、SHLVL、_ 是 sh 自己加的，不记）
{ for a in "$@"; do echo "arg=$a"; done; env | grep -v -e '^PWD=' -e '^SHLVL=' -e '^_=' | sort | sed 's/^/env=/'; } >"$(dirname "$0")/installer.log"
`

func newDSWorld(t *testing.T) *dsWorld { return newDSWorldAt(t.TempDir()) }

// newDSWorldAt 同 newDSWorld，放在 root 下（107：以 root 跑、nobody 要进得去的临时根）。
func newDSWorldAt(root string) *dsWorld {
	w := &dsWorld{root: root, fake: &dsFake{active: map[string]string{}, load: map[string]string{}, unitFile: map[string]string{}},
		env: map[string]string{"PKEXEC_UID": itoaS(os.Getuid())}}
	w.p = DefaultPaths().Under(w.root)
	w.fake.onRestart = func() error {
		sum, err := fileSum(w.p.Config())
		if err != nil {
			return err
		}
		d := desk.ReadAs(w.l.DesktopJSON, w.l.RootUID)
		return saveLaunch(w.p, w.p.Unit(UnitMain), w.p.Sbin, sum, d.Digest, []string{w.p.Sbin, "-config", w.p.Config()})
	}
	w.l = DefaultDesktopLayout().Under(w.root)
	w.l.RootUID = os.Getuid()
	os.MkdirAll(w.l.Pkg, 0o755)
	files := map[string]string{"moonsage-install.sh": "#!/bin/sh\n", "moonsaged": "daemon", "moonsage": "cli", "wstunnel": "wst",
		"ARCH": "amd64\n", "VERSION": "0.7.0-abc1234\n"}
	var sums strings.Builder
	for name, body := range files {
		os.WriteFile(filepath.Join(w.l.Pkg, name), []byte(body), 0o755)
		sum := sha256.Sum256([]byte(body))
		sums.WriteString(hex.EncodeToString(sum[:]) + "  " + name + "\n")
	}
	os.WriteFile(filepath.Join(w.l.Pkg, "SHA256SUMS"), []byte(sums.String()), 0o644)
	os.MkdirAll(filepath.Dir(w.l.ServiceInstall), 0o755)
	os.WriteFile(w.l.ServiceInstall, []byte(fakeInstaller), 0o755)
	os.WriteFile(w.l.ServiceBin, []byte("service v2"), 0o755)
	os.WriteFile(w.l.CoreBin, []byte("mihomo v2"), 0o755)
	return w
}

func itoaS(n int) string { return strconv.Itoa(n) }

// resum：改了包里的文件以后重算 SHA256SUMS。
func (w *dsWorld) resum() {
	var sums strings.Builder
	for _, name := range []string{"moonsage-install.sh", "moonsaged", "moonsage", "wstunnel", "ARCH", "VERSION"} {
		b, _ := os.ReadFile(filepath.Join(w.l.Pkg, name))
		sum := sha256.Sum256(b)
		sums.WriteString(hex.EncodeToString(sum[:]) + "  " + name + "\n")
	}
	os.WriteFile(filepath.Join(w.l.Pkg, "SHA256SUMS"), []byte(sums.String()), 0o644)
}

// installed：这台已经脚本装过 moonsaged（有清单），版本 v。
func (w *dsWorld) installed(v string) {
	w.fake.version = v
	for name, path := range map[string]string{"moonsaged": w.p.Sbin, "moonsage": w.p.Bin, "wstunnel": w.p.Wstunnel()} {
		b, _ := os.ReadFile(filepath.Join(w.l.Pkg, name))
		if name == "moonsaged" && v != "0.7.0-abc1234" {
			b = []byte(v)
		}
		writeAtomic(path, b, 0o755)
	}
	for name, text := range Units(w.p) {
		writeAtomic(w.p.Unit(name), []byte(text), 0o644)
		w.fake.load[name] = "loaded"
	}
	writeAtomic(w.p.Unit(BootUnit), []byte(BootUnitText(w.p)), 0o644)
	writeAtomic(w.p.Config(), []byte("{}\n"), 0o600)
	w.fake.pid = os.Getpid()
	if err := w.fake.onRestart(); err != nil {
		panic(err)
	}
	saveManifest(w.p.Manifest(), &Manifest{Schema: 1, Iface: Iface, Version: v, Written: []string{w.p.Config()}})
}

// serviceUpToDate：特权服务装好了、和包里的一样（第 5 步该跳过）。
func (w *dsWorld) serviceUpToDate(gid string) {
	os.MkdirAll(filepath.Join(w.l.ServiceState, "bin"), 0o755)
	os.MkdirAll(filepath.Join(w.l.ServiceState, "cores"), 0o755)
	os.WriteFile(filepath.Join(w.l.ServiceState, "bin", "moonsage-service"), []byte("service v2"), 0o755)
	os.WriteFile(filepath.Join(w.l.ServiceState, "cores", "moonsage-mihomo"), []byte("mihomo v2"), 0o755)
	os.MkdirAll(w.p.Units, 0o755)
	os.WriteFile(w.p.Unit(ServiceUnit), []byte("[Unit]\nDescription=x\n[Service]\nExecStart="+filepath.Join(w.l.ServiceState, "bin", "moonsage-service")+
		"\nGroup="+gid+"\nRestart=always\n"), 0o644)
	w.fake.load[ServiceUnit] = "loaded"
	w.fake.active[ServiceUnit] = "active"
}

func (w *dsWorld) setup(o DesktopOpts) int {
	o.status = func(context.Context, *Env) (daemonHealth, error) { return daemonHealth{Protection: "off"}, nil }
	o.Getenv = func(k string) string { return w.env[k] }
	e := &Env{Paths: w.p, Run: w.fake.run, Out: &w.out}
	return DesktopSetup(context.Background(), e, w.l, o)
}

func (w *dsWorld) check() int {
	e := &Env{Paths: w.p, Run: w.fake.run, Out: &w.out}
	return DesktopCheck(context.Background(), e, w.l)
}

func (w *dsWorld) installerLog() string {
	b, _ := os.ReadFile(filepath.Join(filepath.Dir(w.l.ServiceInstall), "installer.log"))
	return string(b)
}

func myGID() string { return itoaS(os.Getgid()) }

// 装过旧版（ThinkPad）：先写 desktop.json，升级时 moonsaged 只重启一次；开机单元只 enable 不起；
// 特权服务没装过就装，安装器收到的参数、环境照 E3 第 5 步那条完整命令；清单里先记上 desktop.json、开机单元。
func TestDesktopSetupUpgrade(t *testing.T) {
	w := newDSWorld(t)
	w.installed("0.6.0-61e2735")
	if code := w.setup(DesktopOpts{}); code != 0 {
		t.Fatalf("退 %d\n%s", code, w.out.String())
	}
	if w.fake.ran("systemctl restart "+UnitMain) != 1 || !sameDigest(filepath.Join(w.l.Pkg, "moonsaged"), w.p.Sbin) {
		t.Fatalf("只重启一次，装上新守护进程：%v", w.fake.cmds)
	}
	if w.fake.ran("systemctl enable "+BootUnit) != 1 || w.fake.ran("systemctl enable --now") != 0 || w.fake.ran("systemctl start "+BootUnit) != 0 {
		t.Fatalf("开机单元只 enable 不起：%v", w.fake.cmds)
	}
	b, err := os.ReadFile(w.p.Unit(BootUnit))
	if err != nil || !strings.Contains(string(b), "Before=network-pre.target") || !strings.Contains(string(b), "ExecStart="+w.p.Sbin+" -killswitch-boot") {
		t.Fatalf("开机单元：%s", b)
	}
	log := w.installerLog()
	want := "arg=--install-service\narg=--install-core\narg=" + w.l.CoreBin + "\nenv=CLASH_VERGE_SERVICE_GID=" + myGID() + "\nenv=PATH=/usr/sbin:/usr/bin:/sbin:/bin\n"
	if !strings.HasPrefix(log, want) || strings.Contains(log, "--sha256") || strings.Count(log, "env=") != 2 {
		t.Fatalf("安装器收到的：\n%s\n要：\n%s", log, want)
	}
	m, _ := loadManifest(w.p.Manifest())
	if !contains(m.Written, w.l.DesktopJSON) || !contains(m.Written, w.p.Unit(BootUnit)) {
		t.Fatalf("清单要记上 desktop.json、开机单元：%v", m.Written)
	}
	d := desk.ReadAs(w.l.DesktopJSON, os.Getuid())
	if d.Problem != "" || strings.Join(d.CoreCgroups, ",") != "system.slice/moonsage-service.service" {
		t.Fatalf("没装 Verge 的服务时名单只有我们的：%+v", d)
	}
	if strings.Contains(w.out.String(), "订阅") {
		t.Fatalf("输出里不打订阅这类：%s", w.out.String())
	}
}

// 装着上游 Verge 的服务（LoadState 是 loaded）：desktop.json 带上它的 cgroup（审查阻断 3）。
func TestDesktopSetupWithVerge(t *testing.T) {
	w := newDSWorld(t)
	w.installed("0.7.0-abc1234")
	w.fake.load["clash-verge-service.service"] = "loaded"
	if code := w.setup(DesktopOpts{}); code != 0 {
		t.Fatalf("退 %d\n%s", code, w.out.String())
	}
	d := desk.ReadAs(w.l.DesktopJSON, os.Getuid())
	if strings.Join(d.CoreCgroups, ",") != "system.slice/moonsage-service.service,system.slice/clash-verge-service.service" {
		t.Fatalf("%+v", d)
	}
}

// 装过比包里新的（或一样）：不降级、不动程序；写了新的 desktop.json 时重启 moonsaged 一次（控制口换成 sudo 组）；没写就不重启。
// 再跑一遍：什么都不重启、安装器一次都不调（服务、内核、单元都没变时第 5 步跳过）、不出错。
func TestDesktopSetupNoDowngradeAndRerun(t *testing.T) {
	w := newDSWorld(t)
	w.installed("0.8.0-fffffff")
	w.serviceUpToDate(myGID())
	if code := w.setup(DesktopOpts{}); code != 0 {
		t.Fatalf("退 %d\n%s", code, w.out.String())
	}
	if w.fake.ran("sh ") != 0 {
		t.Fatalf("不降级：%v", w.fake.cmds)
	}
	if w.fake.ran("systemctl restart "+UnitMain) != 1 {
		t.Fatalf("写了新的 desktop.json 要重启 moonsaged 一次：%v", w.fake.cmds)
	}
	if w.installerLog() != "" {
		t.Fatalf("服务没变不该调安装器：%s", w.installerLog())
	}
	w.fake.cmds = nil
	w.out.Reset()
	w.fake.unitFile[BootUnit] = "enabled"
	if code := w.setup(DesktopOpts{}); code != 0 {
		t.Fatalf("重跑退 %d\n%s", code, w.out.String())
	}
	if w.fake.ran("systemctl restart") != 0 || w.fake.ran("sh ") != 0 || w.installerLog() != "" {
		t.Fatalf("重跑什么都不该动：%v", w.fake.cmds)
	}
	// 服务程序变了（App 升级）：第 5 步再装
	os.WriteFile(w.l.ServiceBin, []byte("service v3"), 0o755)
	if code := w.setup(DesktopOpts{}); code != 0 || !strings.Contains(w.installerLog(), "arg=--install-service") {
		t.Fatalf("服务程序变了要重装：%d %s", code, w.installerLog())
	}
	// 单元里的 Group 不是桌面用户的主组：也要重装
	os.Remove(filepath.Join(filepath.Dir(w.l.ServiceInstall), "installer.log"))
	w.serviceUpToDate("99999")
	if code := w.setup(DesktopOpts{}); code != 0 || w.installerLog() == "" {
		t.Fatalf("Group 不对要重装：%d", code)
	}
}

// 没装过（新设备）：只走登记（安装脚本 --no-setup 放程序，再登记，不找旧配置、不收链接）；第 2–6 步都做了、只差批准时退 3。
func TestDesktopSetupNewDevice(t *testing.T) {
	w := newDSWorld(t)
	var got EnrollOpts
	o := DesktopOpts{Front: "www.moonsage.test", Name: "thinkpad"}
	o.Enroll = func(_ context.Context, e *Env, eo EnrollOpts) (*enroll.State, error) {
		got = eo
		if _, err := os.Stat(w.l.DesktopJSON); err != nil {
			t.Error("登记前 desktop.json 要已经在（登记模式的 moonsaged 起来时就读得到）")
		}
		saveManifest(w.p.Manifest(), &Manifest{Schema: 1, Iface: Iface, Written: []string{w.p.Config()}})
		return &enroll.State{Front: eo.Front}, nil
	}
	code := w.setup(o)
	if code != 3 {
		t.Fatalf("要退 3：%d\n%s", code, w.out.String())
	}
	if w.fake.ran("sh "+filepath.Join(w.l.Pkg, "moonsage-install.sh")+" --no-setup") != 1 {
		t.Fatalf("先 --no-setup 放程序：%v", w.fake.cmds)
	}
	if got.Front != "www.moonsage.test" || got.Name != "thinkpad" || got.Panel != "" {
		t.Fatalf("%+v", got)
	}
	m, _ := loadManifest(w.p.Manifest())
	if !contains(m.Written, w.l.DesktopJSON) || !contains(m.Written, w.p.Unit(BootUnit)) {
		t.Fatalf("清单建了以后马上补记：%v", m.Written)
	}
	if w.fake.ran("systemctl enable "+BootUnit) != 1 || w.installerLog() == "" {
		t.Fatalf("第 4、5 步也要做完：%v", w.fake.cmds)
	}
}

// 登记还没批准时重跑（App 再开一次向导）：照样退 3「只差批准」，不重新登记、不再装 moonsaged。
func TestDesktopSetupRerunWhilePending(t *testing.T) {
	w := newDSWorld(t)
	w.installed("0.7.0-abc1234")
	os.WriteFile(w.p.EnrollState(), []byte(`{"front":"www.moonsage.test"}`), 0o600)
	if !Pending(w.p) {
		t.Skip("登记状态的样子变了，这题要跟着改")
	}
	if code := w.setup(DesktopOpts{}); code != 3 {
		t.Fatalf("退 %d\n%s", code, w.out.String())
	}
	if w.fake.ran("sh ") != 0 {
		t.Fatalf("不重装：%v", w.fake.cmds)
	}
}

// 版本比较（主线 11-20 定）：整串一样不动；数字小不降级；数字一样、整串不同换成包里的；读不出装着的当旧的。
func TestReplaceDaemon(t *testing.T) {
	for _, c := range []struct {
		pkg, inst string
		want      bool
	}{
		{"0.7.0-abc1234", "0.7.0-abc1234", false},
		{"0.7.0-abc1234", "0.8.0-fffffff", false},
		{"0.7.0-abc1234", "0.7.1-abc1234", false},
		{"0.6.0-bbbbbbb", "0.6.0-61e2735", true}, // ThinkPad：同号新构建
		{"0.7.0-abc1234", "0.6.0-61e2735", true},
		{"0.7.0-abc1234", "", true},
		{"0.7.0-abc1234", "dev", true},
		{"0.7.0", "0.7.0-abc1234", true},
		{"0.10.0-x", "0.9.9-x", true},
		{"坏的", "0.6.0-61e2735", false},
	} {
		if got := replaceDaemon(c.pkg, c.inst); got != c.want {
			t.Errorf("包 %q、装着 %q：要换 %v，得 %v", c.pkg, c.inst, c.want, got)
		}
	}
}

// 装着同号、换了提交的构建（ThinkPad 0.6.0-61e2735 对包里 0.6.0-xxxx）：更新程序后 --check 不再要求重装。
func TestDesktopSetupSameNumberNewBuild(t *testing.T) {
	w := newDSWorld(t)
	os.WriteFile(filepath.Join(w.l.Pkg, "VERSION"), []byte("0.6.0-bbbbbbb\n"), 0o755)
	w.resum()
	w.installed("0.6.0-61e2735")
	if code := w.setup(DesktopOpts{}); code != 0 {
		t.Fatalf("退 %d\n%s", code, w.out.String())
	}
	if w.fake.ran("systemctl restart "+UnitMain) != 1 || !sameDigest(filepath.Join(w.l.Pkg, "moonsaged"), w.p.Sbin) {
		t.Fatalf("同号新构建要换：%v", w.fake.cmds)
	}
	w.out.Reset()
	w.check()
	if strings.Contains(w.out.String(), "todo=moonsaged") {
		t.Fatalf("--check：\n%s", w.out.String())
	}
}

// 审查一轮低 3：固定路径往上逐级核到顶（题里是挪去的根）：中间哪一级别人写得了也退 1、什么都不动。
func TestDesktopSetupChainToTop(t *testing.T) {
	w := newDSWorld(t)
	w.installed("0.6.0-61e2735")
	os.Chmod(filepath.Join(w.root, "usr", "lib", "MoonSage"), 0o777)
	if code := w.setup(DesktopOpts{}); code != 1 || !strings.Contains(w.out.String(), "MoonSage") {
		t.Fatalf("%d\n%s", code, w.out.String())
	}
	if _, err := os.Stat(w.l.DesktopJSON); err == nil {
		t.Fatal("什么都不该动")
	}
	w = newDSWorld(t)
	w.installed("0.6.0-61e2735")
	os.Chmod(filepath.Join(w.root, "usr"), 0o775)
	if code := w.setup(DesktopOpts{}); code != 1 {
		t.Fatalf("/usr 组可写：%d", code)
	}
}

// 审查一轮低 7：新设备登记失败（或放程序失败）时，这一次新写的 desktop.json 删掉；本来就有的不动。
func TestDesktopSetupNewDeviceFailDropsDesktop(t *testing.T) {
	for _, had := range []bool{false, true} {
		w := newDSWorld(t)
		if had {
			os.MkdirAll(filepath.Dir(w.l.DesktopJSON), 0o755)
			os.WriteFile(w.l.DesktopJSON, []byte("{\"version\": 1, \"core_cgroups\": []}\n"), 0o644)
		}
		o := DesktopOpts{Front: "www.moonsage.test", Name: "x"}
		o.Enroll = func(context.Context, *Env, EnrollOpts) (*enroll.State, error) { return nil, errors.New("前门不通") }
		if code := w.setup(o); code != 1 {
			t.Fatalf("退 %d", code)
		}
		_, err := os.Stat(w.l.DesktopJSON)
		if had != (err == nil) {
			t.Errorf("本来有 %v：现在在不在 %v\n%s", had, err == nil, w.out.String())
		}
	}
	w := newDSWorld(t)
	w.fake.failOn = "sh "
	if code := w.setup(DesktopOpts{Front: "www.moonsage.test"}); code != 1 {
		t.Fatalf("放程序失败：%d", code)
	}
	if _, err := os.Stat(w.l.DesktopJSON); err == nil {
		t.Fatal("放程序失败也删掉新写的 desktop.json")
	}
}

// 没装过又没给 --front：用法错，退 2，什么都不动。
func TestDesktopSetupNewDeviceNeedsFront(t *testing.T) {
	w := newDSWorld(t)
	if code := w.setup(DesktopOpts{Name: "x"}); code != 2 {
		t.Fatalf("%d", code)
	}
	if _, err := os.Stat(w.l.DesktopJSON); err == nil || len(w.fake.cmds) > 1 {
		t.Fatalf("什么都不该动：%v", w.fake.cmds)
	}
}

// 认桌面用户：PKEXEC_UID、SUDO_UID 都没有，或取到 0：退 2，不猜；两个都有取 PKEXEC_UID。
func TestDesktopSetupCaller(t *testing.T) {
	for _, env := range []map[string]string{{}, {"PKEXEC_UID": "0"}, {"SUDO_UID": "0"}, {"PKEXEC_UID": "abc"}} {
		w := newDSWorld(t)
		w.installed("0.7.0-abc1234")
		w.env = env
		if code := w.setup(DesktopOpts{}); code != 2 {
			t.Errorf("%v：退 %d", env, code)
		}
		if _, err := os.Stat(w.l.DesktopJSON); err == nil {
			t.Errorf("%v：不该写 desktop.json", env)
		}
	}
	w := newDSWorld(t)
	w.installed("0.7.0-abc1234")
	w.env = map[string]string{"PKEXEC_UID": itoaS(os.Getuid()), "SUDO_UID": "424242"}
	if code := w.setup(DesktopOpts{}); code != 0 || !strings.Contains(w.installerLog(), "CLASH_VERGE_SERVICE_GID="+myGID()) {
		t.Fatalf("两个都有取 PKEXEC_UID：%d %s", code, w.installerLog())
	}
	w = newDSWorld(t)
	w.installed("0.7.0-abc1234")
	w.env = map[string]string{"SUDO_UID": itoaS(os.Getuid())}
	if code := w.setup(DesktopOpts{}); code != 0 {
		t.Fatalf("终端里 sudo：%d", code)
	}
}

// 固定路径不对（属主、别人可写、SHA256SUMS 对不上、少文件）：退 1、什么都不动。
func TestDesktopSetupBadPackage(t *testing.T) {
	breaks := map[string]func(w *dsWorld){
		"SHA256SUMS 对不上": func(w *dsWorld) { os.WriteFile(filepath.Join(w.l.Pkg, "moonsaged"), []byte("掉包"), 0o755) },
		"包里少文件":          func(w *dsWorld) { os.Remove(filepath.Join(w.l.Pkg, "wstunnel")) },
		"安装器别人可写":        func(w *dsWorld) { os.Chmod(w.l.ServiceInstall, 0o757) },
		"内核组可写":          func(w *dsWorld) { os.Chmod(w.l.CoreBin, 0o775) },
		"包目录别人可写":        func(w *dsWorld) { os.Chmod(w.l.Pkg, 0o777) },
		"属主不是 root":      func(w *dsWorld) { w.l.RootUID = os.Getuid() + 1 },
		"服务程序不在":         func(w *dsWorld) { os.Remove(w.l.ServiceBin) },
	}
	for name, br := range breaks {
		w := newDSWorld(t)
		w.installed("0.6.0-61e2735")
		br(w)
		code := w.setup(DesktopOpts{})
		if code != 1 {
			t.Errorf("%s：退 %d", name, code)
		}
		if _, err := os.Stat(w.l.DesktopJSON); err == nil || w.fake.ran("sh ") != 0 || w.fake.ran("systemctl enable") != 0 {
			t.Errorf("%s：不该动任何东西：%v", name, w.fake.cmds)
		}
	}
}

// 某一步失败：退 1，第一行说是哪步；前面做了的都在清单里（moonsage uninstall 撤得掉）。
func TestDesktopSetupStepFails(t *testing.T) {
	w := newDSWorld(t)
	w.installed("0.6.0-61e2735")
	w.fake.failOn = "systemctl enable " + BootUnit
	code := w.setup(DesktopOpts{})
	if code != 1 || !strings.Contains(strings.SplitN(w.out.String(), "\n", 2)[0]+w.out.String(), "开机单元") {
		t.Fatalf("%d\n%s", code, w.out.String())
	}
	m, _ := loadManifest(w.p.Manifest())
	if !contains(m.Written, w.l.DesktopJSON) || !contains(m.Written, w.p.Unit(BootUnit)) {
		t.Fatalf("%v", m.Written)
	}
	// 安装器失败：它的退出码（126、127 这种）不原样交出去，一律 1
	w = newDSWorld(t)
	w.installed("0.7.0-abc1234")
	os.WriteFile(w.l.ServiceInstall, []byte("#!/bin/sh\nexit 127\n"), 0o755)
	if code := w.setup(DesktopOpts{}); code != 1 {
		t.Fatalf("安装器退 127，desktop-setup 退 %d", code)
	}
}

// --check 不要 root、只读普通用户读得到的：键名写死、退出码 0（不用做）、4（要做）、1（核不了包里的东西）。
func TestDesktopCheck(t *testing.T) {
	w := newDSWorld(t)
	code := w.check()
	out := w.out.String()
	if code != 4 {
		t.Fatalf("新机器要做：%d\n%s", code, out)
	}
	for _, line := range []string{"moonsaged=none", "package=0.7.0-abc1234", "desktop=no", "boot_unit=no", "service=no", "verge_service=no",
		"todo=moonsaged,desktop,boot_unit,service"} {
		if !strings.Contains(out, line+"\n") {
			t.Errorf("没有 %q：\n%s", line, out)
		}
	}
	keys := map[string]bool{}
	for _, l := range strings.Split(strings.TrimSpace(out), "\n") {
		if strings.HasPrefix(l, "! ") {
			continue
		}
		k, _, ok := strings.Cut(l, "=")
		if !ok {
			t.Errorf("不是键值、也不是「! 」行：%q", l)
		}
		keys[k] = true
	}
	if len(keys) != 7 {
		t.Errorf("键只有那七个：%v", keys)
	}

	w = newDSWorld(t)
	w.installed("0.7.0-abc1234")
	w.serviceUpToDate(myGID())
	os.MkdirAll(filepath.Dir(w.l.DesktopJSON), 0o755)
	os.WriteFile(w.l.DesktopJSON, desk.Marshal([]string{"system.slice/moonsage-service.service"}), 0o644)
	w.fake.load[BootUnit] = "loaded"
	w.fake.unitFile[BootUnit] = "enabled"
	recordLaunch(t, w.p, w.p.Unit(UnitMain))
	if code := w.check(); code != 0 || !strings.Contains(w.out.String(), "todo=\n") || !strings.Contains(w.out.String(), "desktop=yes\n") {
		t.Fatalf("都好了：%d\n%s", code, w.out.String())
	}

	w.out.Reset()
	os.WriteFile(w.l.DesktopJSON, []byte("{坏的"), 0o644)
	if code := w.check(); code != 4 || !strings.Contains(w.out.String(), "desktop=bad\n") || !strings.Contains(w.out.String(), "\n! ") {
		t.Fatalf("读不懂：%d\n%s", code, w.out.String())
	}

	w.out.Reset()
	w.fake.load["clash-verge-service.service"] = "loaded"
	os.WriteFile(w.l.DesktopJSON, desk.Marshal([]string{"system.slice/moonsage-service.service"}), 0o644)
	if code := w.check(); code != 4 || !strings.Contains(w.out.String(), "verge_service=yes\n") || !strings.Contains(w.out.String(), "todo=desktop\n") {
		t.Fatalf("装了 Verge 的服务、名单里没它：%d\n%s", code, w.out.String())
	}

	// 装着比包里旧的：todo 带 moonsaged；更新的不带（不降级）
	for v, want := range map[string]bool{"0.6.0-61e2735": true, "0.8.0-fffffff": false} {
		w = newDSWorld(t)
		w.installed(v)
		w.check()
		if got := strings.Contains(w.out.String(), "todo=moonsaged"); got != want {
			t.Errorf("装着 %s：todo 带 moonsaged 是 %v\n%s", v, got, w.out.String())
		}
	}

	w = newDSWorld(t)
	os.Remove(filepath.Join(w.l.Pkg, "VERSION"))
	if code := w.check(); code != 1 {
		t.Fatalf("包里的东西读不了：%d", code)
	}
	if w.fake.ran("systemctl restart") != 0 || w.fake.ran("systemctl enable") != 0 || w.fake.ran("sh ") != 0 {
		t.Fatalf("--check 什么都不改：%v", w.fake.cmds)
	}
}

// 108：特权服务装好了、和包里的一样，但停着（App 弹「需要更新系统服务」→「修复服务」走的就是这条）：第 5 步不重装，
// 但要把它起回来；failed 先 reset-failed（Restart=always 撞了起动限次时直接 start 会被拒）；起不来退 1、第一行说第 5 步；
// 在跑时一个都不调；单元 disabled 的 enable（不带 --now）。--check 不变：没在跑不进 todo。
func TestDesktopSetupServiceStopped(t *testing.T) {
	stoppedWorld := func(state string) *dsWorld {
		w := newDSWorld(t)
		w.installed("0.7.0-abc1234")
		w.serviceUpToDate(myGID())
		w.fake.load[BootUnit] = "loaded"
		w.fake.unitFile[BootUnit] = "enabled"
		w.fake.unitFile[ServiceUnit] = "enabled"
		w.fake.active[ServiceUnit] = state
		return w
	}
	for _, state := range []string{"inactive", "failed"} {
		w := stoppedWorld(state)
		if code := w.setup(DesktopOpts{}); code != 0 {
			t.Fatalf("%s：退 %d\n%s", state, code, w.out.String())
		}
		if w.fake.ran("systemctl start "+ServiceUnit) != 1 || w.installerLog() != "" || w.fake.ran("systemctl restart "+ServiceUnit) != 0 {
			t.Fatalf("%s：要 start 一次、不重装：%v\n%s", state, w.fake.cmds, w.installerLog())
		}
		if got, want := w.fake.ran("systemctl reset-failed "+ServiceUnit), map[string]int{"inactive": 0, "failed": 1}[state]; got != want {
			t.Fatalf("%s：reset-failed %d 次，要 %d：%v", state, got, want, w.fake.cmds)
		}
		if !strings.Contains(w.out.String(), "起回来了") {
			t.Fatalf("%s：要照实打一行：\n%s", state, w.out.String())
		}
		// --check 不因为服务没在跑多出一项（给 92b 的接口不变）
		w.out.Reset()
		if code := w.check(); code != 0 || !strings.Contains(w.out.String(), "todo=\n") || !strings.Contains(w.out.String(), "service=yes\n") {
			t.Fatalf("%s：--check 照旧：%d\n%s", state, code, w.out.String())
		}
	}

	// 起不来：退 1，第一行说是第 5 步
	w := stoppedWorld("failed")
	w.fake.failOn = "systemctl start " + ServiceUnit
	if code := w.setup(DesktopOpts{}); code != 1 {
		t.Fatalf("起不来要退 1：%d\n%s", code, w.out.String())
	}
	if first := strings.SplitN(w.out.String(), "\n", 2)[0]; !strings.Contains(first, "5 步") || !strings.Contains(first, "特权服务") {
		t.Fatalf("第一行要说第 5 步：%q", first)
	}

	// 在跑：is-active 以外一个都不调
	w = stoppedWorld("active")
	if code := w.setup(DesktopOpts{}); code != 0 {
		t.Fatalf("退 %d\n%s", code, w.out.String())
	}
	for _, c := range w.fake.cmds {
		if strings.HasPrefix(c, "systemctl ") && strings.HasSuffix(c, " "+ServiceUnit) &&
			!strings.HasPrefix(c, "systemctl is-active ") && !strings.HasPrefix(c, "systemctl show ") {
			t.Fatalf("在跑时不该调：%q（%v）", c, w.fake.cmds)
		}
	}

	// disabled、在跑：只 enable（不带 --now），不 start
	w = stoppedWorld("active")
	w.fake.unitFile[ServiceUnit] = "disabled"
	if code := w.setup(DesktopOpts{}); code != 0 {
		t.Fatalf("退 %d\n%s", code, w.out.String())
	}
	if w.fake.ran("systemctl enable "+ServiceUnit) != 1 || w.fake.ran("systemctl enable --now") != 0 || w.fake.ran("systemctl start "+ServiceUnit) != 0 {
		t.Fatalf("disabled 只 enable：%v", w.fake.cmds)
	}
	// disabled、停着：enable 再 start
	w = stoppedWorld("inactive")
	w.fake.unitFile[ServiceUnit] = "disabled"
	if code := w.setup(DesktopOpts{}); code != 0 || w.fake.ran("systemctl enable "+ServiceUnit) != 1 || w.fake.ran("systemctl start "+ServiceUnit) != 1 {
		t.Fatalf("disabled 停着：%d %v", code, w.fake.cmds)
	}
	// masked 这类不碰：不 enable（start 失败就照实退 1）
	w = stoppedWorld("active")
	w.fake.unitFile[ServiceUnit] = "masked"
	if code := w.setup(DesktopOpts{}); code != 0 || w.fake.ran("systemctl enable "+ServiceUnit) != 0 {
		t.Fatalf("masked 不 enable：%d %v", code, w.fake.cmds)
	}
}

// 固定路径（给 92b 的 deb 布局，E3）：写死，测试构建以外不能换。
func TestDesktopLayoutFixed(t *testing.T) {
	l := DefaultDesktopLayout()
	if l.Pkg != "/usr/lib/MoonSage/resources/moonsage" || l.ServiceInstall != "/usr/bin/moonsage-service-install" ||
		l.ServiceBin != "/usr/bin/moonsage-service" || l.CoreBin != "/usr/bin/moonsage-mihomo" || l.ServiceState != "/var/lib/moonsage-service" ||
		l.DesktopJSON != "/etc/moonsage/desktop.json" || l.RootUID != 0 {
		t.Fatalf("%+v", l)
	}
	if BootUnit != "moonsage-killswitch-boot.service" || ServiceUnit != "moonsage-service.service" {
		t.Fatal(BootUnit, ServiceUnit)
	}
}

// 新设备走真的 LinuxEnroll，登记状态使用 desktop-setup 收到的面板地址。
func TestDesktopSetupNewDeviceRealEnrollPanel(t *testing.T) {
	w := newDSWorld(t)
	code := w.setup(DesktopOpts{Panel: "http://10.99.0.1:19080", Front: "www.moonsage.test", Name: "thinkpad"})
	if code != 3 {
		t.Fatalf("新设备要走完到只差批准（退 3）：%d\n%s", code, w.out.String())
	}
	st, err := enroll.Load(w.p.EnrollState())
	if err != nil {
		t.Fatalf("登记状态：%v", err)
	}
	if st.Panel != "http://10.99.0.1:19080" || st.Front != "www.moonsage.test" || st.Name != "thinkpad" {
		t.Fatalf("登记状态：%+v", st)
	}
}

// 106：装过 moonsaged 的那条路（ThinkPad 这种）不登记、不碰登记状态，照旧退 0。
func TestDesktopSetupInstalledNeverEnrolls(t *testing.T) {
	w := newDSWorld(t)
	w.installed("0.7.0-abc1234")
	o := DesktopOpts{Front: "www.moonsage.test"}
	o.Enroll = func(context.Context, *Env, EnrollOpts) (*enroll.State, error) {
		t.Fatal("装过的不该再登记")
		return nil, nil
	}
	if code := w.setup(o); code != 0 {
		t.Fatalf("退 %d\n%s", code, w.out.String())
	}
	if _, err := os.Stat(w.p.EnrollState()); err == nil {
		t.Fatal("装过的不该写登记状态")
	}
}
