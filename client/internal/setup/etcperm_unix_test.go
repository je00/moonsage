//go:build unix

package setup

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"syscall"
	"testing"

	desk "moonsage/client/internal/desktop"
	"moonsage/client/internal/enroll"
)

// 107：/etc/moonsage 是 0700（写 moonsaged.json 时建的），普通用户跑的 desktop-setup --check 进不了目录、读不到 desktop.json，
// 原来当成「不在」报 desktop=no、一直要做。修法两样（主线 11-20 定）：
//   - desktop-setup 第 2 步把目录设成 0711（只给进、不给列），设之前逐项核目录里现有的：带秘密的别人读不了，没列过的拒；
//     uninstall 删 desktop.json 时改回 0700。
//   - --check 读不了 desktop.json（不是确定不在）报 desktop=unknown，不进 todo，另起一行「! 读不到 …」。

func modeOf(t *testing.T, p string) os.FileMode {
	t.Helper()
	fi, err := os.Lstat(p)
	if err != nil {
		t.Fatal(err)
	}
	return fi.Mode().Perm()
}

// readyWorld：装好了的一台（版本和包里一样、特权服务一样、开机单元 enable 了），/etc/moonsage 是 0700、里面有 moonsaged.json（0600）。
func readyWorld(t *testing.T) *dsWorld {
	w := newDSWorld(t)
	w.installed("0.7.0-abc1234")
	w.serviceUpToDate(myGID())
	w.fake.load[BootUnit] = "loaded"
	w.fake.unitFile[BootUnit] = "enabled"
	os.MkdirAll(w.p.Etc, 0o700)
	os.Chmod(w.p.Etc, 0o700)
	os.WriteFile(w.p.Config(), []byte("{}\n"), 0o600)
	return w
}

// 普通用户进不了 /etc/moonsage（这里拿 000 造：属主自己也进不去）：--check 报 unknown、不进 todo、打「! 读不到」，别的都好时退 0。
func TestDesktopCheckEtcUnreadable(t *testing.T) {
	if os.Geteuid() == 0 {
		t.Skip("root 进得了任何目录：这题要普通用户跑；root 下看 TestDesktopEtcAsOtherUser")
	}
	for _, had := range []bool{true, false} {
		w := readyWorld(t)
		if had {
			os.WriteFile(w.l.DesktopJSON, desk.Marshal([]string{desk.Defaults[0]}), 0o644)
		}
		os.Chmod(w.p.Etc, 0)
		code := w.check()
		os.Chmod(w.p.Etc, 0o700)
		out := w.out.String()
		if code != 0 || !strings.Contains(out, "desktop=unknown\n") || !strings.Contains(out, "todo=\n") {
			t.Fatalf("有 desktop.json %v：读不到要报 unknown、不进 todo、退 0：%d\n%s", had, code, out)
		}
		if !strings.Contains(out, "\n! 读不到 "+w.l.DesktopJSON+"：") {
			t.Fatalf("要另起一行「! 读不到 …」：\n%s", out)
		}
	}
	// 确定不在才是 no
	w := readyWorld(t)
	if code := w.check(); code != 4 || !strings.Contains(w.out.String(), "desktop=no\n") || !strings.Contains(w.out.String(), "todo=desktop\n") {
		t.Fatalf("目录读得到、desktop.json 不在：%d\n%s", w.check(), w.out.String())
	}
}

// 跑过 desktop-setup：目录是 0711、desktop.json 是 0644、moonsaged.json 照旧 0600；desktop.json 没变时重跑也把目录设回 0711，
// 不重启 moonsaged。
func TestDesktopSetupOpensEtc(t *testing.T) {
	w := readyWorld(t)
	if code := w.setup(DesktopOpts{}); code != 0 {
		t.Fatalf("退 %d\n%s", code, w.out.String())
	}
	if m := modeOf(t, w.p.Etc); m != 0o711 {
		t.Fatalf("/etc/moonsage 要 0711：%v", m)
	}
	if modeOf(t, w.l.DesktopJSON) != 0o644 || modeOf(t, w.p.Config()) != 0o600 {
		t.Fatalf("desktop.json %v、moonsaged.json %v", modeOf(t, w.l.DesktopJSON), modeOf(t, w.p.Config()))
	}
	if b, _ := os.ReadFile(w.p.Manifest()); !strings.Contains(string(b), `"etc_opened": true`) {
		t.Fatalf("清单要记上目录改成了 0711：%s", b)
	}

	os.Chmod(w.p.Etc, 0o700)
	w.fake.cmds = nil
	if code := w.setup(DesktopOpts{}); code != 0 {
		t.Fatalf("重跑退 %d\n%s", code, w.out.String())
	}
	if m := modeOf(t, w.p.Etc); m != 0o711 {
		t.Fatalf("desktop.json 没变时也要把目录设回 0711：%v", m)
	}
	if w.fake.ran("systemctl restart") != 0 {
		t.Fatalf("只改目录权限不重启 moonsaged：%v", w.fake.cmds)
	}

	// 0755（别人列得了）也收成 0711
	os.Chmod(w.p.Etc, 0o755)
	if code := w.setup(DesktopOpts{}); code != 0 || modeOf(t, w.p.Etc) != 0o711 {
		t.Fatalf("0755 也收成 0711：%d %v", code, modeOf(t, w.p.Etc))
	}
}

// 升级那条路（再跑安装脚本、它换 moonsaged.json）跑完目录还是 0711。
func TestDesktopSetupUpgradeKeepsEtc(t *testing.T) {
	w := readyWorld(t)
	w.fake.version = "0.6.0-61e2735"
	w.fake.onInstall = func([]string) {
		if err := writeAtomic(w.p.Config(), []byte("{\"x\": 1}\n"), 0o600); err != nil {
			t.Error(err)
		}
	}
	if code := w.setup(DesktopOpts{}); code != 0 {
		t.Fatalf("退 %d\n%s", code, w.out.String())
	}
	if m := modeOf(t, w.p.Etc); m != 0o711 {
		t.Fatalf("升级以后目录要还是 0711：%v", m)
	}

	// 升级时旧版 moonsage 存过一次清单（不认 etc_opened，存回去就丢了）：不退 1，补记上
	w.fake.version = "0.6.0-61e2735"
	w.fake.onInstall = func([]string) {
		b, _ := json.Marshal(map[string]any{"schema": 1, "iface": Iface, "written": []string{w.p.Config(), w.l.DesktopJSON, w.p.Unit(BootUnit)}})
		os.WriteFile(w.p.Manifest(), b, 0o600)
	}
	if code := w.setup(DesktopOpts{}); code != 0 {
		t.Fatalf("清单丢了 etc_opened 也不退 1：%d\n%s", code, w.out.String())
	}
	if b, _ := os.ReadFile(w.p.Manifest()); !strings.Contains(string(b), `"etc_opened": true`) {
		t.Fatalf("要补记：%s", b)
	}
}

// 新设备：目录本来没有；登记写进 moonsaged.json（0600）以后目录是 0711。登记失败：新写的 desktop.json 删掉，目录回 0700。
func TestDesktopSetupNewDeviceEtc(t *testing.T) {
	w := newDSWorld(t)
	o := DesktopOpts{Front: "www.moonsage.test", Name: "thinkpad"}
	o.Enroll = func(context.Context, *Env, EnrollOpts) (*enroll.State, error) {
		if err := writeAtomic(w.p.Config(), []byte("{}\n"), 0o600); err != nil {
			t.Error(err)
		}
		saveManifest(w.p.Manifest(), &Manifest{Schema: 1, Iface: Iface, Written: []string{w.p.Config()}})
		return &enroll.State{}, nil
	}
	if code := w.setup(o); code != 3 {
		t.Fatalf("退 %d\n%s", code, w.out.String())
	}
	if m := modeOf(t, w.p.Etc); m != 0o711 {
		t.Fatalf("新设备目录要 0711：%v", m)
	}
	if b, _ := os.ReadFile(w.p.Manifest()); !strings.Contains(string(b), `"etc_opened": true`) {
		t.Fatalf("清单建了以后补记目录改过：%s", b)
	}

	w = newDSWorld(t)
	o.Enroll = func(context.Context, *Env, EnrollOpts) (*enroll.State, error) {
		writeAtomic(w.p.Config(), []byte("{}\n"), 0o600)
		return nil, errors.New("前门不通")
	}
	if code := w.setup(o); code != 1 {
		t.Fatalf("退 %d", code)
	}
	if _, err := os.Lstat(w.l.DesktopJSON); err == nil {
		t.Fatal("新写的 desktop.json 要删掉")
	}
	if m := modeOf(t, w.p.Etc); m != 0o700 {
		t.Fatalf("登记失败目录回 0700：%v", m)
	}
}

// 目录里有别人读得了的秘密、没列过的东西、链接：拒，退 1，照实报；目录权限、那一项的权限都不动，desktop.json 不写。
// 认得的、合规的不拒：killswitch-allow.conf（断网保护写它就是 0644，不是秘密）、hooks.d（0700）。
func TestDesktopSetupEtcRefuses(t *testing.T) {
	for _, c := range []struct {
		name, why string
		make      func(etc string)
		bad       string // 不动的那一项
	}{
		{"moonsaged.json 0644", "moonsaged.json", func(etc string) { os.Chmod(filepath.Join(etc, "moonsaged.json"), 0o644) }, "moonsaged.json"},
		{"moonsaged.json 0604", "moonsaged.json", func(etc string) { os.Chmod(filepath.Join(etc, "moonsaged.json"), 0o604) }, "moonsaged.json"},
		{"没列过的文件", "x.key", func(etc string) { os.WriteFile(filepath.Join(etc, "x.key"), []byte("k"), 0o600) }, "x.key"},
		{"残留的临时文件", "desktop.json.moonsage-tmp", func(etc string) {
			os.WriteFile(filepath.Join(etc, "desktop.json.moonsage-tmp"), []byte("{}"), 0o644)
		}, "desktop.json.moonsage-tmp"},
		{"备份 0644", "moonsaged.json.bak-homelan-20261119", func(etc string) {
			os.WriteFile(filepath.Join(etc, "moonsaged.json.bak-homelan-20261119"), []byte("{}"), 0o644)
			os.Chmod(filepath.Join(etc, "moonsaged.json.bak-homelan-20261119"), 0o644)
		}, "moonsaged.json.bak-homelan-20261119"},
		{"hooks.d 别人能写（0757）", "hooks.d", func(etc string) {
			os.Mkdir(filepath.Join(etc, "hooks.d"), 0o757)
			os.Chmod(filepath.Join(etc, "hooks.d"), 0o757)
		}, "hooks.d"},
		{"hooks.d 是链接", "hooks.d", func(etc string) { os.Symlink("/tmp", filepath.Join(etc, "hooks.d")) }, ""},
		{"别的项不合时 0755 的 hooks.d 也不收紧", "x.key", func(etc string) {
			os.Mkdir(filepath.Join(etc, "hooks.d"), 0o755)
			os.Chmod(filepath.Join(etc, "hooks.d"), 0o755)
			os.WriteFile(filepath.Join(etc, "x.key"), []byte("k"), 0o600)
		}, "hooks.d"},
		{"moonsaged.json 是链接", "moonsaged.json", func(etc string) {
			os.Remove(filepath.Join(etc, "moonsaged.json"))
			os.Symlink("/etc/passwd", filepath.Join(etc, "moonsaged.json"))
		}, ""},
		{"例外表组可写", "killswitch-allow.conf", func(etc string) {
			os.WriteFile(filepath.Join(etc, "killswitch-allow.conf"), nil, 0o664)
			os.Chmod(filepath.Join(etc, "killswitch-allow.conf"), 0o664)
		}, "killswitch-allow.conf"},
	} {
		t.Run(c.name, func(t *testing.T) {
			w := readyWorld(t)
			c.make(w.p.Etc)
			var before os.FileMode
			if c.bad != "" {
				before = modeOf(t, filepath.Join(w.p.Etc, c.bad))
			}
			code := w.setup(DesktopOpts{})
			out := w.out.String()
			if code != 1 || !strings.Contains(out, "2 步") || !strings.Contains(out, c.why) {
				t.Fatalf("要拒、退 1、说是第 2 步、点名 %s：%d\n%s", c.why, code, out)
			}
			if m := modeOf(t, w.p.Etc); m != 0o700 {
				t.Fatalf("拒了目录权限不动：%v", m)
			}
			if c.bad != "" && modeOf(t, filepath.Join(w.p.Etc, c.bad)) != before {
				t.Fatalf("拒了那一项的权限不动")
			}
			if _, err := os.Lstat(w.l.DesktopJSON); err == nil {
				t.Fatal("拒了不写 desktop.json")
			}
			if len(w.fake.cmds) != 0 && w.fake.ran("systemctl show") != len(w.fake.cmds) {
				t.Fatalf("拒了什么都不跑：%v", w.fake.cmds)
			}
		})
	}

	w := readyWorld(t)
	os.WriteFile(filepath.Join(w.p.Etc, "killswitch-allow.conf"), []byte("1.2.3.4\n"), 0o644)
	os.Chmod(filepath.Join(w.p.Etc, "killswitch-allow.conf"), 0o644)
	os.Mkdir(filepath.Join(w.p.Etc, "hooks.d"), 0o700)
	os.WriteFile(filepath.Join(w.p.Etc, "moonsaged.json.bak-homelan-20261119"), []byte("{}"), 0o600)
	if code := w.setup(DesktopOpts{}); code != 0 || modeOf(t, w.p.Etc) != 0o711 {
		t.Fatalf("例外表 0644、hooks.d 0700、moonsaged.json.* 备份 0600 不拒：%d %v\n%s", code, modeOf(t, w.p.Etc), w.out.String())
	}
}

// ThinkPad 的实物（运维 11-20 核的）：hooks.d 是 root 的 0755、空的，加一份 moonsaged.json 的备份（0600）。hooks.d 只是
// 组、别人有读和进的位：收紧成 0700、照实打一行，再往下走；目录设成 0711。
func TestDesktopSetupTightensHooks(t *testing.T) {
	w := readyWorld(t)
	hooks := filepath.Join(w.p.Etc, "hooks.d")
	os.Mkdir(hooks, 0o755)
	os.Chmod(hooks, 0o755)
	os.WriteFile(filepath.Join(w.p.Etc, "moonsaged.json.bak-homelan-20261119"), []byte("{}"), 0o600)
	if code := w.setup(DesktopOpts{}); code != 0 {
		t.Fatalf("退 %d\n%s", code, w.out.String())
	}
	if modeOf(t, hooks) != 0o700 || modeOf(t, w.p.Etc) != 0o711 {
		t.Fatalf("hooks.d %v（要 0700）、目录 %v（要 0711）", modeOf(t, hooks), modeOf(t, w.p.Etc))
	}
	if !strings.Contains(w.out.String(), hooks+" 收紧成了 0700") {
		t.Fatalf("要照实打一行：\n%s", w.out.String())
	}
}

// 8.1 安装脚本（import）建的 hooks.d 是 0700（原来 0755）：NAS、服务器上只有 root 的 moonsaged 读它。
func TestImportHooksDir0700(t *testing.T) {
	w := newWorld(t, "127.0.0.1 localhost\n")
	if err := Import(context.Background(), w.env(true), ImportOpts{ProfileFile: w.profileFile(t, pub), Version: "test"}); err != nil {
		t.Fatal(err)
	}
	if m := modeOf(t, w.p.HooksDir()); m != 0o700 {
		t.Fatalf("hooks.d 要 0700：%v", m)
	}
}

// uninstall 删 desktop.json 时把目录改回 0700（目录里还留着钩子、删不掉目录时看得出来）；--force 没清单也一样。
func TestUninstallClosesEtc(t *testing.T) {
	for _, force := range []bool{false, true} {
		w := newKSWorld(t, `{"enabled": false}`)
		desk := filepath.Join(w.p.Etc, "desktop.json")
		os.MkdirAll(filepath.Join(w.p.Etc, "hooks.d"), 0o700)
		os.WriteFile(filepath.Join(w.p.Etc, "hooks.d", "up"), []byte("#!/bin/sh\n"), 0o700)
		os.WriteFile(desk, []byte("x"), 0o644)
		os.Chmod(w.p.Etc, 0o711)
		if !force {
			b, _ := json.Marshal(map[string]any{"schema": 1, "iface": Iface, "written": []string{desk}, "etc_opened": true})
			os.WriteFile(w.p.Manifest(), b, 0o600)
		}
		if err := Uninstall(context.Background(), &Env{Paths: w.p, Run: w.fake.run, Out: &w.out, ProcRoot: w.proc}, UninstallOpts{Force: force}); err != nil {
			t.Fatalf("%v\n%s", err, w.out.String())
		}
		if _, err := os.Lstat(desk); err == nil {
			t.Fatal("desktop.json 要删掉")
		}
		if m := modeOf(t, w.p.Etc); m != 0o700 {
			t.Fatalf("--force %v：目录要改回 0700：%v", force, m)
		}
	}
}

// 服务器、NAS（没装电脑版）：卸载不碰 /etc/moonsage 的权限。
func TestUninstallServerKeepsEtcMode(t *testing.T) {
	w := newKSWorld(t, "")
	os.MkdirAll(filepath.Join(w.p.Etc, "hooks.d"), 0o755)
	os.WriteFile(filepath.Join(w.p.Etc, "hooks.d", "up"), []byte("#!/bin/sh\n"), 0o755)
	os.Chmod(w.p.Etc, 0o755)
	saveManifest(w.p.Manifest(), &Manifest{Schema: 1, Iface: Iface, Written: []string{w.p.Config()}})
	if err := Uninstall(context.Background(), &Env{Paths: w.p, Run: w.fake.run, Out: &w.out, ProcRoot: w.proc}, UninstallOpts{}); err != nil {
		t.Fatalf("%v\n%s", err, w.out.String())
	}
	if m := modeOf(t, w.p.Etc); m != 0o755 {
		t.Fatalf("没装电脑版的机器目录权限不动：%v", m)
	}
}

// 真的别的用户（WSL 检查机、Lima 上以 root 跑这份测试二进制时）：root 建的 0700 目录，nobody 跑 --check 读不到 → unknown；
// 跑过 desktop-setup（0711）以后 → yes，而且 nobody 照样列不了目录、读不了 moonsaged.json。
// 测试二进制拷到 nobody 进得去的临时根里，以 nobody 身份跑 TestDesktopEtcAsOtherUserHelper。
const otherUserEnv = "MOONSAGE_107_ROOT"

func TestDesktopEtcAsOtherUser(t *testing.T) {
	if os.Geteuid() != 0 {
		t.Skip("要 root 才造得出别的用户（WSL 检查机上跑）；普通用户看 TestDesktopCheckEtcUnreadable")
	}
	root, err := os.MkdirTemp("", "moonsage-107-")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { os.RemoveAll(root) })
	os.Chmod(root, 0o755) // nobody 要进得去临时根；往上的 /tmp 本来就是 1777
	for d := filepath.Dir(root); d != "/"; d = filepath.Dir(d) {
		if fi, err := os.Stat(d); err != nil || fi.Mode().Perm()&0o001 == 0 {
			t.Skipf("%s nobody 进不去，这题测不准", d)
		}
	}
	self, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	bin := filepath.Join(root, "setup.test")
	if b, err := os.ReadFile(self); err != nil || os.WriteFile(bin, b, 0o755) != nil {
		t.Fatal("拷不了测试二进制", err)
	}

	w := newDSWorldAt(root) // 属主是跑的人：root
	w.env["PKEXEC_UID"] = "65534"
	w.installed("0.7.0-abc1234")
	w.serviceUpToDate(itoaS(65534))
	w.fake.load[BootUnit] = "loaded"
	w.fake.unitFile[BootUnit] = "enabled"
	os.MkdirAll(w.p.Etc, 0o700)
	os.Chmod(w.p.Etc, 0o700)
	os.WriteFile(w.p.Config(), []byte("{\"secret\": 1}\n"), 0o600)
	recordLaunch(t, w.p, w.p.Unit(UnitMain))

	asNobody := func() string {
		c := exec.Command(bin, "-test.run=^TestDesktopEtcAsOtherUserHelper$", "-test.v")
		c.Env = []string{otherUserEnv + "=" + root, "PATH=/usr/bin:/bin"}
		c.Dir = "/"
		c.SysProcAttr = &syscall.SysProcAttr{Credential: &syscall.Credential{Uid: 65534, Gid: 65534}}
		out, err := c.CombinedOutput()
		if err != nil {
			t.Fatalf("以 nobody 跑：%v\n%s", err, out)
		}
		return string(out)
	}
	out := asNobody()
	if !strings.Contains(out, "desktop=unknown\n") || strings.Contains(out, "todo=desktop") || !strings.Contains(out, "\n! 读不到 ") {
		t.Fatalf("0700、没跑过 setup：nobody 要报 unknown、不进 todo：\n%s", out)
	}

	if code := w.setup(DesktopOpts{}); code != 0 {
		t.Fatalf("setup 退 %d\n%s", code, w.out.String())
	}
	out = asNobody()
	if !strings.Contains(out, "desktop=yes\n") || !strings.Contains(out, "todo=\n") {
		t.Fatalf("跑过 setup：nobody 要报 yes：\n%s", out)
	}
	if !strings.Contains(out, "list=denied\n") || !strings.Contains(out, "secret=denied\n") {
		t.Fatalf("0711 以后 nobody 照样列不了目录、读不了 moonsaged.json：\n%s", out)
	}
}

// TestDesktopEtcAsOtherUserHelper 只在上面那题以 nobody 起它时跑：打 --check 的输出，再试列目录、读 moonsaged.json。
func TestDesktopEtcAsOtherUserHelper(t *testing.T) {
	root := os.Getenv(otherUserEnv)
	if root == "" {
		t.Skip("只给 TestDesktopEtcAsOtherUser 起")
	}
	p := DefaultPaths().Under(root)
	l := DefaultDesktopLayout().Under(root)
	l.RootUID = 0
	f := &dsFake{pid: os.Getppid(), active: map[string]string{}, load: map[string]string{UnitMain: "loaded", UnitGuard: "loaded", BootUnit: "loaded", ServiceUnit: "loaded"},
		unitFile: map[string]string{BootUnit: "enabled"}, version: "0.7.0-abc1234"}
	var out bytes.Buffer
	DesktopCheck(context.Background(), &Env{Paths: p, Run: f.run, Out: &out}, l)
	_, lerr := os.ReadDir(p.Etc)
	_, serr := os.ReadFile(p.Config())
	den := func(err error) string {
		if errors.Is(err, os.ErrPermission) {
			return "denied"
		}
		if err == nil {
			return "ok"
		}
		return err.Error()
	}
	out.WriteString("list=" + den(lerr) + "\nsecret=" + den(serr) + "\n")
	sc := bufio.NewScanner(&out)
	for sc.Scan() {
		io.WriteString(os.Stdout, sc.Text()+"\n")
	}
}
