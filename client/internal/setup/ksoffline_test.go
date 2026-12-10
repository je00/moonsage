package setup

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
)

// 102 A12 的离线那半：sudo moonsage killswitch off --offline（方案 E8「关法」）和 moonsage uninstall 先撤表（E4）。
// 假的 systemctl、nft：moonsaged 在不在跑、停不停得下；表在不在、删不删得掉。

type ksFake struct {
	cmds      []string
	state     string // moonsage.service 的 is-active
	table     bool
	stopFails bool // systemctl stop 报错
	stopLate  bool // systemctl stop 报错（等超时），可 systemd 接着把它停掉了
	listErr   bool // nft list 说不清（不是「没这张表」）
	activeErr bool // systemctl is-active 没答（超时、D-Bus 卡住）
	stopNoop  bool // stop 不报错，可还在跑（卡住）
	delFails  bool
	startFail bool
	units     map[string]string // 别的单元的 is-enabled
	onStop    func()
}

func (f *ksFake) run(_ context.Context, name string, args ...string) ([]byte, error) {
	line := name + " " + strings.Join(args, " ")
	f.cmds = append(f.cmds, line)
	switch {
	case line == "systemctl is-active "+UnitMain && f.activeErr:
		return nil, errors.New("signal: killed")
	case line == "systemctl is-active "+UnitMain:
		s := f.state
		if s == "" {
			s = "inactive"
		}
		if s != "active" {
			return []byte(s + "\n"), errors.New("exit status 3")
		}
		return []byte("active\n"), nil
	case line == "systemctl stop "+UnitMain:
		if f.stopFails {
			return []byte("Job for moonsage.service canceled."), errors.New("exit status 1")
		}
		if f.stopLate {
			f.state = "inactive"
			return nil, errors.New("signal: killed")
		}
		if f.onStop != nil {
			f.onStop()
		}
		if !f.stopNoop {
			f.state = "inactive"
		}
	case line == "systemctl start "+UnitMain:
		if f.startFail {
			return nil, errors.New("exit status 1")
		}
		f.state = "active"
	case strings.HasPrefix(line, "systemctl disable --now "):
		f.state = "inactive"
	case line == "nft list table inet moonsage":
		if f.listErr {
			return []byte("Error: Could not process rule: Resource temporarily unavailable"), errors.New("exit status 1")
		}
		if !f.table {
			return []byte("Error: No such file or directory"), errors.New("exit status 1")
		}
		return []byte("table inet moonsage {\n}\n"), nil
	case line == "nft delete table inet moonsage":
		if f.delFails {
			return []byte("Error: Could not process rule"), errors.New("exit status 1")
		}
		f.table = false
	case name == "systemctl" && args[0] == "is-enabled":
		if v := f.units[args[1]]; v != "" {
			return []byte(v + "\n"), nil
		}
		return []byte("not-found\n"), errors.New("exit status 1")
	}
	return nil, nil
}

func (f *ksFake) ran(prefix string) int {
	n := 0
	for _, c := range f.cmds {
		if strings.HasPrefix(c, prefix) {
			n++
		}
	}
	return n
}

type ksWorld struct {
	p    Paths
	fake *ksFake
	out  bytes.Buffer
	proc string // 假的 /proc
}

func newKSWorld(t *testing.T, state string) *ksWorld {
	w := &ksWorld{p: DefaultPaths().Under(t.TempDir()), fake: &ksFake{units: map[string]string{}}, proc: t.TempDir()}
	os.MkdirAll(w.p.State, 0o700)
	if state != "" {
		os.WriteFile(w.ksState(), []byte(state), 0o600)
	}
	return w
}

func (w *ksWorld) ksState() string { return filepath.Join(w.p.State, "killswitch.json") }

func (w *ksWorld) enabled() bool {
	var d struct {
		Enabled bool `json:"enabled"`
	}
	b, err := os.ReadFile(w.ksState())
	if err != nil {
		return false
	}
	if json.Unmarshal(b, &d) != nil {
		return true
	}
	return d.Enabled
}

func (w *ksWorld) offline() error {
	return KillswitchOffline(context.Background(), &Env{Paths: w.p, Run: w.fake.run, Out: &w.out, ProcRoot: w.proc})
}

// daemonInProc 在假 /proc 里放一个 moonsaged 进程（手工起的，不归 moonsage.service）。
func (w *ksWorld) daemonInProc(pid int, exe string) {
	d := filepath.Join(w.proc, strconv.Itoa(pid))
	os.MkdirAll(d, 0o755)
	os.Symlink(exe, filepath.Join(d, "exe"))
}

// 审查一轮中 2：is-active 没答（空、超时）不当没在跑：先停它再动；手工起的 moonsaged 还活着时什么都不改、退 1。
func TestOfflineUnsureIfRunning(t *testing.T) {
	w := newKSWorld(t, `{"enabled": true}`)
	w.fake.table, w.fake.activeErr = true, true
	err := w.offline()
	if w.fake.ran("systemctl stop "+UnitMain) != 1 {
		t.Fatalf("看不出在不在跑要先停：%v %v", err, w.fake.cmds)
	}
	if err == nil && (w.enabled() || w.fake.table) {
		t.Fatalf("退 0 就得真关了：%v", w.fake.cmds)
	}
	w = newKSWorld(t, `{"enabled": true}`)
	w.fake.table, w.fake.state = true, "inactive"
	w.daemonInProc(4242, "/usr/local/sbin/moonsaged")
	w.daemonInProc(4243, "/usr/bin/bash")
	if err := w.offline(); err == nil || !strings.Contains(err.Error(), "4242") {
		t.Fatalf("手工起的 moonsaged 还活着要拒：%v", err)
	}
	if !w.enabled() || !w.fake.table || w.fake.ran("nft delete") != 0 {
		t.Fatalf("什么都不改：%v", w.fake.cmds)
	}
	w = newKSWorld(t, `{"enabled": true}`)
	w.fake.table, w.fake.state = true, "active"
	w.daemonInProc(4244, "/usr/local/sbin/moonsaged (deleted)")
	if err := w.offline(); err == nil || w.fake.state != "active" {
		t.Fatalf("停了单元还有 moonsaged（升级换过文件的）：拒、起回来：%v %v", err, w.fake.cmds)
	}
}

// 审查一轮低 4：moonsaged.json 改过 state_dir 时 --offline 写那里的状态文件；读不懂照默认位置、打「!」。
func TestOfflineStateDirFromConfig(t *testing.T) {
	w := newKSWorld(t, "")
	alt := filepath.Join(w.p.State, "..", "alt-state")
	os.MkdirAll(alt, 0o700)
	os.WriteFile(filepath.Join(alt, "killswitch.json"), []byte(`{"enabled": true}`), 0o600)
	os.MkdirAll(w.p.Etc, 0o755)
	os.WriteFile(w.p.Config(), []byte(`{"state_dir": "`+alt+`"}`), 0o644)
	w.fake.table = true
	if err := w.offline(); err != nil {
		t.Fatal(err)
	}
	b, _ := os.ReadFile(filepath.Join(alt, "killswitch.json"))
	if strings.Contains(string(b), `"enabled": true`) {
		t.Fatalf("要写 state_dir 里的那份：%s", b)
	}
	w = newKSWorld(t, `{"enabled": true}`)
	os.MkdirAll(w.p.Etc, 0o755)
	os.WriteFile(w.p.Config(), []byte(`{坏的`), 0o644)
	w.fake.table = true
	if err := w.offline(); err != nil || w.enabled() || !strings.Contains(w.out.String(), "! ") {
		t.Fatalf("读不懂照默认位置、打「!」：%v %s", err, w.out.String())
	}
}

// 第 0 步：状态文件不在（或读得懂是关）并且没有表：什么都不做、退 0（prerm 每次卸都跑，不为它停内网）。
func TestOfflineNothingToDo(t *testing.T) {
	for _, state := range []string{"", `{"enabled": false}`} {
		w := newKSWorld(t, state)
		w.fake.state = "active"
		if err := w.offline(); err != nil {
			t.Fatal(err)
		}
		if w.fake.ran("systemctl stop") != 0 || w.fake.ran("systemctl start") != 0 {
			t.Fatalf("%q：不该停 moonsaged：%v", state, w.fake.cmds)
		}
	}
}

// 开着、表在、moonsaged 在跑：停 → 状态写关 → 删表 → 起回来；开机单元不 disable。顺序钉死：先停再写（keeper 的 save 会把「开着」写回）。
func TestOfflineFull(t *testing.T) {
	for _, running := range []string{"active", "activating", "reloading"} {
		w := newKSWorld(t, `{"enabled": true, "cache": {"a.example.com": {"addrs": ["203.0.113.5"], "at": "2026-11-20T00:00:00Z"}}}`)
		w.fake.state, w.fake.table = running, true
		var wroteBeforeStop bool
		w.fake.onStop = func() { wroteBeforeStop = !w.enabled() }
		if err := w.offline(); err != nil {
			t.Fatalf("%s：%v", running, err)
		}
		if wroteBeforeStop || w.enabled() || w.fake.table || w.fake.state != "active" {
			t.Fatalf("%s：写早了 %v、状态开 %v、表在 %v、moonsaged %s：%v", running, wroteBeforeStop, w.enabled(), w.fake.table, w.fake.state, w.fake.cmds)
		}
		if w.fake.ran("systemctl disable") != 0 {
			t.Fatalf("开机单元不 disable：%v", w.fake.cmds)
		}
		b, _ := os.ReadFile(w.ksState())
		if !strings.Contains(string(b), "203.0.113.5") {
			t.Fatalf("解析的缓存留着：%s", b)
		}
	}
}

// 没在跑：不起它。状态是关、表却在：照样删表。读不懂当开。
func TestOfflineNotRunning(t *testing.T) {
	w := newKSWorld(t, `{"enabled": false}`)
	w.fake.table = true
	if err := w.offline(); err != nil || w.fake.table || w.fake.ran("systemctl start") != 0 {
		t.Fatalf("%v %v", err, w.fake.cmds)
	}
	w = newKSWorld(t, `{坏的`)
	if err := w.offline(); err != nil || w.enabled() {
		t.Fatalf("读不懂当开、写成关：%v", err)
	}
}

// 停不下 moonsaged（报错，或停了还在跑）：拒绝，什么都不改（状态照开、表照在），退 1。
func TestOfflineCannotStop(t *testing.T) {
	for _, mode := range []string{"报错", "卡住"} {
		w := newKSWorld(t, `{"enabled": true}`)
		w.fake.state, w.fake.table = "active", true
		w.fake.stopFails, w.fake.stopNoop = mode == "报错", mode == "卡住"
		err := w.offline()
		if err == nil || errors.Is(err, ErrUsage) {
			t.Fatalf("%s：要报错（不是用法错）：%v", mode, err)
		}
		if !w.enabled() || !w.fake.table || w.fake.ran("nft delete") != 0 {
			t.Fatalf("%s：什么都不该改：%v", mode, w.fake.cmds)
		}
	}
}

// 等 stop 等到点（moonsaged 卡着，systemd 要等 TimeoutStopSec 才杀掉）：照样起回来、什么都不改、退 1。
func TestOfflineStopTimesOutThenStops(t *testing.T) {
	w := newKSWorld(t, `{"enabled": true}`)
	w.fake.state, w.fake.table, w.fake.stopLate = "active", true, true
	if err := w.offline(); err == nil {
		t.Fatal("要报错")
	}
	if !w.enabled() || !w.fake.table || w.fake.state != "active" || w.fake.ran("systemctl start "+UnitMain) != 1 {
		t.Fatalf("什么都不改、起回来：%v", w.fake.cmds)
	}
}

// 看不出有没有表（nft 卡着、别的错）：不当没表，退 1、什么都不改（不然 prerm 就往下卸了）。
func TestOfflineCannotTellTable(t *testing.T) {
	w := newKSWorld(t, "")
	w.fake.state, w.fake.listErr = "active", true
	if err := w.offline(); err == nil || errors.Is(err, ErrUsage) {
		t.Fatalf("%v", err)
	}
	if w.fake.ran("systemctl stop") != 0 {
		t.Fatalf("什么都不改：%v", w.fake.cmds)
	}
}

// 删不掉表：退 1；moonsaged 照样起回来（停之前在跑的）。起不回来：照实说，关已经生效，不算失败。
func TestOfflineDeleteFailsStillStartsBack(t *testing.T) {
	w := newKSWorld(t, `{"enabled": true}`)
	w.fake.state, w.fake.table, w.fake.delFails = "active", true, true
	if err := w.offline(); err == nil {
		t.Fatal("删不掉表要报错")
	}
	if w.fake.state != "active" {
		t.Fatalf("停之前在跑的要起回来：%v", w.fake.cmds)
	}
	w = newKSWorld(t, `{"enabled": true}`)
	w.fake.state, w.fake.table, w.fake.startFail = "active", true, true
	if err := w.offline(); err != nil || w.fake.table || w.enabled() {
		t.Fatalf("起不回来不算关失败：%v", err)
	}
	if !strings.Contains(w.out.String(), "起不来") {
		t.Fatalf("要照实说：%s", w.out.String())
	}
}

// 写不了状态文件（目录没了这类）：退 1，起回 moonsaged，表不删。
func TestOfflineWriteFails(t *testing.T) {
	w := newKSWorld(t, `{"enabled": true}`)
	w.fake.state, w.fake.table = "active", true
	w.fake.onStop = func() { os.RemoveAll(w.p.State); os.WriteFile(w.p.State, nil, 0o600) } // 状态目录变成了一个文件
	if err := w.offline(); err == nil || errors.Is(err, ErrUsage) {
		t.Fatalf("%v", err)
	}
	if !w.fake.table || w.fake.state != "active" {
		t.Fatalf("表留着、moonsaged 起回来：%v", w.fake.cmds)
	}
}

// moonsage uninstall（桌面）：先撤表（照 --offline 的做法，moonsaged 停着时没人补回），撤掉了再 disable 开机单元、删单元和 desktop.json；
// 撤不掉就停下、什么都不删、退 1。
func TestUninstallDesktopTearsDownFirst(t *testing.T) {
	w := newKSWorld(t, `{"enabled": true}`)
	w.fake.state, w.fake.table = "active", true
	w.fake.units[BootUnit] = "enabled"
	desk := filepath.Join(w.p.Etc, "desktop.json")
	boot := w.p.Unit(BootUnit)
	for _, f := range []string{desk, boot, w.p.Config(), w.p.Sbin} {
		os.MkdirAll(filepath.Dir(f), 0o755)
		os.WriteFile(f, []byte("x"), 0o644)
	}
	saveManifest(w.p.Manifest(), &Manifest{Schema: 1, Iface: Iface, Written: []string{w.p.Config(), desk, boot}, Binaries: []string{w.p.Sbin}})
	w.fake.delFails = true
	err := Uninstall(context.Background(), &Env{Paths: w.p, Run: w.fake.run, Out: &w.out, ProcRoot: w.proc}, UninstallOpts{})
	if err == nil {
		t.Fatal("撤不掉表要停下")
	}
	for _, f := range []string{desk, boot, w.p.Config(), w.p.Sbin, w.p.Manifest()} {
		if _, err := os.Stat(f); err != nil {
			t.Errorf("撤不掉表时什么都不删：%s 没了", f)
		}
	}
	if w.fake.ran("systemctl disable") != 0 || w.fake.state != "active" {
		t.Fatalf("什么都不动、moonsaged 起回来：%v", w.fake.cmds)
	}

	w.fake.delFails = false
	w.fake.cmds = nil
	if err := Uninstall(context.Background(), &Env{Paths: w.p, Run: w.fake.run, Out: &w.out, ProcRoot: w.proc}, UninstallOpts{}); err != nil {
		t.Fatalf("%v\n%s", err, w.out.String())
	}
	if w.fake.table {
		t.Fatal("表要撤掉")
	}
	di, ri := -1, -1
	for i, c := range w.fake.cmds {
		if strings.Contains(c, "disable") && strings.Contains(c, BootUnit) {
			di = i
		}
		if c == "nft delete table inet moonsage" {
			ri = i
		}
	}
	if ri < 0 || di < 0 || di < ri {
		t.Fatalf("先撤表、再 disable 开机单元：%v", w.fake.cmds)
	}
	for _, f := range []string{desk, boot} {
		if _, err := os.Stat(f); err == nil {
			t.Errorf("%s 要删掉", f)
		}
	}
}

// --force（没有清单）：默认清单也带 desktop.json、开机单元；表照样先撤。
func TestUninstallForceDesktop(t *testing.T) {
	w := newKSWorld(t, `{"enabled": true}`)
	w.fake.table = true
	w.fake.units[BootUnit] = "enabled"
	desk := filepath.Join(w.p.Etc, "desktop.json")
	boot := w.p.Unit(BootUnit)
	for _, f := range []string{desk, boot} {
		os.MkdirAll(filepath.Dir(f), 0o755)
		os.WriteFile(f, []byte("x"), 0o644)
	}
	if err := Uninstall(context.Background(), &Env{Paths: w.p, Run: w.fake.run, Out: &w.out, ProcRoot: w.proc}, UninstallOpts{Force: true}); err != nil {
		t.Fatalf("%v\n%s", err, w.out.String())
	}
	if w.fake.table {
		t.Fatal("表要撤掉")
	}
	for _, f := range []string{desk, boot} {
		if _, err := os.Stat(f); err == nil {
			t.Errorf("%s 要删掉", f)
		}
	}
}

// 服务器、NAS（没有 desktop.json、没有断网保护的状态、清单里没有开机单元）：卸载的命令里一条 nft、开机单元都不出现。
func TestUninstallServerUntouched(t *testing.T) {
	w := newWorld(t, "127.0.0.1 localhost\n")
	ctx := context.Background()
	if err := Import(ctx, w.env(true), ImportOpts{ProfileFile: w.profileFile(t, pub), Version: "test"}); err != nil {
		t.Fatal(err)
	}
	w.fake.cmds = nil
	if err := Uninstall(ctx, w.env(true), UninstallOpts{}); err != nil {
		t.Fatal(err)
	}
	for _, c := range w.fake.cmds {
		if strings.HasPrefix(c, "nft ") || strings.Contains(c, BootUnit) || strings.HasPrefix(c, "systemctl stop") {
			t.Errorf("服务器上卸载多了一条：%s", c)
		}
	}
}

// 开机单元写全（方案 E8「开机」）。
func TestBootUnitText(t *testing.T) {
	p := DefaultPaths()
	want := `[Unit]
Description=MoonSage 断网保护（开机先加只拦的那份，moonsaged 起来以后换成完整的）
DefaultDependencies=no
Before=network-pre.target
Wants=network-pre.target
After=local-fs.target nftables.service

[Service]
Type=oneshot
RemainAfterExit=yes
ExecStart=/usr/local/sbin/moonsaged -killswitch-boot

[Install]
WantedBy=multi-user.target
`
	if got := BootUnitText(p); got != want {
		t.Fatalf("\n%s", got)
	}
	// 共用的 guard 单元一字不改
	if !strings.Contains(Units(p)[UnitGuard], "After=local-fs.target systemd-networkd.service") || len(Units(p)) != 2 {
		t.Fatal("guard 单元、单元数不变")
	}
}
