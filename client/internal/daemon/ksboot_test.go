package daemon

import (
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"moonsage/client/internal/desktop"
	"moonsage/client/internal/killswitch"
)

// 102：Linux 电脑版的断网保护在 moonsaged 里怎么起（方案 E1、E8），和开机单元跑的 moonsaged -killswitch-boot（A5 的离线那半）。

type bootSys struct {
	killswitch.Sys
	loads  []killswitch.Input
	reject func(killswitch.Input) bool
}

func (b *bootSys) Load(in killswitch.Input) error {
	if b.reject != nil && b.reject(in) {
		return errors.New("Error: Could not process rule")
	}
	b.loads = append(b.loads, in)
	return nil
}

type bootWorld struct {
	c      Config
	desk   string
	sys    *bootSys
	active string
	logs   []string
}

func newBootWorld(t *testing.T, state string) *bootWorld {
	d := t.TempDir()
	w := &bootWorld{sys: &bootSys{}, desk: filepath.Join(d, "desktop.json"), active: "inactive"}
	w.c = Config{StateDir: d, Killswitch: &KillswitchConfig{AllowFile: filepath.Join(d, "killswitch-allow.conf")}}
	os.WriteFile(w.desk, desktop.Marshal(desktop.Defaults), 0o644)
	if state != "" {
		os.WriteFile(w.c.KSStatePath(), []byte(state), 0o600)
	}
	os.WriteFile(w.c.ProfilePath(), []byte(`{"schema":1,"node":"tp","awg":{"address":"10.20.0.4/32","server_public_key":"x",`+
		`"allowed_ips":["10.20.0.0/24","0.0.0.0/0"],"mtu":1280,"endpoints":[{"profile":"main","host":"203.0.113.1","port":51820}]},`+
		`"probe":{"target":"10.20.0.1","mode":"auto"}}`), 0o600)
	os.WriteFile(w.c.KSAllowFile(), []byte("git.example.com 22 198.51.100.20\n"), 0o644)
	return w
}

func (w *bootWorld) boot() error {
	return KillswitchBoot(w.c, BootEnv{Sys: w.sys, Desktop: w.desk, DesktopUID: os.Getuid(),
		Active: func() string { return w.active }, Log: func(s string) { w.logs = append(w.logs, s) }, Now: time.Date(2026, 11, 20, 0, 0, 0, 0, time.UTC)})
}

// 开着：加第一档——不带按 cgroup 认的（内核、DoH、打洞），例外只有手写的，内网网段同 guard 从缓存的档案读。
func TestKillswitchBootTier1(t *testing.T) {
	w := newBootWorld(t, `{"enabled": true}`)
	if err := w.boot(); err != nil {
		t.Fatal(err)
	}
	if len(w.sys.loads) != 1 {
		t.Fatalf("%+v", w.sys.loads)
	}
	in := w.sys.loads[0]
	if in.Core || len(in.Cgroups) != 0 || in.Self != nil {
		t.Fatalf("第一档不带按 cgroup 认的：%+v", in)
	}
	if len(in.Allow) != 1 || in.Allow[0].Port != 22 || strings.Join(in.Allow[0].Addrs, ",") != "198.51.100.20" || !in.Allow[0].Manual {
		t.Fatalf("例外只有手写的：%+v", in.Allow)
	}
	if strings.Join(in.AWG, ",") != "10.20.0.0/24" {
		t.Fatalf("内网网段同 guard（只收私有网段）：%v", in.AWG)
	}
}

// moonsaged 在跑（active、activating、reloading）：什么都不做（手工 restart 这个单元时不拿第一档盖掉完整表，审查二轮中 3）。
func TestKillswitchBootSkipsWhenDaemonRuns(t *testing.T) {
	for _, a := range []string{"active", "activating", "reloading"} {
		w := newBootWorld(t, `{"enabled": true}`)
		w.active = a
		if err := w.boot(); err != nil || len(w.sys.loads) != 0 {
			t.Fatalf("%s：%v %+v", a, err, w.sys.loads)
		}
	}
}

// 状态是关、没有状态文件、在临时直连、没有 desktop.json：不加表。读不懂当开。
func TestKillswitchBootOffStates(t *testing.T) {
	for _, state := range []string{"", `{"enabled": false}`, `{"enabled": true, "paused_until": "2026-11-20T00:30:00Z"}`} {
		w := newBootWorld(t, state)
		if err := w.boot(); err != nil || len(w.sys.loads) != 0 {
			t.Errorf("%q：%v %+v", state, err, w.sys.loads)
		}
	}
	w := newBootWorld(t, `{"enabled": true}`)
	os.Remove(w.desk)
	if err := w.boot(); err != nil || len(w.sys.loads) != 0 {
		t.Errorf("没有 desktop.json：%v", err)
	}
	w = newBootWorld(t, `{坏的`)
	if err := w.boot(); err != nil || len(w.sys.loads) != 1 {
		t.Errorf("读不懂当开：%v %+v", err, w.sys.loads)
	}
	// 临时直连到点了（关机过夜）：照开着加
	w = newBootWorld(t, `{"enabled": true, "paused_until": "2026-11-19T23:00:00Z"}`)
	if err := w.boot(); err != nil || len(w.sys.loads) != 1 {
		t.Errorf("临时直连到点：%v", err)
	}
}

// 第一档加不上试第二档（例外也不带）；都加不上照实记、退 1。档案读不了：不出第 3 条、记一行，照加。
func TestKillswitchBootFallback(t *testing.T) {
	w := newBootWorld(t, `{"enabled": true}`)
	w.sys.reject = func(in killswitch.Input) bool { return len(in.Allow) > 0 }
	if err := w.boot(); err != nil || len(w.sys.loads) != 1 || len(w.sys.loads[0].Allow) != 0 {
		t.Fatalf("第二档：%v %+v", err, w.sys.loads)
	}
	w = newBootWorld(t, `{"enabled": true}`)
	w.sys.reject = func(killswitch.Input) bool { return true }
	if err := w.boot(); err == nil {
		t.Fatal("都加不上要报错")
	}
	w = newBootWorld(t, `{"enabled": true}`)
	os.Remove(w.c.ProfilePath())
	if err := w.boot(); err != nil || len(w.sys.loads) != 1 || len(w.sys.loads[0].AWG) != 0 {
		t.Fatalf("档案读不了：%v %+v", err, w.sys.loads)
	}
	if !strings.Contains(strings.Join(w.logs, "\n"), "档案") {
		t.Fatalf("要记一行：%v", w.logs)
	}
}

// moonsaged 里的断网保护（Linux）：有 desktop.json 才有；读不懂也照起、名单照默认、记一行（A15：不挡 moonsaged 起来）。
func TestLinuxKeeperFromDesktop(t *testing.T) {
	c := Config{StateDir: t.TempDir()}
	if k := linuxKeeper(c, desktop.Info{}, nil, nil); k != nil {
		t.Fatal("没有 desktop.json 就没有断网保护")
	}
	var logs []string
	k := linuxKeeper(c, desktop.Info{Present: true, Problem: "坏 JSON", CoreCgroups: desktop.Defaults}, nil, func(s string) { logs = append(logs, s) })
	if k == nil || strings.Join(k.Cgroups, ",") != strings.Join(desktop.Defaults, ",") || k.Platform != killswitch.LinuxPlatform {
		t.Fatalf("%+v", k)
	}
	if !strings.Contains(strings.Join(logs, "\n"), "坏 JSON") {
		t.Fatalf("读不懂要记一行：%v", logs)
	}
	if strings.Join(k.Names, ",") != "moonsage-mihomo,moonsage-mihomo-alpha,verge-mihomo,verge-mihomo-alpha" {
		t.Fatalf("Linux 的内核名单：%v", k.Names)
	}
	c.Killswitch = &KillswitchConfig{CoreNames: []string{"my-mihomo"}}
	if k := linuxKeeper(c, desktop.Info{Present: true, CoreCgroups: desktop.Defaults}, nil, nil); strings.Join(k.Names, ",") != "my-mihomo" {
		t.Fatalf("moonsaged.json 里配了名单照它：%v", k.Names)
	}
	// macOS 的默认名单不变（etc_unix.go 两边共用）
	if strings.Join(defaultCoreNames, ",") != "verge-mihomo,verge-mihomo-alpha" {
		t.Fatal(defaultCoreNames)
	}
}

// 审查一轮低 9：moonsaged.json 读不懂时开机单元不放弃：照默认的位置看状态文件、加第一档，记一行。
func TestKillswitchBootBadConfig(t *testing.T) {
	w := newBootWorld(t, `{"enabled": true}`)
	bad := filepath.Join(t.TempDir(), "moonsaged.json")
	os.WriteFile(bad, []byte(`{"direct": "false"}`), 0o644) // 已知键类型写错，配置读不懂
	c, warn := BootConfig(bad, func() Config { return w.c })
	if warn == "" || !strings.Contains(warn, "读不懂") || c.StateDir != w.c.StateDir {
		t.Fatalf("%q %+v", warn, c)
	}
	if err := KillswitchBoot(c, BootEnv{Sys: w.sys, Desktop: w.desk, DesktopUID: os.Getuid(), Active: func() string { return "inactive" },
		Now: time.Date(2026, 11, 20, 0, 0, 0, 0, time.UTC)}); err != nil || len(w.sys.loads) != 1 {
		t.Fatalf("要照默认位置加上第一档：%v %+v", err, w.sys.loads)
	}
	good := filepath.Join(t.TempDir(), "moonsaged.json")
	os.WriteFile(good, []byte(`{"state_dir": "/srv/x"}`), 0o644)
	if c, warn := BootConfig(good, nil); warn != "" || c.StateDir != "/srv/x" {
		t.Fatalf("读得懂照它：%q %+v", warn, c)
	}
}

// 审查复看新低 1：改过 state_dir、配置里又多一个 moonsaged 不认的键时，开机单元照改过的 state_dir 找状态文件、加第一档。
func TestKillswitchBootBadConfigCustomStateDir(t *testing.T) {
	w := newBootWorld(t, `{"enabled": true}`)
	cfg := filepath.Join(t.TempDir(), "moonsaged.json")
	os.WriteFile(cfg, []byte(`{"state_dir": "`+w.c.StateDir+`", "direkt": false}`), 0o644)
	c, warn := BootConfig(cfg, func() Config { return Config{StateDir: "/nonexistent-default", Killswitch: w.c.Killswitch} })
	if !strings.Contains(warn, `像是 "direct" 写错了`) || c.StateDir != w.c.StateDir {
		t.Fatalf("%q %+v", warn, c)
	}
	if err := KillswitchBoot(c, BootEnv{Sys: w.sys, Desktop: w.desk, DesktopUID: os.Getuid(), Active: func() string { return "inactive" },
		Now: time.Date(2026, 11, 20, 0, 0, 0, 0, time.UTC)}); err != nil || len(w.sys.loads) != 1 {
		t.Fatalf("要照改过的 state_dir 加上第一档：%v %+v", err, w.sys.loads)
	}
}
