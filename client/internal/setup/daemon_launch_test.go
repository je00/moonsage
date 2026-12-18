package setup

import (
	"context"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	desk "moonsage/client/internal/desktop"
)

func recordLaunch(t *testing.T, p Paths, unit string) {
	t.Helper()
	sum, err := fileSum(p.Config())
	if err != nil {
		t.Fatal(err)
	}
	d := desk.ReadAs(filepath.Join(p.Etc, "desktop.json"), os.Getuid())
	if err := saveLaunch(p, unit, p.Sbin, sum, d.Digest, []string{p.Sbin, "-config", p.Config()}); err != nil {
		t.Fatal(err)
	}
}

func TestMacRefreshStaleLaunch(t *testing.T) {
	for _, part := range []string{"args", "plist", "loaded plist", "exit timeout", "pid", "config", "wstunnel"} {
		t.Run(part, func(t *testing.T) {
			w := newMacWorld(t)
			p := w.p
			ctx := context.Background()
			if err := MacImport(ctx, w.env(true), w.opts(t)); err != nil {
				t.Fatal(err)
			}
			if part == "plist" {
				os.WriteFile(p.Plist(), []byte("old"), 0o644)
			}
			recordLaunch(t, p, p.Plist())
			switch part {
			case "args":
				sum, _ := fileSum(p.Config())
				if err := saveLaunch(p, p.Plist(), p.Sbin, sum, "", []string{p.Sbin}); err != nil {
					t.Fatal(err)
				}
			case "plist":
				os.WriteFile(p.Plist(), []byte(LaunchdPlist(p)), 0o644)
			case "loaded plist":
				w.oldThrottle = true
			case "exit timeout":
				w.exitTimeout = "60"
			case "pid":
				w.loaded = false
			case "config":
				os.WriteFile(p.Config(), []byte("{}"), 0o600)
			case "wstunnel":
				os.WriteFile(p.Wstunnel(), []byte("new"), 0o755)
			}
			w.cmds = nil
			want := "launchctl bootstrap"
			if part == "config" || part == "wstunnel" {
				want = "launchctl kickstart -k"
			}
			if err := MacRefresh(ctx, w.env(true)); err != nil || !strings.Contains(strings.Join(w.cmds, "|"), want) {
				t.Fatalf("应执行 %s，得到 %v %v", want, w.cmds, err)
			}
		})
	}
}

func TestWinInstallUsesLoadedImage(t *testing.T) {
	for _, change := range []string{"same", "cli", "config", "service", "old process", "dll"} {
		t.Run(change, func(t *testing.T) {
			w, f := newFreshWinWorld(t)
			ctx, p := context.Background(), w.p
			o := WinInstallOpts{PkgDir: winPkg(t, w.root, "")}
			install := func() {
				if err := WinInstall(ctx, w.winEnv(f, true), o); err != nil {
					t.Fatal(err)
				}
			}
			install()
			f.CreateService(p.Sbin, p.Config())
			f.StartService()
			os.WriteFile(p.Config(), []byte("{}"), 0o600)
			if change == "old process" {
				os.WriteFile(p.Sbin, []byte("old"), 0o755)
			}
			recordLaunch(t, p, "")
			switch change {
			case "old process":
				os.WriteFile(p.Sbin, []byte("new moonsaged.exe"), 0o755)
			case "config":
				os.WriteFile(p.Config(), []byte("new"), 0o600)
			case "service":
				f.created[1] = "other"
			case "cli":
				os.WriteFile(p.Bin, []byte("old"), 0o755)
			case "dll":
				os.WriteFile(filepath.Join(p.Lib, "wintun.dll"), []byte("old"), 0o755)
			}
			f.log = nil
			install()
			restart := change != "same" && change != "cli"
			if slices.Contains(f.log, "stop") != restart || slices.Contains(f.log, "start") != restart {
				t.Fatal(f.log)
			}
			if change == "service" && !slices.Equal(f.created, []string{p.Sbin, p.Config()}) {
				t.Fatal("未修复服务启动参数")
			}
			if b, _ := os.ReadFile(p.Bin); string(b) != "new moonsage.exe" {
				t.Fatal("CLI 未更新")
			}
		})
	}
}
