package setup

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	desk "moonsage/client/internal/desktop"
)

func TestDesktopCheckDigests(t *testing.T) {
	for part, todo := range map[string]string{
		"cli": "moonsaged", "daemon": "moonsaged", "tunnel": "moonsaged", "unit": "moonsaged", "live": "moonsaged",
		"boot": "boot_unit", "service": "service", "core": "service", "probe": "service",
	} {
		t.Run(part, func(t *testing.T) {
			w := newDSWorld(t)
			w.installed("0.7.0-abc1234")
			w.serviceUpToDate(myGID())
			w.fake.load[BootUnit], w.fake.unitFile[BootUnit] = "loaded", "enabled"
			os.WriteFile(w.l.DesktopJSON, desk.Marshal(desk.Defaults[:1]), 0o644)
			recordLaunch(t, w.p, w.p.Unit(UnitMain))
			files := map[string]string{"cli": w.p.Bin, "daemon": w.p.Sbin, "tunnel": w.p.Wstunnel(), "unit": w.p.Unit(UnitMain),
				"boot": w.p.Unit(BootUnit), "service": w.l.ServiceBin, "core": w.l.CoreBin}
			switch part {
			case "probe":
				w.fake.failOn = w.l.ServiceInstall + " --check-service"
			case "live":
				os.WriteFile(w.p.Sbin, []byte("old"), 0o755)
				recordLaunch(t, w.p, w.p.Unit(UnitMain))
				b, _ := os.ReadFile(filepath.Join(w.l.Pkg, "moonsaged"))
				os.WriteFile(w.p.Sbin, b, 0o755)
			default:
				if err := os.WriteFile(files[part], []byte("changed"), 0o755); err != nil {
					t.Fatal(err)
				}
			}
			if code := w.check(); code != 4 || !strings.Contains(w.out.String(), "todo="+todo+"\n") || w.installerLog() != "" {
				t.Fatalf("检查 %s：%d %s", part, code, w.out.String())
			}
			if part == "live" || part == "cli" {
				if code := w.setup(DesktopOpts{}); code != 0 || w.fake.ran("sh ") != 0 || (w.fake.ran("systemctl restart "+UnitMain) > 0) != (part == "live") {
					t.Fatalf("%d %s %v", code, w.out.String(), w.fake.cmds)
				}
			}
		})
	}
}

func TestDesktopPublishedBeforeRestart(t *testing.T) {
	for _, part := range []string{"newer daemon", "desktop", "permissions repaired", "cached unit", "unreadable stopped service"} {
		t.Run(part, func(t *testing.T) {
			w := newDSWorld(t)
			w.installed("0.8.0-new")
			w.serviceUpToDate(myGID())
			w.fake.load[BootUnit], w.fake.unitFile[BootUnit] = "loaded", "enabled"
			os.WriteFile(w.l.DesktopJSON, desk.Marshal(desk.Defaults[:1]), 0o644)
			recordLaunch(t, w.p, w.p.Unit(UnitMain))
			switch part {
			case "desktop":
				w.fake.load["clash-verge-service.service"] = "loaded"
				os.WriteFile(w.l.DesktopJSON, desk.Marshal(desk.Defaults[:]), 0o644)
			case "permissions repaired":
				if err := os.Chmod(w.l.DesktopJSON, 0o666); err != nil {
					t.Fatal(err)
				}
				if d := desk.ReadAs(w.l.DesktopJSON, os.Getuid()); d.Problem == "" || len(d.CoreCgroups) != 2 {
					t.Fatalf("启动时没有退回默认名单 %v", d)
				}
				recordLaunch(t, w.p, w.p.Unit(UnitMain))
				if err := os.Chmod(w.l.DesktopJSON, 0o644); err != nil {
					t.Fatal(err)
				}
			case "cached unit":
				// Even the new process can be launched with the cached unit if the file was replaced first.
				w.fake.needReload = true
			case "newer daemon":
				os.WriteFile(w.p.Sbin, []byte("newer"), 0o755)
			default:
				if os.Geteuid() == 0 {
					t.Skip("requires non-root")
				}
				w.fake.active[ServiceUnit] = "inactive"
				os.Chmod(w.l.ServiceState, 0)
				defer os.Chmod(w.l.ServiceState, 0o755)
				if w.check() != 4 || !strings.Contains(w.out.String(), "todo=service\n") {
					t.Fatal(w.out.String())
				}
				return
			}
			if w.check() != 4 || !strings.Contains(w.out.String(), "todo=moonsaged\n") {
				t.Fatal(w.out.String())
			}
			if w.setup(DesktopOpts{}) != 0 || w.fake.ran("sh ") != 0 || w.fake.ran("systemctl restart "+UnitMain) != 1 {
				t.Fatal(w.fake.cmds)
			}
			order := "systemctl daemon-reload|systemctl show -p ActiveState --value " + ServiceUnit + "|systemctl restart " + UnitMain
			if part == "cached unit" && (w.fake.needReload || !strings.Contains(strings.Join(w.fake.cmds, "|"), order)) {
				t.Fatal(w.fake.cmds)
			}
			if w.check() != 0 {
				t.Fatal(w.out.String())
			}
		})
	}
}
