package setup

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"slices"
	"testing"
	"time"
)

func TestDesktopTrial(t *testing.T) {
	for _, test := range []struct {
		name   string
		starts []string
		left   string
		marked bool
	}{
		{"preflight", nil, "old", false},
		{"no backup", nil, "old", false},
		{"healthy", []string{"new"}, "new", false},
		{"timeout", []string{"new", "old"}, "old", false},
		{"retry at boot", []string{"new", "old"}, "old", true},
	} {
		t.Run(test.name, func(t *testing.T) {
			dir := t.TempDir()
			live, next := filepath.Join(dir, "moonsaged"), filepath.Join(dir, "new")
			writeAtomic(live, []byte("old"), 0o700)
			writeAtomic(next, []byte("new"), 0o755)
			var starts []string
			tx := desktopTrial{dir: filepath.Join(dir, "update"), files: []desktopFile{{live, next, 0o755}},
				preflight: func() (daemonHealth, error) {
					if test.name == "preflight" {
						return daemonHealth{}, errors.New("bad version")
					}
					return daemonHealth{Protection: "on"}, nil
				},
				restart: func(ctx context.Context) error {
					current, _ := os.ReadFile(live)
					starts = append(starts, string(current))
					old, err := os.ReadFile(filepath.Join(dir, "update", "previous", "moonsaged"))
					if err != nil || string(old) != "old" || !exists(filepath.Join(dir, "update", "switching")) {
						t.Fatal("重启前没有留底或标记")
					}
					return nil
				},
				check: func(ctx context.Context, b daemonHealth) error {
					end, ok := ctx.Deadline()
					if !ok || time.Until(end) > 10*time.Second || time.Until(end) <= 0 || b.Protection != "on" {
						t.Fatal("没有独立的健康检查时限或旧状态")
					}
					if test.name == "retry at boot" || test.name == "timeout" && len(starts) == 1 {
						return context.DeadlineExceeded
					}
					return nil
				},
			}
			if test.name == "no backup" {
				writeAtomic(filepath.Join(tx.dir, "previous"), []byte("blocked"), 0o600)
			}
			err := tx.run()
			b, _ := os.ReadFile(live)
			if (err == nil) != (test.name == "healthy") || string(b) != test.left || !slices.Equal(starts, test.starts) || exists(filepath.Join(tx.dir, "switching")) != test.marked {
				t.Fatalf("%v %q %v", err, b, starts)
			}
			if test.marked {
				writeAtomic(live, []byte("torn"), 0o755)
				// A new boot has no in-memory plan and must not launch the candidate.
				if err := recoverDesktopFiles(tx.dir); err != nil {
					t.Fatal(err)
				}
				b, _ = os.ReadFile(live)
				info, _ := os.Stat(live)
				if string(b) != "old" || info.Mode().Perm() != 0o700 || exists(filepath.Join(tx.dir, "switching")) {
					t.Fatal("开机没有按原权限换回")
				}
			}
		})
	}
}

func TestDesktopSequenceStopsAtUnhealthyDaemon(t *testing.T) {
	w := newDSWorld(t)
	w.installed("0.6.0")
	w.serviceUpToDate(myGID())
	os.WriteFile(w.l.ServiceBin, []byte("new service"), 0o755)
	w.fake.onRestart = func() error {
		if w.installerLog() != "" {
			t.Fatal("新 moonsaged 就绪前动了特权服务")
		}
		return context.DeadlineExceeded
	}
	if w.setup(DesktopOpts{}) == 0 || w.installerLog() != "" || w.fake.ran("systemctl restart "+UnitMain) != 2 {
		t.Fatal(w.fake.cmds)
	}
}

func TestDesktopKeepsWorkingCore(t *testing.T) {
	base := daemonHealth{Protection: "on", Core: true}
	if base.accepts(daemonHealth{Protection: "on"}) || !base.accepts(base) {
		t.Fatal("原来放行的内核必须重新被识别，不能只检查保护开关")
	}
}

func TestDesktopStartsStoppedPeerBeforeDaemon(t *testing.T) {
	w := newDSWorld(t)
	w.installed("0.6.0")
	w.serviceUpToDate(myGID())
	w.fake.active[ServiceUnit] = "inactive"
	w.fake.onRestart = func() error {
		if w.fake.active[ServiceUnit] != "active" {
			t.Fatal("特权服务停着时不能重启守护进程")
		}
		return nil
	}
	if w.setup(DesktopOpts{}) != 0 || w.fake.ran("systemctl restart "+UnitMain) != 1 {
		t.Fatal(w.out.String())
	}
}
