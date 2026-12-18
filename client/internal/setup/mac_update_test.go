package setup

import (
	"bytes"
	"context"
	"errors"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"
)

func TestMacUpdate(t *testing.T) {
	for _, tc := range []struct {
		name, want, restarts string
		code                 int
	}{
		{"preflight", "old", "", 1},
		{"healthy", "new", "new", 0},
		{"timeout", "old", "new old", 2},
		{"rollback failed", "old", "new old", 3},
		{"power loss", "old", "old", 2},
		{"peer already down", "new", "new", 0},
		{"protection changed", "old", "new old", 2},
		{"old control reply", "old", "new old", 2},
	} {
		t.Run(tc.name, func(t *testing.T) {
			dir := t.TempDir()
			live, next := filepath.Join(dir, "moonsaged"), filepath.Join(dir, "candidate")
			put := func(file, text string) {
				if err := os.WriteFile(file, []byte(text), 0o755); err != nil {
					t.Fatal(err)
				}
			}
			read := func(file string) string {
				b, err := os.ReadFile(file)
				if err != nil {
					t.Fatal(err)
				}
				return string(b)
			}
			plist, trial := filepath.Join(dir, "live.plist"), filepath.Join(dir, "trial.plist")
			put(plist, "old plist")
			put(trial, "new plist")
			put(live, "old")
			if err := os.Chmod(live, 0o700); err != nil {
				t.Fatal(err)
			}
			put(next, "new")
			var log bytes.Buffer
			var restarts []string
			before := daemonHealth{Started: time.Unix(1, 0), Protection: "on", Peer: tc.name != "peer already down"}
			tx := macChange{
				dir: dir, guard: filepath.Join(dir, "recovery.plist"), recovery: []byte("job"), out: &log,
				plist: plist, trial: trial,
				files: []desktopFile{{live, next, 0o755}, {plist, "", 0o644}},
				preflight: func() (daemonHealth, error) {
					if tc.name == "preflight" {
						return daemonHealth{}, errors.New("bad signature")
					}
					return before, nil
				},
				restart: func(ctx context.Context, rollback bool) error {
					if read(filepath.Join(dir, "previous", "moonsaged")) != "old" || !exists(filepath.Join(dir, "recovery.plist")) {
						t.Fatal("restart without durable backup and recovery job")
					}
					if exists(plist) != rollback {
						t.Fatal("unverified package can start at boot")
					}
					restarts = append(restarts, read(live))
					if rollback && tc.name == "rollback failed" {
						return errors.New("bootstrap failed")
					}
					return nil
				},
				check: func(ctx context.Context, base daemonHealth) error {
					deadline, ok := ctx.Deadline()
					limit := 10 * time.Second
					if tc.name == "power loss" {
						limit = 2 * time.Minute
					}
					if left := time.Until(deadline); !ok || left > limit || left < limit-time.Second {
						t.Fatalf("deadline %v", left)
					}
					now := before
					now.Started = time.Unix(2, 0)
					if read(live) == "new" {
						switch tc.name {
						case "timeout", "rollback failed", "peer already down":
							now.Peer = false
						case "old control reply":
							now.Started = base.Started
						case "protection changed":
							now.Protection = "off"
						}
					}
					if !base.accepts(now) {
						return context.DeadlineExceeded
					}
					return nil
				},
			}
			boot := tc.name == "power loss"
			if boot {
				if err := tx.arm(before); err != nil {
					t.Fatal(err)
				}
				if err := os.Remove(plist); err != nil {
					t.Fatal(err)
				}
				put(live, "partial")
				tx.preflight = func() (daemonHealth, error) { t.Fatal("boot retried candidate"); return daemonHealth{}, nil }
			}
			if code := tx.run(boot); code != tc.code || read(live) != tc.want || strings.Join(restarts, " ") != tc.restarts {
				t.Fatalf("code %d, live %s, restarts %q, log %s", code, read(live), restarts, log.String())
			}
			if read(plist) != tc.want+" plist" {
				t.Fatal("wrong persistent startup job")
			}
			if fi, err := os.Stat(live); err != nil || runtime.GOOS != "windows" && tc.want == "old" && fi.Mode().Perm() != 0o700 {
				t.Fatalf("old permissions lost: %v, %v", fi, err)
			}
			if exists(tx.guard) != (tc.code == 3) || tc.code != 0 && log.Len() == 0 {
				t.Fatalf("marker/log: %s", log.String())
			}
			if tc.code == 0 && read(filepath.Join(dir, "previous", "moonsaged")) != "old" {
				t.Fatal("missing last good image")
			}
		})
	}
}

func TestMacPauseDeadline(t *testing.T) {
	base := daemonHealth{Protection: "paused", PausedUntil: time.Now().Add(time.Minute)}
	if !base.accepts(base) || base.accepts(daemonHealth{Protection: "paused", PausedUntil: base.PausedUntil.Add(time.Hour)}) {
		t.Fatal("pause must keep its original expiry")
	}
	base.PausedUntil = time.Now().Add(-time.Second)
	if !base.accepts(daemonHealth{Protection: "on"}) || base.accepts(base) || base.accepts(daemonHealth{Protection: "off"}) {
		t.Fatal("expired pause must resume protection")
	}
}
