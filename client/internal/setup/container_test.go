package setup

import (
	"context"
	"os"
	"strings"
	"testing"
)

func TestContainerEnrollAndUninstall(t *testing.T) {
	for _, rollback := range []bool{false, true} {
		w := newWorld(t, "127.0.0.1 localhost\n")
		e := w.env(false)
		run := e.Run
		e.Run = func(ctx context.Context, cmd string, args ...string) ([]byte, error) {
			if cmd == "systemctl" || cmd == "ip" {
				t.Fatalf("container called %s %v", cmd, args)
			}
			return run(ctx, cmd, args...)
		}
		now := enrollT0
		opts := enrollOpts(&now)
		opts.Container = true
		if rollback {
			if err := os.MkdirAll(w.p.Etc, 0o700); err != nil {
				t.Fatal(err)
			}
			if err := os.Symlink(w.p.Etc+"/missing", w.p.HooksDir()); err != nil {
				t.Fatal(err)
			}
		}
		st, err := LinuxEnroll(context.Background(), e, opts)
		if rollback {
			if err == nil || exists(w.p.Manifest()) || exists(w.p.Config()) {
				t.Fatalf("failed enrollment left state: err=%v, output=%s", err, w.out.String())
			}
			continue
		}
		if err != nil {
			t.Fatal(err)
		}
		m, err := loadManifest(w.p.Manifest())
		if err != nil || !m.Container || len(m.OldUnits) != 0 || exists(w.p.Unit(UnitMain)) || exists(w.p.Unit(UnitGuard)) {
			t.Fatalf("container manifest=%+v err=%v", m, err)
		}
		if strings.Contains(w.out.String(), st.Code()) {
			t.Fatal("bootstrap printed the enrollment code")
		}
		if err := os.WriteFile(w.p.Hosts, []byte("127.0.0.1 localhost\n192.0.2.2 other\n"), 0o644); err != nil {
			t.Fatal(err)
		}
		// A stopped daemon may have staged both files before finishing enrollment.
		if err := os.WriteFile(w.p.Conf(), []byte("awg config"), 0o600); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(w.p.Profile(), []byte("{}"), 0o600); err != nil {
			t.Fatal(err)
		}
		if err := Uninstall(context.Background(), e, UninstallOpts{}); err != nil {
			t.Fatal(err)
		}
		if exists(w.p.Manifest()) || !exists(w.p.Bin) {
			t.Fatal("uninstall must clear its state and leave image binaries")
		}
	}
}

func TestFindDesktopLayout(t *testing.T) {
	deb := DefaultDesktopLayout().Under(t.TempDir())
	missing := DefaultDesktopLayout().Under(t.TempDir())
	if _, err := findDesktopLayout([]DesktopLayout{missing, deb}); err == nil ||
		!strings.Contains(err.Error(), missing.Pkg) || !strings.Contains(err.Error(), deb.Pkg) {
		t.Fatalf("missing packages: %v", err)
	}
	if err := os.MkdirAll(deb.Pkg, 0o755); err != nil {
		t.Fatal(err)
	}
	if got, err := findDesktopLayout([]DesktopLayout{missing, deb}); err != nil || got != deb {
		t.Fatalf("existing package: %+v %v", got, err)
	}
}
