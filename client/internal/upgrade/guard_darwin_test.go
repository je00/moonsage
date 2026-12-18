package upgrade

import (
	"bytes"
	"context"
	"errors"
	"io"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"golang.org/x/sys/unix"
)

func TestQuarantineAnywhere(t *testing.T) {
	app := filepath.Join(t.TempDir(), "MoonSage.app")
	if err := os.MkdirAll(filepath.Join(app, "Contents"), 0755); err != nil {
		t.Fatal(err)
	}
	file := filepath.Join(app, "Contents", "Info.plist")
	if err := os.WriteFile(file, []byte("test"), 0644); err != nil {
		t.Fatal(err)
	}
	if err := checkQuarantine(app); err != nil {
		t.Fatal(err)
	}
	for _, path := range []string{file, app} {
		if err := unix.Setxattr(path, "com.apple.quarantine", []byte("0081;00000000;test;"), 0); err != nil {
			t.Fatal(err)
		}
		if err := checkQuarantine(app); err == nil {
			t.Fatal("accepted quarantine on", path)
		}
		if err := unix.Removexattr(path, "com.apple.quarantine"); err != nil {
			t.Fatal(err)
		}
	}
}

func TestRootOnlyStage(t *testing.T) {
	for _, c := range []struct {
		uid  uint32
		mode uint16
		ok   bool
	}{
		{0, unix.S_IFDIR | 0700, true}, {501, unix.S_IFDIR | 0700, false},
		{0, unix.S_IFDIR | 0755, false}, {0, unix.S_IFDIR | 0770, false},
		{0, unix.S_IFLNK | 0700, false}, {0, unix.S_IFREG | 0700, false},
	} {
		if privateStage(&unix.Stat_t{Uid: c.uid, Mode: c.mode}) != c.ok {
			t.Fatalf("%+v", c)
		}
	}
}

func TestLocalArchiveChecksTheOpenedFile(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "update.tar.gz")
	if err := os.WriteFile(path, []byte("test"), 0600); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(path, path+".link"); err != nil {
		t.Fatal(err)
	}
	if err := readLocal(path, io.Discard, 4); err != nil {
		t.Fatal(err)
	}
	if readLocal(path+".link", io.Discard, 4) == nil || readLocal(path, io.Discard, 3) == nil {
		t.Fatal("accepted a link or oversize file")
	}
	if err := unix.Setxattr(path, quarantine, []byte("0081;00000000;test;"), 0); err != nil {
		t.Fatal(err)
	}
	if err := readLocal(path, io.Discard, 4); err == nil || !strings.Contains(err.Error(), quarantine) {
		t.Fatal(err)
	}
}

func TestMirrorEndpoints(t *testing.T) {
	got, err := (Source{Mirror: "https://example.com/releases/"}).endpoints()
	if err != nil || !slices.Equal(got, []string{"https://example.com/releases/latest.json", latest}) {
		t.Fatal(got, err)
	}
	for _, source := range []Source{{Mirror: "http://example.com"}, {Mirror: "https://user@example.com"}, {Mirror: "https://example.com?x"}, {File: "package", Mirror: "https://example.com"}} {
		if _, err := source.endpoints(); err == nil {
			t.Fatal("accepted", source)
		}
	}
}

func TestExchangeBundles(t *testing.T) {
	dir := t.TempDir()
	a, b := filepath.Join(dir, "next.app"), filepath.Join(dir, "current.app")
	for _, p := range []string{a, b} {
		if err := os.Mkdir(p, 0755); err != nil {
			t.Fatal(err)
		}
	}
	if err := os.WriteFile(filepath.Join(a, "new"), nil, 0644); err != nil {
		t.Fatal(err)
	}
	swap := func() error { return unix.RenameatxNp(unix.AT_FDCWD, a, unix.AT_FDCWD, b, unix.RENAME_SWAP) }
	tx := appSwitch{gui: true, stop: func() error { return nil }, swap: swap, start: func() error {
		if _, err := os.Stat(filepath.Join(b, "new")); err == nil {
			return errors.New("bad app")
		}
		return nil
	}}
	if code := tx.run(io.Discard); code != 2 {
		t.Fatalf("exit %d", code)
	}
	if _, err := os.Stat(filepath.Join(a, "new")); err != nil {
		t.Fatal(err)
	}
}

func TestLeavePACHelperRunning(t *testing.T) {
	d := desktop{uid: 501}
	command := func(pid int) (string, error) {
		if pid == 24 {
			return executable + " --moonsage-pac", nil
		}
		return executable + " --moonsage-reattach", nil
	}
	base := "24 501 " + executable + "\n25 0 " + cores + "verge-mihomo\n"
	for input, want := range map[string]int{base: 0, base + "23 501 " + executable: 23} {
		app, core, err := d.identify(input, command)
		if err != nil || app != want || core != 25 {
			t.Fatalf("app=%d core=%d err=%v", app, core, err)
		}
	}
}

func TestServiceInstallerGetsOnlyPreservedGroup(t *testing.T) {
	t.Setenv("CLASH_VERGE_SERVICE_GID", "999")
	t.Setenv("SUDO_UID", "999")
	var out bytes.Buffer
	code, err := layer(context.Background(), &out, "20", "/usr/bin/env")
	if err != nil || code != 0 || !strings.Contains(out.String(), "CLASH_VERGE_SERVICE_GID=20\n") || strings.Contains(out.String(), "999") {
		t.Fatal(code, err, out.String())
	}
}
