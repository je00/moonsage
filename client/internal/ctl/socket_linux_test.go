package ctl

import (
	"os"
	"os/user"
	"path/filepath"
	"strconv"
	"syscall"
	"testing"
)

// 102 A6（Linux、要 root，在 Lima 上跑）：有 desktop.json 时控制口组给 sudo、0660；没有时组照目录（root）、0660。
func TestSocketPermsDesktop(t *testing.T) {
	if os.Geteuid() != 0 {
		t.Skip("要 root（Lima 上 sudo 跑）")
	}
	g, err := user.LookupGroup("sudo")
	if err != nil {
		t.Skip("没有 sudo 组")
	}
	sudo, _ := strconv.Atoi(g.Gid)
	d := t.TempDir()
	old := DesktopPath
	defer func() { DesktopPath = old }()
	for _, desk := range []bool{false, true} {
		DesktopPath = filepath.Join(d, "desktop.json")
		os.Remove(DesktopPath)
		if desk {
			os.WriteFile(DesktopPath, []byte(`{"version":1,"core_cgroups":[]}`), 0o644)
		}
		sock := filepath.Join(d, "s.sock")
		l, err, perr := Listen(sock)
		if err != nil || perr != nil {
			t.Fatal(err, perr)
		}
		fi, _ := os.Stat(sock)
		gid := int(fi.Sys().(*syscall.Stat_t).Gid)
		want := 0
		if desk {
			want = sudo
		}
		if gid != want || fi.Mode().Perm() != 0o660 {
			t.Errorf("desktop=%v：组 %d 权限 %v，要组 %d、0660", desk, gid, fi.Mode().Perm(), want)
		}
		l.Close()
	}
}
