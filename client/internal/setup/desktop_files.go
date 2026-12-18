package setup

import (
	"fmt"
	"os"
	"path/filepath"
	"time"

	"moonsage/client/internal/ctl"
)

type desktopFile struct {
	live, next string
	mode       os.FileMode
}

type daemonHealth struct {
	Protection, Target   string
	Peer, Core           bool
	Started, PausedUntil time.Time
}

func (b daemonHealth) accepts(now daemonHealth) bool {
	// 临时直连到点后必须恢复保护；换回旧版也不能重新开始计时。
	if b.Protection == ctl.KSPaused {
		if !time.Now().Before(b.PausedUntil) {
			b.Protection = ctl.KSOn
		} else if !now.PausedUntil.Equal(b.PausedUntil) {
			return false
		}
	}
	return (b.Started.IsZero() || !now.Started.IsZero() && !now.Started.Equal(b.Started)) &&
		b.Protection == now.Protection && (!b.Core || now.Core) && (!b.Peer || now.Peer && now.Target == b.Target)
}

// 恢复也从副本改名，换回中途再断电仍能重做。不能写正在运行的 inode。
func switchCopy(src, dst string, mode os.FileMode) error {
	fi, err := os.Lstat(src)
	if err != nil {
		return err
	}
	if !fi.Mode().IsRegular() {
		return fmt.Errorf("%s 不是普通文件", src)
	}
	sum, err := fileSum(src)
	if err != nil {
		return err
	}
	tmp, err := stageChecked(src, filepath.Dir(dst), filepath.Base(dst), sum)
	if err != nil {
		return err
	}
	defer os.Remove(tmp)
	if err := os.Chmod(tmp, mode); err != nil {
		return err
	}
	if err := syncPath(tmp); err != nil {
		return err
	}
	return os.Rename(tmp, dst)
}

// 留底和恢复都沿用原文件的权限，不能按候选包的默认权限放宽。
func preserveFile(src, dst string) error {
	fi, err := os.Lstat(src)
	if err != nil {
		return err
	}
	return switchCopy(src, dst, fi.Mode().Perm())
}

func syncPath(name string) error {
	f, err := os.Open(name)
	if err != nil {
		return err
	}
	defer f.Close()
	return f.Sync()
}
