package setup

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"time"
)

// 只记录本层实际要替换的文件。开机时不依赖正在升级的安装包或新版本 CLI。
type desktopTrial struct {
	dir       string
	files     []desktopFile
	preflight func() (daemonHealth, error)
	restart   func(context.Context) error
	check     func(context.Context, daemonHealth) error
}

func (tx *desktopTrial) arm(base daemonHealth) error {
	prev := filepath.Join(tx.dir, "previous")
	if err := os.MkdirAll(prev, 0o700); err != nil {
		return err
	}
	var paths []string
	for _, f := range tx.files {
		if err := preserveFile(f.live, filepath.Join(prev, filepath.Base(f.live))); err != nil {
			return err
		}
		paths = append(paths, f.live)
	}
	data, err := json.Marshal(paths)
	if err != nil {
		return err
	}
	if err := writeAtomic(filepath.Join(prev, "paths.json"), data, 0o600); err != nil {
		return err
	}
	b, err := json.Marshal(base)
	if err != nil {
		return err
	}
	if err := writeAtomic(filepath.Join(prev, "baseline.json"), b, 0o600); err != nil {
		return err
	}
	for _, path := range []string{filepath.Join(prev, "baseline.json"), filepath.Join(prev, "paths.json"), prev, tx.dir} {
		if err := syncPath(path); err != nil {
			return err
		}
	}
	marker := filepath.Join(tx.dir, "switching")
	if err := writeAtomic(marker, []byte("moonsaged\n"), 0o600); err != nil {
		return err
	}
	return syncPath(tx.dir)
}

func restoreDesktopFiles(dir string) error {
	prev := filepath.Join(dir, "previous")
	b, err := os.ReadFile(filepath.Join(prev, "paths.json"))
	if err != nil {
		return err
	}
	var paths []string
	if err := json.Unmarshal(b, &paths); err != nil {
		return err
	}
	for _, live := range paths {
		if err := preserveFile(filepath.Join(prev, filepath.Base(live)), live); err != nil {
			return err
		}
		if err := syncPath(filepath.Dir(live)); err != nil {
			return err
		}
	}
	return nil
}

func clearTrial(dir string) error {
	if err := os.Remove(filepath.Join(dir, "switching")); err != nil {
		return err
	}
	return syncPath(dir)
}

// 在 network-pre.target 之前只恢复磁盘。不能在这里等同一启动事务中排在后面的服务。
func recoverDesktopFiles(dir string) error {
	if err := restoreDesktopFiles(dir); err != nil {
		return err
	}
	return clearTrial(dir)
}

func (tx *desktopTrial) activate(base daemonHealth, restore bool) error {
	if restore {
		if err := restoreDesktopFiles(tx.dir); err != nil {
			return err
		}
	} else {
		for _, f := range tx.files {
			if err := switchCopy(f.next, f.live, f.mode); err != nil {
				return err
			}
			if err := syncPath(filepath.Dir(f.live)); err != nil {
				return err
			}
		}
	}
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	if err := tx.restart(ctx); err != nil {
		return err
	}
	if err := tx.check(ctx, base); err != nil {
		return err
	}
	return ctx.Err()
}

func (tx *desktopTrial) run() error {
	if _, err := os.Lstat(filepath.Join(tx.dir, "switching")); !errors.Is(err, os.ErrNotExist) {
		return errors.New("上次升级需要开机恢复")
	}
	base, err := tx.preflight()
	if err != nil {
		return fmt.Errorf("预检失败：%w", err)
	}
	if err := tx.arm(base); err != nil {
		return fmt.Errorf("留底失败：%w", err)
	}
	if err := tx.activate(base, false); err != nil {
		if back := tx.activate(base, true); back != nil {
			return fmt.Errorf("切换失败：%v，换回失败，已保留开机恢复：%w", err, back)
		}
		if back := clearTrial(tx.dir); back != nil {
			return errors.Join(err, back)
		}
		return fmt.Errorf("已换回旧版 moonsaged：%w", err)
	}
	return clearTrial(tx.dir)
}
