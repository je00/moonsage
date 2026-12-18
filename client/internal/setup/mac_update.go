package setup

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"time"
)

// guard 就是开机换回的 LaunchDaemon。它和特权服务安装器共用，
// 发布后才允许改第一份文件，确认服务恢复后才撤。
type macChange struct {
	dir, guard   string
	plist, trial string
	recovery     []byte
	out          io.Writer
	files        []desktopFile
	preflight    func() (daemonHealth, error)
	restart      func(context.Context, bool) error
	check        func(context.Context, daemonHealth) error
}

func (tx *macChange) arm(base daemonHealth) error {
	prev := filepath.Join(tx.dir, "previous")
	if err := os.MkdirAll(prev, 0o700); err != nil {
		return err
	}
	for _, f := range tx.files {
		if err := preserveFile(f.live, filepath.Join(prev, filepath.Base(f.live))); err != nil {
			return err
		}
	}
	b, err := json.Marshal(base)
	if err != nil {
		return err
	}
	record := filepath.Join(prev, "baseline.json")
	if err := writeAtomic(record, b, 0o600); err != nil {
		return err
	}
	for _, name := range []string{record, prev, tx.dir} {
		if err := syncPath(name); err != nil {
			return err
		}
	}
	tmp := filepath.Join(tx.dir, "rollback.plist")
	if err := writeAtomic(tmp, tx.recovery, 0o644); err != nil {
		return err
	}
	if err := syncPath(tmp); err != nil {
		return err
	}
	return os.Rename(tmp, tx.guard)
}

func (tx *macChange) activate(base daemonHealth, rollback bool, limit time.Duration) error {
	ctx, cancel := context.WithTimeout(context.Background(), limit)
	defer cancel()
	if !rollback {
		// 普通启动项与恢复任务没有先后保证。换第一个程序之前先撤下普通启动项。
		if err := os.Remove(tx.plist); err != nil {
			return err
		}
		if err := syncPath(filepath.Dir(tx.plist)); err != nil {
			return err
		}
	}
	for _, f := range tx.files {
		if rollback {
			old := filepath.Join(tx.dir, "previous", filepath.Base(f.live))
			if err := preserveFile(old, f.live); err != nil {
				return err
			}
		} else if f.next != "" {
			if err := os.Rename(f.next, f.live); err != nil {
				return err
			}
		}
	}
	if err := ctx.Err(); err != nil {
		return err
	}
	if err := tx.restart(ctx, rollback); err != nil {
		return err
	}
	if err := tx.check(ctx, base); err != nil {
		return err
	}
	if err := ctx.Err(); err != nil {
		return err
	}
	if !rollback {
		if err := os.Rename(tx.trial, tx.plist); err != nil {
			return err
		}
	} else if err := os.Remove(tx.trial); err != nil && !os.IsNotExist(err) {
		return err
	}
	for _, f := range tx.files {
		if err := syncPath(filepath.Dir(f.live)); err != nil {
			return err
		}
	}
	if err := os.Remove(tx.guard); err != nil {
		return err
	}
	// A stale marker after power loss is safe: recovery is idempotent.
	if err := syncPath(filepath.Dir(tx.guard)); err != nil {
		fmt.Fprintln(tx.out, "同步恢复任务目录失败：", err)
	}
	return nil
}

func (tx *macChange) run(boot bool) int {
	limit := 10 * time.Second
	var base daemonHealth
	var err error
	if boot {
		// 开机立即换回，允许旧服务等待网卡和系统服务就绪。
		limit = 2 * time.Minute
		fmt.Fprintln(tx.out, "开机发现上次切换未完成，直接换回")
		var b []byte
		b, err = os.ReadFile(filepath.Join(tx.dir, "previous", "baseline.json"))
		if err == nil {
			err = json.Unmarshal(b, &base)
		}
	} else {
		base, err = tx.preflight()
		if err == nil {
			err = tx.arm(base)
		}
		if err != nil {
			fmt.Fprintln(tx.out, "预检或留底失败，未切换：", err)
			return 1
		}
		if err = syncPath(filepath.Dir(tx.guard)); err == nil {
			err = tx.activate(base, false, limit)
		}
		if err == nil {
			fmt.Fprintln(tx.out, "moonsaged 已切换，健康检查通过")
			return 0
		}
		fmt.Fprintln(tx.out, "切换失败，正在换回：", err)
		err = nil
	}
	if err == nil {
		err = tx.activate(base, true, limit)
	}
	if err != nil {
		fmt.Fprintln(tx.out, "换回失败，保留开机恢复任务：", err)
		return 3
	}
	fmt.Fprintln(tx.out, "已换回旧版 moonsaged，健康检查通过")
	return 2
}

func macTimeout(ctx context.Context, last error) error {
	return fmt.Errorf("moonsaged 健康检查超时：%w", errors.Join(ctx.Err(), last))
}
