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

// 标记只存固定清单里的文件名和原摘要。改名过程中随时断电，旧文件可能在原名，
// 也可能已在 .old-*。每次恢复前核对摘要，不能把上一次成功升级的留底当成本次的。
type winChange struct {
	Old  map[string]string
	Base daemonHealth
}

func (p Paths) winMarker() string { return filepath.Join(p.Data(), "switching.json") }

func noWinTrial(p Paths) error {
	if _, err := os.Lstat(p.winMarker()); !errors.Is(err, os.ErrNotExist) {
		return errors.New("上次切换尚未完成，保留开机恢复所需的文件")
	}
	return nil
}

func planWinFiles(dir string, staged map[string]string) (winChange, error) {
	change := winChange{Old: make(map[string]string)}
	for _, name := range WinPkgFiles {
		if staged[name] == "" {
			continue
		}
		old, err := fileSum(filepath.Join(dir, name))
		if err != nil && !errors.Is(err, os.ErrNotExist) {
			return winChange{}, err
		}
		change.Old[name] = old
	}
	return change, nil
}

func (change winChange) publish(dir string, staged map[string]string) error {
	for _, name := range WinPkgFiles {
		sum, ok := change.Old[name]
		if !ok {
			continue
		}
		live, old := filepath.Join(dir, name), filepath.Join(dir, stalePrefix+name)
		if err := os.Remove(old); err != nil && !errors.Is(err, os.ErrNotExist) {
			return err
		}
		if sum != "" {
			if err := renameFile(live, old); err != nil {
				return err
			}
		}
		if err := renameFile(staged[name], live); err != nil {
			return err
		}
	}
	return nil
}

func (change winChange) restore(dir string) error {
	for _, name := range WinPkgFiles {
		sum, ok := change.Old[name]
		if !ok {
			continue
		}
		live, old := filepath.Join(dir, name), filepath.Join(dir, stalePrefix+name)
		if current, err := fileSum(live); err == nil && current == sum {
			continue
		}
		if sum != "" {
			if got, err := fileSum(old); err != nil || got != sum {
				return fmt.Errorf("%s 留底缺失或摘要不符", name)
			}
		}
		// 正在执行的 CLI 能改名，不能直接覆盖。
		displaced := old + ".failed"
		if exists(live) {
			if err := renameFile(live, displaced); err != nil {
				return err
			}
			defer os.Remove(displaced)
		}
		if sum != "" {
			if err := renameFile(old, live); err != nil {
				return err
			}
		}
	}
	return nil
}

const winTrialLimit = 12 * time.Second

func (change winChange) start(e *Env, ws WinSys, limit time.Duration) error {
	fixServiceConfig(e, ws)
	if err := ws.StartService(); err != nil {
		return err
	}
	// 冷启动新映像时 SCM 可能等待二十多秒。收到应答后再计试运行时间。
	ctx, cancel := context.WithTimeout(context.Background(), limit)
	defer cancel()
	if err := ws.CheckDaemon(ctx, e.Paths, change.Base); err != nil {
		return err
	}
	if err := ctx.Err(); err != nil {
		return err
	}
	return os.Remove(e.Paths.winMarker())
}

func (change winChange) rollback(e *Env, ws WinSys, limit time.Duration) error {
	deadline := time.Now().Add(limit)
	if _, running, err := ws.ServiceState(); err != nil {
		return err
	} else if running {
		// 开机时两个服务和恢复任务并发启动。等特权服务就绪才能停这一层。
		for {
			if err := ws.ProxyReady(); err == nil {
				break
			} else if time.Until(deadline) <= 200*time.Millisecond {
				return err
			}
			time.Sleep(200 * time.Millisecond)
		}
		// 服务收到停止后最多用 14 秒收尾。停机和旧版健康检查各自计时。
		if err := ws.StopService(15 * time.Second); err != nil {
			return err
		}
	}
	if err := change.restore(e.Paths.Lib); err != nil {
		return err
	}
	return change.start(e, ws, limit)
}

func recoverWinInstall(e *Env, ws WinSys) error {
	b, err := os.ReadFile(e.Paths.winMarker())
	if err != nil {
		return err
	}
	var change winChange
	if err := json.Unmarshal(b, &change); err != nil {
		return err
	}
	return change.rollback(e, ws, 2*time.Minute)
}

func switchWinDaemon(ctx context.Context, e *Env, ws WinSys, staged map[string]string, pkg string) error {
	p := e.Paths
	change, err := planWinFiles(p.Lib, staged)
	if err != nil {
		return err
	}
	if change.Base, err = ws.Preflight(ctx, p, pkg); err != nil {
		return fmt.Errorf("内网服务预检失败：%w", err)
	}
	if err = ws.ProxyReady(); err != nil {
		return err
	}
	marker, err := json.Marshal(change)
	if err != nil {
		return err
	}
	if err := writeWinRecord(p.winMarker(), marker); err != nil {
		return err
	}
	if err = ws.StopService(15 * time.Second); err == nil {
		if err = change.publish(p.Lib, staged); err == nil {
			err = change.start(e, ws, winTrialLimit)
		}
	}
	if err != nil {
		if back := change.rollback(e, ws, winTrialLimit); back != nil {
			return fmt.Errorf("切换失败（%v），换回失败，保留开机恢复：%w", err, back)
		}
		fixFirewall(e, ws)
		return fmt.Errorf("切换失败，程序已改回去，旧版 moonsaged 健康检查通过：%w", err)
	}
	fixFirewall(e, ws)
	e.say("新版 moonsaged 健康检查通过")
	return nil
}

func writeWinRecord(path string, b []byte) error {
	tmp := path + ".pending"
	f, err := os.OpenFile(tmp, os.O_CREATE|os.O_WRONLY|os.O_TRUNC, 0o600)
	if err != nil {
		return err
	}
	defer os.Remove(tmp)
	if _, err = f.Write(b); err == nil {
		err = f.Sync()
	}
	if err = errors.Join(err, f.Close()); err != nil {
		return err
	}
	return os.Rename(tmp, path)
}
