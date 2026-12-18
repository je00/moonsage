package setup

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"time"

	"golang.org/x/sys/windows"
	"moonsage/client/internal/killswitch"
	"moonsage/client/internal/winpaths"
	"moonsage/client/internal/winsec"
)

// 与特权服务安装器共用任务名。创建不覆盖已有任务，换回也通过以后才释放。
const winTaskName = "MoonSage-ComponentUpdate"

func winTask(args ...string) error {
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()
	exe := filepath.Join(winpaths.Default().System, "schtasks.exe")
	if err := exec.CommandContext(ctx, exe, append([]string{args[0], "/TN", winTaskName}, args[1:]...)...).Run(); err != nil {
		return fmt.Errorf("计划任务 %s %s 失败：%w", winTaskName, args[0], err)
	}
	return nil
}

// 只把已经提权并正在执行的 CLI 交给计划任务。任务目录私有，所有输入随包
// 固化，断开 SSH、卸载安装介质、NSIS 提前退出都不影响正在进行的切换。
func WinInstallJob(ctx context.Context, e *Env, o WinInstallOpts) error {
	if err := e.needRoot(); err != nil {
		return err
	}
	ws := winSys{}
	registered, _, err := ws.ServiceState()
	if err != nil {
		return err
	}
	if !registered {
		return WinInstall(ctx, e, o)
	}
	p := e.Paths
	if why := ws.CheckDir(p.Data()); why != "" {
		return errors.New(why)
	}
	if err := noWinTrial(p); err != nil {
		return err
	}
	sums, err := pkgSums(o.PkgDir)
	if err != nil {
		return err
	}
	dir, err := os.MkdirTemp(p.Data(), "upgrade-")
	if err != nil {
		return err
	}
	owned := true
	defer func() {
		if owned {
			os.RemoveAll(dir)
		}
	}()
	var manifest strings.Builder
	for _, name := range WinPkgFiles {
		source := filepath.Join(o.PkgDir, name)
		if name == "moonsage.exe" {
			source, err = os.Executable()
			if err != nil {
				return err
			}
		}
		tmp, err := stageChecked(source, dir, name, sums[name])
		if err != nil {
			return err
		}
		if err = os.Rename(tmp, filepath.Join(dir, name)); err != nil {
			return err
		}
		fmt.Fprintf(&manifest, "%s  %s\n", sums[name], name)
	}
	if err = writeWinRecord(filepath.Join(dir, "SHA256SUMS"), []byte(manifest.String())); err != nil {
		return err
	}
	if err = writeWinRecord(filepath.Join(dir, "request"), nil); err != nil {
		return err
	}
	action := windows.ComposeCommandLine([]string{filepath.Join(dir, "moonsage.exe"), "install-worker"})
	if err = winTask("/Create", "/SC", "ONSTART", "/RU", "SYSTEM", "/TR", action); err != nil {
		return err
	}
	owned = false
	if err = winTask("/Run"); err != nil {
		return err
	}
	ctx, cancel := context.WithTimeout(ctx, 3*time.Minute)
	defer cancel()
	for {
		b, err := os.ReadFile(filepath.Join(dir, "result"))
		if err == nil {
			owned = noWinTrial(p) == nil
			if string(b) != "ok" {
				return errors.New(string(b))
			}
			e.say("内网服务安装完成，详见 %s", filepath.Join(p.Data(), "upgrade.log"))
			return nil
		}
		select {
		case <-ctx.Done():
			return fmt.Errorf("升级仍由系统托管：%w", ctx.Err())
		case <-time.After(150 * time.Millisecond):
		}
	}
}

func WinInstallWorker(e *Env) error {
	user, err := windows.GetCurrentProcessToken().GetTokenUser()
	if err != nil || user.User.Sid.String() != winsec.SIDSystem {
		return errNotAdmin
	}
	exe, err := os.Executable()
	if err != nil {
		return err
	}
	dir, p := filepath.Dir(exe), e.Paths
	if !strings.EqualFold(filepath.Dir(dir), p.Data()) || !strings.HasPrefix(filepath.Base(dir), "upgrade-") {
		return errors.New("不是安装任务目录")
	}
	ws := winSys{}
	if why := ws.CheckDir(p.Data()); why != "" {
		return errors.New(why)
	}
	var log bytes.Buffer
	e.Out = &log
	request := filepath.Join(dir, "request")
	if _, statErr := os.Lstat(p.winMarker()); statErr == nil {
		if why := ws.CheckDir(p.Lib); why != "" {
			return errors.New(why)
		}
		// WFP 的静态 K 组不跨重启。若 BFE 已起来而服务尚未恢复，先只拦，
		// 旧版起来后按原设置原子加载完整规则，绝不撤现有保护。
		if _, n, countErr := ws.WFPCount(); countErr == nil && n == 0 && killswitch.StateOn(p.KillswitchState()) {
			if guardErr := killswitch.NewWinSys(nil).Load(killswitch.Input{NoVirtual: true}); guardErr != nil {
				e.say("提前加载断网保护失败：%v", guardErr)
			}
		}
		e.say("开机发现未完成的内网切换，直接换回")
		err = recoverWinInstall(e, ws)
	} else if fi, statErr := os.Stat(request); statErr == nil && time.Since(fi.ModTime()) < windows.DurationSinceBoot() {
		if err = os.Remove(request); err == nil {
			err = WinInstall(context.Background(), e, WinInstallOpts{PkgDir: dir})
		}
	} else {
		err = errors.New("没有当次开机的升级请求")
	}
	if noWinTrial(p) == nil {
		err = errors.Join(err, winTask("/Delete", "/F"))
	}
	result := "ok"
	if err != nil {
		result = err.Error()
		e.say("%s", result)
	}
	_ = writeWinRecord(filepath.Join(p.Data(), "upgrade.log"), log.Bytes())
	return errors.Join(err, writeWinRecord(filepath.Join(dir, "result"), []byte(result)))
}
