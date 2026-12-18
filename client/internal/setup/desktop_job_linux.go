package setup

import (
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"

	"golang.org/x/sys/unix"
)

const recoveryUnit = "moonsage-desktop-rollback.service"

// /var、/etc 和 /usr 可以分卷。预留候选、原件留底以及同卷改名时两份文件并存的空间。
func desktopSpace(dir string, files []desktopFile) error {
	needs := make(map[unix.Fsid]uint64)
	reserve := func(path string, bytes int64) error {
		var v unix.Statfs_t
		if err := unix.Statfs(path, &v); err != nil {
			return err
		}
		needs[v.Fsid] += uint64(bytes)
		if uint64(v.Bavail)*uint64(v.Bsize) < needs[v.Fsid]+8<<20 {
			return fmt.Errorf("%s 所在卷没有足够空间暂存、留底和换回", path)
		}
		return nil
	}
	for _, f := range files {
		old, err := os.Stat(f.live)
		if err != nil {
			return err
		}
		next, err := os.Stat(f.next)
		if err != nil {
			return err
		}
		total := old.Size() + next.Size()
		if err := reserve(dir, total); err != nil {
			return err
		}
		if err := reserve(filepath.Dir(f.live), total); err != nil {
			return err
		}
	}
	return nil
}

// LockDesktopUpdate serializes authenticated package installation with the
// systemd worker, including after the submitting terminal has disconnected.
func LockDesktopUpdate() (*os.File, error) {
	lock, err := os.OpenFile("/run/moonsage-desktop-update.lock", os.O_CREATE|os.O_RDWR|unix.O_NOFOLLOW, 0o600)
	if err != nil {
		return nil, err
	}
	if err := unix.Flock(int(lock.Fd()), unix.LOCK_EX|unix.LOCK_NB); err != nil {
		lock.Close()
		return nil, errors.New("另一次更新正在执行")
	}
	return lock, nil
}

// DesktopSetupPending 只认已完成全部设置、正在等登记批准的退出状态。
// 启动命令本身失败、被信号打断或授权取消都不能当作安装成功。
func DesktopSetupPending(err error) bool {
	var exit *exec.ExitError
	return errors.As(err, &exit) && exit.ExitCode() == 3
}

// SubmitDesktopSetup keeps enrollment interactive. An upgrade has no user
// inputs other than the authenticated uid. stdout and stderr stay in journald.
func SubmitDesktopSetup(ctx context.Context, e *Env, l DesktopLayout, o DesktopOpts) int {
	if os.Geteuid() != 0 || !exists(e.Paths.Manifest()) {
		return DesktopSetup(ctx, e, l, o)
	}
	uid, _, err := desktopUser(os.Getenv)
	if err != nil {
		fmt.Fprintln(e.Out, err)
		return 2
	}
	if _, err := checkLayout(l); err != nil {
		fmt.Fprintln(e.Out, err)
		return 1
	}
	c := exec.CommandContext(ctx, "/usr/bin/systemd-run", "--system", "--wait", "--collect", "--quiet", "--unit=moonsage-desktop-setup",
		"--property=Type=exec", "--setenv=PKEXEC_UID="+strconv.Itoa(uid), filepath.Join(l.Pkg, "moonsage"), "desktop-job")
	if err := c.Run(); err != nil {
		if DesktopSetupPending(err) {
			e.say("都装好了，只差批准")
			return 3
		}
		e.say("后台组件切换失败：%v，详见 journalctl -u moonsage-desktop-setup", err)
		return 1
	}
	e.say("后台组件已就绪")
	return 0
}

func serviceTrialDir() string {
	return filepath.Join(DefaultDesktopLayout().ServiceState, "bin", "update")
}

func recoveryLink(p Paths) string {
	return filepath.Join(p.Units, "sysinit.target.wants", recoveryUnit)
}

// The boot loader must never depend on a candidate or a subsequently replaced deb.
func prepareRecovery(p Paths, l DesktopLayout) error {
	dir := desktopDir(p)
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return err
	}
	for _, path := range []string{p.State, dir} {
		if err := rootOnly(path, 0, true); err != nil {
			return err
		}
	}
	for _, path := range []string{dir, serviceTrialDir()} {
		if _, err := os.Lstat(filepath.Join(path, "switching")); !errors.Is(err, os.ErrNotExist) {
			return errors.New("上次切换需要先重启恢复")
		}
	}
	worker := filepath.Join(dir, "worker")
	if err := switchCopy(filepath.Join(l.Pkg, "moonsage"), worker, 0o700); err != nil {
		return err
	}
	text := "[Unit]\nDescription=Restore interrupted MoonSage upgrade\nDefaultDependencies=no\nAfter=local-fs.target\nBefore=network-pre.target " + BootUnit + " " + UnitGuard + " " + UnitMain + " " + ServiceUnit + "\n[Service]\nType=oneshot\nExecStart=" + worker + " desktop-recover\n"
	if err := writeAtomic(p.Unit(recoveryUnit), []byte(text), 0o644); err != nil {
		return err
	}
	link := recoveryLink(p)
	if err := os.MkdirAll(filepath.Dir(link), 0o755); err != nil {
		return err
	}
	if target, err := os.Readlink(link); err != nil || target != "../"+recoveryUnit {
		if err := os.Symlink("../"+recoveryUnit, link); err != nil {
			return err
		}
	}
	for _, path := range []string{dir, p.State, p.Unit(recoveryUnit), p.Units, filepath.Dir(link)} {
		if err := syncPath(path); err != nil {
			return err
		}
	}
	return nil
}

func retireRecovery(p Paths) error {
	for _, dir := range []string{desktopDir(p), serviceTrialDir()} {
		if _, err := os.Lstat(filepath.Join(dir, "switching")); !errors.Is(err, os.ErrNotExist) {
			return errors.New("保留开机恢复任务")
		}
	}
	for _, path := range []string{recoveryLink(p), p.Unit(recoveryUnit)} {
		if err := os.Remove(path); err != nil && !errors.Is(err, os.ErrNotExist) {
			return err
		}
	}
	return nil
}

func DesktopJob(args []string, out, errw io.Writer) int {
	if len(args) != 0 || os.Geteuid() != 0 {
		return 2
	}
	lock, err := LockDesktopUpdate()
	if err != nil {
		fmt.Fprintln(errw, err)
		return 1
	}
	defer lock.Close()
	p, l := DefaultPaths(), DefaultDesktopLayout()
	if _, err := checkLayout(l); err != nil {
		fmt.Fprintln(errw, err)
		return 1
	}
	if err := prepareRecovery(p, l); err != nil {
		fmt.Fprintln(errw, err)
		return 1
	}
	e := &Env{Paths: p, Out: out}
	code := DesktopSetup(context.Background(), e, l, DesktopOpts{space: desktopSpace})
	if err := retireRecovery(p); err != nil {
		fmt.Fprintln(errw, err)
		return 1
	}
	return code
}

func DesktopRecover(args []string, out, errw io.Writer) int {
	if len(args) != 0 || os.Geteuid() != 0 {
		return 2
	}
	lock, err := LockDesktopUpdate()
	if err != nil {
		fmt.Fprintln(errw, err)
		return 1
	}
	defer lock.Close()
	p := DefaultPaths()
	if exists(filepath.Join(desktopDir(p), "switching")) {
		fmt.Fprintln(out, "恢复中断的 moonsaged 升级")
		if err := recoverDesktopFiles(desktopDir(p)); err != nil {
			fmt.Fprintln(errw, err)
			return 1
		}
	}
	if exists(filepath.Join(serviceTrialDir(), "switching")) {
		fmt.Fprintln(out, "恢复中断的特权服务和内核升级")
		c := exec.Command(filepath.Join(serviceTrialDir(), "worker"), "--linux-recover")
		c.Stdout, c.Stderr = out, errw
		if err := c.Run(); err != nil {
			fmt.Fprintln(errw, err)
			return 1
		}
	}
	if err := exec.Command("/usr/bin/systemctl", "daemon-reload").Run(); err != nil {
		fmt.Fprintln(errw, err)
		return 1
	}
	if err := retireRecovery(p); err != nil {
		fmt.Fprintln(errw, err)
		return 1
	}
	return 0
}
