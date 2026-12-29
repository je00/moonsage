package setup

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"time"

	"golang.org/x/sys/unix"
)

// The service installer takes the same flock. The submitter releases it only
// after bootstrap; a queued job is also visible to the next submitter.
const (
	macJob   = "io.github.je00.moonsage.update"
	macGuard = "/Library/LaunchDaemons/io.github.je00.moonsage.rollback.plist"
	macLock  = "/private/var/db/io.github.je00.moonsage.update.lock"
)

func macJobPlist(dir, action string) []byte {
	label := macJob
	if action == "recover" {
		label = "io.github.je00.moonsage.rollback"
	}
	return []byte(fmt.Sprintf(`<?xml version="1.0" encoding="UTF-8"?>
<plist version="1.0"><dict>
<key>Label</key><string>%s</string>
<key>ProgramArguments</key><array><string>%s/worker</string><string>mac-update</string><string>%s</string></array>
<key>RunAtLoad</key><true/>
<key>ProcessType</key><string>Interactive</string>
<key>StandardOutPath</key><string>%s/update.log</string>
<key>StandardErrorPath</key><string>%s/update.log</string>
</dict></plist>
`, label, dir, action, dir, dir))
}

// MacPrivate checks every ancestor for links, writable permissions and ACLs.
func MacPrivate(dir string) error {
	for path := dir; path != "/"; path = filepath.Dir(path) {
		fi, err := os.Lstat(path)
		if err != nil || !fi.IsDir() || fileUID(fi) != 0 || fi.Mode().Perm()&0o022 != 0 {
			return fmt.Errorf("不安全的安装目录 %s", path)
		}
		if err := macNoACL(path); err != nil {
			return err
		}
	}
	return nil
}

func macNoACL(path string) error {
	acl, err := exec.Command("/bin/ls", "-lde", path).Output()
	if err != nil || bytes.Contains(bytes.TrimSpace(acl), []byte("\n")) {
		return fmt.Errorf("不能确认 %s 没有额外访问权限", path)
	}
	return nil
}

// MacUpdate is entered through the verified CLI in the install script or
// through refresh. Only a pinned copy in our private directory can run a job.
func MacUpdate(ctx context.Context, e *Env, action string) (int, error) {
	if err := e.needRoot(); err != nil {
		return 1, err
	}
	p := e.Paths
	dir := filepath.Join(p.Lib, ".update")
	lock, err := os.OpenFile(macLock, os.O_CREATE|os.O_RDWR|unix.O_NOFOLLOW, 0o600)
	if err != nil {
		return 1, err
	}
	defer lock.Close()
	submit := action == "install" || action == "refresh"
	flags := unix.LOCK_EX
	if submit {
		flags |= unix.LOCK_NB
	}
	if err := unix.Flock(int(lock.Fd()), flags); err != nil {
		return 1, fmt.Errorf("另一层正在切换：%w", err)
	}
	guard, err := os.ReadFile(macGuard)
	boot := action == "recover"
	if boot && !bytes.Equal(guard, macJobPlist(dir, "recover")) || !boot && !errors.Is(err, os.ErrNotExist) {
		return 1, fmt.Errorf("核对上次切换的恢复任务：%s", macGuard)
	}
	if !submit {
		exe, err := os.Executable()
		if err != nil || exe != filepath.Join(dir, "worker") {
			return 1, errors.New("只能由托管任务执行")
		}
	}
	if boot {
		macGuardRecovery(e)
	}
	if err := MacPrivate(p.Lib); err != nil {
		return 1, err
	}
	if err := os.Mkdir(dir, 0o700); err != nil && !os.IsExist(err) {
		return 1, err
	}
	if err := MacPrivate(dir); err != nil {
		return 1, err
	}
	if err := os.Chmod(dir, 0o700); err != nil {
		return 1, err
	}
	if submit {
		id, err := macSubmit(ctx, e, dir, action)
		if err != nil {
			return 1, err
		}
		if err := unix.Flock(int(lock.Fd()), unix.LOCK_UN); err != nil {
			return 1, err
		}
		return macWait(ctx, e, dir, id)
	}
	if !boot {
		if _, err := strconv.ParseUint(action, 10, 64); err != nil {
			return 1, err
		}
		request := filepath.Join(dir, "request")
		if b, err := os.ReadFile(request); err != nil || string(b) != action {
			return 1, errors.New("找不到待执行的更新任务")
		}
		if err := os.Remove(request); err != nil {
			return 1, err
		}
	}
	code := macDaemonUpdate(ctx, e, dir, boot)
	if !boot {
		if err := writeAtomic(filepath.Join(dir, "result-"+action), []byte(strconv.Itoa(code)), 0o600); err != nil {
			return code, err
		}
	}
	return code, nil
}

func macSubmit(ctx context.Context, e *Env, dir, action string) (string, error) {
	if _, err := loadManifest(e.Paths.Manifest()); err != nil {
		return "", fmt.Errorf("没装过：%w", err)
	}
	if err := RetireMacJob(ctx, e, macJob); err != nil {
		return "", err
	}
	src := e.Paths.Lib
	if action == "install" {
		exe, err := os.Executable()
		if err != nil {
			return "", err
		}
		src = filepath.Dir(exe)
		if filepath.Dir(src) != e.Paths.Lib || !strings.HasPrefix(filepath.Base(src), ".install.") {
			return "", errors.New("不是安装脚本的暂存目录")
		}
		if err := MacPrivate(src); err != nil {
			return "", err
		}
	}
	for _, name := range []string{"moonsage", "moonsaged", "wstunnel"} {
		if _, err := macTrustedFile(filepath.Join(src, name)); err != nil {
			return "", err
		}
		dst := filepath.Join(dir, name)
		if err := switchCopy(filepath.Join(src, name), dst, 0o755); err != nil {
			return "", err
		}
		if _, err := e.run(ctx, "codesign", "--verify", "--strict", dst); err != nil {
			return "", fmt.Errorf("核验 %s 签名：%w", name, err)
		}
	}
	if err := switchCopy(filepath.Join(dir, "moonsage"), filepath.Join(dir, "worker"), 0o700); err != nil {
		return "", err
	}
	id := strconv.FormatInt(time.Now().UnixNano(), 10)
	if err := writeAtomic(filepath.Join(dir, "request"), []byte(id), 0o600); err != nil {
		return "", err
	}
	// launchd refuses to bootstrap a plist under /usr/local on macOS 15.
	job := "/private/var/db/" + macJob + ".plist"
	defer os.Remove(job)
	if err := writeAtomic(job, macJobPlist(dir, id), 0o644); err != nil {
		return "", err
	}
	if _, err := e.run(ctx, "launchctl", "bootstrap", "system", job); err != nil {
		return "", err
	}
	return id, nil
}

func macWait(ctx context.Context, e *Env, dir, id string) (int, error) {
	path := filepath.Join(dir, "result-"+id)
	log := filepath.Join(dir, "update.log")
	e.say("已交由 launchd 执行，日志 %s", log)
	wait, cancel := context.WithTimeout(ctx, 60*time.Second)
	defer cancel()
	for {
		if b, err := os.ReadFile(path); err == nil {
			os.Remove(path)
			switch string(b) {
			case "0":
				return 0, nil
			case "1":
				return 1, fmt.Errorf("预检失败，未切换，见 %s", log)
			case "2":
				return 2, fmt.Errorf("升级失败，已换回旧版，见 %s", log)
			case "3":
				return 3, fmt.Errorf("换回失败，保留恢复任务，见 %s", log)
			}
		}
		select {
		case <-wait.Done():
			return 3, fmt.Errorf("没有收到更新结果，见 %s", log)
		case <-time.After(100 * time.Millisecond):
		}
	}
}

// A queued job can already report "last exit code = (never exited)".
// Only the job's own fields count, indented by one tab. Nested sections
// repeat the same keys: each coalition has a state that stays active.
func macJobExited(job string) bool {
	var stopped, exited bool
	for _, line := range strings.Split(job, "\n") {
		field, own := strings.CutPrefix(line, "\t")
		if !own {
			continue
		}
		key, value, _ := strings.Cut(strings.TrimRight(field, " \t\r"), " = ")
		switch key {
		case "state":
			stopped = value == "not running"
		case "last exit code", "last terminating signal":
			exited = value != "" && value != "(never exited)"
		}
	}
	return stopped && exited
}

// RetireMacJob runs under the submitter's lock. Never boot out a queued job.
func RetireMacJob(ctx context.Context, e *Env, label string) error {
	target := "system/" + label
	if job, err := e.run(ctx, "launchctl", "print", target); err == nil {
		if !macJobExited(string(job)) {
			return errors.New("上一次更新任务还没退出")
		}
		if _, err := e.run(ctx, "launchctl", "bootout", target); err != nil {
			return err
		}
	} else {
		var exit *exec.ExitError
		if !errors.As(err, &exit) || exit.ExitCode() != 113 {
			return err
		}
	}
	return nil
}

// PrepareMacWorker pins the installed CLI before the package containing it
// can be replaced. launchd must never resolve a caller-supplied executable.
func PrepareMacWorker(ctx context.Context, e *Env, dir string) error {
	if _, err := loadManifest(e.Paths.Manifest()); err != nil {
		return fmt.Errorf("没有安装内网服务：%w", err)
	}
	if err := MacPrivate(e.Paths.Lib); err != nil {
		return err
	}
	src := filepath.Join(e.Paths.Lib, "moonsage")
	if _, err := macTrustedFile(src); err != nil {
		return err
	}
	worker := filepath.Join(dir, "worker")
	if err := switchCopy(src, worker, 0700); err != nil {
		return err
	}
	_, err := e.run(ctx, "codesign", "--verify", "--strict", worker)
	return err
}

// MacAppLock excludes the existing daemon and service jobs, including
// launchd jobs that were submitted but are still waiting for this lock.
func MacAppLock(ctx context.Context, e *Env) (*os.File, error) {
	lock, err := os.OpenFile(macLock, os.O_CREATE|os.O_RDWR|unix.O_NOFOLLOW, 0600)
	if err != nil {
		return nil, err
	}
	if err := unix.Flock(int(lock.Fd()), unix.LOCK_EX|unix.LOCK_NB); err != nil {
		lock.Close()
		return nil, fmt.Errorf("后台组件还在切换：%w", err)
	}
	if _, err := os.Lstat(macGuard); !errors.Is(err, os.ErrNotExist) {
		lock.Close()
		return nil, fmt.Errorf("上次切换需要恢复：%s", macGuard)
	}
	if err := RetireMacJob(ctx, e, macJob); err != nil {
		lock.Close()
		return nil, err
	}
	return lock, nil
}

// CheckMacBundle applies the desktop package manifest checks to the signed
// staging tree and attests the exact core given to --install-core.
func CheckMacBundle(l DesktopLayout) (string, error) {
	if _, err := checkLayout(l); err != nil {
		return "", err
	}
	return fileSum(l.CoreBin)
}
