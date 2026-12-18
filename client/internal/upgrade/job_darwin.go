package upgrade

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"time"

	"golang.org/x/sys/unix"
	"moonsage/client/internal/setup"
)

const (
	label = "io.github.je00.moonsage.upgrade"
	state = "/private/var/db/" + label
)

func jobPlist(dir string) string {
	return fmt.Sprintf(`<?xml version="1.0" encoding="UTF-8"?>
<plist version="1.0"><dict>
<key>Label</key><string>%s</string>
<key>ProgramArguments</key><array><string>%s/worker</string><string>upgrade-worker</string></array>
<key>RunAtLoad</key><true/>
<key>StandardOutPath</key><string>%s/upgrade.log</string>
<key>StandardErrorPath</key><string>%s/upgrade.log</string>
</dict></plist>
`, label, dir, dir, dir)
}

// Separate from the lower-level installers' lock. They must be able to
// submit their own jobs while this worker is waiting for them.
func lockStage(submit bool) (*os.File, error) {
	if os.Geteuid() != 0 {
		return nil, errors.New("请用 sudo 执行 moonsage upgrade")
	}
	if err := os.Mkdir(state, 0700); err != nil && !os.IsExist(err) {
		return nil, err
	}
	if err := validateStage(state); err != nil {
		return nil, err
	}
	f, err := os.Open(state)
	if err != nil {
		return nil, err
	}
	flags := unix.LOCK_EX
	if submit {
		flags |= unix.LOCK_NB
	}
	if err := unix.Flock(int(f.Fd()), flags); err != nil {
		f.Close()
		return nil, fmt.Errorf("已有升级任务：%w", err)
	}
	return f, nil
}

func (s Source) Submit(ctx context.Context, e *setup.Env) (int, error) {
	if _, err := s.endpoints(); err != nil {
		return 1, err
	}
	lock, err := lockStage(true)
	if err != nil {
		return 1, err
	}
	dir, err := s.submit(ctx, e)
	lock.Close()
	if err != nil {
		return 1, err
	}
	fmt.Fprintf(e.Out, "已交由 launchd 独立执行，SSH 断线后可查看 %s/upgrade.log 和 result\n", dir)
	wait, cancel := context.WithTimeout(ctx, 25*time.Minute)
	defer cancel()
	return waitResult(wait, e.Out, dir)
}

func (s Source) submit(ctx context.Context, e *setup.Env) (string, error) {
	if err := setup.RetireMacJob(ctx, e, label); err != nil {
		return "", err
	}
	if s.File != "" {
		abs, err := filepath.Abs(s.File)
		if err != nil {
			return "", err
		}
		s.File = abs
	}
	dir, err := os.MkdirTemp(state, "run-")
	if err != nil {
		return "", err
	}
	if err := validateStage(dir); err != nil {
		return "", err
	}
	if err := setup.PrepareMacWorker(ctx, e, dir); err != nil {
		return "", err
	}
	data, err := json.Marshal(s)
	if err != nil {
		return "", err
	}
	if err := os.WriteFile(dir+"/request", data, 0600); err != nil {
		return "", err
	}
	plist := dir + "/upgrade.plist"
	if err := os.WriteFile(plist, []byte(jobPlist(dir)), 0644); err != nil {
		return "", err
	}
	defer os.Remove(plist)
	if b, err := exec.CommandContext(ctx, "/bin/launchctl", "bootstrap", "system", plist).CombinedOutput(); err != nil {
		return "", fmt.Errorf("launchctl bootstrap：%w %s", err, b)
	}
	return dir, nil
}

func waitResult(ctx context.Context, out io.Writer, dir string) (int, error) {
	log, err := os.Open(dir + "/upgrade.log")
	if err == nil {
		defer log.Close()
	}
	for {
		result, err := os.ReadFile(dir + "/result")
		if log == nil {
			log, _ = os.Open(dir + "/upgrade.log")
			if log != nil {
				defer log.Close()
			}
		}
		if log != nil {
			_, _ = io.Copy(out, log)
		}
		if err == nil {
			switch string(result) {
			case "0":
				return 0, nil
			case "1":
				return 1, errors.New("升级中止，详见逐层结果")
			case "2":
				return 2, errors.New("失败的组件已自动换回")
			case "3":
				return 3, errors.New("未能确认恢复，需人工处理")
			}
		}
		select {
		case <-ctx.Done():
			return 3, errors.New("没有收到升级结果，请核对 launchd 和升级日志")
		case <-time.After(200 * time.Millisecond):
		}
	}
}

// Worker consumes one root-owned request. No path or program is read from
// the invoking shell's environment or from the update manifest.
func Worker(ctx context.Context, e *setup.Env) (int, error) {
	lock, err := lockStage(false)
	if err != nil {
		return 1, err
	}
	defer lock.Close()
	exe, err := os.Executable()
	dir := filepath.Dir(exe)
	if err != nil || filepath.Dir(dir) != state || filepath.Base(exe) != "worker" {
		return 1, errors.New("只能从 launchd 升级任务执行")
	}
	if err := validateStage(dir); err != nil {
		return 1, err
	}
	defer os.Remove(exe)
	data, err := os.ReadFile(dir + "/request")
	if err != nil {
		return 1, err
	}
	if err := os.Remove(dir + "/request"); err != nil {
		return 1, err
	}
	var s Source
	code := 1
	if err = json.Unmarshal(data, &s); err == nil {
		code, err = s.upgrade(ctx, e, dir)
	}
	if err != nil {
		fmt.Fprintln(e.Out, "升级失败：", err)
	}
	fmt.Fprintln(e.Out, "升级退出码", code)
	if err := os.WriteFile(dir+"/result", []byte(strconv.Itoa(code)), 0600); err != nil {
		return 3, err
	}
	return code, nil
}
