//go:build unix

package hooks

import (
	"os"
	"os/exec"
	"syscall"
)

// unsafe：文件或目录是链接、不归 root（或本进程的用户）、或者组和别人可写，就不能拿 root 去跑它、往里写。
// 用 Lstat，不跟链接（审查中 3）：链接本身归谁说明不了它指着的东西。
func unsafe(p string) string {
	fi, err := os.Lstat(p)
	if err != nil {
		return err.Error()
	}
	if fi.Mode()&os.ModeSymlink != 0 {
		return "是链接"
	}
	if st, ok := fi.Sys().(*syscall.Stat_t); ok {
		if st.Uid != 0 && int(st.Uid) != os.Geteuid() {
			return "不归 root"
		}
	}
	if fi.Mode().Perm()&0o022 != 0 {
		return "组或别人可写"
	}
	return ""
}

func ownGroup(cmd *exec.Cmd) {
	cmd.SysProcAttr = &syscall.SysProcAttr{Setpgid: true}
	cmd.Cancel = func() error {
		if cmd.Process == nil {
			return nil
		}
		return syscall.Kill(-cmd.Process.Pid, syscall.SIGKILL)
	}
}
