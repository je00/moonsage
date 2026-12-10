//go:build unix

package wst

import (
	"bytes"
	"os"
	"path/filepath"
	"strconv"
	"syscall"
)

// procDir 是 wstunnel 的工作目录。
const procDir = "/"

// terminate 请 wstunnel 退出（SIGTERM），2 秒不退由调用方 Kill。
func terminate(p *os.Process) { p.Signal(syscall.SIGTERM) }

// samePath：unix 的路径分大小写。
func samePath(a, b string) bool { return a == b }

func alive(pid int) bool {
	p, err := os.FindProcess(pid)
	if err != nil {
		return false
	}
	if p.Signal(syscall.Signal(0)) != nil {
		return false
	}
	// 僵尸进程（我们不是它的父进程时）：看 /proc 的状态
	if b, err := os.ReadFile(filepath.Join("/proc", strconv.Itoa(pid), "stat")); err == nil {
		if i := bytes.LastIndexByte(b, ')'); i > 0 && i+2 < len(b) && b[i+2] == 'Z' {
			return false
		}
	}
	return true
}

// adopt：unix 上不用（Linux 有 Pdeathsig，macOS 靠 launchd 清进程组，见 sysProcAttr）。
func adopt(*os.Process) error { return nil }
