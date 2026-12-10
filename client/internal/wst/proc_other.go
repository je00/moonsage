//go:build !linux && !darwin && !windows

package wst

import (
	"errors"
	"syscall"
)

func sysProcAttr() *syscall.SysProcAttr { return &syscall.SysProcAttr{Setpgid: true} }

func udpListening(int, string) (ok, supported bool) { return false, false }

func exePath(int) (string, error) { return "", errors.New("看不了进程的可执行文件") }
