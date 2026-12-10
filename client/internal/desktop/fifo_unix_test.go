//go:build unix

package desktop

import "syscall"

func mkfifo(p string) error { return syscall.Mkfifo(p, 0o644) }
