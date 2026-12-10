//go:build unix

package enroll

import (
	"os"
	"path/filepath"
	"syscall"
)

// noFollow：写临时文件不跟符号链接。
const noFollow = syscall.O_NOFOLLOW

// withLock 拿着 <状态文件>.lock 的排他锁跑 f（flock，进程挂了锁自己放掉）。锁不加在状态文件本身上：它是改名换掉的。
func withLock(path string, f func() error) error {
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		return err
	}
	l, err := os.OpenFile(path+".lock", os.O_CREATE|os.O_RDWR, 0o600)
	if err != nil {
		return err
	}
	defer l.Close()
	if err := syscall.Flock(int(l.Fd()), syscall.LOCK_EX); err != nil {
		return err
	}
	defer syscall.Flock(int(l.Fd()), syscall.LOCK_UN)
	return f()
}
