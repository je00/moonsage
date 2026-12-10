package enroll

import (
	"os"
	"path/filepath"

	"golang.org/x/sys/windows"
)

// noFollow：Windows 的 os.OpenFile 没有不跟链接这一位；O_EXCL（CREATE_NEW）照样不接着用别人放的文件，
// 状态目录又只有 SYSTEM、管理员写得了（winsec.DataDirSDDL）。
const noFollow = 0

// withLock 拿着 <状态文件>.lock 的排他锁跑 f（LockFileEx，进程挂了锁自己放掉；同 unix 的 flock）。
// moonsaged（登记成、作废）和 moonsage enroll（重来、撤销）都在这把锁里读、判、写。
func withLock(path string, f func() error) error {
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		return err
	}
	l, err := os.OpenFile(path+".lock", os.O_CREATE|os.O_RDWR, 0o600)
	if err != nil {
		return err
	}
	defer l.Close()
	h := windows.Handle(l.Fd())
	ol := new(windows.Overlapped)
	if err := windows.LockFileEx(h, windows.LOCKFILE_EXCLUSIVE_LOCK, 0, 1, 0, ol); err != nil {
		return err
	}
	defer windows.UnlockFileEx(h, 0, 1, 0, ol)
	return f()
}
