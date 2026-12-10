//go:build unix

package setup

import (
	"errors"
	"os"
	"syscall"
)

// sameOwner 把 dst 的属主改成和 fi 一样（root 才改得了；不是 root 时属主本来就是自己，不用改）。
func sameOwner(dst string, fi os.FileInfo) error {
	st, ok := fi.Sys().(*syscall.Stat_t)
	if !ok || os.Geteuid() != 0 {
		return nil
	}
	return os.Chown(dst, int(st.Uid), int(st.Gid))
}

// isAdmin：root 跑的。
func isAdmin() bool { return os.Geteuid() == 0 }

var errNotAdmin = errors.New("要 root：用 sudo")
