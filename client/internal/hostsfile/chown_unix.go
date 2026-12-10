//go:build unix

package hostsfile

import (
	"os"
	"syscall"
)

// chown 让临时文件的属主、属组和原文件一样（不是 root 跑时改不了，照旧）。
func chown(f *os.File, fi os.FileInfo) {
	if st, ok := fi.Sys().(*syscall.Stat_t); ok {
		f.Chown(int(st.Uid), int(st.Gid))
	}
}
