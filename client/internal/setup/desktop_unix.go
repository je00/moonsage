//go:build unix

package setup

import (
	"errors"
	"io"
	"os"
	"syscall"
)

var errNotRegular = errors.New("不是普通文件")

// fileUID 是文件的属主 uid（读不出来是 -1）。
func fileUID(fi os.FileInfo) int {
	if st, ok := fi.Sys().(*syscall.Stat_t); ok {
		return int(st.Uid)
	}
	return -1
}

// readRegular 读一个普通文件，最多 max 字节：不跟链接、O_NONBLOCK（FIFO 时 open 不挂住），fstat 核过是普通文件才读。
func readRegular(path string, max int64) ([]byte, os.FileInfo, error) {
	f, err := os.OpenFile(path, os.O_RDONLY|syscall.O_NOFOLLOW|syscall.O_NONBLOCK, 0)
	if err != nil {
		return nil, nil, err
	}
	defer f.Close()
	fi, err := f.Stat()
	if err != nil {
		return nil, nil, err
	}
	if !fi.Mode().IsRegular() {
		return nil, fi, errNotRegular
	}
	b, err := io.ReadAll(io.LimitReader(f, max))
	return b, fi, err
}
