//go:build unix

package killswitch

import (
	"errors"
	"fmt"
	"io"
	"os"
	"syscall"
)

// readAllowFile 读手写表（审查低）：不跟链接；得是普通文件、属主是跑 moonsaged 的那个（root）、组和别人不能写。
// 别人改得了这张表，就能让 root 进程直连任意地址。没有这个文件是空表、不算错。
func readAllowFile(path string) ([]Entry, []string, error) {
	f, err := os.OpenFile(path, os.O_RDONLY|syscall.O_NOFOLLOW, 0)
	switch {
	case errors.Is(err, os.ErrNotExist):
		return nil, nil, nil
	case errors.Is(err, syscall.ELOOP):
		return nil, nil, errors.New("是个链接")
	case err != nil:
		return nil, nil, err
	}
	defer f.Close()
	fi, err := f.Stat()
	switch {
	case err != nil:
		return nil, nil, err
	case !fi.Mode().IsRegular():
		return nil, nil, errors.New("不是普通文件")
	case fileOwner(fi) != os.Geteuid():
		return nil, nil, fmt.Errorf("属主是 uid %d，不是 root", fileOwner(fi))
	case fi.Mode().Perm()&0o022 != 0:
		return nil, nil, fmt.Errorf("组或别人能写（%v）", fi.Mode().Perm())
	}
	b, err := io.ReadAll(io.LimitReader(f, 1<<20))
	if err != nil {
		return nil, nil, err
	}
	es, bad := ParseAllow(b)
	return es, bad, nil
}

func fileOwner(fi os.FileInfo) int {
	if st, ok := fi.Sys().(*syscall.Stat_t); ok {
		return int(st.Uid)
	}
	return -1
}

// aclSig：unix 上权限、属主已经在 Lstat 的那几样里（keeper 的 readAllow 算进去了），不另取。
var aclSig = func(string) string { return "" }
