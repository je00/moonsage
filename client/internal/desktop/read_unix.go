//go:build unix

package desktop

import (
	"crypto/sha256"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"syscall"
)

// ReadAs 读 path，属主要是 uid（题里是跑测试的用户）。不跟链接；得是普通文件、组和别人不能写。
func ReadAs(path string, uid int) Info {
	if !Exists(path) {
		return Info{}
	}
	bad := func(why string) Info {
		return Info{Present: true, CoreCgroups: append([]string(nil), Defaults...), Problem: why}
	}
	// 不跟链接；O_NONBLOCK：是 FIFO 时 open 不挂住（审查一轮低 2），下面 fstat 核普通文件再读
	f, err := os.OpenFile(path, os.O_RDONLY|syscall.O_NOFOLLOW|syscall.O_NONBLOCK, 0)
	if errors.Is(err, syscall.ELOOP) {
		return bad("是个链接")
	}
	if err != nil {
		return bad(err.Error())
	}
	defer f.Close()
	fi, err := f.Stat()
	switch {
	case err != nil:
		return bad(err.Error())
	case !fi.Mode().IsRegular():
		return bad("不是普通文件")
	case owner(fi) != uid:
		return bad(fmt.Sprintf("属主是 uid %d，不是 root", owner(fi)))
	case fi.Mode().Perm()&0o022 != 0:
		return bad(fmt.Sprintf("组或别人能写（%v）", fi.Mode().Perm()))
	}
	b, err := io.ReadAll(io.LimitReader(f, 64<<10))
	if err != nil {
		return bad(err.Error())
	}
	var x file
	if err := json.Unmarshal(b, &x); err != nil {
		return bad("读不懂：" + err.Error())
	}
	if x.Version != Version {
		return bad(fmt.Sprintf("版本 %d 不认识", x.Version))
	}
	in := Info{Present: true, CoreCgroups: []string{}, Digest: fmt.Sprintf("%x", sha256.Sum256(b))}
	for _, c := range x.CoreCgroups {
		if ServiceCgroup(c) {
			in.CoreCgroups = append(in.CoreCgroups, c)
		} else {
			in.Dropped = append(in.Dropped, c)
		}
	}
	return in
}

func owner(fi os.FileInfo) int {
	if st, ok := fi.Sys().(*syscall.Stat_t); ok {
		return int(st.Uid)
	}
	return -1
}
