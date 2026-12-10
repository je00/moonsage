//go:build unix

package doctor

import (
	"errors"
	"fmt"
	"io"
	"os"
	"syscall"
)

// nftMaxBytes 是一个 nft 文件最多读多少。
const nftMaxBytes = 1 << 20

// readNFTFile 是 doctor（root）读 nft 文件的法子（审查一轮中 1）：不跟链接（O_NOFOLLOW）、是 FIFO 也不挂在 open 上
// （O_NONBLOCK）；fstat 要是普通文件、属主是 uid（root）、组和别人不可写，不然不读；最多读 1 MiB，超了当读不了。
// 这些文件是 root 配的单元指过去的，路径上要是有普通用户写得了的一级，他换成链接、FIFO、/dev/zero 也挂不住、撑不爆 doctor。
func readNFTFile(uid int) func(string) ([]byte, error) {
	return func(path string) ([]byte, error) {
		f, err := os.OpenFile(path, os.O_RDONLY|syscall.O_NOFOLLOW|syscall.O_NONBLOCK, 0)
		if errors.Is(err, syscall.ELOOP) {
			return nil, errors.New("是个链接，不跟")
		}
		if err != nil {
			return nil, err
		}
		defer f.Close()
		fi, err := f.Stat()
		if err != nil {
			return nil, err
		}
		st, _ := fi.Sys().(*syscall.Stat_t)
		switch {
		case !fi.Mode().IsRegular():
			return nil, errors.New("不是普通文件")
		case st == nil || int(st.Uid) != uid:
			return nil, errors.New("属主不是 root")
		case fi.Mode().Perm()&0o022 != 0:
			return nil, fmt.Errorf("组或别人能写（%v）", fi.Mode().Perm())
		}
		b, err := io.ReadAll(io.LimitReader(f, nftMaxBytes+1))
		if err != nil {
			return nil, err
		}
		if len(b) > nftMaxBytes {
			return nil, errors.New("超过 1 MiB，不读")
		}
		return b, nil
	}
}
