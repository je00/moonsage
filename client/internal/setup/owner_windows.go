package setup

import (
	"errors"
	"os"

	"golang.org/x/sys/windows"

	"moonsage/client/internal/winsec"
)

// sameOwner：NAS 只在 Linux 上，Windows 上不用。
func sameOwner(string, os.FileInfo) error { return nil }

// openLinkFile 只读打开订阅链接的临时文件，不跟链接（重解析点）。Windows 上不删：App 跑完命令自己删（enroll.rs 的
// remove_link_file）。这个文件在用户自己的 %TEMP% 里，中间那级目录用户换得掉（联接点、对象管理器链接），提权进程按路径删，
// 就会被引去删别处的文件（Z9c 第一轮审查 M1，管理员创建的目录联接可复现）。所以 done 什么都不做、不说。
func openLinkFile(path string) (*os.File, func(valid bool) string, error) {
	fi, err := os.Lstat(path)
	if err != nil {
		return nil, nil, errLinkUnreadable
	}
	if !fi.Mode().IsRegular() {
		return nil, nil, errLinkNotRegular
	}
	f, err := winsec.OpenNoFollow(path)
	if err != nil {
		return nil, nil, errLinkUnopenable
	}
	return f, func(bool) string { return "" }, nil
}

// isAdmin：已提权的管理员（或 SYSTEM）。没提权的管理员令牌里 Administrators 组是 deny-only，不算。
func isAdmin() bool { return windows.GetCurrentProcessToken().IsElevated() }

var errNotAdmin = errors.New("要管理员：在「以管理员身份运行」的终端里跑")
