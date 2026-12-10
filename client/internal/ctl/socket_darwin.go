package ctl

import (
	"os"
	"os/user"
	"strconv"
)

// DefaultSocket 是默认的控制口（macOS 没有 /run，电脑版放在 /var/run）。
const DefaultSocket = "/var/run/moonsage/moonsaged.sock"

// SetSocketPerms：控制口 0660、组 admin（电脑版拆步 Z8a）。管理员用户不用 sudo 就能 moonsage status，App 也连得上；
// 要特权的命令另由对端 uid 核（Request.FromRoot）。找不到 admin 组就用它在 macOS 上的固定 gid 80。
// 平常模式和登记模式（Z8e）都用这一处。
func SetSocketPerms(path string) error {
	gid := 80
	if g, err := user.LookupGroup("admin"); err == nil {
		if n, err := strconv.Atoi(g.Gid); err == nil {
			gid = n
		}
	}
	if err := os.Chown(path, 0, gid); err != nil {
		return err
	}
	return os.Chmod(path, 0o660)
}
