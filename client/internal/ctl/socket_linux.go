package ctl

import (
	"os"

	"moonsage/client/internal/desktop"
)

// DefaultSocket 是默认的控制口。
const DefaultSocket = "/run/moonsage/moonsaged.sock"

// DesktopPath 是 Linux 电脑版的标记文件（题里换成测试目录）。
var DesktopPath = desktop.Path

// SetSocketPerms gives the Linux desktop administrator group read access.
// Write commands still check the peer UID. Without a desktop install or a local
// administrator group, the socket retains its root group.
func SetSocketPerms(path string) error {
	if desktop.Exists(DesktopPath) {
		if group, gid := LinuxAdminGroup(); group != "" {
			if err := os.Chown(path, 0, gid); err != nil {
				return err
			}
		}
	}
	return os.Chmod(path, 0o660)
}
