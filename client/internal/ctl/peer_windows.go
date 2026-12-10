package ctl

import (
	"net"

	"golang.org/x/sys/windows"

	"moonsage/client/internal/winsec"
)

// peerCheck 按对端令牌认人（D3，winsec.RoleOf）：认不出的、普通用户、匿名级连的，什么命令都不答。
func peerCheck(c net.Conn) (int, string) {
	hc, ok := c.(interface{ Handle() windows.Handle })
	if !ok {
		return winsec.Gate(winsec.RoleNone)
	}
	p, err := winsec.PeerOfPipe(hc.Handle())
	if err != nil {
		return winsec.Gate(winsec.RoleNone)
	}
	return winsec.Gate(winsec.RoleOf(p))
}
