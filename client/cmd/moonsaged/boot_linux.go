package main

import (
	"context"
	"fmt"
	"io"
	"os/exec"
	"strings"
	"time"

	"moonsage/client/internal/daemon"
	"moonsage/client/internal/desktop"
	"moonsage/client/internal/killswitch"
	"moonsage/client/internal/setup"
)

// killswitchBoot 是 moonsaged -killswitch-boot（102，方案 E8「开机」）：开机单元在 network-pre.target 之前跑，照断网保护的
// 状态文件加只拦的那份就退出。出错退 1（单元失败，journal 里照实记）。
func killswitchBoot(cfgPath string, errw io.Writer) int {
	c, warn := daemon.BootConfig(cfgPath, nil)
	if warn != "" {
		fmt.Fprintln(errw, "moonsaged -killswitch-boot：", warn)
	}
	b := daemon.BootEnv{Sys: killswitch.NewLinuxSys(), Desktop: desktop.Path, DesktopUID: 0, Now: time.Now(),
		Log: func(s string) { fmt.Println(s) },
		Active: func() string {
			ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
			defer cancel()
			out, _ := exec.CommandContext(ctx, "systemctl", "is-active", setup.UnitMain).Output()
			return strings.TrimSpace(string(out))
		}}
	if err := daemon.KillswitchBoot(c, b); err != nil {
		fmt.Fprintln(errw, "moonsaged -killswitch-boot：", err)
		return 1
	}
	return 0
}
