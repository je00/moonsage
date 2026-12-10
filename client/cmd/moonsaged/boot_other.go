//go:build !linux

package main

import (
	"fmt"
	"io"
)

// killswitchBoot：开机单元只有 Linux 电脑版有（macOS 由 launchd 起 moonsaged，Windows 由服务起）。
func killswitchBoot(_ string, errw io.Writer) int {
	fmt.Fprintln(errw, "moonsaged -killswitch-boot：只有 Linux 电脑版有")
	return 2
}
