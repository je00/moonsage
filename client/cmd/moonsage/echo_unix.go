//go:build !windows

package main

import (
	"os"
	"os/exec"
)

// echoOff 关掉终端回显（stty -echo），返回恢复的函数。
func echoOff() (func(), bool) {
	if stty("-echo") != nil {
		return nil, false
	}
	return func() { stty("echo") }, true
}

func stty(arg string) error {
	cmd := exec.Command("stty", arg)
	cmd.Stdin = os.Stdin
	return cmd.Run()
}
