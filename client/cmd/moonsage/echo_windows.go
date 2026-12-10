package main

import (
	"os"

	"golang.org/x/sys/windows"
)

// echoOff 关掉控制台的回显（去掉 ENABLE_ECHO_INPUT），返回恢复的函数。没有 stty。
func echoOff() (func(), bool) {
	h := windows.Handle(os.Stdin.Fd())
	var mode uint32
	if windows.GetConsoleMode(h, &mode) != nil {
		return nil, false
	}
	if windows.SetConsoleMode(h, mode&^windows.ENABLE_ECHO_INPUT) != nil {
		return nil, false
	}
	return func() { windows.SetConsoleMode(h, mode) }, true
}
