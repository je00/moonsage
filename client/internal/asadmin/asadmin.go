// Package asadmin 出「以管理员跑 moonsage 的某条命令」这句话（Z9c C11）：macOS、Linux 是 sudo，Windows 是管理员终端。
// 命令行、moonsaged 的回话和日志、doctor、安装的提示都调它，不各写一份（原来 Windows 上也印 sudo）。
package asadmin

import "runtime"

// Cmd 是这台机器上的说法，sub 是 moonsage 后面那段（如 "enroll --new"）。
func Cmd(sub string) string { return On(runtime.GOOS, sub) }

// On 是 goos 上的说法（题里、出别的平台的提示时用）。
func On(goos, sub string) string {
	if goos == "windows" {
		return "moonsage " + sub + "（管理员终端里）"
	}
	if goos == "darwin" {
		return "sudo /usr/local/libexec/moonsage/moonsage " + sub
	}
	return "sudo moonsage " + sub
}

// Need 是这台机器上「要什么权限」的说法：Windows「要管理员」，别的「要 root」。
func Need() string { return NeedOn(runtime.GOOS) }

// NeedOn 是 goos 上的说法。
func NeedOn(goos string) string {
	if goos == "windows" {
		return "要管理员"
	}
	return "要 root"
}
