//go:build !unix

package hooks

import "os/exec"

// unsafe：Windows 上不跑钩子（Z9a：安装写的 hooks_dir 是空的；有人手改了配置也不拿 SYSTEM 去跑目录里的东西）。
func unsafe(string) string { return "Windows 上不跑钩子" }

func ownGroup(*exec.Cmd) {}
