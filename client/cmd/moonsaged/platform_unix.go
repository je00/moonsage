//go:build !windows

package main

// defaultConfig 是默认的配置文件。
func defaultConfig() string { return "/etc/moonsage/moonsaged.json" }

// asService：只有 Windows 有「以服务身份起」这回事（launchd、systemd 起的就是普通进程）。
func asService() bool { return false }

func runService(string, bool) int { return 0 }
