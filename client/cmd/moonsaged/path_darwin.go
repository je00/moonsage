package main

import "os"

// moonsaged 以 root 跑 route、ifconfig、dscacheutil、killall 这些命令：只从系统目录里找。launchd 给的本来就是这几个，
// 手工 sudo 起的（排查时）也一样，不用调用者带过来的 PATH（审查低 9）。
func init() { os.Setenv("PATH", "/usr/bin:/bin:/usr/sbin:/sbin") }
