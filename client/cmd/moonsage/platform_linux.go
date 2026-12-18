package main

import (
	"errors"
	"io"

	"moonsage/client/internal/doctor"
	"moonsage/client/internal/setup"
)

// Linux：装到 setup.DefaultPaths，systemd 管 moonsaged，awg-quick 管网卡。
var installPaths = func() setup.Paths { return setup.DefaultPaths() } // 题里换成临时目录

var (
	checkFree   = setup.CheckFree
	doImport    = setup.Import
	doUninstall = setup.Uninstall
	doRefresh   = setup.Refresh
)

const uninstallPrompt = "将停掉 moonsage、拿掉它的网卡、黑洞路由和 hosts 那一段，旧的两张网卡照装之前的样子恢复。"

var doEnroll = setup.LinuxEnroll

// Linux 电脑版（102）：断网保护的离线关法、App 向导的设置。
var (
	doOffline      = setup.KillswitchOffline
	doDesktopSetup = setup.SubmitDesktopSetup
	doDesktopCheck = setup.DesktopCheck
)

// localHostName：Linux 上用 os.Hostname 截到第一个点（同 hostname -s）。
func localHostName() string { return "" }

// platformCmds 是只有某个平台才有的子命令（Windows 的 install、wfp-clear）。
var platformCmds = map[string]func(args []string, out, errw io.Writer) int{
	"desktop-update":  runDesktopUpdate,
	"desktop-job":     setup.DesktopJob,
	"desktop-recover": setup.DesktopRecover,
}

// doctorWin：只有 Windows 有。
var doctorWin func() doctor.WinFacts

// saveReply：--reply 只有 Windows 的 App 用（Z9c C5）。
func saveReply(string, []byte) error { return errors.New("--reply 只在 Windows 上用") }
