package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"os/exec"
	"strings"

	"moonsage/client/internal/doctor"
	"moonsage/client/internal/setup"
	"moonsage/client/internal/upgrade"
)

// sudo moonsage 要以 root 跑 route、launchctl、ifconfig、dscacheutil、killall 这些命令：只从系统目录里找，
// 不用调用者带过来的 PATH（审查低 9：里面可能有用户自己放的同名程序）。
func init() { os.Setenv("PATH", "/usr/bin:/bin:/usr/sbin:/sbin") }

// 电脑版（macOS，Z8）：装到 setup.DarwinPaths，launchd 管 moonsaged，内嵌驱动自己建 utun。
var installPaths = func() setup.Paths { return setup.DarwinPaths() } // 题里换成临时目录

var (
	checkFree   = setup.CheckFreeMac
	doImport    = setup.MacImport
	doUninstall = setup.MacUninstall
	doRefresh   = setup.MacRefresh
)

const uninstallPrompt = "将停掉 moonsaged（launchd）、拿掉它的网卡和 hosts 那一段；面板下载的两份配置不动。"

var doEnroll = setup.MacEnroll

// localHostName 是「共享」里的电脑名（scutil --get LocalHostName），设备名默认取它。
func localHostName() string {
	out, err := exec.Command("scutil", "--get", "LocalHostName").Output()
	if err != nil {
		return ""
	}
	return strings.TrimSpace(string(out))
}

// platformCmds 是只有某个平台才有的子命令（Windows 的 install、wfp-clear）。
var platformCmds = map[string]func(args []string, out, errw io.Writer) int{
	"upgrade": runUpgrade,
	"upgrade-worker": func(args []string, out, errw io.Writer) int {
		if len(args) != 0 {
			return 1
		}
		code, err := upgrade.Worker(context.Background(), realEnv(out, installPaths().Socket()))
		if err != nil {
			fmt.Fprintln(errw, err)
		}
		return code
	},
	"mac-update": runMacUpdate,
	"refresh":    func(_ []string, out, errw io.Writer) int { return runMacUpdate([]string{"refresh"}, out, errw) },
}

func runMacUpdate(args []string, out, errw io.Writer) int {
	if len(args) != 1 {
		return 1
	}
	code, err := setup.MacUpdate(context.Background(), realEnv(out, installPaths().Socket()), args[0])
	if err != nil {
		fmt.Fprintln(errw, "moonsage refresh：", err)
	}
	return code
}

// doctorWin：只有 Windows 有。
var doctorWin func() doctor.WinFacts

// saveReply：--reply 只有 Windows 的 App 用（Z9c C5）。
func saveReply(string, []byte) error { return errors.New("--reply 只在 Windows 上用") }

func runUpgrade(args []string, out, errw io.Writer) int {
	fs := flag.NewFlagSet("sudo moonsage upgrade", flag.ContinueOnError)
	fs.SetOutput(errw)
	var source upgrade.Source
	fs.StringVar(&source.File, "file", "", "本地 .app.tar.gz，旁边必须有同名 .sig")
	fs.StringVar(&source.Mirror, "mirror", "", "优先使用的 HTTPS 镜像基地址")
	if err := fs.Parse(args); err != nil {
		if errors.Is(err, flag.ErrHelp) {
			return 0
		}
		return 1
	}
	if fs.NArg() != 0 {
		fs.Usage()
		return 1
	}
	code, err := source.Submit(context.Background(), realEnv(out, installPaths().Socket()))
	if err != nil {
		fmt.Fprintln(errw, "moonsage upgrade：", err)
	}
	return code
}
