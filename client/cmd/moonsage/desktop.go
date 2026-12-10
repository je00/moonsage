package main

import (
	"context"
	"flag"
	"fmt"
	"io"

	"moonsage/client/internal/enroll"
	"moonsage/client/internal/setup"
)

var findDesktopLayout = setup.FindDesktopLayout

// moonsage desktop-setup [--front <配对地址> | --offline] [--panel <面板地址>] [--name <设备名>] [--check]：Linux 电脑版 App 向导经 pkexec 跑的
// 那一次（装特权服务、装或升级 moonsaged、新设备登记、写 desktop.json 和开机单元）。--check 只核不改、不要 root。
// 参数不收任何路径；退出码见 setup.DesktopSetup、setup.DesktopCheck（0–4，不用 126、127）。
func runDesktopSetup(args []string, out, errw io.Writer) int {
	fs := flag.NewFlagSet("moonsage desktop-setup", flag.ContinueOnError)
	fs.SetOutput(errw)
	front := fs.String("front", "", "服务器配对地址（域名或公网 IPv4，可带端口）")
	panel := fs.String("panel", "", "面板地址（用来生成批准页链接）")
	offline := fs.Bool("offline", false, "等待导入离线档案")
	name := fs.String("name", "", "设备名（新设备登记用；默认取主机名）")
	check := fs.Bool("check", false, "只核、不改、不要 root：一行一个「键=值」")
	usageErr := func(msg string) int {
		if msg != "" {
			fmt.Fprintln(errw, "moonsage desktop-setup："+msg)
		}
		fmt.Fprintln(errw, "用法：moonsage desktop-setup [--front <配对地址> | --offline] [--panel <面板地址>] [--name <设备名>] | --check")
		return 2
	}
	if fs.Parse(args) != nil {
		return usageErr("")
	}
	if fs.NArg() > 0 {
		return usageErr("不认识 " + fs.Arg(0))
	}
	if *check && (*front != "" || *name != "" || *panel != "" || *offline) {
		return usageErr("--check 不带别的参数")
	}
	for _, c := range []struct {
		v     string
		check func(string) error
	}{{*front, enroll.CheckFront}, {*name, enroll.CheckName}, {*panel, enroll.CheckPanel}} {
		if c.v != "" {
			if err := c.check(c.v); err != nil {
				return usageErr(err.Error())
			}
		}
	}
	layout, err := findDesktopLayout()
	if err != nil {
		fmt.Fprintln(errw, "moonsage desktop-setup："+err.Error())
		return 1
	}
	e := realEnv(out, defaultSocket())
	if *check {
		return doDesktopCheck(context.Background(), e, layout)
	}
	return doDesktopSetup(context.Background(), e, layout,
		setup.DesktopOpts{Front: *front, Name: *name, Panel: *panel, Offline: *offline})
}
