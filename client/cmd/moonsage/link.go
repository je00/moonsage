package main

import (
	"flag"
	"fmt"
	"io"
	"moonsage/client/internal/asadmin"

	"moonsage/client/internal/ctl"
)

// 手动连接、断开内网（Z8c）：
//
//	moonsage link        看内网连着没有
//	moonsage link down   手动断开：不探测、AWG 下线，内网的包不会从别的网卡出去；重启后照旧断开（要 root）
//	moonsage link up     连上（要 root）
//
// 电脑版 App 的「连接内网」开关走管理员认证跑的就是这一条。
func runLink(args []string, out, errw io.Writer) int {
	fs := flag.NewFlagSet("moonsage link", flag.ContinueOnError)
	fs.SetOutput(errw)
	sock := socket(fs)
	if fs.Parse(args) != nil || fs.NArg() > 1 {
		return 2
	}
	want := fs.Arg(0)
	if want != "" && want != "up" && want != "down" {
		usage(errw)
		return 2
	}
	resp, err := ctl.Call(*sock, ctl.Request{Cmd: "link", Link: want})
	if err != nil {
		fmt.Fprintln(errw, "moonsage link："+explain(err, *sock))
		return 1
	}
	if want != "" {
		fmt.Fprintln(out, resp.Msg)
		return 0
	}
	if resp.Link == "down" {
		fmt.Fprintln(out, "内网：手动断开了（"+asadmin.Cmd("link up")+" 连上）")
	} else {
		fmt.Fprintln(out, "内网：连着")
	}
	return 0
}
