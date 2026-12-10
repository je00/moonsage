package main

import (
	"encoding/json"
	"flag"
	"fmt"
	"io"
	"moonsage/client/internal/asadmin"
	"strings"
	"time"

	"moonsage/client/internal/ctl"
)

// 在家直连（设计 6.7、7.6，Z11b）：
//
//	moonsage home [--json]   看现在判成在家还是在外、为什么
//	moonsage home yes        这是家里的网络：把网关 MAC 经隧道报给面板（管理员在「在家直连」页确认后用上）；
//	                         标过「不是家里」的撤掉标记
//	moonsage home no         这不是家里的网络：本机记下这个网关 MAC，以后不判在家、不再问
//
// Linux、NAS 没有界面：第一次在家（网关、网段对上，锚点证书核过，网关 MAC 没登记或和登记的不同）时，
// moonsaged 在日志里、moonsage status、doctor 里提示，用这一条回答。

var homeAskHint = "是家里的网络就运行 " + asadmin.Cmd("home yes") + "（把网关 MAC 报给面板），不是就 " + asadmin.Cmd("home no") + "（以后不再问）"

func runHome(args []string, out, errw io.Writer) int {
	fs := flag.NewFlagSet("moonsage home", flag.ContinueOnError)
	fs.SetOutput(errw)
	sock := socket(fs)
	asJSON := fs.Bool("json", false, "输出 JSON")
	if fs.Parse(args) != nil || fs.NArg() > 1 {
		return 2
	}
	answer := fs.Arg(0)
	if answer != "" && answer != "yes" && answer != "no" {
		usage(errw)
		return 2
	}
	fail := func(err error) int {
		fmt.Fprintln(errw, "moonsage home："+explain(err, *sock))
		return 1
	}
	resp, err := ctl.Call(*sock, ctl.Request{Cmd: "home"})
	if err != nil {
		return fail(err)
	}
	if answer == "" {
		if *asJSON {
			e := json.NewEncoder(out)
			e.SetIndent("", "  ")
			e.Encode(resp.Home)
			return 0
		}
		fmt.Fprint(out, FormatHome(resp.Home, time.Now()))
		return 0
	}
	// 带上刚看到的网关 MAC：看和答之间网络换了，moonsaged 不动
	mac := ""
	if resp.Home != nil {
		mac = resp.Home.MAC
	}
	resp, err = ctl.Call(*sock, ctl.Request{Cmd: "home", Answer: answer, MAC: mac})
	if err != nil {
		return fail(err)
	}
	fmt.Fprintln(out, resp.Msg)
	return 0
}

var homeStateText = map[string]string{ctl.HomeIn: "在家", ctl.HomeAway: "在外", ctl.HomeAsk: "等你确认", ctl.HomePending: "已报给面板、等确认",
	ctl.HomeOff: "关了", ctl.HomeNone: "没登记"}

// homeLine 是 moonsage status 里在家直连那一行（等你确认时多一行怎么答）；moonsaged 是旧版本、没有这一项时不显示。
func homeLine(h *ctl.HomeStatus) string {
	if h == nil || h.State == "" {
		return ""
	}
	line := "在家直连：" + homeStateText[h.State]
	switch {
	case h.State == ctl.HomeIn:
		line += fmt.Sprintf(" · 「%s」（网关 %s），%d 个名字走家里地址", h.Network, h.Gateway, h.Names)
	case h.Why != "":
		line += " · " + h.Why
	}
	line += "\n"
	if h.State == ctl.HomeAsk {
		line += "  ! " + homeAskHint + "\n"
	}
	return line
}

// FormatHome 是 moonsage home 那一屏。
func FormatHome(h *ctl.HomeStatus, now time.Time) string {
	if h == nil || h.State == "" {
		return "moonsaged 还没判过（刚起来？过几秒再看）\n"
	}
	var b strings.Builder
	head := "在家直连：" + homeStateText[h.State]
	switch h.State {
	case ctl.HomeIn:
		head += fmt.Sprintf("（「%s」，%d 个名字走家里地址）", h.Network, h.Names)
	case ctl.HomeAway:
		head += "（名字走档案里的地址或公网解析，经 AWG）"
	}
	fmt.Fprintln(&b, head)
	if h.Why != "" {
		fmt.Fprintln(&b, "  为什么："+h.Why)
	}
	if h.Gateway != "" {
		l := "  默认网关 " + h.Gateway
		if h.Iface != "" {
			l += "（" + h.Iface + "）"
		}
		if h.MAC != "" {
			l += "，MAC " + h.MAC
		}
		if h.Network != "" {
			reg := h.Registered
			if reg == "" {
				reg = "还没登记"
			}
			l += "；家里网络「" + h.Network + "」登记的网关 MAC：" + reg
		}
		fmt.Fprintln(&b, l)
	}
	if !h.Reported.IsZero() {
		fmt.Fprintln(&b, "  报给面板："+ago(now, h.Reported))
	}
	if !h.Checked.IsZero() {
		fmt.Fprintf(&b, "  最近一次判 %s；%s起是这个状态\n", ago(now, h.Checked), ago(now, h.Since))
	}
	switch h.State {
	case ctl.HomeAsk:
		fmt.Fprintln(&b, "  ! "+homeAskHint)
	case ctl.HomePending:
		fmt.Fprintln(&b, "  管理员在面板「内网节点 → 在家直连」页确认后，这台刷新档案就用上；报错了可以再 "+asadmin.Cmd("home yes")+" 一次")
	}
	return b.String()
}
