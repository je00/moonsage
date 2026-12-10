package main

import (
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"moonsage/client/internal/asadmin"
	"runtime"
	"strconv"
	"strings"
	"time"

	"moonsage/client/internal/ctl"
	"moonsage/client/internal/setup"
)

// 断网保护（Z8b，设计 6.4）：
//
//	moonsage killswitch [--json]                          看断网保护的现状
//	sudo moonsage killswitch on|off                       开、关
//	sudo moonsage killswitch pause <分钟>                 临时直连 1–120 分钟（酒店、机场 Wi-Fi 的认证页），到点自动恢复
//	moonsage killswitch allow                             列直连例外：自动的（来自档案）、手写的
//	sudo moonsage killswitch allow add|del <域名> <端口>[/udp]
//	sudo moonsage killswitch off --offline                Linux：moonsaged 不在或不灵时关（停 moonsaged、写状态、删表、再起回来）
//
// 电脑版 App 的开关、「临时直连 5 分钟」按钮弹管理员认证跑的就是这几条（同 link）。
func runKillswitch(args []string, out, errw io.Writer) int {
	if offline, ok := offlineArgs(args); offline {
		if !ok {
			fmt.Fprintln(errw, "用法：sudo moonsage killswitch off --offline")
			return 2
		}
		return runOffline(out, errw)
	}
	fs := flag.NewFlagSet("moonsage killswitch", flag.ContinueOnError)
	fs.SetOutput(errw)
	sock := socket(fs)
	asJSON := fs.Bool("json", false, "输出 JSON")
	if fs.Parse(args) != nil {
		return 2
	}
	req, list, ok := ksRequest(fs.Args())
	if !ok {
		fmt.Fprintln(errw, "用法：moonsage killswitch [on|off|pause <分钟>|allow [add|del <域名> <端口>[/udp]]]")
		return 2
	}
	resp, err := ctl.Call(*sock, req)
	if err != nil {
		fmt.Fprintln(errw, "moonsage killswitch："+explain(err, *sock))
		return 1
	}
	// 改的那几问：现状里带着错（撤不掉、加载失败、存不进盘……）就是没全办成，退 1（审查中3：App 按退出码认成没成）
	failed := req.KS != "" && resp.Killswitch != nil && resp.Killswitch.Error != ""
	if *asJSON {
		e := json.NewEncoder(out)
		e.SetIndent("", "  ")
		e.Encode(resp.Killswitch)
		if failed {
			return 1
		}
		return 0
	}
	if resp.Msg != "" {
		fmt.Fprintln(out, resp.Msg)
	}
	if failed {
		fmt.Fprintln(errw, "moonsage killswitch：没全办成："+resp.Killswitch.Error)
		return 1
	}
	if resp.Msg != "" {
		return 0
	}
	if list {
		fmt.Fprint(out, ksExceptions(resp.Killswitch, time.Now()))
		return 0
	}
	fmt.Fprint(out, FormatKillswitch(resp.Killswitch, time.Now()))
	return 0
}

// ksRequest 把命令行换成控制口的一问。list 是只列例外。
func ksRequest(a []string) (req ctl.Request, list, ok bool) {
	req = ctl.Request{Cmd: "killswitch"}
	switch {
	case len(a) == 0:
		return req, false, true
	case len(a) == 1 && (a[0] == "on" || a[0] == "off"):
		req.KS = a[0]
		return req, false, true
	case len(a) == 2 && a[0] == "pause":
		n, err := strconv.Atoi(a[1])
		if err != nil {
			return req, false, false
		}
		req.KS, req.Minutes = "pause", n
		return req, false, true
	case len(a) == 1 && a[0] == "allow":
		return req, true, true
	case len(a) == 4 && a[0] == "allow" && (a[1] == "add" || a[1] == "del"):
		port, proto, _ := strings.Cut(a[3], "/")
		if proto == "" {
			proto = "tcp"
		}
		n, err := strconv.Atoi(port)
		if err != nil {
			return req, false, false
		}
		req.KS, req.Allow = "allow-"+a[1], &ctl.KSAllow{Domain: a[2], Port: n, Proto: proto}
		return req, false, true
	}
	return req, false, false
}

// ksWin：现状那一屏用 Windows 的说法（WFP、BFE、管理员终端、虚拟网卡）；题里可以改。
var ksWin = runtime.GOOS == "windows"

// ksLinux：现状那一屏用 Linux 电脑版的说法（nft、tun 网卡、--offline，102）；题里可以改。
var ksLinux = runtime.GOOS == "linux"

// ksStateText 是开没开那一句。
func ksStateText(k *ctl.KillswitchStatus) string {
	switch k.State {
	case ctl.KSOn:
		return "开"
	case ctl.KSPaused:
		return "临时直连，" + k.PausedUntil.Local().Format("15:04") + " 自动恢复"
	}
	return "关"
}

// ksLine 是 moonsage status 里的一行。
func ksLine(k *ctl.KillswitchStatus) string {
	if k == nil {
		return ""
	}
	line := "断网保护：" + ksStateText(k)
	switch {
	case k.Error != "": // 关着、临时直连时也印：撤不掉的「还挡着」要看得见（审查中1）
		line += " · " + k.Error
	case k.State != ctl.KSOn:
	case k.Core != nil:
		line += " · 上网内核在跑"
	default:
		line += " · 上网内核不在，外网已断"
	}
	return line + "\n"
}

// FormatKillswitch 是 moonsage killswitch 的一屏。
func FormatKillswitch(k *ctl.KillswitchStatus, now time.Time) string {
	if k == nil {
		return "断网保护：这台没有\n"
	}
	var b strings.Builder
	fmt.Fprintln(&b, "断网保护："+ksStateText(k))
	if k.State == ctl.KSOff {
		goos := "darwin"
		if ksWin {
			goos = "windows"
		}
		if ksLinux {
			goos = "linux"
		}
		fmt.Fprintln(&b, "  "+asadmin.On(goos, "killswitch on")+" 打开：上网内核不在时外网断开，内网照通")
	}
	if k.Core != nil {
		fmt.Fprintf(&b, "上网内核：%s（进程 %d）在跑，%s认出\n", k.Core.Name, k.Core.PID, ago(now, k.Core.Since))
	} else {
		fmt.Fprintf(&b, "上网内核：没认出（名单 %s）\n", strings.Join(k.CoreNames, "、"))
	}
	coreRule := "内核在跑：外网只能经内核（root 进程可以直连）"
	if ksWin {
		coreRule = "内核在跑：外网只能经内核（只放特权服务装的那份内核，账户是 SYSTEM）"
	}
	if ksLinux {
		coreRule = "内核在跑：外网只能经内核（只放特权服务 cgroup 里核过的那份内核，别的 root 进程也拦）"
	}
	switch {
	case k.Fallback > 0 && ksLinux: // Linux 兜底：第 1 档例外照放，第 2 档连例外也不放
		if k.Fallback >= 2 {
			fmt.Fprintf(&b, "规则：只拦（第 %d 档）：外网全断，上网内核、直连例外都不放，内网的中转也拦了，内网也断了（原因见下面的出错）\n", k.Fallback)
		} else {
			fmt.Fprintf(&b, "规则：只拦（第 %d 档）：外网全断，上网内核不放；直连例外照放，内网的中转照通（原因见下面的出错）\n", k.Fallback)
		}
	case k.Fallback > 0: // Windows 兜底：完整的加不上，退成了只拦的那一档
		more := ""
		if k.Fallback >= 2 {
			more = "，隧道网卡也不放，内网也断了"
		}
		fmt.Fprintf(&b, "规则：只拦（第 %d 档）：外网全断，上网内核、直连例外都不放%s（原因见下面的出错）\n", k.Fallback, more)
	case k.Rules == ctl.KSRulesBlocked && k.Core != nil: // 内核在跑，规则还没跟上
		fmt.Fprintln(&b, "规则：上网内核在跑，可规则里还没放行它，外网暂时全断（原因见下面的出错）")
	default:
		fmt.Fprintln(&b, "规则："+map[string]string{ctl.KSRulesCore: coreRule,
			ctl.KSRulesBlocked: "内核不在：外网已断，局域网、直连例外照通", ctl.KSRulesNone: "没加载"}[k.Rules])
	}
	if k.Egress != nil {
		if k.Egress.Tunnel {
			fmt.Fprintf(&b, "外网出口：%s（隧道网卡，已放行）\n", k.Egress.Iface)
		} else {
			fmt.Fprintf(&b, "外网出口：%s（不是隧道网卡，会被拦：内核的虚拟网卡没接管路由）\n", k.Egress.Iface)
		}
	} else {
		fmt.Fprintln(&b, "外网出口：没有路由")
	}
	if ksWin || ksLinux {
		var names []string
		for _, t := range k.Tunnels {
			n, _, _ := strings.Cut(t, "#")
			names = append(names, n)
		}
		fmt.Fprintf(&b, "放行的虚拟网卡：%s\n", orNone(strings.Join(names, " ")))
	} else {
		fmt.Fprintf(&b, "utun0–15 以外放行的隧道：%s\n", orNone(strings.Join(k.Tunnels, " ")))
	}
	fmt.Fprintf(&b, "物理网卡：%s（DoH 和直连例外走它）\n", orNone(k.Physical))
	if len(k.AWGCIDRs) > 0 {
		fmt.Fprintf(&b, "内网网段只许走隧道：%s\n", strings.Join(k.AWGCIDRs, "、"))
	}
	b.WriteString(ksExceptions(k, now))
	if k.OtherAnchor != "" {
		fmt.Fprintf(&b, "已有其他断网保护规则（%s）：卸掉以后这份才管事\n", k.OtherAnchor)
	}
	pf := "pf：没开"
	if k.PFEnabled {
		pf = "pf：开着"
	}
	if ksWin {
		pf = map[bool]string{true: "BFE（WFP）：在跑", false: "BFE（WFP）：没在跑，规则全不管事"}[k.PFEnabled]
	}
	if ksLinux {
		pf = "nft：表 inet moonsage"
	}
	if !k.Checked.IsZero() {
		pf += "，" + ago(now, k.Checked) + "核对过"
	}
	fmt.Fprintln(&b, pf)
	if k.Error != "" {
		fmt.Fprintln(&b, "出错："+k.Error)
	}
	return b.String()
}

func ksExceptions(k *ctl.KillswitchStatus, now time.Time) string {
	if k == nil {
		return ""
	}
	if len(k.Exceptions) == 0 {
		return "直连例外：无\n"
	}
	var b strings.Builder
	for _, e := range k.Exceptions {
		name := e.Domain + ":" + strconv.Itoa(e.Port)
		if e.Proto == "udp" {
			name += "/udp"
		}
		src := map[string]string{"auto": "自动", "manual": "手写"}[e.Source]
		addrs := strings.Join(e.Addrs, " ")
		if addrs == "" {
			addrs = "还没有地址（这条暂时不通，内核在跑时解析）"
			if ksWin && e.Source == "auto" { // Windows 上自动的由 moonsaged、wstunnel 的自放行（S1）放，地址只给 hosts 那层
				addrs = "还没有地址（放行照常：moonsaged、wstunnel 自放行；地址只给 hosts 那层，内核在跑时解析）"
			}
		}
		from := map[string]string{"doh": "DoH 解析，" + ago(now, e.Resolved), "cache": "上次解析的，" + ago(now, e.Resolved),
			"seed": "初始值", "ip": "写的就是 IP"}[e.From]
		fmt.Fprintf(&b, "直连例外（%s）：%s → %s（%s）\n", src, name, addrs, from)
	}
	return b.String()
}

func orNone(s string) string {
	if s == "" {
		return "无"
	}
	return s
}

// offlineArgs：参数里有 --offline（-offline 也认）。只认 off --offline 和 --offline off 两种写法（Go 的 flag 碰到 off 就停，
// 后面的 --offline 会被当成位置参数，所以这里显式认，复看低 6）；别的写法 ok 为假，打用法退 2。
func offlineArgs(args []string) (offline, ok bool) {
	for _, a := range args {
		if a == "--offline" || a == "-offline" {
			offline = true
		}
	}
	if !offline {
		return false, false
	}
	return true, len(args) == 2 && (args[0] == "off" || args[1] == "off") && args[0] != args[1]
}

// runOffline 是 killswitch off --offline（102 方案 E8「关法」，给 92b 的 prerm 的接口）：退 0 关了或本来就关；
// 2 只给用法错；真失败（不是 root、停不下 moonsaged、写不了状态、删不了表）一律 1。
func runOffline(out, errw io.Writer) int {
	if err := doOffline(context.Background(), realEnv(out, defaultSocket())); err != nil {
		fmt.Fprintln(errw, "moonsage killswitch off --offline："+err.Error())
		if errors.Is(err, setup.ErrUsage) {
			return 2
		}
		return 1
	}
	return 0
}
