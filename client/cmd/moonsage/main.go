// moonsage 是 MoonSage 客户端的命令（设计 8.1），经本机控制口和 moonsaged 说话：
//
//	moonsage status [--json]       一屏看完：线路、对端、握手、收发、最后一次切换
//	moonsage path [auto|udp|tcp]   线路自动或钉住；不带参数看现在是什么
//	moonsage logs [-n 50] [-f]     中文日志，一行一件事
//	moonsage import                把旧的主、备两张 AWG 网卡合成一张，装成开机自启的服务（安装脚本最后一步）
//	moonsage uninstall             退回装之前的样子，旧配置一字不差
//	moonsage doctor                脱敏诊断报告
//	moonsage devices [名称]        和本机有关的设备（设计 6.6），实现在 devices.go
//	moonsage home [yes|no]         在家直连：看在家还是在外；第一次在家时答这是不是家里的网络（home.go）
//	moonsage killswitch …          断网保护（macOS Z8b、Windows Z9b、Linux 电脑版 102）：看、开、关、临时直连、直连例外（killswitch.go）
//	moonsage desktop-setup         Linux 电脑版 App 的设置（102，desktop.go）
//	moonsage enroll                新设备登记：本机生成钥匙、出二维码，在面板上批准（设计 7.4，enroll.go）
//	moonsage profile refresh       让 moonsaged 马上刷档案（89；refresh 那个名字早给安装脚本升级用了）
//
// 控制口默认 /run/moonsage/moonsaged.sock（macOS 上是 /var/run/moonsage/moonsaged.sock），环境变量 MOONSAGE_SOCKET 或 -socket 改。
// import、uninstall、refresh 按平台挑（platform_darwin.go、platform_linux.go、platform_windows.go）。
package main

import (
	"context"
	"encoding/json"
	"flag"
	"fmt"
	"io"
	"moonsage/client/internal/asadmin"
	"os"
	"runtime"
	"strings"
	"time"

	"moonsage/client/internal/ctl"
	"moonsage/client/internal/machine"
	"moonsage/client/internal/setup"
)

func main() {
	os.Exit(runWithReply(os.Args[1:], os.Stdout, os.Stderr, saveReply))
}

func usage(w io.Writer) {
	fmt.Fprintln(w, `用法：
  moonsage status [--json]       看内网线路的现状
  moonsage path [auto|udp|tcp]   线路自动或钉住（不带参数看现在是什么）
  moonsage link [up|down]        手动连上、断开内网（不带参数看现在是什么）
  moonsage killswitch [on|off|pause <分钟>|allow [add|del <域名> <端口>[/udp]]]
                                 断网保护（macOS、Windows、Linux 电脑版）：上网内核不在时外网断开；改的要管理员（sudo、管理员终端）
  sudo moonsage killswitch off --offline
                                 Linux：moonsaged 不在或不灵时关断网保护（停 moonsaged、写状态、删表、再起回来）
  sudo moonsage upgrade [--mirror HTTPS基地址 | --file 更新包.app.tar.gz]
                                 macOS：逐层升级并在失败时换回
  moonsage desktop-setup [--front 配对地址 | --offline] [--panel 面板地址] [--name 设备名] | --check
                                 Linux 电脑版 App 的设置（App 经 pkexec 调；--check 只核不改）
  moonsage logs [-n 50] [-f]     看日志（-f 一直跟着）
  moonsage doctor                诊断（已抹掉私钥、令牌这些秘密；贴出去前扫一眼钩子和日志那几行）
  moonsage devices [名称]        和本机有关的设备：在线、端口实测、授权；给名称看这一台断在哪
  moonsage import [--from <目录>]
                                 把旧的主、备两张 AWG 网卡合成一张，装成开机自启的服务（会问订阅链接）
  moonsage uninstall [--yes]     退回装之前的样子（旧配置一字不差）
  moonsage home [yes|no]         在家直连：看在家还是在外；第一次在家时答这是不是家里的网络
  moonsage enroll [--front 配对地址 | --offline] [--panel 面板地址] [--name 设备名] [--new] [--no-wait]
                                 新设备登记：本机生成钥匙、出二维码，在已连内网的设备上批准（还没连内网也能装）
  moonsage enroll cancel         撤销还没批准的登记
  moonsage enroll --profile <文件>
                                 导入离线登记的档案
  moonsage profile refresh       马上刷档案（面板上改了在家直连、授权这类以后，不用等 6 小时）
  moonsage profile import <文件>   导入已登记设备的更新档案`)
}

func socket(fs *flag.FlagSet) *string {
	def := ctl.DefaultSocket
	if s := os.Getenv("MOONSAGE_SOCKET"); s != "" {
		def = s
	}
	return fs.String("socket", def, "moonsaged 的控制口")
}

func run(args []string, out, errw io.Writer) int {
	if len(args) == 0 {
		usage(errw)
		return 2
	}
	if f := platformCmds[args[0]]; f != nil {
		return f(args[1:], out, errw)
	}
	switch args[0] {
	case "link":
		return runLink(args[1:], out, errw)
	case "killswitch":
		return runKillswitch(args[1:], out, errw)
	case "desktop-setup":
		return runDesktopSetup(args[1:], out, errw)
	case "import":
		return runImport(args[1:], out, errw)
	case "uninstall":
		return runUninstall(args[1:], out, errw)
	case "doctor":
		return runDoctor(args[1:], out, errw)
	case "devices":
		return runDevices(args[1:], out, errw, installPaths(), realDevicesEnv)
	case "home":
		return runHome(args[1:], out, errw)
	case "enroll":
		return runEnroll(args[1:], out, errw, realEnrollEnv(out))
	case "install", "wfp-clear": // Windows 才有（platform_windows.go）：放程序、手工撤 WFP 规则
		fmt.Fprintln(errw, "moonsage "+args[0]+"：只有 Windows 上有")
		return 2
	case "refresh": // 安装脚本升级时用：照新版本重写单元、重启
		if err := doRefresh(context.Background(), realEnv(out, defaultSocket())); err != nil {
			fmt.Fprintln(errw, "moonsage refresh："+err.Error())
			return 1
		}
		return 0
	}
	fs := flag.NewFlagSet("moonsage "+args[0], flag.ContinueOnError)
	fs.SetOutput(errw)
	sock := socket(fs)
	fail := func(err error) int {
		fmt.Fprintln(errw, "moonsage："+explain(err, *sock))
		return 1
	}
	switch args[0] {
	case "status":
		asJSON := fs.Bool("json", false, "输出 JSON")
		if fs.Parse(args[1:]) != nil {
			return 2
		}
		resp, err := ctl.Call(*sock, ctl.Request{Cmd: "status"})
		if err != nil {
			return fail(err)
		}
		if *asJSON {
			e := json.NewEncoder(out)
			e.SetIndent("", "  ")
			e.Encode(resp.Status)
			return 0
		}
		fmt.Fprint(out, FormatStatus(resp.Status, time.Now()))
		return 0
	case "path":
		if fs.Parse(args[1:]) != nil {
			return 2
		}
		req := ctl.Request{Cmd: "path"}
		if fs.NArg() > 1 {
			usage(errw)
			return 2
		}
		if fs.NArg() == 1 {
			req.Pin = fs.Arg(0)
			if req.Pin != "auto" && req.Pin != "udp" && req.Pin != "tcp" {
				usage(errw)
				return 2
			}
		}
		resp, err := ctl.Call(*sock, req)
		if err != nil {
			return fail(err)
		}
		if req.Pin == "" {
			fmt.Fprintln(out, pinText(resp.Pin))
		} else {
			fmt.Fprintln(out, "已改成："+pinText(resp.Pin))
		}
		return 0
	case "profile":
		if len(args) < 2 || (args[1] != "refresh" && args[1] != "import") {
			usage(errw)
			return 2
		}
		if fs.Parse(args[2:]) != nil {
			return 2
		}
		if args[1] == "import" && fs.NArg() == 1 {
			if err := importProfileFile(out, *sock, "import-profile", fs.Arg(0)); err != nil {
				return fail(err)
			}
			return 0
		}
		if args[1] != "refresh" || fs.NArg() != 0 {
			usage(errw)
			return 2
		}
		resp, err := ctl.Call(*sock, ctl.Request{Cmd: "refresh-profile"})
		if err != nil {
			if strings.Contains(err.Error(), "不认识的命令") {
				fmt.Fprintln(errw, "moonsage：moonsaged 是旧版本，不会马上刷档案；重启它就会取一次（"+restartHint()+"）")
				return 1
			}
			return fail(err)
		}
		fmt.Fprintln(out, resp.Msg)
		return 0
	case "logs":
		n := fs.Int("n", 50, "最多几行")
		follow := fs.Bool("f", false, "一直跟着")
		if fs.Parse(args[1:]) != nil {
			return 2
		}
		var after uint64
		first := true
		for {
			req := ctl.Request{Cmd: "logs", After: after}
			if first {
				req.N = *n
			}
			resp, err := ctl.Call(*sock, req)
			if err != nil {
				return fail(err)
			}
			for _, l := range resp.Logs {
				fmt.Fprintln(out, l.Time.Local().Format("2006-01-02 15:04:05")+" "+l.Text)
				after = l.Seq
			}
			if !*follow {
				return 0
			}
			first = false
			time.Sleep(time.Second)
		}
	case "help", "-h", "--help":
		usage(out)
		return 0
	}
	usage(errw)
	return 2
}

// restartHint 是怎么重启 moonsaged（给旧版本 moonsaged 不认 refresh-profile 时）。
func restartHint() string {
	switch runtime.GOOS {
	case "darwin":
		return "sudo launchctl kickstart -k system/" + setup.LaunchdLabel
	case "windows":
		return "管理员终端里 Restart-Service MoonSage"
	}
	return "sudo systemctl restart " + setup.UnitMain + "；NAS 上重启 moonsaged 容器"
}

func explain(err error, sock string) string {
	s := err.Error()
	if strings.Contains(s, "no such file") || strings.Contains(s, "connection refused") {
		return "连不上 moonsaged（" + sock + "）：它没在跑？"
	}
	if strings.Contains(s, "permission denied") {
		return "没有权限连 moonsaged（" + sock + "），用 sudo"
	}
	return s
}

func pinText(p string) string {
	switch p {
	case "udp":
		return "钉在 UDP（不自动换）"
	case "tcp":
		return "钉在 TCP 备用线路（不自动换）"
	}
	return "自动"
}

func ago(now, t time.Time) string {
	if t.IsZero() {
		return "从没有"
	}
	d := now.Sub(t)
	switch {
	case d < 0:
		return "刚才"
	case d < time.Minute:
		return fmt.Sprintf("%d 秒前", int(d/time.Second))
	case d < time.Hour:
		return fmt.Sprintf("%d 分钟前", int(d/time.Minute))
	case d < 48*time.Hour:
		return fmt.Sprintf("%d 小时前", int(d/time.Hour))
	}
	return fmt.Sprintf("%d 天前", int(d/(24*time.Hour)))
}

func dur(d time.Duration) string {
	if d < time.Minute {
		return fmt.Sprintf("%d 秒", int(d/time.Second))
	}
	if d < time.Hour {
		return fmt.Sprintf("%d 分 %d 秒", int(d/time.Minute), int(d%time.Minute/time.Second))
	}
	return fmt.Sprintf("%d 小时 %d 分", int(d/time.Hour), int(d%time.Hour/time.Minute))
}

func size(n int64) string {
	switch {
	case n >= 1<<30:
		return fmt.Sprintf("%.1f GB", float64(n)/(1<<30))
	case n >= 1<<20:
		return fmt.Sprintf("%.1f MB", float64(n)/(1<<20))
	case n >= 1<<10:
		return fmt.Sprintf("%.1f KB", float64(n)/(1<<10))
	}
	return fmt.Sprintf("%d B", n)
}

func clock(t time.Time) string { return t.Local().Format("15:04") }

var phaseText = map[string]string{
	"port": "刚换了端口，等它通", "enter-tcp": "正在切到 TCP", "try": "正在试切回 UDP",
	"observe": "刚切回 UDP，观察期内 wstunnel 还开着", "tcp-restart": "TCP 线路不通，刚重启了 wstunnel",
	"pull": "刚重拉了网卡", "restart": "刚重启了 AWG",
}

// linkLine 是 status 头一行：通没通、走哪条线路、在哪一步。
func linkLine(s *ctl.Status, now time.Time) string {
	line := "内网："
	if s.Down {
		line += "断了（" + ago(now, s.DownSince) + "起），正在抢救"
	} else {
		line += "已连接"
	}
	if s.Path == "tcp" {
		line += " · TCP 备用线路"
	} else {
		line += " · UDP " + s.UDPEntry
	}
	if t, ok := phaseText[s.Phase]; ok {
		line += "（" + t + "）"
	}
	return line
}

// warnLabel 是 blackhole_warning 那一行的打头：macOS、Linux 是没加上的黑洞；Windows 不摆黑洞，是别的网卡占着内网（Z9e）。
func warnLabel(goos string) string {
	if goos == "windows" {
		return "内网被占："
	}
	return "黑洞："
}

// FormatStatus 是 moonsage status 的那一屏（措辞同面板：主入口、备用 1、TCP 备用线路）。
func FormatStatus(s *ctl.Status, now time.Time) string {
	if s.Enroll != nil { // 待登记（Z8e）：还没有档案，后面的线路、握手都没有
		return enrollStatusText(s.Enroll, now)
	}
	var b strings.Builder
	if s.LinkDown { // 手动断开了：后面的线路、握手都是断开前的，不列
		fmt.Fprintln(&b, "内网：手动断开了（"+ago(now, s.LinkSince)+"起；"+asadmin.Cmd("link up")+" 连上）")
		return b.String()
	}
	if s.IfaceBusy != "" { // 网卡没起来、因为隧道地址被别的网卡占着（Z9e）：不在抢救，停着等它让开
		fmt.Fprintln(&b, "内网：网卡没起来（"+s.IfaceBusy+"）：先在 AmneziaWG 里断开它")
		where := "UDP " + s.UDPEntry
		if s.Path == "tcp" {
			where = "TCP 备用线路"
		}
		fmt.Fprintf(&b, "  线路停在 %s，不探测、不切换；每 %d 秒再起一次网卡\n", where, int(machine.BusyRetryDefault/time.Second))
	} else {
		fmt.Fprintln(&b, linkLine(s, now))
	}
	extra := "  线路" + pinText(s.Pin)
	if !s.TCPAvail {
		extra += "；没有 TCP 备用线路"
	}
	fmt.Fprintln(&b, extra)
	if s.Path == "tcp" {
		l := "  走 TCP 已 " + dur(now.Sub(s.TCPSince))
		switch {
		case !s.LockUntil.IsZero() && s.LockUntil.After(now):
			l += "；UDP 不稳，锁定到 " + clock(s.LockUntil)
		case !s.NextTry.IsZero():
			if s.NextTry.After(now) {
				l += "；" + clock(s.NextTry) + " 再试切回 UDP"
			} else {
				l += "；马上试切回 UDP"
			}
		}
		fmt.Fprintln(&b, l)
	}
	if !s.LastSwitch.IsZero() {
		fmt.Fprintf(&b, "  最后一次切换：%s（%s），24 小时内切了 %d 次\n", s.LastSwitch.Local().Format("01-02 15:04:05"), s.LastSwitchWhy, s.Switches24h)
	}
	mode := map[string]string{"ping": "ping " + s.Target, "rx": "看收到的字节（VPS 不回 ping）", "handshake": "看握手", "unknown": "还在探"}[s.ProbeMode]
	fmt.Fprintln(&b, "  判断通不通："+mode)
	if s.AWGOK {
		ep := s.Endpoint
		if s.Exec == "relay" {
			ep += "（本地中转）"
		}
		fmt.Fprintf(&b, "AWG：%s · 对端 %s · 握手 %s · 收 %s 发 %s\n", s.Iface, ep, ago(now, s.Handshake), size(s.RxBytes), size(s.TxBytes))
	} else {
		fmt.Fprintf(&b, "AWG：%s 读不到（网卡不在？）\n", s.Iface)
	}
	if s.Exec == "relay" {
		r := "中转：上游 " + map[string]string{"udp": "UDP", "tcp": "TCP", "": "没有"}[s.Upstream]
		if s.RelayUDP != nil {
			r += fmt.Sprintf("；UDP %s → %s（最近收包 %s）", s.RelayUDP.Local, s.RelayUDP.Remote, ago(now, s.RelayUDP.LastRx))
		}
		if s.RelayTCP != nil {
			r += fmt.Sprintf("；TCP %s → %s（最近收包 %s）", s.RelayTCP.Local, s.RelayTCP.Remote, ago(now, s.RelayTCP.LastRx))
		}
		fmt.Fprintln(&b, r)
	}
	if s.WstunnelPid > 0 {
		fmt.Fprintf(&b, "wstunnel：在跑（进程 %d）\n", s.WstunnelPid)
	} else {
		fmt.Fprintln(&b, "wstunnel：没在跑")
	}
	pl := "档案：" + s.Node + "，上次刷新 " + ago(now, s.ProfileRefreshed)
	if s.ProfileRefreshed.IsZero() {
		pl = "档案：" + s.Node + "，这次起来后还没刷新成功过"
	}
	if s.ProfileFailed.After(s.ProfileRefreshed) {
		pl += "；" + ago(now, s.ProfileFailed) + "刷新失败，用的是本机那份"
	}
	if s.ProfilePending {
		pl += "；有更新，到面板重新下载档案再用 moonsage profile import 导入"
	}
	fmt.Fprintln(&b, pl)
	b.WriteString(homeLine(s.Home))
	b.WriteString(directLine(s.Direct, now))
	b.WriteString(ksLine(s.Killswitch))
	if s.BlackholeWarn != "" {
		fmt.Fprintln(&b, warnLabel(runtime.GOOS)+s.BlackholeWarn)
	}
	fmt.Fprintf(&b, "moonsaged %s，%s起\n", s.Version, ago(now, s.Started))
	return b.String()
}
