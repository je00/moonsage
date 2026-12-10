package doctor

import (
	"context"
	"net/netip"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"time"

	"moonsage/client/internal/asadmin"
	"moonsage/client/internal/awgconf"
	"moonsage/client/internal/awgext"
	"moonsage/client/internal/ctl"
	"moonsage/client/internal/daemon"
	"moonsage/client/internal/macnet"
	"moonsage/client/internal/profile"
	"moonsage/client/internal/setup"
)

// macOS（电脑版 Z8）上和 Linux 不一样的几节：系统版本、launchd、内网不外泄（两半路由加整段黑洞，macnet）、
// AmneziaWG App 的隧道。命令都经 Env.Run 跑，测试里换成假的，所以在哪个平台都能测。

func (e *Env) goos() string {
	if e.OS != "" {
		return e.OS
	}
	return runtime.GOOS
}

func (e *Env) macName(ctx context.Context) string {
	if v, err := e.run(ctx, "sw_vers", "-productVersion"); err == nil && v != "" {
		return "macOS " + v
	}
	return "macOS"
}

// launchdField 从 `launchctl print` 的输出里取「key = value」的第一个（服务自己的那几行在最前面）。
func launchdField(out, key string) string {
	for _, l := range strings.Split(out, "\n") {
		k, v, ok := strings.Cut(strings.TrimSpace(l), " = ")
		if ok && k == key {
			return v
		}
	}
	return ""
}

func (e *Env) installMac(ctx context.Context, r *report) {
	r.sec("安装")
	label := setup.LaunchdLabel
	out, err := e.run(ctx, "launchctl", "print", "system/"+label)
	if err != nil {
		r.no("launchd 里没有 %s（没装，或被 launchctl bootout 了）：%s", label, firstLine(out))
		return
	}
	state := launchdField(out, "state")
	if state == "running" {
		r.ok("%s：running（launchd，开机自启）", label)
	} else {
		r.no("%s：%s（应该是 running）", label, firstLine(state))
	}
	if n, _ := strconv.Atoi(launchdField(out, "runs")); n > 1 {
		// 上次退出码确切是 0 是 moonsaged 自己正常退的（launchctl kickstart -k、升级时重启：收到 SIGTERM 退干净），不是崩了（89）。
		// 被信号杀、崩了的照报：有的版本写成「last exit code = 9: Killed: 9」，有的（z8-mac 11-19 上 kill -9 以后）没有退出码这一项、
		// 只有「last terminating signal = Killed: 9」
		code := launchdField(out, "last exit code")
		if code == "0" {
			r.info("moonsaged 被 launchd 拉起过 %d 次，上次是正常退出（退出码 0，多半是手动重启或升级）", n-1)
		} else {
			if code == "" {
				if sig := launchdField(out, "last terminating signal"); sig != "" {
					code = "被信号杀：" + sig
				}
			}
			r.hm("moonsaged 被 launchd 拉起过 %d 次（上次退出：%s；崩了的话看 %s）", n-1, orUnknown(code), filepath.Join(e.Paths.State, "stderr.log"))
		}
	}
}

func orUnknown(s string) string {
	if s == "" {
		return "没写"
	}
	return s
}

// leakMac：内网网段的整段黑洞在不在，发往探测口的包现在走哪（utun 在时走它的两半路由，不在时被黑洞接住）。
func (e *Env) leakMac(ctx context.Context, r *report, cfg daemon.Config, p *profile.Profile, st *ctl.Status) {
	iface := cfg.Interface
	if st != nil {
		iface = st.Iface
	}
	if iface == "" || iface == setup.MacIface {
		iface = "当前 MoonSage 隧道"
	}
	r.sec("内网不外泄")
	run := e.Run
	if run == nil {
		run = awgext.Exec
	}
	n := &macnet.Net{Run: macnet.Runner(run)}
	for _, a := range p.AWG.AllowedIPs {
		pfx, err := netip.ParsePrefix(a)
		if err != nil || !pfx.Addr().Is4() || pfx.Bits() >= 32 {
			continue
		}
		pfx = pfx.Masked()
		switch cur, exact, err := n.Lookup(ctx, pfx); {
		case err != nil:
			r.no("读不了路由表：%v", err)
		case exact && cur.Blackhole():
			r.ok("黑洞路由 %s 在（网卡 %s 不在时接住发往内网的包）", pfx, iface)
		case exact: // Z8b 方案 D12：不是 moonsaged 加的，没改它
			r.no("%s：多半是别的程序（AmneziaWG App 这类）加的；停掉它或删掉那条路由，再重启 moonsaged 就会加上黑洞",
				(&macnet.Taken{Prefix: pfx, Iface: cur.Iface, Gateway: cur.Gateway}).Error())
		default:
			r.no("黑洞路由 %s 不在：moonsaged 不在时发往内网的包会从默认路由出去", pfx)
		}
	}
	rt, err := n.Get(ctx, p.Probe.Target)
	switch {
	case err != nil:
		r.no("查不了发往 %s 走哪：%v", p.Probe.Target, err)
	case rt.Iface == iface:
		r.ok("发往 %s 的包走网卡 %s", p.Probe.Target, iface)
	case rt.Blackhole():
		r.hm("发往 %s 的包现在被黑洞路由接住（网卡 %s 不在）", p.Probe.Target, iface)
	default:
		r.no("发往 %s 的包走 %s，不是网卡 %s（会外泄）", p.Probe.Target, rt.Iface, iface)
	}
}

// otherTunnelMac：同一个节点的地址还在别的网卡上（AmneziaWG App 的隧道开着）时两边抢同一把钥匙。moonsaged 自己的直连网卡
// （awg1，Z13；macOS 上是系统给号的 utun，地址同样是本机内网地址）不算：名字从 status 的 direct.interface 读（89）。
func (e *Env) otherTunnelMac(ctx context.Context, r *report, conf *awgconf.Conf, st *ctl.Status) {
	r.sec("别的 AWG 客户端")
	if conf == nil {
		r.info("读不了 AWG 配置，没查")
		return
	}
	out, err := e.run(ctx, "ifconfig")
	if err != nil {
		r.info("读不了网卡列表：%v", err)
		return
	}
	var exclude []string
	if st != nil {
		exclude = append(exclude, st.Iface)
		if st.Direct != nil {
			exclude = append(exclude, st.Direct.Iface)
		}
	}
	on := setup.AddressOn([]byte(out), conf.AddressIP().String(), exclude...)
	if len(on) > 0 {
		r.no("这个节点的地址 %s 也在网卡 %s 上（多半是 AmneziaWG App 的隧道开着）：两边用同一把钥匙，VPS 在两边来回跳，都不通。"+
			"在 AmneziaWG App 里断开这条隧道，关掉它的按需连接", conf.AddressIP(), strings.Join(on, "、"))
		return
	}
	r.ok("没有别的程序开着这个节点的隧道")
}

// killswitchMac：断网保护（Z8b，设计 6.4；Windows 是 Z9b）开没开、规则在不在、内核在不在、外网出口对不对。现状从控制口来
// （moonsaged 不在就不查）。win 时说法换成 Windows 的（WFP、BFE、管理员终端）。
func (e *Env) killswitchMac(r *report, st *ctl.Status, now time.Time, win bool) {
	engine, flush, command, down := "pf", "sudo pfctl -a com.apple/100.moonsage -F rules", asadmin.On("darwin", "killswitch on"), "pf 没开：规则不管事（moonsaged 每 5 秒会打开）"
	if win {
		engine, flush, command, down = "WFP", "先托盘退出 MoonSage App，再在管理员终端里 moonsage wfp-clear", "管理员终端里 moonsage killswitch on", "BFE 服务没在跑：WFP 规则全不管事（要管理员 sc start BFE）"
	}
	r.sec("断网保护")
	if st == nil {
		r.info("问不了 moonsaged，没查")
		return
	}
	k := st.Killswitch
	switch {
	case k == nil:
		r.info("这台没有（不是电脑版）")
		return
	case k.State != ctl.KSOn && (k.Rules == ctl.KSRulesBlocked || k.Rules == ctl.KSRulesCore):
		// 关着、临时直连，规则却没撤掉（审查中1）：外网可能还断着
		why := k.Error
		if why == "" {
			why = "外网可能还断着（急用：" + flush + "）"
		}
		r.no("断网保护%s，可 %s 里它的规则没撤掉：%s", map[bool]string{true: "关着", false: "在临时直连"}[k.State == ctl.KSOff], engine, why)
		return
	case k.State != ctl.KSOn && k.Error != "": // 手写表不合格、存不进盘这类
		r.no("断网保护%s，出错：%s", map[bool]string{true: "关着", false: "在临时直连"}[k.State == ctl.KSOff], k.Error)
		return
	case k.State == ctl.KSOff:
		r.info("关着：上网内核不在时也能直连（%s 打开）", command)
		return
	case k.State == ctl.KSPaused:
		r.hm("临时直连中，%s自动恢复（%s）", ago(now, k.PausedUntil), k.PausedUntil.Local().Format("15:04"))
		return
	}
	if k.Error != "" {
		r.no("%s", k.Error)
	}
	if !k.PFEnabled {
		r.no("%s", down)
	}
	switch k.Rules {
	case ctl.KSRulesNone:
		r.no("开着，可 %s 里没有断网保护的规则", engine)
	case ctl.KSRulesCore:
		r.ok("上网内核 %s（进程 %d）在跑：外网只能经内核", coreName(k), corePID(k))
		if k.Egress != nil && !k.Egress.Tunnel {
			r.no("外网出口是 %s，不是隧道网卡：内核的虚拟网卡没接管路由，上网会被拦（看 App 的虚拟网卡开没开）", k.Egress.Iface)
		}
	default:
		switch {
		case k.Fallback > 0: // Windows 兜底：完整的加不上，退成了只拦的那一档
			more := ""
			if k.Fallback >= 2 {
				more = "，隧道网卡也不放，内网也断了"
			}
			r.no("规则退成了只拦的一份（第 %d 档）：外网全断，上网内核、直连例外都不放%s", k.Fallback, more)
		case k.Core != nil: // 内核在跑，规则还没跟上（加载失败、正在重载）
			r.no("上网内核 %s（进程 %d）在跑，可规则里还没放行它（加载没跟上，5 秒后再加）：外网暂时全断", coreName(k), corePID(k))
		default:
			r.hm("上网内核没在跑：外网已断，局域网、直连例外照通（名单 %s）", strings.Join(k.CoreNames, "、"))
		}
	}
	if k.OtherAnchor != "" {
		r.hm("已有其他断网保护规则（%s）：两份都在时先排到的那份说了算，卸掉它这份才管事", k.OtherAnchor)
	}
	for _, x := range k.Exceptions {
		if len(x.Addrs) == 0 {
			if win && x.Source == "auto" { // 主线 11-20：自动的也出 K7、按地址放；moonsaged、wstunnel 另有 S1，不靠地址
				r.hm("直连例外 %s:%d/%s 还没有地址：别的程序（App 刷订阅）直连这条暂时不通，moonsaged 自己照通（上网内核在跑时每分钟解析一次）", x.Domain, x.Port, x.Proto)
				continue
			}
			if win {
				r.hm("手写的直连例外 %s:%d/%s 还没有地址：这条暂时不通（上网内核在跑时每分钟解析一次）", x.Domain, x.Port, x.Proto)
				continue
			}
			r.hm("直连例外 %s:%d/%s 还没有地址：这条暂时不通（上网内核在跑时每分钟解析一次）", x.Domain, x.Port, x.Proto)
		}
	}
}

func coreName(k *ctl.KillswitchStatus) string {
	if k.Core == nil {
		return ""
	}
	return k.Core.Name
}

func corePID(k *ctl.KillswitchStatus) int {
	if k.Core == nil {
		return 0
	}
	return k.Core.PID
}
