// Package doctor 是 moonsage doctor（设计第九节 P1「一键诊断」）：把这台机器上内网线路的方方面面查一遍，
// 出一份能贴给别人（或 Claude）看的报告。
//
// 脱敏两道：报告只拼白名单里的东西（状态、路径、地址、主机名、证书名字和到期），从不打印配置、档案原文；
// 最后再把本机配置和档案里的秘密原文（私钥、预共享密钥、wstunnel 路径密钥、档案和订阅链接连同令牌）逐个抹掉，
// 外加长十六进制串、WireGuard 钥匙形状的串一律抹掉。最近的日志里会带钩子的最后一行输出：钩子自己打出来的、
// 不是这几种形状的秘密认不出来，所以报告开头提醒贴出去前扫一眼，不说「可以直接贴」。
package doctor

import (
	"context"
	"fmt"
	"moonsage/client/internal/asadmin"
	"net"
	"os"
	"regexp"
	"runtime"
	"sort"
	"strings"
	"time"

	"moonsage/client/internal/awgconf"
	"moonsage/client/internal/awgext"
	"moonsage/client/internal/blackhole"
	"moonsage/client/internal/bypass"
	"moonsage/client/internal/ctl"
	"moonsage/client/internal/daemon"
	"moonsage/client/internal/enroll"
	"moonsage/client/internal/hooks"
	"moonsage/client/internal/hostsfile"
	"moonsage/client/internal/profile"
	"moonsage/client/internal/setup"
	"moonsage/client/internal/wst"
)

// Env 是诊断要碰的外部东西（测试里换成假的）。
type Env struct {
	Paths    setup.Paths
	Run      awgext.Runner
	Status   func() (*ctl.Status, error)
	Logs     func(n int) ([]string, error)
	Front    func(ctx context.Context, url, caFile string) wst.Front
	Resolve  func(ctx context.Context, host string) ([]string, error)
	Ping     func(target string) bool // 隧道里 ping 探测口（3 次里有 1 次回就算通）
	Now      func() time.Time
	Version  string
	CABundle string // 系统根证书库（默认 /etc/ssl/certs/ca-certificates.crt，Debian 的 ca-certificates 装的）
	Boot     string // 内核所在目录（默认 /boot）
	Modules  string // 内核模块目录（默认 /lib/modules）
	OS       string // 按哪个系统查（默认 runtime.GOOS；测试里换）
	// OSRelease 是 Linux 上报告第一行系统名从哪读（默认 /etc/os-release；读不到写「Linux」）。测试里换，不读跑题机器的。
	OSRelease string
	// Win 取 Windows 上服务、WFP、目录权限的事实（win.go）；只在 Windows 上要。
	Win func() WinFacts
}

type report struct {
	b         strings.Builder
	bad, warn int
}

func (r *report) sec(t string) { fmt.Fprintf(&r.b, "\n【%s】\n", t) }
func (r *report) ok(f string, a ...any) {
	fmt.Fprintf(&r.b, "  ✓ %s\n", fmt.Sprintf(f, a...))
}
func (r *report) no(f string, a ...any) {
	r.bad++
	fmt.Fprintf(&r.b, "  ✗ %s\n", fmt.Sprintf(f, a...))
}
func (r *report) hm(f string, a ...any) {
	r.warn++
	fmt.Fprintf(&r.b, "  ! %s\n", fmt.Sprintf(f, a...))
}
func (r *report) info(f string, a ...any) {
	fmt.Fprintf(&r.b, "  · %s\n", fmt.Sprintf(f, a...))
}

func (e *Env) run(ctx context.Context, name string, args ...string) (string, error) {
	run := e.Run
	if run == nil {
		run = awgext.Exec
	}
	out, err := run(ctx, name, args...)
	return strings.TrimSpace(string(out)), err
}

func ago(now, t time.Time) string {
	d := now.Sub(t)
	switch {
	case t.IsZero():
		return "从没有"
	case d < time.Minute:
		return fmt.Sprintf("%d 秒前", int(d.Seconds()))
	case d < time.Hour:
		return fmt.Sprintf("%d 分钟前", int(d.Minutes()))
	}
	return fmt.Sprintf("%.1f 小时前", d.Hours())
}

// Run 跑一遍诊断，返回脱敏后的报告。
func Run(ctx context.Context, e *Env) string {
	now := time.Now()
	if e.Now != nil {
		now = e.Now()
	}
	r := &report{}
	p := e.Paths
	fmt.Fprintf(&r.b, "MoonSage 诊断报告 %s（已抹掉私钥、预共享密钥、令牌、路径密钥；钩子、日志里别的内容没法逐条认出来，贴出去前扫一眼最后那几段）\n", now.Format("2006-01-02 15:04:05 MST"))

	var secrets []string
	cfg, cfgErr := daemon.LoadConfig(p.Config())
	prof, profErr := profile.Load(cfg.ProfilePath())
	if profErr == nil {
		secrets = append(secrets, prof.Secrets()...)
	}
	var conf *awgconf.Conf
	confPath := p.Conf()
	if b, err := os.ReadFile(confPath); err == nil {
		if c, err := awgconf.Parse(b); err == nil {
			conf = c
			secrets = append(secrets, c.Secrets()...)
		}
	}
	// 待登记（Z8e）：登记状态里的私钥、预共享密钥、令牌、登记码也抹掉（报告里本来不该出现，防万一）
	pend, pendErr := enroll.Load(p.EnrollState())
	if pendErr == nil {
		secrets = append(secrets, pend.PrivateKey, pend.PresharedKey, pend.Token, pend.Code(), pend.URL())
	}
	for _, op := range setup.OldProfiles {
		if b, err := os.ReadFile(p.AWGDir + "/" + setup.OldIface(op) + ".conf"); err == nil {
			if c, err := awgconf.Parse(b); err == nil {
				secrets = append(secrets, c.Secrets()...)
			}
		}
	}

	var st *ctl.Status
	var statusErr error
	if e.Status != nil {
		st, statusErr = e.Status()
	}
	mac, win := e.goos() == "darwin", e.goos() == "windows"
	container := !mac && !win && p.ContainerInstalled()
	switch {
	case win:
		e.hostWin(r)
		var f WinFacts
		if e.Win != nil {
			f = e.Win()
		}
		e.installWin(r, f, cfg)
	case mac:
		e.host(ctx, r)
		e.installMac(ctx, r)
	default:
		e.host(ctx, r)
		e.kernels(ctx, r, st)
		if container {
			r.sec("安装")
			r.info("由 Docker Compose 运行")
		} else {
			e.install(ctx, r, now)
		}
	}
	e.daemonState(r, now, st, statusErr)
	if pendErr == nil && profErr != nil {
		e.enrollCheck(r, cfg, cfgErr, pend, st, now)
	} else {
		e.config(r, cfg, cfgErr, conf, prof, profErr)
	}
	if profErr == nil {
		e.profileCheck(r, cfg, prof, now)
		switch {
		case mac:
			e.leakMac(ctx, r, cfg, prof, st)
			e.killswitchMac(r, st, now, false)
		case win: // Windows 的内网不外泄是 WFP 的 G 组，在 installWin 里核过
			e.killswitchMac(r, st, now, true)
		default:
			e.leak(ctx, r, cfg, prof)
			e.tunBypass(ctx, r, cfg, prof)
		}
		e.hosts(r, cfg, prof, st)
		e.homeCheck(r, cfg, prof, st)
		e.front(ctx, r, cfg, prof, now)
		e.tunnel(ctx, r, prof, st)
	}
	if !mac && !win && !container {
		// Linux 电脑版（有 desktop.json）的断网保护不靠档案：档案坏了、待登记时也看（审查一轮低 6）
		e.killswitchLinux(r, st, now, e.linuxFacts(ctx))
	}
	switch {
	case mac:
		e.otherTunnelMac(ctx, r, conf, st)
	case !win && !container:
		e.oldUnits(ctx, r)
	}
	e.hooksCheck(r, cfg)
	e.logs(r)
	fmt.Fprintf(&r.b, "\n共 %d 处 ✗、%d 处 !\n", r.bad, r.warn)
	return Scrub(r.b.String(), secrets)
}

var (
	longHex = regexp.MustCompile(`[0-9a-fA-F]{32,}`)
	wgKey   = regexp.MustCompile(`[A-Za-z0-9+/]{42,43}=`)
)

// Scrub 抹掉秘密：先逐个抹原文（长的先抹），再抹长十六进制串和钥匙形状的串。
func Scrub(s string, secrets []string) string {
	secrets = nonEmpty(secrets)
	sort.Slice(secrets, func(i, j int) bool { return len(secrets[i]) > len(secrets[j]) })
	for _, x := range secrets {
		if len(x) >= 8 {
			s = strings.ReplaceAll(s, x, "<已抹>")
		}
	}
	s = longHex.ReplaceAllString(s, "<已抹>")
	return wgKey.ReplaceAllString(s, "<已抹>")
}

func (e *Env) osRelease() string {
	if e.OSRelease != "" {
		return e.OSRelease
	}
	return "/etc/os-release"
}

func (e *Env) host(ctx context.Context, r *report) {
	r.sec("本机")
	name := "Linux"
	if e.goos() == "darwin" {
		name = e.macName(ctx)
	} else if b, err := os.ReadFile(e.osRelease()); err == nil {
		for _, l := range strings.Split(string(b), "\n") {
			if strings.HasPrefix(l, "PRETTY_NAME=") {
				name = strings.Trim(strings.TrimPrefix(l, "PRETTY_NAME="), `"`)
			}
		}
	}
	kern, _ := e.run(ctx, "uname", "-r")
	r.info("%s，内核 %s，%s-%s，moonsage %s", name, kern, runtime.GOOS, runtime.GOARCH, e.Version)
	if os.Geteuid() != 0 && !e.Paths.SkipRoot {
		r.hm("不是 root 跑的：配置、档案、控制口都读不了，用 %s", asadmin.On(e.goos(), "doctor"))
	}
}

func firstLine(s string) string {
	if i := strings.IndexByte(s, '\n'); i >= 0 {
		s = s[:i]
	}
	if s == "" {
		return "（没回答）"
	}
	return s
}

func (e *Env) daemonState(r *report, now time.Time, s *ctl.Status, err error) {
	r.sec("moonsaged 现状")
	if s == nil && err == nil && e.Status == nil {
		r.no("问不了控制口")
		return
	}
	if err != nil || s == nil {
		r.no("连不上控制口：%v", err)
		return
	}
	if s.Enroll != nil {
		r.info("moonsaged %s，%s起；待登记：还没有档案，内网不通是正常的（登记到哪见下面「登记」）", s.Version, ago(now, s.Started))
		return
	}
	path := "UDP " + s.UDPEntry
	if s.Path == "tcp" {
		path = "TCP 备用线路（走了 " + ago(now, s.TCPSince) + "起）"
	}
	pin := map[string]string{"udp": "钉在 UDP", "tcp": "钉在 TCP"}[s.Pin]
	if pin == "" {
		pin = "自动"
	}
	mode := map[string]string{"ping": "ping 探测口", "rx": "看收到的字节", "handshake": "看握手"}[s.ProbeMode]
	if mode == "" {
		mode = "还在探"
	}
	r.info("moonsaged %s，%s起；节点 %s；线路 %s（%s）；判断通不通：%s", s.Version, ago(now, s.Started), s.Node, path, pin, mode)
	if s.LinkDown {
		// 手动断开（moonsage link down）：网卡不在、隧道不通是故意的，不报 ✗；下面「隧道里」也不查
		r.info("手动断开了（%s起）：不探测、不上报，网卡、隧道不查；"+asadmin.Cmd("link up")+" 连上", ago(now, s.LinkSince))
		return
	}
	if s.Down {
		r.no("断着（%s起）", ago(now, s.DownSince))
	} else {
		r.ok("没在断线")
	}
	switch {
	case s.IfaceBusy != "": // 网卡没起来、因为隧道地址被别的网卡占着（Z9e，只 Windows 有）
		r.no("网卡 %s 没起来：%s：先在 AmneziaWG 里断开它", s.Iface, s.IfaceBusy)
	case !s.AWGOK:
		r.no("网卡 %s 读不到", s.Iface)
	case s.Handshake.IsZero() || now.Sub(s.Handshake) > 3*time.Minute:
		r.no("网卡 %s 最近一次握手 %s（超过 3 分钟就不对）", s.Iface, ago(now, s.Handshake))
	default:
		r.ok("网卡 %s 最近一次握手 %s，对端 %s", s.Iface, ago(now, s.Handshake), s.Endpoint)
	}
	if e.goos() == "windows" && s.BlackholeWarn != "" {
		r.no("%s", s.BlackholeWarn) // 内网被别的网卡占着（Z9e；macOS 的那句在 leakMac 里按路由查）
	}
	if !s.LastSwitch.IsZero() {
		r.info("最后一次切换 %s：%s；24 小时内切了 %d 次", ago(now, s.LastSwitch), s.LastSwitchWhy, s.Switches24h)
	}
	if !s.TCPAvail {
		r.hm("没有 TCP 备用线路（档案里 tcp 是空的、wstunnel 不在或 sha256 不对）：UDP 被丢时切不过去")
	}
	if s.ProfileMACInvalid {
		r.hm("%s，继续用本机缓存", profile.ErrMAC)
	} else if s.ProfileFailed.After(s.ProfileRefreshed) {
		r.hm("档案上次刷新失败（%s），用的是本机缓存", ago(now, s.ProfileFailed))
	} else if !s.ProfileRefreshed.IsZero() {
		r.ok("档案 %s刷新过", ago(now, s.ProfileRefreshed))
	}
	if s.ProfilePending {
		r.hm("档案有更新，到面板重新下载再用 moonsage profile import 导入")
	}
}

func (e *Env) config(r *report, cfg daemon.Config, cfgErr error, conf *awgconf.Conf, prof *profile.Profile, profErr error) {
	r.sec("配置")
	if cfgErr != nil {
		r.no("moonsaged 配置读不了：%v", cfgErr)
	} else {
		r.ok("moonsaged 配置 %s：网卡 %s，%s，中转口 %s", e.Paths.Config(), cfg.Interface, map[string]string{"relay": "本地中转", "endpoint": "改对端地址"}[cfg.Mode], cfg.Relay)
		for _, warning := range cfg.Warnings {
			r.hm("%s", warning)
		}
	}
	if cfg.TestCAFile != "" {
		r.hm("配置了 test_ca_file（只给测试机用）：%s", cfg.TestCAFile)
	}
	cp := e.Paths.Conf()
	fi, err := os.Stat(cp)
	switch {
	case err != nil:
		r.no("AWG 配置 %s 不在：%v", cp, err)
	case conf == nil:
		r.no("AWG 配置 %s 读不懂（或没权限读）", cp)
	default:
		switch {
		case e.goos() == "windows": // 没有权限位：数据目录的 DACL 在「安装」一节核过
		case fi.Mode().Perm()&0o077 != 0:
			r.no("AWG 配置 %s 的权限是 %04o（里面有私钥，应该 0600）", cp, fi.Mode().Perm())
		default:
			r.ok("AWG 配置 %s 权限 0600", cp)
		}
		if cfg.Mode == "relay" && conf.Endpoint() != cfg.Relay {
			r.no("AWG 配置里的 Endpoint 是 %s，不是中转口 %s（awg-quick 重拉后会走错）", conf.Endpoint(), cfg.Relay)
		}
		if profErr == nil {
			if err := setup.CheckMatch(conf, prof); err != nil {
				r.no("%v", err)
			} else {
				r.ok("AWG 配置和档案是同一个节点（%s，本机 %s）", prof.Node, conf.AddressIP())
			}
		}
	}
	if profErr != nil {
		r.no("档案 %s 读不了：%v", cfg.ProfilePath(), profErr)
	}
}

func (e *Env) profileCheck(r *report, cfg daemon.Config, p *profile.Profile, now time.Time) {
	r.sec("档案")
	if fi, err := os.Stat(cfg.ProfilePath()); err == nil && e.goos() != "windows" && fi.Mode().Perm()&0o077 != 0 {
		r.no("档案缓存的权限是 %04o（里面有路径密钥，应该 0600）", fi.Mode().Perm())
	}
	refresh := "离线导入"
	if p.ProfileURL != "" {
		refresh = profile.HostOf(p.ProfileURL)
	}
	r.info("节点 %s；UDP 入口 %s；探测口 %s；刷新方式 %s", p.Node, strings.Join(p.EndpointNames(), "、"), p.Probe.Target, refresh)
	if len(p.DoH) == 0 {
		r.hm("档案没有 DoH 服务器，断网保护无法解析按名字填写的直连例外")
	}
	if p.TCP == nil {
		r.hm("档案里没有 TCP 备用线路（服务端 wstunnel 没开）")
		return
	}
	want := p.TCP.Wstunnel.SHA256[runtime.GOOS+"-"+runtime.GOARCH]
	sum, err := profile.FileSHA256(cfg.Wstunnel)
	switch {
	case err != nil:
		r.no("wstunnel 二进制 %s 不在：%v", cfg.Wstunnel, err)
	case want == "":
		r.hm("档案没给 %s-%s 的 wstunnel sha256，没核（版本 %s）", runtime.GOOS, runtime.GOARCH, p.TCP.Wstunnel.Version)
	case !profile.WstunnelListed(want, sum):
		r.no("wstunnel 二进制 %s 的 sha256 和档案里的不一样：TCP 线路不会用它", cfg.Wstunnel)
	default:
		r.ok("wstunnel %s 的 sha256 和档案对得上（%s）", p.TCP.Wstunnel.Version, cfg.Wstunnel)
	}
}

// leak 查内网不外泄：黑洞路由在不在，发往探测口的包现在走哪。
func (e *Env) leak(ctx context.Context, r *report, cfg daemon.Config, p *profile.Profile) {
	r.sec("内网不外泄")
	want, skipped := blackhole.CIDRs(p.AWG.AllowedIPs)
	if !cfg.BlackholeOn() {
		r.hm("配置里关了黑洞路由")
	} else {
		cur, err := (&blackhole.Guard{Run: blackhole.Runner(e.Run)}).Current(ctx)
		have := map[string]bool{}
		for _, c := range cur {
			have[c] = true
		}
		for _, w := range want {
			switch {
			case err != nil:
				r.no("读不了路由表：%v", err)
			case have[w]:
				r.ok("黑洞路由 %s metric %d 在", w, blackhole.Metric)
			default:
				r.no("黑洞路由 %s 不在：隧道断时发往内网的包会走默认路由出去", w)
			}
		}
		if len(skipped) > 0 {
			r.hm("这几个网段不是私有地址，没加黑洞路由：%s", strings.Join(skipped, "、"))
		}
	}
	out, err := e.run(ctx, "ip", "-4", "route", "get", p.Probe.Target)
	f := strings.Fields(out)
	dev := ""
	for i := 0; i+1 < len(f); i++ {
		if f[i] == "dev" {
			dev = f[i+1]
		}
	}
	switch {
	case err != nil && strings.Contains(err.Error(), "Invalid argument"):
		r.hm("发往 %s 的包现在被黑洞路由接住（网卡 %s 不在）", p.Probe.Target, cfg.Interface)
	case err != nil:
		r.no("查不了发往 %s 走哪：%v", p.Probe.Target, err)
	case dev == cfg.Interface:
		r.ok("发往 %s 的包走网卡 %s", p.Probe.Target, cfg.Interface)
	case strings.HasPrefix(out, "blackhole"):
		r.hm("发往 %s 的包现在被黑洞路由接住（网卡 %s 不在）", p.Probe.Target, cfg.Interface)
	default:
		r.no("发往 %s 的包走 %s，不是网卡 %s（会外泄）", p.Probe.Target, dev, cfg.Interface)
	}
}

func (e *Env) hosts(r *report, cfg daemon.Config, p *profile.Profile, st *ctl.Status) {
	r.sec("内网域名（hosts）")
	if cfg.HostsFile == "" {
		r.info("配置里关了（hosts_file 是空的）")
		return
	}
	if p.Hosts == nil {
		r.info("档案里没有 hosts 这一项（服务端是旧版本），不碰 %s", cfg.HostsFile)
		return
	}
	// 在家时多一层：家里地址盖掉档案里的地址（Z11b）；断网保护开着时最底下还有直连例外那层（前门这些，89）
	m, what := wantHosts(p, st)
	want, skipped := hostsfile.Entries(m)
	got, err := hostsfile.Read(cfg.HostsFile)
	switch {
	case err != nil:
		r.no("%s 读不了或 moonsage 那一段坏了：%v", cfg.HostsFile, err)
	case len(want) == 0 && len(got) == 0:
		r.info("档案里的内网域名是空的，%s 里也没有 moonsage 那一段", cfg.HostsFile)
	case strings.Join(want, "|") == strings.Join(got, "|"):
		r.ok("%s 里 moonsage 那一段和%s一致（%d 个名字）", cfg.HostsFile, what, len(got))
	default:
		// 刚判成在家或出门、刚刷了档案时会有一瞬间对不上
		r.hm("%s 里 moonsage 那一段和%s的不一样：段里 %d 个，应该 %d 个（刚切换过就过几秒再看）", cfg.HostsFile, what, len(got), len(want))
	}
	if len(skipped) > 0 {
		r.info("档案里这几个名字写不进 hosts：%s", strings.Join(skipped, "、"))
	}
}

func (e *Env) front(ctx context.Context, r *report, cfg daemon.Config, p *profile.Profile, now time.Time) {
	r.sec("前门和入口")
	if cfg.TestCAFile == "" && e.goos() == "darwin" {
		r.info("wstunnel 用系统钥匙串里的根证书验前门证书")
	} else if cfg.TestCAFile == "" && e.goos() == "windows" {
		r.info("wstunnel 用 Windows 证书库里的根证书验前门证书")
	} else if cfg.TestCAFile == "" {
		bundle := e.CABundle
		if bundle == "" {
			bundle = "/etc/ssl/certs/ca-certificates.crt"
		}
		if _, err := os.Stat(bundle); err != nil {
			r.no("本机没有根证书库 %s：wstunnel 验不过前门证书（装 ca-certificates）", bundle)
		} else {
			r.ok("根证书库在（%s）", bundle)
		}
	}
	seen := map[string]bool{}
	for _, ep := range p.AWG.Endpoints {
		if seen[ep.Host] {
			continue
		}
		seen[ep.Host] = true
		if net.ParseIP(ep.Host) != nil {
			continue
		}
		resolve := e.Resolve
		if resolve == nil {
			resolve = net.DefaultResolver.LookupHost
		}
		ips, err := resolve(ctx, ep.Host)
		if err != nil {
			r.no("解析不了 UDP 入口 %s：%v", ep.Host, err)
			continue
		}
		var parsed []net.IP
		for _, s := range ips {
			parsed = append(parsed, net.ParseIP(s))
		}
		// 装着 Clash 开 fake-ip 时名字可能被解析成 198.18 段的假地址：moonsaged 改用档案里的 VPS 地址（90 方案 D3）
		switch ip, fake := bypass.RealAddr(ep.Host, parsed, p.TunExcludeHosts()); {
		case fake && !bypass.FakeIP(ip):
			r.hm("UDP 入口 %s 被解析成假地址 %s（Clash 的 fake-ip）：moonsaged 改用档案里的 VPS 地址 %s；把这个名字加进 Clash 的 fake-ip-filter", ep.Host, strings.Join(ips, "、"), ip)
		case fake:
			r.hm("UDP 入口 %s 被解析成假地址 %s（Clash 的 fake-ip），档案里又没有唯一的 VPS 地址可用，照旧经 Clash 代发：把这个名字加进 Clash 的 fake-ip-filter", ep.Host, strings.Join(ips, "、"))
		default:
			r.ok("UDP 入口 %s 解析成 %s", ep.Host, strings.Join(ips, "、"))
		}
	}
	if p.TCP == nil || e.Front == nil {
		return
	}
	f := e.Front(ctx, p.TCP.URL, cfg.TestCAFile)
	host := profile.HostOf(p.TCP.URL)
	switch {
	case f.Err != nil && f.Why != "":
		r.no("前门 %s 的证书没验过：%s（%v）", host, f.Why, f.Err)
	case f.Err != nil:
		r.no("连不上前门 %s：%v", host, f.Err)
	default:
		days := int(f.NotAfter.Sub(now).Hours() / 24)
		line := fmt.Sprintf("前门 %s（%s）证书验过：%s，%s 签发，还有 %d 天到期", host, f.Addr, strings.Join(f.Names, "、"), f.Issuer, days)
		if days < 14 {
			r.hm("%s（快到期了）", line)
		} else {
			r.ok("%s", line)
		}
		if !f.Date.IsZero() {
			skew := now.Sub(f.Date)
			if skew < 0 {
				skew = -skew
			}
			if skew > 30*time.Second {
				r.no("本机时钟和前门差 %d 秒（证书校验会出错）", int(skew.Seconds()))
			} else {
				r.ok("本机时钟和前门差不到 30 秒")
			}
		}
	}
}

func (e *Env) tunnel(ctx context.Context, r *report, p *profile.Profile, s *ctl.Status) {
	r.sec("隧道里")
	if s != nil && s.LinkDown {
		r.info("手动断开了，不查")
		return
	}
	if e.Ping == nil {
		return
	}
	if e.Ping(p.Probe.Target) {
		r.ok("ping 得通探测口 %s", p.Probe.Target)
	} else {
		r.no("ping 不通探测口 %s", p.Probe.Target)
		return
	}
	// 大包：隧道 MTU 1280，减 IP、ICMP 头 28 字节；不许分片
	args := []string{"-n", "-c", "2", "-W", "2", "-M", "do", "-s", "1252", p.Probe.Target}
	switch e.goos() {
	case "darwin": // -D 不许分片，-t 整个最多等几秒
		args = []string{"-n", "-c", "2", "-D", "-s", "1252", "-t", "4", p.Probe.Target}
	case "windows": // -f 不许分片，-l 长度，-w 每次等几毫秒；只看退出码（输出是本地化的）【待测：要分片时退出码是不是非 0】
		args = []string{"-n", "2", "-f", "-l", "1252", "-w", "2000", p.Probe.Target}
	}
	out, err := e.run(ctx, "ping", args...)
	switch {
	case err == nil:
		r.ok("1280 字节的大包不分片也过得去（MTU 没问题）")
	case strings.Contains(err.Error(), "executable file not found"):
		r.info("没有 ping 命令（iputils-ping），没查大包")
	default:
		r.no("1280 字节的大包过不去（MTU 不对？）：%s", firstLine(out))
	}
}

func (e *Env) oldUnits(ctx context.Context, r *report) {
	r.sec("旧的两张网卡")
	found := false
	for _, op := range setup.OldProfiles {
		if _, err := os.Stat(e.Paths.AWGDir + "/" + setup.OldIface(op) + ".conf"); err != nil {
			continue // 没装过这一张（awg-quick@ 是模板单元，没装过的也答 disabled）
		}
		u := setup.OldUnit(op)
		en, _ := e.run(ctx, "systemctl", "is-enabled", u)
		act, _ := e.run(ctx, "systemctl", "is-active", u)
		en, act = firstLine(en), firstLine(act)
		if en == "（没回答）" || strings.HasPrefix(en, "not-found") {
			continue
		}
		found = true
		if en == "enabled" || act == "active" {
			r.no("%s 是 %s、%s：和 moonsage 用的是同一把钥匙、同一个地址，会抢", u, en, act)
		} else {
			r.ok("%s 停着（%s），配置文件留着给 uninstall 退回", u, en)
		}
	}
	if !found {
		r.info("没有面板 Linux 节点脚本装的 sk-awg-* 单元")
	}
}

func (e *Env) hooksCheck(r *report, cfg daemon.Config) {
	r.sec("钩子")
	if cfg.HooksDir == "" {
		r.info("配置里关了")
		return
	}
	n := 0
	for _, ev := range hooks.Events {
		for _, h := range hooks.List(cfg.HooksDir, ev) {
			n++
			if h.Problem != "" {
				r.no("%s/%s 不会跑：%s", ev, h.Name, h.Problem)
			} else {
				r.ok("%s/%s", ev, h.Name)
			}
		}
	}
	if n == 0 {
		r.info("%s 下没有钩子", cfg.HooksDir)
	}
}

func (e *Env) logs(r *report) {
	r.sec("最近的日志")
	if e.Logs == nil {
		return
	}
	ls, err := e.Logs(30)
	if err != nil {
		r.info("问不到：%v", err)
		return
	}
	for _, l := range ls {
		fmt.Fprintf(&r.b, "  %s\n", l)
	}
}

func nonEmpty(xs []string) []string {
	var out []string
	for _, x := range xs {
		if x != "" {
			out = append(out, x)
		}
	}
	return out
}

// enrollCheck 是待登记时的「登记」一段（Z8e）：到哪了、作废时刻、最近一次问前门的结果。没有档案、没有 AWG 配置不算毛病。
// 不印登记码、令牌（状态里本来就没有）。
func (e *Env) enrollCheck(r *report, cfg daemon.Config, cfgErr error, pend *enroll.State, st *ctl.Status, now time.Time) {
	r.sec("登记")
	if cfgErr != nil {
		r.no("moonsaged 配置读不了：%v", cfgErr)
	} else if cfg.TestCAFile != "" {
		r.hm("配置了 test_ca_file（只给测试机用）：%s", cfg.TestCAFile)
	}
	es := pend.Status(time.Time{}, "")
	if st != nil && st.Enroll != nil {
		es = st.Enroll
	}
	r.info("待登记：设备 %s，公钥指纹 %s；前门 %s；面板 %s", es.Name, es.Fingerprint, es.Front, es.Panel)
	switch es.Phase {
	case "waiting":
		if now.Before(es.CodeExpires) {
			r.info("等批准：二维码 %s 作废，%s 停问、删钥匙", es.CodeExpires.Local().Format("15:04:05"), es.GiveUp.Local().Format("15:04:05"))
		} else {
			r.hm("二维码已作废（%s），%s 前还接刚才批准的", es.CodeExpires.Local().Format("15:04:05"), es.GiveUp.Local().Format("15:04:05"))
		}
	default:
		r.hm("%s：%s；重来："+asadmin.Cmd("enroll --new"), enroll.VoidText(enroll.Phase(es.Phase)), es.Why)
	}
	switch {
	case es.PollErr != "":
		r.no("最近一次问前门（%s）：%s", ago(now, es.Polled), es.PollErr)
	case !es.Polled.IsZero():
		r.ok("最近一次问前门（%s）：问得通，还没批准", ago(now, es.Polled))
	}
}
