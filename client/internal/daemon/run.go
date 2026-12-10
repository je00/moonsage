package daemon

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"maps"
	"moonsage/client/internal/asadmin"
	"net"
	"net/url"
	"os"
	"runtime"
	"sort"
	"strings"
	"time"

	"moonsage/client/internal/awgemb"
	"moonsage/client/internal/awgext"
	"moonsage/client/internal/bypass"
	"moonsage/client/internal/ctl"
	"moonsage/client/internal/direct"
	"moonsage/client/internal/homelan"
	"moonsage/client/internal/machine"
	"moonsage/client/internal/ping"
	"moonsage/client/internal/profile"
	"moonsage/client/internal/relay"
	"moonsage/client/internal/report"
	"moonsage/client/internal/wst"
)

// Version 由构建时的 -ldflags 写进来。
var Version = "dev"

// Run 是 moonsaged：起来、一直跑到 ctx 取消，退出前停掉 wstunnel、关掉中转。
func Run(parent context.Context, c Config) error {
	ctx, cancel := context.WithCancel(parent)
	defer cancel()
	mc, err := c.Machine()
	if err != nil {
		return err
	}
	// 日志文件在状态目录里；开出来之前写到标准错误（launchd、systemd 都收）
	log := func(s string) { fmt.Fprintln(os.Stderr, s) }
	logf := func(s string) { log(s) }

	drv, err := newDriver(c, logf)
	if err != nil {
		return err
	}
	var logger *Logger
	defer func() {
		// Windows：正常退出时撤掉「转发到我们网卡」那条放行（主线 11-19），别的平台没事做。在关日志之前撤：撤不成的那句要进
		// 日志文件（规划 79：原来 stopNet 先 defer、比关日志晚跑，那句写进了关掉的日志）
		stopNet(drv, logf)
		if logger != nil {
			logger.Close()
		}
	}()
	// 第一件事：守住内网（macOS 的内嵌驱动自己加黑洞，只读 awg_conf 的 AllowedIPs），不要状态目录、不读档案，
	// 不管下面 link 是什么状态（Z8b 方案 D9）
	guardAtStart(ctx, drv, logf)

	if err := os.MkdirAll(c.StateDir, 0o700); err != nil {
		return err
	}
	logger = NewLogger(os.Stdout, c.LogPath())
	log = logger.Log
	for _, warning := range c.Warnings {
		log(warning)
	}
	if t, ok := drv.(interface{ watch(context.Context) }); ok {
		go t.watch(ctx) // Windows：每 5 秒重算「内网被别人占着」，出现、没了都进日志（Z9e）
	} else if g, ok := drv.(interface{ GuardWarning() string }); ok && g.GuardWarning() != "" {
		log(g.GuardWarning()) // 黑洞那会儿日志还没开，只进了标准错误；补进 moonsage logs（同一句之后不再记）
	}

	// 第二件事：断网保护照自己的状态文件加载（电脑版），不读档案（方案 N5）。档案读不了时退出，规则已经在 pf 里
	ks := startKillswitch(ctx, c, drv, logf)

	store, err := profile.Open(c.ProfilePath(), log)
	if err != nil {
		return fmt.Errorf("读不了档案 %s（先装好档案）：%w", c.ProfilePath(), err)
	}
	store.PSK = profilePSK(c, runtime.GOOS, os.ReadFile)
	if c.TestCAFile != "" {
		hc, err := c.HTTPClient()
		if err != nil {
			return err
		}
		store.Client = hc
		log("配置了 test_ca_file（只给测试机用）：wstunnel 和刷档案都只信 " + c.TestCAFile + " 里的 CA，不用系统证书库")
	}
	p := store.Get()
	mc.ProbeTarget = p.Probe.Target

	// 先摆黑洞路由（在起网卡之前：网卡不在的这段里发往内网的包也不外泄）、hosts 那一段，再起钩子
	sys := newSystem(c, p.Node, func() string { return driverName(drv, c.Interface) }, log)
	clearBypassIfOff(ctx, c, runtime.GOOS, &bypass.Guard{}, log) // 从开改成关的：撤以前加的 TUN 旁路规则（90）
	sys.apply(ctx, p)
	go sys.keep(ctx)
	ks.attachHosts(sys.Hosts) // 断网保护例外的名字进 hosts 里最低那一层
	ks.setProfile(p)

	// 上次留下的 wstunnel 先杀掉（设计 4.4：守护进程自己挂了重启时）
	if pid, err := wst.KillLeftover(c.WSTPid()); err != nil {
		log("查上次留下的 wstunnel 出错：" + err.Error())
	} else if pid > 0 {
		log(fmt.Sprintf("杀掉了上次留下的 wstunnel（进程 %d）", pid))
	}

	mc.RestartDesc = drv.RestartDesc()

	w := &RealWorld{Driver: drv, WSTBin: c.Wstunnel, WSTAddr: c.WSTListen, Store: store, Log: log, Ctx: ctx, Exec: mc.Exec}
	if mc.Exec == machine.ExecRelay {
		r, err := relay.Listen(c.Relay)
		if err != nil {
			return fmt.Errorf("开不了中转口 %s：%w", c.Relay, err)
		}
		defer r.Close()
		w.Relay = r
	}
	// 手动断开过（moonsage link down，link.go）：重启后照旧断开，不起网卡
	link, err := LoadLink(c.LinkPath())
	if err != nil {
		log(err.Error())
	}
	// 网卡不在（开机、卸载后重装）：起它。中转口已经开着，AWG 一起来握手就到得了中转
	if _, err := drv.Read(ctx); err != nil && !link.Down {
		log(fmt.Sprintf("读不到网卡 %s（%v），%s", c.Interface, err, drv.UpDesc()))
		if err := drv.Up(ctx); err != nil {
			log("起网卡失败：" + err.Error())
		}
	}
	if pg, err := ping.Open(); err != nil {
		log("开不了 ICMP 套接字（" + err.Error() + "），不能 ping 探测口")
	} else {
		defer pg.Close()
		w.Pinger = pg
	}
	w.WST = wst.New(wstConfig(c, p), log)
	defer w.WST.Stop()
	// 在家直连（6.7）：独立一个 goroutine；退出时先停它、等它撤掉 hosts 里家里那层
	hctx, hcancel := context.WithCancel(ctx)
	home, homeDone := startHome(hctx, c, store, sys, log)
	defer homeDone()
	defer hcancel()
	store.OnChange = func(_, n *profile.Profile) {
		w.WST.SetConfig(wstConfig(c, n))
		sys.apply(ctx, n)
		ks.setProfile(n)
		home.Kick()
	}

	loop := &Loop{Cfg: &mc, World: w, Clock: RealClock{}, Log: log,
		Save:  func(r machine.Restore) error { return SaveState(c.StatePath(), r) },
		Watch: sys.watch}
	loop.OnPause = func(ctx context.Context, paused bool) { pauseAWG(ctx, paused, drv, w, log) }
	restoreLink(loop, link)
	keepLinkDown(ctx, link.Down, drv, w, log)

	// 控制口
	l, err, permErr := ctl.Listen(c.Socket) // 同登记模式：unix 套接字或 Windows 的命名管道
	if err != nil {
		return fmt.Errorf("开不了控制口 %s：%w", c.Socket, err)
	}
	if permErr != nil {
		log("控制口 " + c.Socket + " 的权限设不上（" + permErr.Error() + "），只有 root 连得上")
	}
	defer os.Remove(c.Socket)
	defer l.Close()
	dev := newDevices(loop, w, c, store, log) // 控制口 devices（Z8f）
	var dir *direct.Runner
	stopDir := func() {}
	if c.DirectOn() {
		dir, stopDir = startDirect(ctx, c, drv, store, loop, ks, log) // 打洞直连（Z13）
	} else {
		log("配置里关了打洞直连（direct: false）：不建 awg1、不问名单口，去别的设备都经 VPS")
	}
	defer stopDir() // 退出前等它退完：rp_filter 改回、<direct> 表清掉
	loop.mu.Lock()
	loop.OnPaused = func(bool) { // link down 马上撤直连（Z13c 审查低 7）
		if dir != nil { // 测试里可能没有直连
			dir.Kick()
		}
	}
	loop.mu.Unlock()
	pr := &profileRefresher{store: store} // moonsage profile refresh（89）
	go ctl.Serve(l, func(req ctl.Request) ctl.Response {
		return handle(req, loop, w, logger, c, pr, home, dev, ks, dir)
	})

	// 线路上报（设计 7.2）：经隧道把现状报给档案里的 report，切换后马上报、平时每分钟一次。
	signal := newProfileSignal(ctx, store, func() bool { p, _ := loop.Paused(); return p }, log)
	rep := &report.Sender{
		URL: pausedURL(loop, func() string { return store.Get().Report }), // 手动断开期间不报
		Collect: func() report.Report {
			return report.FromStatus(BuildStatus(loop.Snapshot(), w, c, store), w.RecentRTT(report.Every))
		},
		Switched: func() time.Time { return loop.Snapshot().State.LastSwitch },
		Log:      log,
		Profile: func(now time.Time, digest string) {
			if store.ObserveDigest(digest) {
				signal.Offer(now, digest)
			}
		},
	}
	go rep.Run(ctx)
	go sys.tick(ctx, func() (machine.State, bool) { p, _ := loop.Paused(); return loop.Snapshot().State, p })

	log(fmt.Sprintf("moonsaged %s 起来了：节点 %s，网卡 %s，%s", Version, p.Node, driverName(drv, c.Interface), execName(mc.Exec, c)))
	err = loop.Run(ctx, LoadState(c.StatePath()))
	log("moonsaged 退出，停 wstunnel")
	if errors.Is(err, context.Canceled) {
		return nil
	}
	return err
}

func execName(e machine.Exec, c Config) string {
	if e == machine.ExecRelay {
		return "本地中转 " + c.Relay
	}
	return "改对端地址"
}

func wstConfig(c Config, p *profile.Profile) wst.Config {
	wc := wst.Config{Bin: c.Wstunnel, Listen: c.WSTListen, PidFile: c.WSTPid(), LogFile: c.WSTLog(), CAFile: c.TestCAFile}
	if p.TCP != nil {
		wc.URL, wc.Prefix, wc.Remote = p.TCP.URL, p.TCP.PathPrefix, p.TCP.Remote
	}
	return wc
}

// handle 答控制口的一问。控制口在 macOS 上对 admin 组开着（App、不加 sudo 的 moonsage status 用）：只看的命令谁连得上都答，
// 改状态的（钉线路、回答在不在家）只认 root（审查低 4；Linux 上控制口本来只有 root 连得上，不受影响）。
func handle(req ctl.Request, loop *Loop, w *RealWorld, logger *Logger, c Config, pr *profileRefresher, home *homelan.Detector,
	dev *Devices, ks *ksHandle, dir *direct.Runner) ctl.Response {
	store := pr.store
	switch req.Cmd {
	case "status":
		st := BuildStatus(loop.Snapshot(), w, c, store)
		st.Home = home.Status()
		st.Killswitch = ks.status()
		if dir != nil {
			ds := dir.Status()
			st.Direct = &ds
		}
		return ctl.Response{Status: st}
	case "killswitch": // 断网保护（Z8b）：只看的 admin 组能问，改的只认 root（在 killswitch.Keeper.Handle 里核）
		return ks.handle(req)
	case "home":
		return handleHome(req, home)
	case "link":
		return handleLink(req, loop, c.LinkPath(), time.Now(), canGoDown(w.Driver), logger.Log)
	case "path":
		if req.Pin == "" {
			return ctl.Response{Pin: loop.Snapshot().State.Pin.String()}
		}
		if !req.FromRoot() {
			return ctl.Response{Err: "改线路" + asadmin.Need() + "：" + asadmin.Cmd("path "+req.Pin)}
		}
		p, ok := machine.ParsePin(req.Pin)
		if !ok {
			return ctl.Response{Err: "只能是 auto、udp、tcp"}
		}
		loop.SetPin(p)
		return ctl.Response{Pin: p.String()}
	case "logs":
		var out []ctl.LogLine
		for _, x := range logger.After(req.After, req.N) {
			out = append(out, ctl.LogLine(x))
		}
		return ctl.Response{Logs: out}
	case "app":
		p, refreshed, failed, pending, _ := store.UpdateInfo()
		a := BuildApp(p, driverName(w.Driver, c.Interface), w.VPSIP(), home.Status())
		a.ProfileRefreshed, a.ProfilePending = refreshed, pending
		a.ProfileVerified = !refreshed.IsZero() && !failed.After(refreshed)
		return ctl.Response{App: a}
	case "devices": // 只看、探端口、改置顶，admin 组都能问（主线 11-18 定，devices.go）
		return dev.Handle(req)
	case "refresh-profile": // 马上刷档案（89，refresh.go）：admin 组能问，App 的刷新按钮不弹认证框
		return pr.handle(time.Now)
	case "import-profile":
		return pr.importProfile(req)
	}
	return ctl.Response{Err: "不认识的命令 " + req.Cmd}
}

// BuildApp 拼 app 命令的回话（设计 6.5、6.7，Z8d）：电脑版 App 合 mihomo 配置要的几样，只给这几样。
// iface 是 AWG 网卡名，vpsIP 是现在解析到的 VPS 地址（没解析过是 nil），home 是在家直连的现状（没有是 nil）。
// 订阅地址里有令牌：这里和 handle 都不打日志（Z8d 决定 1）。
func BuildApp(p *profile.Profile, iface string, vpsIP net.IP, home *ctl.HomeStatus) *ctl.AppFacts {
	a := &ctl.AppFacts{Node: p.Node, Subscription: p.ClashSubscription, PanelURL: p.PanelURL, AWGCIDRs: p.AWG.AllowedIPs, Iface: iface, Hosts: p.Hosts}
	var raw struct {
		Tun json.RawMessage `json:"tun"`
	}
	if json.Unmarshal(p.Raw(), &raw) == nil && len(raw.Tun) > 0 && string(raw.Tun) != "null" {
		a.Tun = raw.Tun
	}

	vps := map[string]bool{}
	if ip := vpsIP.To4(); ip != nil {
		vps[ip.String()] = true
	}
	for _, h := range p.TunExcludeHosts() { // 档案的排除里 /32 的就是 VPS 公网地址
		vps[h] = true
	}
	a.VPS = sortedKeys(vps)

	front := map[string]bool{}
	addHost := func(h string) {
		if h != "" && net.ParseIP(h) == nil {
			front[strings.ToLower(h)] = true
		}
	}
	for _, e := range p.AWG.Endpoints {
		addHost(e.Host)
	}
	urls := []string{p.ClashSubscription, p.ProfileURL}
	if p.TCP != nil {
		urls = append(urls, p.TCP.URL)
	}
	for _, s := range urls {
		if u, err := url.Parse(s); err == nil {
			addHost(u.Hostname())
		}
	}
	a.FrontDomains = sortedKeys(front)

	if home != nil && home.State == ctl.HomeIn && p.Home != nil {
		for _, n := range p.Home.Networks {
			if n.Name == home.Network {
				a.HomeNames = maps.Clone(n.Names) // 和检测器交给 hosts 那一层的同一份（homelan.Detector）
			}
		}
	}
	return a
}

func sortedKeys(m map[string]bool) []string {
	out := make([]string, 0, len(m))
	for k := range m {
		out = append(out, k)
	}
	sort.Strings(out)
	return out
}

// driverName 是 AWG 网卡名：驱动报得出（内嵌驱动报系统给的真名）用它，报不出（外挂驱动）用配置里写的。
func driverName(d any, configured string) string {
	if n, ok := d.(interface{ Name() string }); ok {
		if name := n.Name(); name == "utun" {
			return ""
		} else if name != "" {
			return name
		}
	}
	return configured
}

func driverKind(d AWG) string {
	switch d.(type) {
	case *awgext.Driver:
		return ctl.DriverKernel
	case *awgemb.Driver:
		return ctl.DriverEmbedded
	default:
		return ""
	}
}

// BuildStatus 拼 moonsage status 要的现状。
func BuildStatus(snap Snapshot, w *RealWorld, c Config, store *profile.Store) *ctl.Status {
	st := snap.State
	p, refreshed, failed, pending, badMAC := store.UpdateInfo()
	s := &ctl.Status{Version: Version, Node: p.Node, Started: snap.Started, Exec: c.Mode, Phase: st.Phase.String(),
		Address: hostOnly(p.AWG.Address), LinkDown: snap.Paused, LinkSince: snap.PausedAt,
		Pin: st.Pin.String(), ProbeMode: st.Mode.String(), Target: p.Probe.Target, Down: st.Down, DownSince: st.DownAt,
		LockUntil: st.LockUntil, LastSwitch: st.LastSwitch, LastSwitchWhy: st.LastSwitchWhy, Iface: driverName(w.Driver, c.Interface), Driver: driverKind(w.Driver)}
	s.Path = "udp"
	if st.Path == machine.PathTCP {
		s.Path = "tcp"
		s.TCPSince = st.TCPSince
		if st.Pin == machine.PinAuto {
			s.NextTry = st.NextTry
		}
	}
	names := p.EndpointNames()
	s.UDPEntries = names
	if st.UDPIdx < len(names) {
		s.UDPEntry = names[st.UDPIdx]
	}
	s.TCPAvail, _ = w.Env()
	for _, t := range st.Switches {
		if snap.At.Sub(t) < 24*time.Hour {
			s.Switches24h++
		}
	}
	if a, ok := w.LastAWG(); ok {
		s.AWGOK, s.Endpoint, s.Handshake, s.RxBytes, s.TxBytes = true, a.Endpoint, a.Handshake, a.Rx, a.Tx
	}
	if w.Relay != nil {
		r := w.Relay.Stats()
		s.Upstream = r.Upstream
		conv := func(x *relay.Stats) *ctl.Socket {
			if x == nil {
				return nil
			}
			return &ctl.Socket{Local: x.Local, Remote: x.Remote, TxBytes: x.TxBytes, RxBytes: x.RxBytes, LastRx: x.LastRx}
		}
		s.RelayUDP, s.RelayTCP = conv(r.UDP), conv(r.TCP)
	}
	s.WstunnelPid = w.WST.Pid()
	if g, ok := w.Driver.(interface{ GuardWarning() string }); ok {
		s.BlackholeWarn = g.GuardWarning() // 内网那一段被别人的路由占着（Z8b 方案 D12）
	}
	if st.Busy {
		s.IfaceBusy = snap.Reading.IfaceBusy // 网卡没起来、因为地址被占（Z9e）：状态机停着那会儿读到的那句
	}
	s.ProfileRefreshed, s.ProfileFailed, s.ProfilePending, s.ProfileMACInvalid = refreshed, failed, pending, badMAC
	if snap.Paused {
		markPaused(s)
	}
	return s
}
