package daemon

import (
	"context"
	"errors"
	"fmt"
	"net"
	"os"
	"runtime"
	"sync"
	"time"

	"moonsage/client/internal/awgemb"
	"moonsage/client/internal/awgext"
	"moonsage/client/internal/bypass"
	"moonsage/client/internal/machine"
	"moonsage/client/internal/ping"
	"moonsage/client/internal/profile"
	"moonsage/client/internal/relay"
	"moonsage/client/internal/wst"
)

// RealWorld 是真的 AWG（外挂驱动）、中转、wstunnel、ping。
type RealWorld struct {
	Exec    machine.Exec
	Driver  AWG          // 外挂驱动（awgext）或电脑版的内嵌驱动
	Relay   *relay.Relay // 改对端地址做法下是 nil
	Pinger  *ping.Pinger // 开不出原始套接字时是 nil
	WST     *wst.Manager
	Store   *profile.Store
	WSTBin  string
	WSTAddr string // wstunnel 的本地口
	Log     func(string)
	Ctx     context.Context // 后台刷新档案用
	// Lookup 解析 UDP 入口（默认系统解析 net.DefaultResolver.LookupIP）；测试里换掉。
	Lookup func(ctx context.Context, network, host string) ([]net.IP, error)

	mu       sync.Mutex
	replies  uint64 // 上次读数时 ping 一共收到几个回包
	last     awgext.Reading
	lastOK   bool
	shaCache shaCache
	vpsIP    net.IP
	fakeSaid string // 上次记过的「入口被解析成假地址」（同一件事不刷屏）
}

type shaCache struct {
	path  string
	size  int64
	mtime time.Time
	sum   string
}

func (w *RealWorld) prof() *profile.Profile { return w.Store.Get() }

func (w *RealWorld) target() net.IP { return net.ParseIP(w.prof().Probe.Target).To4() }

// Env：有没有 TCP 线路——档案里 tcp 不是 null、wstunnel 二进制在、它的 sha256 和档案里本平台那份对得上
// （profile.WstunnelListed：就是那份，或由它签出来的 macOS 那份；档案没给本平台的就不核）。
func (w *RealWorld) Env() (bool, []string) {
	p := w.prof()
	return w.tcpAvail(p), p.EndpointNames()
}

func (w *RealWorld) tcpAvail(p *profile.Profile) bool {
	if p.TCP == nil || w.WSTBin == "" {
		return false
	}
	fi, err := os.Stat(w.WSTBin)
	if err != nil || fi.IsDir() {
		return false
	}
	want := p.TCP.Wstunnel.SHA256[runtime.GOOS+"-"+runtime.GOARCH]
	if want == "" {
		return true
	}
	w.mu.Lock()
	c := w.shaCache
	w.mu.Unlock()
	if c.path != w.WSTBin || c.size != fi.Size() || !c.mtime.Equal(fi.ModTime()) {
		sum, err := profile.FileSHA256(w.WSTBin)
		if err != nil {
			return false
		}
		c = shaCache{path: w.WSTBin, size: fi.Size(), mtime: fi.ModTime(), sum: sum}
		w.mu.Lock()
		w.shaCache = c
		w.mu.Unlock()
		if !profile.WstunnelListed(want, sum) {
			w.Log(fmt.Sprintf("wstunnel 二进制的 sha256 和档案里的不一致（%s），不用 TCP 线路", w.WSTBin))
		}
	}
	return profile.WstunnelListed(want, c.sum)
}

// RecentRTT 是 maxAge 之内最近一个 ping 回包的往返时间（上报用）；没有（没开 ping、没回、在看字节）给 nil。
func (w *RealWorld) RecentRTT(maxAge time.Duration) *time.Duration {
	if w.Pinger == nil {
		return nil
	}
	d, at := w.Pinger.LastRTT()
	if at.IsZero() || time.Since(at) > maxAge {
		return nil
	}
	return &d
}

// LastAWG 是最近一次读到的 AWG（给 status）。
func (w *RealWorld) LastAWG() (awgext.Reading, bool) {
	w.mu.Lock()
	defer w.mu.Unlock()
	return w.last, w.lastOK
}

func sleepCtx(ctx context.Context, d time.Duration, early <-chan struct{}) {
	if d <= 0 {
		return
	}
	t := time.NewTimer(d)
	defer t.Stop()
	select {
	case <-t.C:
	case <-early:
	case <-ctx.Done():
	}
}

func (w *RealWorld) Measure(ctx context.Context, sc machine.Sched) machine.Reading {
	var r machine.Reading
	r.PingAvail = w.Pinger != nil
	// 读 AWG（三条 awg show）和等探测同时做，等到的是绝对的截止时刻（安排的 Wake 加 Wait）：
	// 读完再等、或等完再读，弱 CPU 上三条命令要几百毫秒，会把窗口拖过截止时刻
	// （11-17 测试机正式测，试切失败因此到了 4.8–5.3 秒，设计要 ≤5 秒）。
	type result struct {
		a   awgext.Reading
		err error
	}
	rd := make(chan result, 1)
	go func() {
		a, err := w.Driver.Read(ctx)
		rd <- result{a, err}
	}()
	deadline := sc.Wake.Add(sc.Wait)
	if sc.Wake.IsZero() {
		deadline = time.Now().Add(sc.Wait)
	}
	wait := time.Until(deadline)
	if wait < 0 {
		wait = 0
	}
	var early <-chan struct{}
	if sc.EarlyUpRx && w.Relay != nil {
		early = w.Relay.UpRxCh()
	}
	switch {
	case sc.Ping && w.Pinger != nil:
		r.Pinged = true
		r.PingOK = w.Pinger.Ping(w.target(), wait, early, sc.EarlyPing)
	case sc.Poke && w.Pinger != nil:
		w.Pinger.Send(w.target())
		sleepCtx(ctx, wait, early)
	default:
		sleepCtx(ctx, wait, early)
	}
	got := <-rd
	a, err := got.a, got.err
	if err == nil && w.Exec == machine.ExecEndpoint && (sc.Ping || sc.Poke || sc.Wait > 0) {
		// 改对端地址：等的这段里 AWG 可能被漫游改了 endpoint（试切时经 TCP 回的包），等完再看一眼
		if ep, eerr := w.Driver.Endpoint(ctx); eerr == nil {
			a.Endpoint = ep
		}
	}
	w.mu.Lock()
	w.last, w.lastOK = a, err == nil
	w.mu.Unlock()
	if err == nil {
		r.DriverOK = true
		r.RxKnown, r.Rx, r.Tx = true, a.Rx, a.Tx
		r.HSAge = machine.NeverHS
		if !a.Handshake.IsZero() {
			r.HSAge = time.Since(a.Handshake)
			if r.HSAge < 0 {
				r.HSAge = 0
			}
		}
		r.Endpoint = a.Endpoint
	} else {
		r.HSAge = machine.NeverHS
	}
	if w.Relay != nil {
		r.UpRx = w.Relay.UpRx()
	}
	if w.Pinger != nil {
		n := w.Pinger.Replies()
		w.mu.Lock()
		r.PingSeen = n > w.replies
		w.replies = n
		w.mu.Unlock()
	}
	r.NetID = w.netID()
	// 网卡没起来、因为地址被占（Z9e）：只有内嵌驱动报得出（每次起网卡先清、回地址被占时再立），外挂驱动永远是空
	if b, ok := w.Driver.(interface{ IfaceBusy() string }); ok {
		r.IfaceBusy = b.IfaceBusy()
	}
	return r
}

// resolve 把 UDP 入口解析成地址（只要 IPv4）；解析不了用上次的。
func (w *RealWorld) resolve(idx int) (*net.UDPAddr, error) {
	eps := w.prof().AWG.Endpoints
	if idx < 0 || idx >= len(eps) {
		idx = 0
	}
	e := eps[idx]
	lookup := w.Lookup
	if lookup == nil {
		lookup = net.DefaultResolver.LookupIP
	}
	ips, err := lookup(context.Background(), "ip4", e.Host)
	if err == nil && len(ips) > 0 {
		// 装着 Clash 开 fake-ip、劫持 53 口，名字又不在 fake-ip-filter 里时，解析出来是 198.18 段的假地址：包一定进它的 TUN，
		// TUN 旁路规则也管不着（90 方案 D3）。改用档案里的 VPS 地址；档案里不止一个、没有时照旧用假地址（经 Clash 代发，以前就通）
		ip, fake := bypass.RealAddr(e.Host, ips, w.prof().TunExcludeHosts())
		if fake {
			say := fmt.Sprintf("UDP 入口 %s 被解析成假地址 %s（Clash 的 fake-ip）", e.Host, ips[0])
			if !bypass.FakeIP(ip) {
				say += "，改用档案里的 VPS 地址 " + ip.String()
			} else {
				say += "，档案里没有唯一的 VPS 地址可用，照旧经 Clash 代发"
			}
			say += "；把这个名字加进 Clash 的 fake-ip-filter"
			w.mu.Lock()
			dup := say == w.fakeSaid
			w.fakeSaid = say
			w.mu.Unlock()
			if !dup {
				w.Log(say)
			}
		}
		ips = []net.IP{ip}
	}
	if err != nil || len(ips) == 0 {
		w.mu.Lock()
		ip := w.vpsIP
		w.mu.Unlock()
		if ip == nil {
			return nil, fmt.Errorf("解析不了 %s：%v", e.Host, err)
		}
		w.Log(fmt.Sprintf("解析不了 %s，用上次的 %s", e.Host, ip))
		return &net.UDPAddr{IP: ip, Port: e.Port}, nil
	}
	w.mu.Lock()
	w.vpsIP = ips[0]
	w.mu.Unlock()
	return &net.UDPAddr{IP: ips[0], Port: e.Port}, nil
}

// VPSIP 是最近一次解析到的 VPS 地址；没解析过是 nil。电脑版 App 把它写进虚拟网卡的排除（app 命令，Z8d）。
func (w *RealWorld) VPSIP() net.IP {
	w.mu.Lock()
	defer w.mu.Unlock()
	return w.vpsIP
}

// netID：本机去 VPS 走哪个源地址（连一个 UDP 套接字不发包，看内核挑的源地址），加默认路由。
func (w *RealWorld) netID() string {
	w.mu.Lock()
	ip := w.vpsIP
	w.mu.Unlock()
	if ip == nil {
		return ""
	}
	c, err := net.DialUDP("udp4", nil, &net.UDPAddr{IP: ip, Port: 9})
	if err != nil {
		return "" // 没有路由（断网）：不当成换了网络，等网回来再比
	}
	src := c.LocalAddr().(*net.UDPAddr).IP.String()
	c.Close()
	return src + " " + defaultRoute()
}

func (w *RealWorld) wstAddr() *net.UDPAddr {
	a, _ := net.ResolveUDPAddr("udp4", w.WSTAddr)
	return a
}

func (w *RealWorld) nudge() {
	if w.Pinger != nil {
		w.Pinger.Send(w.target())
	}
}

func (w *RealWorld) Do(ctx context.Context, a machine.Action) error {
	if w.Relay != nil {
		w.Relay.Mark()
	}
	if a.Kind == machine.ActRefreshProfile {
		w.Store.RefreshAsync(w.Ctx)
		return nil
	}
	if a.Kind == machine.ActNudge {
		w.nudge()
		return nil
	}
	if a.Kind == machine.ActUp {
		return w.up(ctx)
	}
	if w.Exec == machine.ExecRelay {
		return w.doRelay(ctx, a)
	}
	return w.doEndpoint(ctx, a)
}

func (w *RealWorld) doRelay(ctx context.Context, a machine.Action) error {
	switch a.Kind {
	case machine.ActUDP, machine.ActTryUDP:
		dst, err := w.resolve(a.Idx)
		if err != nil {
			return err
		}
		_, err = w.Relay.UseUDP(dst)
		return err
	case machine.ActEnterTCP:
		werr := w.WST.Start(ctx)
		if err := w.Relay.UseTCP(w.wstAddr()); err != nil {
			return err
		}
		w.nudge()
		if werr != nil {
			return fmt.Errorf("wstunnel %w", werr)
		}
		return nil
	case machine.ActBackTCP:
		err := w.Relay.UseTCP(w.wstAddr())
		w.nudge()
		return err
	case machine.ActRestartWST:
		err := w.WST.Restart(ctx)
		w.Relay.Mark()
		w.nudge()
		return err
	case machine.ActStopTCP:
		err := w.Relay.DropTCP()
		w.WST.Stop()
		return err
	case machine.ActPull, machine.ActRestart:
		var err error
		if a.Kind == machine.ActPull {
			err = w.Driver.Pull(ctx)
		} else {
			err = w.Driver.Restart(ctx)
		}
		if ferr := w.fixRelay(ctx); err == nil {
			err = ferr
		}
		w.nudge()
		return err
	case machine.ActFixRelay:
		return w.fixRelay(ctx)
	case machine.ActSetTCP:
		return nil // 中转做法没有这一步
	}
	return nil
}

// up：网卡没起来（地址被占）时再起一次（Z9e）。地址还被占着不算失败：那句状态机在读数变了时记一次，这里不每 30 秒记一行。
// 起成了照 ActPull 那样接上：中转把对端地址核回中转口，经隧道发个包。
func (w *RealWorld) up(ctx context.Context) error {
	err := w.Driver.Up(ctx)
	var be *awgemb.AddrBusyError
	if errors.As(err, &be) {
		return nil
	}
	if err != nil {
		return err
	}
	if w.Exec == machine.ExecRelay && w.Relay != nil {
		err = w.fixRelay(ctx)
	}
	w.nudge()
	return err
}

// fixRelay：AWG 的对端地址不是中转口就改成中转口（重拉网卡后配置文件里不是中转口时）。
func (w *RealWorld) fixRelay(ctx context.Context) error {
	r, err := w.Driver.Read(ctx)
	if err != nil {
		return err
	}
	if r.Endpoint == w.Relay.Addr() {
		return nil
	}
	return w.Driver.SetEndpoint(ctx, w.Relay.Addr(), false)
}

func (w *RealWorld) udpEP(idx int) string {
	eps := w.prof().AWG.Endpoints
	if idx < 0 || idx >= len(eps) {
		idx = 0
	}
	return eps[idx].Addr()
}

func (w *RealWorld) doEndpoint(ctx context.Context, a machine.Action) error {
	switch a.Kind {
	case machine.ActUDP:
		return w.Driver.SetEndpoint(ctx, w.udpEP(a.Idx), true)
	case machine.ActTryUDP:
		return w.Driver.SetEndpoint(ctx, w.udpEP(a.Idx), false)
	case machine.ActEnterTCP:
		// 先起 wstunnel，再在同一条命令里换端口、改对端地址：wstunnel 刚起、还没有隧道，换端口不会多开（设计 5.2）
		werr := w.WST.Start(ctx)
		if err := w.Driver.SetEndpoint(ctx, w.WSTAddr, true); err != nil {
			return err
		}
		w.nudge()
		if werr != nil {
			return fmt.Errorf("wstunnel %w", werr)
		}
		return nil
	case machine.ActBackTCP, machine.ActSetTCP:
		err := w.Driver.SetEndpoint(ctx, w.WSTAddr, a.NewPort)
		w.nudge()
		return err
	case machine.ActRestartWST:
		err := w.WST.Restart(ctx)
		w.nudge()
		return err
	case machine.ActStopTCP:
		w.WST.Stop()
		return nil
	case machine.ActPull, machine.ActRestart:
		var err error
		if a.Kind == machine.ActPull {
			err = w.Driver.Pull(ctx)
		} else {
			err = w.Driver.Restart(ctx)
		}
		if a.TCP {
			// 重拉后端口变了：先重启 wstunnel 丢掉旧端口的隧道，再改回 TCP（v9 的 reapply）
			werr := w.WST.Restart(ctx)
			if serr := w.Driver.SetEndpoint(ctx, w.WSTAddr, false); err == nil {
				err = serr
			}
			w.nudge()
			if err == nil && werr != nil {
				err = fmt.Errorf("wstunnel %w", werr)
			}
		}
		return err
	case machine.ActFixRelay:
		return errors.New("改对端地址做法没有中转")
	}
	return nil
}
