package daemon

import (
	"context"
	"errors"
	"fmt"
	"net/netip"
	"net/url"
	"slices"
	"time"

	"moonsage/client/internal/direct"
	"moonsage/client/internal/profile"
)

// startDirect 起打洞直连那个 goroutine（方案 docs/client/z13-p2p-方案.md）：取名单、开协调口、和名单里的对端经隧道
// 互发 hello（Z13c）；名单不空时建 awg1，打洞、验路、握上手以后加 /32 主机路由（Z13d）。手动断开时它全撤（I4）。
// 返回的 stop 让它退出并等它退完（最多 5 秒）：daemon.Run 返回前调，systemctl stop 时 awg0 的 rp_filter、pf 的 <direct> 表
// 当场改回、清掉（Z13d 审查低 2、低 4）。
func startDirect(ctx context.Context, c Config, drv AWG, store *profile.Store, loop *Loop, ks *ksHandle, log func(string)) (*direct.Runner, func()) {
	client := direct.Client()
	awg1, keep := directWiring(c, log, newP2PHooks(drv, log), awg0Loose(c, log))
	r := &direct.Runner{
		Facts:  func() (direct.Self, string, error) { return directFacts(store.Get()) },
		Paused: directPaused(loop),
		Fetch: func(ctx context.Context, u string, s direct.Self) direct.Outcome {
			return direct.Fetch(ctx, client, u, s)
		},
		Listen: listenCoord,
		Local:  direct.Local,
		Awg1:   awg1,
		Route:  hostRoutes(),
		// macOS 断网保护开着、内核没跑时，打洞包靠 pf 的 <direct> 表放行（D16）；Linux、NAS 是 nil
		AllowOut: ks.allowDirect(),
		Keep:     keep,
		Clock:    direct.RealClock(),
		Tunnel:   func() string { return driverName(drv, c.Interface) },
		Log:      log,
	}
	dctx, cancel := context.WithCancel(ctx)
	done := make(chan struct{})
	go func() { r.Run(dctx); close(done) }()
	return r, func() {
		cancel()
		select {
		case <-done:
		case <-time.After(5 * time.Second):
			log("直连那个 goroutine 5 秒没退完，不等了")
		}
	}
}

// directPaused：直连停着的原因（空是没停）：手动断开，或网卡没起来（地址被占，Z9e，审查 L5：同 link down）。
// 直连那句照它说，App 设备页跟着显示（主线 11-20 批的）。
func directPaused(loop *Loop) func() string {
	return func() string {
		if p, _ := loop.Paused(); p {
			return "手动断开（moonsage link down）"
		}
		if s := loop.Snapshot(); s.State.Busy {
			if s.Reading.IfaceBusy != "" {
				return "网卡没起来（" + s.Reading.IfaceBusy + "）"
			}
			return "网卡没起来"
		}
		return ""
	}
}

// directWiring 是建 awg1 的函数和每一步的 Keep 的拼法（审查中 2：抽出来好出题）。hooks 是平台建、拆 awg1 时要跟着办的
// （Windows：LUID 交给 WFP，newP2PHooks），platformKeep 是平台的 Keep（awg0Loose：Linux 的 rp_filter 宽松，Windows 的弱主机设置，
// macOS 是 nil）。Keep 里 hooks 的那份也要每一步办：awg1 建着、LUID 交不成时回 false，Runner 照 I4 拆 awg1。
func directWiring(c Config, log func(string), hooks p2pHooks, platformKeep func(bool) bool) (func(direct.Self) (direct.Awg1, error), func(bool) bool) {
	return newAwg1(c, log, hooks), hooks.keep(platformKeep)
}

// directFacts 从档案取核名单要的本机事实：本机隧道地址（awg.address）、它所在的内网网段（awg.allowed_ips 里的）、
// VPS 的内网地址（report 的主机，设计 7.2：上报口开在 VPS 的内网地址上）、VPS 的公网地址（awg.endpoints 里是 IP 的，
// 不当候选、不当 STUN），和名单口的地址。
func directFacts(p *profile.Profile) (direct.Self, string, error) {
	var s direct.Self
	if p == nil {
		return s, "", errors.New("还没有档案")
	}
	addr, err := netip.ParsePrefix(p.AWG.Address)
	if err != nil || !addr.Addr().Is4() {
		return s, "", fmt.Errorf("档案的 awg.address 无效：%q", p.AWG.Address)
	}
	s.Address = addr.Addr()
	for _, x := range p.AWG.AllowedIPs {
		if n, err := netip.ParsePrefix(x); err == nil && n.Addr().Is4() && n.Contains(s.Address) {
			s.Network = n.Masked()
			break
		}
	}
	if !s.Network.IsValid() {
		return s, "", errors.New("档案的 awg.allowed_ips 里没有本机地址所在的网段")
	}
	u, err := url.Parse(p.Report)
	if err != nil {
		return s, "", fmt.Errorf("档案的 report 无效：%q", p.Report)
	}
	if s.VPS, err = netip.ParseAddr(u.Hostname()); err != nil || !s.Network.Contains(s.VPS) {
		return s, "", fmt.Errorf("档案的 report 不在内网网段里：%q", p.Report)
	}
	for _, e := range p.AWG.Endpoints {
		if a, err := netip.ParseAddr(e.Host); err == nil && !slices.Contains(s.Avoid, a.Unmap()) {
			s.Avoid = append(s.Avoid, a.Unmap())
		}
	}
	lu, err := direct.ListURL(p.Report)
	return s, lu, err
}
