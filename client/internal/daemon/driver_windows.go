package daemon

import (
	"context"
	"errors"
	"net/netip"
	"os"
	"sync"
	"time"

	"github.com/amnezia-vpn/amneziawg-go/conn"
	"github.com/amnezia-vpn/amneziawg-go/tun"
	"golang.org/x/sys/windows"

	"moonsage/client/internal/awgemb"
	"moonsage/client/internal/wfp"
	"moonsage/client/internal/winnet"
	"moonsage/client/internal/winpaths"
	"moonsage/client/internal/winsec"
)

// awg0GUID 是 awg0 那张 Wintun 的固定 GUID（D4，winpaths.TunnelGUID）：不设的话每次起都随机，Windows 每次多一个
// 「网络 2、3…」，LUID 也会变。
var awg0GUID = mustGUID(winpaths.TunnelGUID)

func mustGUID(s string) windows.GUID {
	g, err := windows.GUIDFromString(s)
	if err != nil {
		panic(err)
	}
	return g
}

// newDriver：Windows 上只有内嵌驱动（amneziawg-go 加 Wintun，D4），网卡名照配置（安装写 MoonSage）。
// 守住内网（Guard）是把 WFP 的 G、S 两组按 awg_conf 的网段换一遍（D6），不加黑洞路由。
//
// 收发层默认用 amneziawg-go 的 WinRingBind；它往 127.0.0.1 的本地中转口收发行不行【待测，Z9a 开工先测第 3 件】。
// 不行的话在服务的环境变量里设 MOONSAGE_BIND=std 换成 StdNetBind（注册表 Services\MoonSage 的 Environment），测定了再写死。
func newDriver(c Config, log func(string)) (AWG, error) {
	if c.AWGConf == "" {
		return nil, errors.New("Windows 上要配 awg_conf（内嵌驱动）；没有 awg-quick 管的网卡")
	}
	tun.WintunTunnelType = "MoonSage"
	winnet.Logf = log // 查地址被占时读不到网卡 GUID 那一句（复看 N7）
	tun.WintunStaticRequestedGUID = &awg0GUID
	g := &baseGuard{wst: c.Wstunnel, log: log}
	d := &awgemb.Driver{Iface: c.Interface, Conf: c.AWGConf, Net: &winnet.Net{GuardFn: g.apply, Log: log}, Log: log}
	if os.Getenv("MOONSAGE_BIND") == "std" {
		d.NewBind = conn.NewStdNetBind
		log("收发层用 StdNetBind（MOONSAGE_BIND=std）")
	}
	wd := &winDriver{Driver: d}
	wd.taken = &takenWatch{busy: d.IfaceBusy, now: time.Now, every: 5 * time.Second, log: log,
		scan: func() (string, error) {
			nets, err := d.Routes()
			if err != nil {
				return "", err
			}
			rs, err := winnet.RoutesV4()
			if err != nil {
				return "", err
			}
			// 我们两张网卡按配置里的名字认（Wintun 的名字就是它）；别调 d.Name()：它拿 d.mu，Up 建网卡时一拿十几秒，status 会跟着排队
			return winnet.Taken(rs, nets, []string{c.Interface, awg1Iface}), nil
		}}
	return wd, nil
}

// winDriver 是 Windows 的内嵌驱动：awgemb.Driver 包一层，「内网被别人占着」那句自己认（Z9e 方案 E6 第 3 条，主线 11-20 选的：
// awgemb 共用的那份不动，macOS 不变）。Windows 不摆黑洞路由，awgemb 的 GuardWarning 永远是空，这里换成读路由表的 takenWatch。
type winDriver struct {
	*awgemb.Driver
	taken *takenWatch
}

// GuardWarning 是内网被别的网卡占着时的那句（status 的 blackhole_warning、命令行「内网被占：」那一行）；没有是空。
func (d *winDriver) GuardWarning() string { return d.taken.Warning() }

// watch 每 5 秒重算那一句，直到 ctx 取消（daemon.Run 起）。
func (d *winDriver) watch(ctx context.Context) { d.taken.watch(ctx) }

// embedded 取出内嵌驱动（包没包一层都认）。
func embedded(drv AWG) (*awgemb.Driver, bool) {
	switch v := drv.(type) {
	case *winDriver:
		return v.Driver, true
	case *awgemb.Driver:
		return v, true
	}
	return nil, false
}

// baseGuard 把 G、S 两组交给 WFP；和上次加的一样就不动（Guard 在起网卡、重配时都会调）。
type baseGuard struct {
	wst  string
	log  func(string)
	mu   sync.Mutex
	last string
}

func (g *baseGuard) apply(_ context.Context, routes []netip.Prefix, luids []uint64) error {
	self, err := os.Executable()
	if err != nil {
		return err
	}
	fs, err := wfp.Base(wfp.Ours(self, g.wst, routes, luids...))
	if err != nil {
		return err
	}
	g.mu.Lock()
	defer g.mu.Unlock()
	dump := wfp.Dump(fs)
	if dump == g.last {
		return nil
	}
	e, err := wfp.Open()
	if err != nil {
		return err
	}
	defer e.Close()
	if err := e.ReplaceBase(winsec.ServiceName, fs); err != nil {
		return err
	}
	g.last = dump
	return nil
}

// setP2PLUID 是给打洞直连（Z9d）的接口（方案 D6，主线 11-19）：awg1 建起来以后交它的 LUID，拆掉时交 0。WFP 转发层「我们的
// Wintun」那几条放行（G1 转发到我们网卡、G2 隧道地址从我们网卡出去）照 awg0 加 awg1 一次事务换掉，中间没有空档；交 0 以后
// awg1 的 LUID 不在任何放行里。和上次一样、上次也交成了就不动；交不成回错，下次哪怕同一个 LUID 也真交。ctx 只管排队等前一份
// 的那段，已经开始写 WFP 的打断不了。不是内嵌驱动、网卡配置不是 winnet 时回错（直连网卡就不建、建着的拆掉）。
func setP2PLUID(ctx context.Context, drv AWG, luid uint64) error {
	d, ok := embedded(drv)
	if !ok {
		return errors.New("不是内嵌驱动：交不了直连网卡的 LUID") // 审查中 1：回 nil 的话 tracker 当成交成了
	}
	n, ok := d.Net.(*winnet.Net)
	if !ok {
		return errors.New("网卡配置不是 winnet：交不了直连网卡的 LUID")
	}
	return n.SetP2P(ctx, luid)
}

// stopNet 是 moonsaged 正常退出时调的：网卡要跟着进程没了，把 WFP 转发层「转发到我们网卡」那条放行撤掉（winnet.Forget），
// G1 的拦照留（主线 11-19）。崩溃、被杀时走不到这里，那条留着，下次起来按新的 LUID 换掉。
func stopNet(drv AWG, log func(string)) {
	d, ok := embedded(drv)
	if !ok {
		return
	}
	n, ok := d.Net.(*winnet.Net)
	if !ok {
		return
	}
	forgetWithin(n.Forget, 5*time.Second, log)
}
