package daemon

import (
	"context"
	"errors"
	"fmt"

	"github.com/amnezia-vpn/amneziawg-go/tun"

	"moonsage/client/internal/awgemb"
	"moonsage/client/internal/winnet"
	"moonsage/client/internal/winpaths"
)

// awg1Iface 是 Windows 上直连网卡的名字（D4：App 的保底层只认 15 个以内的字母数字）。
const awg1Iface = "MoonSageP2P"

// awg1GUID 是直连网卡那张 Wintun 的固定 GUID（D11：另一个固定 GUID，不跟 awg0 的；不设的话每次随机、多一个「网络 N」）。
var awg1GUID = mustGUID(winpaths.P2PGUID)

// awg1Source：Windows 上 awg0 的配置在 awg_conf（etc\awg 下），网卡用 awg1 自己的固定 GUID 建。不改 tun 包的全局
// WintunStaticRequestedGUID：awg0 重建时还读它（driver_windows.go）。
func awg1Source(c Config, _ string) (awg1Src, error) {
	if c.AWGConf == "" {
		return awg1Src{}, errors.New("配置里没有 awg_conf，取不到 awg0 的私钥")
	}
	return awg1Src{conf: c.AWGConf, newTUN: func(name string, mtu int) (tun.Device, error) {
		// 不配地址的网卡会被系统配上 169.254：建之前按固定 GUID 关掉（Z9d B2），关不上就不建（照旧经 VPS）
		if err := winnet.NoAPIPA(awg1GUID); err != nil {
			return nil, fmt.Errorf("关不掉直连网卡的自动 169.254 地址：%w", err)
		}
		return tun.CreateTUNWithRequestedGUID(name, &awg1GUID, mtu)
	}}, nil
}

// awg1Net：awg1 不配地址、开弱主机收，awg0 开弱主机发，两项回读对了才算配好（Z9 方案 D11 的 B，主线 11-19）。
func awg1Net(c Config) awgemb.PeersNet { return winnet.P2P{Awg0: c.Interface} }

// awg0Loose：Windows 上 awg1 建着时 awg0 开弱主机发，拆了改回关（weakKeeper）。
func awg0Loose(c Config, log func(string)) func(bool) bool {
	return weakKeeper(func(on bool) (bool, error) { return winnet.SetWeakHostSend(c.Interface, on) },
		func() (bool, error) { return winnet.SetWeakHostReceive(awg1Iface, true) }, c.Interface, awg1Iface, log)
}

// directLocal：Windows 上没有 NAS 那种递套接字的做法，本机候选直接读（direct.Local）。

// newP2PHooks：awg1 建好、配对端之前把它的 LUID 交给 WFP 转发层「我们的 Wintun」（setP2PLUID，方案 D6，主线 11-19），拆之前交 0；
// 交不上下一步再交（p2pTracker）。弱主机收发的直连包走转发路径，不交的话被「内网不经别的网卡转发」拦（Z9d 第二段上机）。
func newP2PHooks(drv AWG, log func(string)) p2pHooks {
	t := &p2pTracker{
		set: func(ctx context.Context, luid uint64) error { return setP2PLUID(ctx, drv, luid) },
		luidOf: func(iface string) (uint64, error) {
			l, err := winnet.LUIDOf(iface)
			return uint64(l), err
		},
		flush: winnet.FlushRoutes4,
		log:   log,
	}
	return t.hooks()
}
