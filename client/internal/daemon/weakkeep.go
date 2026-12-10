package daemon

import (
	"errors"

	"moonsage/client/internal/winnet"
)

// weakKeeper 是 Windows 上交给 direct.Runner 的 Keep（Z9 方案 D11 的 B，主线 11-19）：awg1 建着时 awg0（iface0）开弱主机发，
// 拆了改回关，对应 Linux 的 rp_filter 宽松（I3）；awg1 建着时也核 awg1（iface1）的弱主机收（审查低 3：状态表写的是两项每一步都核）。
// set0 把 awg0 的弱主机发设成 on、recv1 把 awg1 的弱主机收设成开，都回读核对（winnet.SetWeakHostSend、SetWeakHostReceive），
// changed 是这次改了。每一步都调：起来时（固定 GUID 的网卡可能留着上次的设置）、awg0 被重建以后（新网卡是关的）都在这一步补上。
//   - awg0 此刻不在（重建中）：等下一步；
//   - awg1 建着、哪一项设不上或回读不对：回 false，Runner 照 I4 拆 awg1（只开一半，直连的包在 IP 层就丢，探测发现不了）；
//   - 改回关设不上：记一句，回 true（没有 awg1，不拆什么）。
//
// 两张网卡的话各记各的，同样的不刷屏。不分平台写，好在 mac 上跑题。
func weakKeeper(set0 func(on bool) (changed bool, err error), recv1 func() (changed bool, err error), iface0, iface1 string,
	log func(string)) func(bool) bool {
	notes := map[int]string{}
	note := func(k int, s string) {
		if s != notes[k] {
			log(s)
			notes[k] = s
		}
	}
	return func(on bool) bool {
		ok := true
		changed, err := set0(on)
		switch {
		case errors.Is(err, winnet.ErrNoIface):
		case err != nil && on:
			note(0, "直连网卡建着，"+iface0+" 的弱主机发设不上（"+err.Error()+"）：拆掉直连、照旧经 VPS")
			ok = false
		case err != nil:
			note(0, iface0+" 的弱主机发改不回关（"+err.Error()+"），下一步再试")
		case changed && on:
			note(0, "直连网卡建着："+iface0+" 开弱主机发（源地址在它上面的包照 /32 从直连网卡出去）")
		case changed:
			note(0, "没有直连网卡："+iface0+" 的弱主机发改回关")
		}
		if on && recv1 != nil {
			switch changed, err := recv1(); {
			case err != nil:
				note(1, "直连网卡建着，"+iface1+" 的弱主机收设不上（"+err.Error()+"）：拆掉直连、照旧经 VPS")
				ok = false
			case changed:
				note(1, iface1+" 的弱主机收被关了（不是我们关的），补回开")
			}
		}
		return ok
	}
}
