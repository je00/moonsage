package winnet

import (
	"context"
	"errors"
	"fmt"
	"net/netip"
	"sync"
)

// ErrNoIface：网卡此刻不在（awg0 重建中）。SetWeakHostSend 回它（p2p_windows.go）。
var ErrNoIface = errors.New("网卡不在")

// Net 实现 awgemb.Net（Configure、Remove 在 winnet_windows.go）。这里是不分平台的那一半：记着「我们的 Wintun」的 LUID 和
// 网段，交给 GuardFn 把 WFP 的 G、S 两组按它们换一遍，在 mac 上跑题。
//
// 「我们的 Wintun」是 awg0（这个 Net 配的那张），加上可选的 awg1（Z9d 打洞直连那张，SetP2P 交来，主线 11-19）。转发层按网卡判的
// 放行（G1 转发到我们网卡、G2 隧道地址从我们网卡出去）都认这一组。每次变都整份换一遍（ReplaceBase 是一个事务），中间不留
// 「谁都不放」或「谁都放」的空档。几处同时来（awg0 重配、awg1 建拆、退出）时按先后一个一个办，最后生效的总是最新的那份。
// 上一次交给 GuardFn 失败了，下一次不管变没变都交（审查二轮中 3）。用「下次必交」而不是退回旧值：它不假设 WFP 里现在是什么
// （连着失败时旧的那份本身也不一定在，configured 换了真网卡这类也退不回去），Forget、configured、removed 也一样用。
type Net struct {
	// GuardFn 守住内网（W3）：照 awg_conf 的网段把 WFP 的 G、S 两组换成这份（按 Key 只换变了的，一个事务）。luids 是此刻
	// 「我们的 Wintun」（awg0 在前，awg1 在后；没有网卡时是空的）。nil 是不守（测试）。WFP 的调用不看 ctx：一旦开始写就写完，
	// 打断不了；ctx 只管等前一份办完的那段。
	GuardFn func(ctx context.Context, routes []netip.Prefix, luids []uint64) error
	// Log 记不致命的事；nil 不记。
	Log func(string)

	once   sync.Once
	turn   chan struct{}  // 一次只办一份（容量 1，等的时候看 ctx）：读现状和交给 GuardFn 在同一份里
	mu     sync.Mutex     // 管下面四样
	luid   uint64         // awg0：最近一次配过的网卡的 LUID；下线、Forget 以后是 0
	p2p    uint64         // awg1：SetP2P 交来的；拆了、Forget 以后是 0
	routes []netip.Prefix // 最近一次的网段
	stale  bool           // 上次交给 GuardFn 失败了：WFP 里不一定是现状，下次不管变没变都交
}

// set 改现状（f 在 mu 里），再照改完的样子交给 GuardFn；changed 回 false、上次也交成了就不交。等前一份办完时 ctx 到了就不改
// 现状、回错（调用方下次照样交）。
func (n *Net) set(ctx context.Context, f func() (changed bool)) error {
	if err := n.lock(ctx); err != nil {
		return err
	}
	defer n.unlock()
	n.mu.Lock()
	changed := f() || n.stale
	routes, luids := n.routes, n.luids()
	n.mu.Unlock()
	if !changed || n.GuardFn == nil {
		return nil
	}
	err := n.GuardFn(ctx, routes, luids)
	n.mu.Lock()
	n.stale = err != nil
	n.mu.Unlock()
	return err
}

// lock 等前一份办完；ctx 先到就回错，不排进去。
func (n *Net) lock(ctx context.Context) error {
	n.once.Do(func() { n.turn = make(chan struct{}, 1) })
	if err := ctx.Err(); err != nil {
		return fmt.Errorf("没轮上换规则：%w", err)
	}
	select {
	case n.turn <- struct{}{}:
		return nil
	case <-ctx.Done():
		return fmt.Errorf("前一次换规则还没办完：%w", ctx.Err())
	}
}

func (n *Net) unlock() { <-n.turn }

// luids 是此刻「我们的 Wintun」（拿着 mu 调）。
func (n *Net) luids() []uint64 {
	var out []uint64
	for _, l := range []uint64{n.luid, n.p2p} {
		if l != 0 {
			out = append(out, l)
		}
	}
	return out
}

// Guard 守住内网：交给 GuardFn（WFP 的 G 组），不加黑洞路由。带上记着的 LUID（网卡还没起过是空的）。
func (n *Net) Guard(ctx context.Context, routes []netip.Prefix) error {
	return n.set(ctx, func() bool { n.routes = routes; return true })
}

// configured：awg0 配好了，按它的 LUID 把转发那层的放行加上（Guard 在建网卡之前跑，那时还不知道 LUID）。加不上只记一句，
// 隧道照用：拦的那条早加上了，缺的只是「转发到我们网卡」的放行。
func (n *Net) configured(routes []netip.Prefix, luid uint64) {
	if err := n.set(context.Background(), func() bool { n.luid, n.routes = luid, routes; return true }); err != nil {
		n.log("网卡起来以后加转发那层的放行没加上：" + err.Error())
	}
}

// SetP2P 是给打洞直连（Z9d）的口子：awg1 建起来以后交它的 LUID，拆掉时交 0。转发层「我们的 Wintun」那几条放行一次事务换掉：
// 交了以后 awg1 和 awg0 一样放；交 0 以后 awg1 的 LUID 不在任何放行里。和上次一样、上次也交成了就不动。错照回（调用方记一句、
// 下次再交：哪怕还是同一个 LUID，也真交一遍）。
func (n *Net) SetP2P(ctx context.Context, luid uint64) error {
	return n.set(ctx, func() bool {
		if n.p2p == luid {
			return false
		}
		n.p2p = luid
		return true
	})
}

// Adopt 接管一张已经配好的 awg0（z9lab 上机核 SetP2P 用：不建网卡，只记它的 LUID、网段，照着换一遍）。
func (n *Net) Adopt(ctx context.Context, routes []netip.Prefix, luid uint64) error {
	return n.set(ctx, func() bool { n.luid, n.routes = luid, routes; return true })
}

// Forget 是 moonsaged 正常退出时调的（主线 11-19）：网卡要没了（awg0、awg1 都跟着进程没），把按 LUID 的放行都撤掉（照记着的
// 网段、空的一组再换一遍），G1、G2 的拦照留。崩溃、被杀时来不及撤，那几条留着，下次起来按新的 LUID 换掉（记在仍然有的缝里）。
// 本来就没有按 LUID 的放行不用动。
func (n *Net) Forget(ctx context.Context) error {
	return n.set(ctx, func() bool {
		had := n.luid != 0 || n.p2p != 0
		n.luid, n.p2p = 0, 0
		return had
	})
}

// removed 是 awg0 要下线时调的（Remove：手动断开、重启网卡）：撤掉 awg0 按 LUID 的放行（awg1 的归 SetP2P 管）；撤不成只记一句。
// 重新起来时 Guard、configured（新的 LUID）再加上。
func (n *Net) removed(ctx context.Context) {
	err := n.set(ctx, func() bool {
		had := n.luid != 0
		n.luid = 0
		return had
	})
	if err != nil {
		n.log("网卡下线时撤转发那层的放行没撤成：" + err.Error())
	}
}

func (n *Net) log(s string) {
	if n.Log != nil {
		n.Log(s)
	}
}
