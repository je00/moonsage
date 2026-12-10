package daemon

import (
	"context"
	"sync"
	"time"
)

// p2pHooks 是建、拆 awg1 时平台要跟着办的事（Windows：把 awg1 的 LUID 交给 WFP，方案 D6「我们的 Wintun」，主线 11-19）。
// 都可以是 nil（Linux、macOS）。
type p2pHooks struct {
	up    func(iface string) bool // awg1 建好、配对端之前（发第一个直连包之前）；回 false 是没办成，awg1 不算建成
	down  func()                  // 拆 awg1 之前
	retry func()                  // 每一步：把此刻该交的再交一遍
	ok    func() bool             // 此刻交成了没有（awg1 建着时交不成，Keep 回 false，Runner 照 I4 拆 awg1）
}

// keep 把 retry、ok 挂在 Runner 每一步都调的 Keep 上（k 是平台的 awg0Loose，可以是 nil）：awg1 建着、LUID 交不成时回 false，
// Runner 照 I4 拆 awg1、照旧经 VPS，Awg1Retry 后再试（主线 11-19：交成之前转发层不放 awg1，直连的包在 IP 层就丢，不留黑洞）。
func (h p2pHooks) keep(k func(bool) bool) func(bool) bool {
	if h.retry == nil {
		return k
	}
	return func(on bool) bool {
		ok := true
		if k != nil {
			ok = k(on)
		}
		h.retry()
		if on && h.ok != nil && !h.ok() {
			return false
		}
		return ok
	}
}

// p2pTracker 记着此刻该交给 WFP 的 awg1 LUID（没有 awg1 是 0）和交成没有（Windows 用；不分平台写，在 mac 上跑题）：
//   - up：按网卡名取 LUID 交上去，回交成没有；交成是 awg1 建成的前提（主线 11-19），没交成 newAwg1 就交 0、拆网卡、不建；
//   - down：拆之前先撤 awg1 上的 /32、再交 0，不管上次交成没交成（D6：不然失败那次的 LUID 留在 Net 记着的那组里，会跟着下一次交成的那份写进 WFP）；
//   - retry：每一步把此刻该交的再交一遍。Net.SetP2P 和上次一样、上次也交成了就不碰 WFP；上次写失败了（包括 awg0 重配时整份
//     换没换成），这一遍真写，写不成就记失败，awg1 建着时 Keep 回 false 拆 awg1（运行中交不上，主线 11-19）；
//   - ok：此刻交成了没有。
//
// 同样的话不刷屏。
type p2pTracker struct {
	set    func(ctx context.Context, luid uint64) error // setP2PLUID
	luidOf func(iface string) (uint64, error)
	flush  func(iface string) error // 拆之前撤掉 awg1 上的 /32（审查低 1），可以是 nil
	log    func(string)

	mu     sync.Mutex
	want   uint64
	iface  string // 此刻的 awg1 网卡名（拆之前撤路由用）
	pend   string // 建好了、可还没取到 LUID 的 awg1 网卡名：下一步再取
	failed bool
	last   string
}

func (t *p2pTracker) note(s string) {
	if s != t.last {
		t.log(s)
		t.last = s
	}
}

func (t *p2pTracker) push() {
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	if err := t.set(ctx, t.want); err != nil {
		t.failed = true
		if t.want != 0 {
			t.note("直连网卡的 LUID 交不上 WFP（" + err.Error() + "）：直连的包过不了转发层，不用直连网卡、照旧经 VPS")
		} else {
			t.note("撤直连网卡的 LUID 撤不上 WFP（" + err.Error() + "），下一步再撤")
		}
		return
	}
	t.failed, t.last = false, ""
}

func (t *p2pTracker) up(iface string) bool {
	t.mu.Lock()
	defer t.mu.Unlock()
	t.pend, t.iface = iface, iface
	t.resolve()
	return t.pend == "" && !t.failed
}

// resolve 取 pend 那张网卡的 LUID 交上去；取不到记一句、留着 pend。
func (t *p2pTracker) resolve() {
	luid, err := t.luidOf(t.pend)
	if err != nil || luid == 0 {
		t.failed = true
		t.note("取不到直连网卡 " + t.pend + " 的 LUID，交不了 WFP：不用它（直连的包过不了转发层）")
		return
	}
	t.pend, t.want = "", luid
	t.push()
}

// down 拆之前：先撤 awg1 上的 /32（不然交 0 以后到删网卡之间，/32 还指着 awg1、转发层已不放它，发往对端的包被 G1 丢，
// 审查低 1），再交 0。
func (t *p2pTracker) down() {
	t.mu.Lock()
	defer t.mu.Unlock()
	if t.flush != nil && t.iface != "" {
		if err := t.flush(t.iface); err != nil {
			t.note("拆直连网卡前撤不掉它上面的 /32（" + err.Error() + "）：删网卡时跟着没")
		}
	}
	t.pend, t.want, t.iface = "", 0, ""
	t.push()
}

func (t *p2pTracker) retry() {
	t.mu.Lock()
	defer t.mu.Unlock()
	switch {
	case t.pend != "":
		t.resolve()
	case t.want != 0 || t.failed:
		t.push()
	}
}

func (t *p2pTracker) ok() bool {
	t.mu.Lock()
	defer t.mu.Unlock()
	return t.pend == "" && !t.failed
}

func (t *p2pTracker) hooks() p2pHooks {
	return p2pHooks{up: t.up, down: t.down, retry: t.retry, ok: t.ok}
}
