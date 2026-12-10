package daemon

import (
	"context"
	"errors"
	"fmt"
	"strings"
	"testing"
)

// TestP2PTracker（Z9d，方案 D6，主线 11-19）：交成是 awg1 建成的前提；每一步都交一遍此刻该交的（Net 那头没变就不碰 WFP），
// 运行中交不上 Keep 回 false（Runner 拆 awg1）；拆之前交 0，上次没交成也交，没交成就每一步再交 0。
func TestP2PTracker(t *testing.T) {
	var got []uint64
	var fail error
	var logs []string
	name := "MoonSageP2P"
	tr := &p2pTracker{
		set: func(_ context.Context, l uint64) error {
			got = append(got, l)
			return fail
		},
		luidOf: func(n string) (uint64, error) {
			if n != name {
				return 0, errors.New("没有这张网卡")
			}
			return 0xabc, nil
		},
		log: func(s string) { logs = append(logs, s) },
	}
	h := tr.hooks()
	keep := h.keep(func(bool) bool { return true })

	if !h.up("MoonSageP2P") {
		t.Fatal("交成了该回 true")
	}
	if !keep(true) || !keep(true) {
		t.Fatal("交成了 Keep 该回 true")
	}
	if want := []uint64{0xabc, 0xabc, 0xabc}; !eq(got, want) {
		t.Fatalf("建好交一次，之后每一步再交一遍：%v", got)
	}

	// 运行中交不上（例如 awg0 重配后整份换没换成）：Keep 回 false，同样的话只记一句
	fail = errors.New("BFE 不在")
	if keep(true) || keep(true) || len(logs) != 1 {
		t.Fatalf("运行中交不上 Keep 该回 false、只记一句：%q", logs)
	}
	// Runner 拆 awg1：拆之前交 0（还是失败），之后每一步再交 0；没有 awg1 时 Keep 不因此回 false
	got = nil
	h.down()
	if !keep(false) {
		t.Fatal("没有 awg1 时不该因为交不上回 false")
	}
	fail = nil
	keep(false)
	keep(false)
	if want := []uint64{0, 0, 0}; !eq(got, want) {
		t.Fatalf("拆之前交 0，没交成每一步再交，交成了就不再交：%v", got)
	}

	// 建的时候交不上：回 false（newAwg1 交 0、拆网卡、不建）
	got = nil
	fail = errors.New("超时")
	if h.up("MoonSageP2P") {
		t.Fatal("交不上该回 false")
	}
	h.down()
	if want := []uint64{0xabc, 0}; !eq(got, want) {
		t.Fatalf("交不上就交 0：%v", got)
	}
	fail = nil
	keep(false)

	// 取不到 LUID：回 false，不交（不会把 0 当成 awg1 交上去）
	got = nil
	name = "别的名字"
	if h.up("MoonSageP2P") || len(got) != 0 {
		t.Fatalf("取不到 LUID 该回 false、不交：%v", got)
	}
	h.down()
	if want := []uint64{0}; !eq(got, want) {
		t.Fatalf("拆之前照样交 0：%v", got)
	}
}

// TestP2PHooksNil：Linux、macOS 上没有这些事，Keep 原样。
func TestP2PHooksNil(t *testing.T) {
	var h p2pHooks
	if h.keep(nil) != nil {
		t.Fatal("没有 retry、也没有平台的 Keep 时该是 nil（Runner 跳过）")
	}
	called := false
	k := h.keep(func(bool) bool { called = true; return false })
	if k(true) || !called {
		t.Fatal("没有 retry 时原样用平台的 Keep")
	}
}

func eq(a, b []uint64) bool {
	if len(a) != len(b) {
		return false
	}
	for i := range a {
		if a[i] != b[i] {
			return false
		}
	}
	return true
}

// TestP2PTrackerFlushFirst（审查低 1）：拆之前先撤 awg1 上的 /32，再交 0；撤不掉照样交 0。
func TestP2PTrackerFlushFirst(t *testing.T) {
	var ev []string
	var flushErr error
	tr := &p2pTracker{
		set:    func(_ context.Context, l uint64) error { ev = append(ev, fmt.Sprintf("交 %#x", l)); return nil },
		luidOf: func(string) (uint64, error) { return 0xabc, nil },
		flush:  func(iface string) error { ev = append(ev, "撤 "+iface+" 的路由"); return flushErr },
		log:    func(string) {},
	}
	h := tr.hooks()
	h.up("MoonSageP2P")
	h.down()
	if got := strings.Join(ev, "，"); got != "交 0xabc，撤 MoonSageP2P 的路由，交 0x0" {
		t.Fatalf("先撤路由、再交 0：%s", got)
	}
	ev, flushErr = nil, errors.New("找不到网卡")
	h.up("MoonSageP2P")
	h.down()
	if got := strings.Join(ev, "，"); got != "交 0xabc，撤 MoonSageP2P 的路由，交 0x0" {
		t.Fatalf("撤不掉路由也照样交 0：%s", got)
	}
}
