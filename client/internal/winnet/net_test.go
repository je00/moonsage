package winnet

import (
	"context"
	"errors"
	"fmt"
	"net/netip"
	"sync"
	"testing"
	"time"
)

// rec 记下 GuardFn 每次拿到的那一组 LUID（写成「77,88」，空的是「-」）。
type rec struct {
	mu     sync.Mutex
	got    []string
	routes []netip.Prefix
}

func (r *rec) fn(_ context.Context, rs []netip.Prefix, luids []uint64) error {
	r.mu.Lock()
	defer r.mu.Unlock()
	s := "-"
	if len(luids) > 0 {
		s = ""
		for i, l := range luids {
			if i > 0 {
				s += ","
			}
			s += fmt.Sprint(l)
		}
	}
	r.got, r.routes = append(r.got, s), rs
	return nil
}

func (r *rec) last() string { r.mu.Lock(); defer r.mu.Unlock(); return r.got[len(r.got)-1] }

var routes = []netip.Prefix{netip.MustParsePrefix("10.99.0.0/24")}

// 主线 11-19：正常停以后，转发层里没有我们的放行（GuardFn 最后一次拿到的是空的一组、网段照旧）；崩了那种不经 Forget。
func TestForget(t *testing.T) {
	r := &rec{}
	n := &Net{GuardFn: r.fn}
	ctx := context.Background()
	if err := n.Forget(ctx); err != nil || len(r.got) != 0 {
		t.Fatalf("没配过网卡不用动：%v %v", r.got, err)
	}
	n.Guard(ctx, routes)     // 起网卡之前：还不知道 LUID
	n.configured(routes, 77) // 网卡配好了
	n.Guard(ctx, routes)     // 重配（Pull）：带着记着的 LUID
	if fmt.Sprint(r.got) != "[- 77 77]" {
		t.Fatalf("LUID 次序：%v", r.got)
	}
	if err := n.Forget(ctx); err != nil {
		t.Fatal(err)
	}
	if r.last() != "-" || len(r.routes) != 1 || r.routes[0] != routes[0] {
		t.Fatalf("Forget 要照原来的网段、空的一组再换一遍：%v %v", r.got, r.routes)
	}
	calls := len(r.got)
	n.Forget(ctx)
	n.Guard(ctx, routes)
	if len(r.got) != calls+1 || r.last() != "-" {
		t.Fatalf("Forget 以后再 Guard 是空的，不再重复撤：%v", r.got)
	}
}

// 复审 L2：手动断开、重启网卡（Remove）时，按 LUID 的放行也撤；重新起来再加上新的。
func TestRemoveDropsTunnel(t *testing.T) {
	r := &rec{}
	n := &Net{GuardFn: r.fn}
	ctx := context.Background()
	n.Guard(ctx, routes)
	n.configured(routes, 77)
	n.removed(ctx) // link down
	if r.last() != "-" {
		t.Fatalf("网卡下线以后放行还在：%v", r.got)
	}
	n.Guard(ctx, routes)     // link up：起网卡之前
	n.configured(routes, 78) // 新的网卡
	if fmt.Sprint(r.got[len(r.got)-2:]) != "[- 78]" {
		t.Fatalf("重新起来要先空的再新的 LUID：%v", r.got)
	}
}

// 主线 11-19：awg1（Z9d 打洞直连那张）建起来交 LUID、拆掉交 0：转发层的放行跟着那一组换；awg0 下线不动 awg1 的，
// 退出两张都撤；和上次一样不重换。
func TestSetP2P(t *testing.T) {
	r := &rec{}
	n := &Net{GuardFn: r.fn}
	ctx := context.Background()
	n.SetP2P(ctx, 88) // awg0 还没起：只有 awg1
	n.Guard(ctx, routes)
	n.configured(routes, 77)
	if fmt.Sprint(r.got) != "[88 88 77,88]" {
		t.Fatalf("awg1 先建：%v", r.got)
	}
	calls := len(r.got)
	n.SetP2P(ctx, 88)
	if len(r.got) != calls {
		t.Fatalf("一样的不该重换：%v", r.got)
	}
	n.SetP2P(ctx, 0) // awg1 拆了
	if r.last() != "77" {
		t.Fatalf("awg1 拆了以后它的 LUID 还在：%v", r.got)
	}
	n.SetP2P(ctx, 99) // 重建换了 LUID
	n.removed(ctx)    // awg0 下线
	if r.last() != "99" {
		t.Fatalf("awg0 下线不该动 awg1：%v", r.got)
	}
	n.Forget(ctx)
	if r.last() != "-" {
		t.Fatalf("退出两张都撤：%v", r.got)
	}
}

// 几处同时来时一个一个办，最后交给 GuardFn 的就是最后的样子（不会旧的那份后到、盖掉新的）。审查二轮低 3：确定的写法，第一次
// 写入卡住，第二次在它后面等着；不排队的话第二次先写完、第一次后到盖掉它。
func TestSetP2PSerialized(t *testing.T) {
	var mu sync.Mutex
	var last []uint64
	hold, entered := make(chan struct{}), make(chan struct{}, 1)
	first := true
	n := &Net{GuardFn: func(_ context.Context, _ []netip.Prefix, luids []uint64) error {
		mu.Lock()
		block := first
		first = false
		mu.Unlock()
		if block {
			entered <- struct{}{}
			<-hold
		}
		mu.Lock()
		last = luids
		mu.Unlock()
		return nil
	}}
	ctx := context.Background()
	a, b := make(chan error, 1), make(chan error, 1)
	go func() { a <- n.Adopt(ctx, routes, 77) }()
	<-entered // 第一次（只有 awg0）卡在写 WFP 里
	go func() { b <- n.SetP2P(ctx, 88) }()
	var errB error
	bDone := false
	select {
	case errB = <-b: // 不排队才会走到这里：第二次先写完了
		bDone = true
	case <-time.After(200 * time.Millisecond): // 排着队：等第一次写完
	}
	close(hold)
	if err := <-a; err != nil {
		t.Fatal(err)
	}
	if !bDone {
		select {
		case errB = <-b:
		case <-time.After(5 * time.Second):
			t.Fatal("第二次一直没办")
		}
	}
	if errB != nil {
		t.Fatal(errB)
	}
	mu.Lock()
	defer mu.Unlock()
	if fmt.Sprint(last) != "[77 88]" {
		t.Fatalf("最后生效的 %v，现状是 [77 88]", last)
	}
}

// 审查二轮中 3：写 WFP 失败以后，再交同一个 LUID 要真交一遍（不能当成「和上次一样」），交 0、退出也一样；交成以后照旧不重交。
func TestSetP2PResendAfterFailure(t *testing.T) {
	r := &rec{}
	fail := true
	n := &Net{GuardFn: func(ctx context.Context, rs []netip.Prefix, luids []uint64) error {
		r.fn(ctx, rs, luids)
		if fail {
			return errors.New("WFP 写不进")
		}
		return nil
	}}
	ctx := context.Background()
	n.configured(routes, 77)
	if err := n.SetP2P(ctx, 88); err == nil {
		t.Fatal("写失败要回错")
	}
	fail = false
	if err := n.SetP2P(ctx, 88); err != nil || fmt.Sprint(r.got) != "[77 77,88 77,88]" {
		t.Fatalf("失败以后同一个 LUID 要重交：%v %v", r.got, err)
	}
	n.SetP2P(ctx, 88)
	if len(r.got) != 3 {
		t.Fatalf("交成以后一样的不该重交：%v", r.got)
	}
	fail = true
	n.SetP2P(ctx, 0)
	fail = false
	if n.SetP2P(ctx, 0); r.last() != "77" || len(r.got) != 5 {
		t.Fatalf("交 0 失败以后再交 0 要真撤：%v", r.got)
	}
	fail = true
	n.Forget(ctx)
	fail = false
	if n.Forget(ctx); r.last() != "-" || len(r.got) != 7 {
		t.Fatalf("退出撤失败以后再撤要真撤：%v", r.got)
	}
}

// 审查二轮低 4：等前一份办完时看 ctx，到点就回错、不改现状；前一份写完以后照样能交。
func TestSetP2PWaitHonoursCtx(t *testing.T) {
	r := &rec{}
	hold, entered := make(chan struct{}), make(chan struct{}, 1)
	n := &Net{GuardFn: func(ctx context.Context, rs []netip.Prefix, luids []uint64) error {
		if len(luids) == 1 {
			entered <- struct{}{}
			<-hold
		}
		return r.fn(ctx, rs, luids)
	}}
	done := make(chan error, 1)
	go func() { done <- n.Adopt(context.Background(), routes, 77) }()
	<-entered
	ctx, cancel := context.WithTimeout(context.Background(), 50*time.Millisecond)
	defer cancel()
	got := make(chan error, 1)
	go func() { got <- n.SetP2P(ctx, 88) }() // 等锁不看 ctx 的话这里会一直卡着：放进 goroutine，5 秒没回就红（审查第三轮低 6）
	select {
	case err := <-got:
		if !errors.Is(err, context.DeadlineExceeded) {
			t.Fatalf("等不到要回 ctx 的错：%v", err)
		}
	case <-time.After(5 * time.Second):
		close(hold) // 放掉前一份，让卡着的那次走完，不留 goroutine
		t.Fatal("ctx 到点了还在等前一份办完")
	}
	n.mu.Lock()
	p2p := n.p2p
	n.mu.Unlock()
	if p2p != 0 {
		t.Fatalf("没轮上不该改现状：p2p=%d", p2p)
	}
	close(hold)
	if err := <-done; err != nil {
		t.Fatal(err)
	}
	if err := n.SetP2P(context.Background(), 88); err != nil || r.last() != "77,88" {
		t.Fatalf("前一份写完以后要交得上：%v %v", r.got, err)
	}
}
