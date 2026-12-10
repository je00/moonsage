package direct

// Runner 和 awg1（第二张网卡）的离线题（方案 Z13c 的 I4、I6，审查低 2–7，Z9d 审查低 2、4）：名单不空才建、对端照名单配、
// 撤了断开了过期了就拆，建拆不拿着 Runner 的锁。用 runner_test.go 的假钟、假取名单、假协调口一步一步驱动。

import (
	"context"
	"errors"
	"fmt"
	"net/netip"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

// ---- awg1（第二张网卡）：名单不空才建，对端照名单配，名单变了才重配；撤了、断开了、过期了就拆（I4、I6）。

type fakeAwg1 struct {
	self    netip.Addr
	sets    [][]netip.Addr
	kas     [][]bool // 每次配的保活开关
	closed  bool
	paths   *fakePaths
	hs      map[netip.Addr]time.Time
	events  *[]string // 和 fakePaths、假路由共用：核退路的先后
	setErr  error
	onClose func() // 拆的时候调（核锁、先后）
}

func (f *fakeAwg1) Handshake(p Peer) time.Time { return f.hs[p.Address] }
func (f *fakeAwg1) Paths() Paths {
	if f.paths == nil {
		f.paths = &fakePaths{events: f.events}
	}
	return f.paths
}

func (f *fakeAwg1) SetPeers(ps []Peer) error {
	var as []netip.Addr
	var ka []bool
	for _, p := range ps {
		as = append(as, p.Address)
		ka = append(ka, p.Keepalive)
	}
	f.kas = append(f.kas, ka)
	if f.events != nil {
		*f.events = append(*f.events, fmt.Sprint("set ", as))
	}
	if f.setErr != nil {
		return f.setErr
	}
	f.sets = append(f.sets, as)
	return nil
}
func (f *fakeAwg1) Close() {
	f.closed = true
	if f.onClose != nil {
		f.onClose()
	}
}
func (f *fakeAwg1) Name() string { return "awg1" }

func withAwg1(g *rig) (*[]*fakeAwg1, *error, *int) {
	var made []*fakeAwg1
	var fail error
	calls := 0
	g.r.Awg1 = func(sf Self) (Awg1, error) {
		me := sf.Address
		calls++
		if fail != nil {
			return nil, fail
		}
		f := &fakeAwg1{self: me}
		made = append(made, f)
		return f, nil
	}
	return &made, &fail, &calls
}

func listOf(peers ...Peer) Outcome {
	return Outcome{Kind: Renewed, Why: "取到名单", List: &List{Node: "macbook", Address: self.Address, Lease: time.Hour, Poll: DefaultPoll, Peers: peers}}
}

var (
	pNAS = Peer{Name: "test-nas", Address: netip.MustParseAddr("10.20.0.103"), PublicKey: [32]byte{1}}
	pPi  = Peer{Name: "pi", Address: netip.MustParseAddr("10.20.0.110"), PublicKey: [32]byte{2}}
)

func TestRunnerAwg1Lifecycle(t *testing.T) {
	g := newRig(t)
	made, _, _ := withAwg1(g)
	g.next = []Outcome{listOf()}
	g.step(0)
	if len(*made) != 0 {
		t.Fatal("名单是空的：不建 awg1（I2）")
	}
	g.next = []Outcome{listOf(pNAS, pPi), listOf(pNAS, pPi), listOf(pPi)}
	g.step(DefaultPoll)
	// Z13d：awg1 上只配路验过的对端（I4），名单里的两台都还没打通：一个都不配
	if len(*made) != 1 || len((*made)[0].sets) != 1 || len((*made)[0].sets[0]) != 0 {
		t.Fatalf("名单里两台：建一张 awg1，还没打通的不配：%+v", *made)
	}
	a := (*made)[0]
	g.step(DefaultPoll)
	if len(a.sets) != 1 {
		t.Fatal("名单没变：不重配")
	}
	g.step(DefaultPoll)
	if len(a.sets) != 1 || a.closed {
		t.Fatalf("名单少了一台：网卡不拆，没打通的对端本来就没配：%+v", a)
	}
	g.next = []Outcome{{Kind: Withdrawn, Why: "VPS 回了 404"}}
	g.step(DefaultPoll)
	if !a.closed {
		t.Fatal("撤了要拆 awg1")
	}
	g.next = []Outcome{listOf(pNAS)}
	g.step(DefaultPoll)
	if len(*made) != 2 || (*made)[1].closed {
		t.Fatal("又有名单：重新建")
	}
	if st := g.r.Status(); st.Iface != "awg1" || st.IfaceErr != "" {
		t.Fatalf("状态里写网卡名：%+v", st)
	}
	g.paused = true
	g.step(time.Second)
	if !(*made)[1].closed || g.r.Status().Iface != "" {
		t.Fatal("手动断开：拆 awg1")
	}
	g.paused = false
	g.next = []Outcome{listOf(pNAS)}
	g.step(time.Second)
	if len(*made) != 3 {
		t.Fatal("接上以后重新建")
	}
	for i := 0; i < 20; i++ { // 之后一直没续上：第 5 分钟撤
		g.step(DefaultPoll)
	}
	if !(*made)[2].closed {
		t.Fatal("名单过期要拆 awg1")
	}
}

// TestRunnerAwg1Fails（C7）：建不了 awg1（NAS 的容器没有 tun、Linux 没有 /dev/net/tun）：不退出，记一行，
// 协调照旧（hello 照发），名单变了才再试一次。
func TestRunnerAwg1Fails(t *testing.T) {
	g := newRig(t)
	_, fail, calls := withAwg1(g)
	*fail = errors.New("open /dev/net/tun: no such file or directory")
	g.next = []Outcome{listOf(pNAS), listOf(pNAS), listOf(pNAS, pPi)}
	g.step(0)
	c := g.conn()
	if c == nil || len(c.take()) != 1 {
		t.Fatal("建不了 awg1 也照样开协调口、发 hello")
	}
	g.step(DefaultPoll)
	if *calls != 1 {
		t.Fatalf("名单没变、没到退避的点不再试：试了 %d 次", *calls)
	}
	g.step(DefaultPoll)
	if *calls != 2 {
		t.Fatalf("名单变了马上再试一次：试了 %d 次", *calls)
	}
	n := 0
	for _, l := range g.logs {
		if strings.Contains(l, "/dev/net/tun") {
			n++
		}
	}
	if n != 1 {
		t.Fatalf("同样的错只记一行，记了 %d 行", n)
	}
	if st := g.r.Status(); st.Iface != "" || !strings.Contains(st.IfaceErr, "/dev/net/tun") {
		t.Fatalf("状态里写建不了的原因：%+v", st)
	}
}

// TestRunnerFactsErrorWithdraws（审查中 1）：读档案出错（档案里 report、awg.address 这几项不对）按撤处理：
// 拆会话、拆 awg1、关协调口，和名单口 404 一样；状态和实际一致。档案好了照常来。
func TestRunnerFactsErrorWithdraws(t *testing.T) {
	g := newRig(t)
	made, _, _ := withAwg1(g)
	var factsErr error
	g.r.Facts = func() (Self, string, error) { return self, "http://10.20.0.1:9081/client/v1/direct", factsErr }
	g.next = []Outcome{listOf(pNAS)}
	g.step(0)
	c := g.conn()
	if c == nil || len(*made) != 1 {
		t.Fatal("先续上名单、建好 awg1")
	}
	factsErr = errors.New("档案的 awg.address 无效")
	g.step(time.Second)
	if !c.closed || !(*made)[0].closed || len(g.r.sessions) != 0 {
		t.Fatalf("档案出错第一步就撤：口关了 %v、awg1 拆了 %v、会话 %d 个", c.closed, (*made)[0].closed, len(g.r.sessions))
	}
	st := g.r.Status()
	if st.Coord || st.Iface != "" || len(st.Peers) != 0 || !strings.Contains(st.List, "awg.address") {
		t.Fatalf("状态和实际一致：%+v", st)
	}
	for i := 0; i < 60; i++ { // 一直出错 15 分钟：一直撤着
		g.step(DefaultPoll)
	}
	if len(g.conns) != 1 || len(*made) != 1 {
		t.Fatal("档案一直出错：不再开口、不再建 awg1")
	}
	factsErr = nil
	g.next = []Outcome{listOf(pNAS)}
	g.step(time.Second)
	if len(*made) != 2 || g.conn() == c {
		t.Fatal("档案好了马上重新取、重新建")
	}
}

// TestRunnerSetPeersFailsNoChurn（审查低 3）：awg1 配不上对端时拆掉、记下原因，名单不变就不反复建拆；名单变了再试。
func TestRunnerSetPeersFailsNoChurn(t *testing.T) {
	g := newRig(t)
	var made []*badAwg1
	g.r.Awg1 = func(Self) (Awg1, error) { b := &badAwg1{}; made = append(made, b); return b, nil }
	g.next = []Outcome{listOf(pNAS), listOf(pNAS), listOf(pNAS), listOf(pNAS, pPi)}
	g.step(0)
	g.step(DefaultPoll)
	g.step(DefaultPoll)
	if len(made) != 1 || !made[0].closed {
		t.Fatalf("配不上：拆掉，名单不变不再建（建了 %d 次）", len(made))
	}
	if st := g.r.Status(); !strings.Contains(st.IfaceErr, "配不上") {
		t.Fatalf("状态里写原因：%+v", st)
	}
	g.step(DefaultPoll)
	if len(made) != 2 {
		t.Fatalf("名单变了再试（建了 %d 次）", len(made))
	}
	n := 0
	for _, l := range g.logs {
		if strings.Contains(l, "配不上") {
			n++
		}
	}
	if n != 1 {
		t.Fatalf("同样的错只记一行，记了 %d 行", n)
	}
}

type badAwg1 struct{ closed bool }

func (b *badAwg1) SetPeers([]Peer) error    { return errors.New("配不上：UAPI 回了错") }
func (b *badAwg1) Close()                   { b.closed = true }
func (b *badAwg1) Name() string             { return "awg1" }
func (b *badAwg1) Handshake(Peer) time.Time { return time.Time{} }
func (b *badAwg1) Paths() Paths             { return &fakePaths{} }

// TestRunnerAwg1Retries（审查低 4）：建 awg1 失败后名单不变也隔 Awg1Retry 再试一次（ip 一时超时这类），同样的错照旧只记一行。
func TestRunnerAwg1Retries(t *testing.T) {
	g := newRig(t)
	_, fail, calls := withAwg1(g)
	*fail = errors.New("ip: 超时")
	for i := 0; i < 40; i++ {
		g.next = append(g.next, listOf(pNAS))
	}
	g.step(0)
	for el := DefaultPoll; el < Awg1Retry; el += DefaultPoll {
		g.step(DefaultPoll)
	}
	if *calls != 1 {
		t.Fatalf("没到 %v 不再试：试了 %d 次", Awg1Retry, *calls)
	}
	g.step(DefaultPoll)
	if *calls != 2 {
		t.Fatalf("到了 %v 再试：试了 %d 次", Awg1Retry, *calls)
	}
	*fail = nil
	for el := time.Duration(0); el <= Awg1Retry; el += DefaultPoll {
		g.step(DefaultPoll)
	}
	if *calls != 3 || g.r.Status().Iface != "awg1" || g.r.Status().IfaceErr != "" {
		t.Fatalf("好了就建上：试了 %d 次，%+v", *calls, g.r.Status())
	}
	n := 0
	for _, l := range g.logs {
		if strings.Contains(l, "ip: 超时") {
			n++
		}
	}
	if n != 1 {
		t.Fatalf("同样的错只记一行，记了 %d 行", n)
	}
}

// TestRunnerAwg1BuildUnlocked（审查低 5）：建 awg1（跑 ip、ifconfig，最长 15 秒）时不拿着 r.mu：
// moonsage status、协调口收包照常；建的时候断开了（link down），建好的不装上、马上拆。
func TestRunnerAwg1BuildUnlocked(t *testing.T) {
	g := newRig(t)
	var paused atomic.Bool
	g.r.Paused = func() string { return map[bool]string{true: "手动断开（moonsage link down）"}[paused.Load()] }
	started, release := make(chan struct{}), make(chan struct{})
	var made []*fakeAwg1
	g.r.Awg1 = func(sf Self) (Awg1, error) {
		me := sf.Address
		close(started)
		<-release
		f := &fakeAwg1{self: me}
		made = append(made, f)
		return f, nil
	}
	g.next = []Outcome{listOf(pNAS)}
	done := make(chan struct{})
	go func() { g.r.step(context.Background()); close(done) }()
	<-started
	ok := make(chan struct{})
	go func() { g.r.Status(); g.r.handle(nasPort, "awg0", helloFrom(t, 1, 0)); close(ok) }()
	select {
	case <-ok:
	case <-time.After(2 * time.Second):
		t.Fatal("建 awg1 的时候 Status、收包卡住了：拿着锁建网卡")
	}
	paused.Store(true)
	close(release)
	<-done
	if len(made) != 1 || !made[0].closed || g.r.Status().Iface != "" {
		t.Fatalf("建的时候断开了：建好的马上拆、不装上：%+v", made)
	}
}

// TestRunnerAwg1SelfChanged（审查低 6）：本机隧道地址变了（档案换了），awg1 拆了重建，网卡和过滤层都用新地址（同一个来源）。
func TestRunnerAwg1SelfChanged(t *testing.T) {
	g := newRig(t)
	made, _, _ := withAwg1(g)
	me := self
	g.r.Facts = func() (Self, string, error) { return me, "http://10.20.0.1:9081/client/v1/direct", nil }
	g.next = []Outcome{listOf(pNAS)}
	g.step(0)
	if len(*made) != 1 || (*made)[0].self != self.Address {
		t.Fatalf("awg1 用档案里的本机地址建：%+v", *made)
	}
	me.Address = netip.MustParseAddr("10.20.0.106")
	l := listOf(pNAS)
	l.List.Address = me.Address
	g.next = []Outcome{l}
	g.step(DefaultPoll)
	if !(*made)[0].closed || len(*made) != 2 || (*made)[1].self != me.Address || len((*made)[1].sets) != 1 {
		t.Fatalf("本机地址变了：旧的拆掉、照新地址重建、配上对端：%+v", *made)
	}
}

// TestRunnerKick（审查低 7）：moonsage link down 以后马上叫醒直连那个 goroutine，awg1 马上拆，不等下一步（最多 5 秒）。
func TestRunnerKick(t *testing.T) {
	g := newRig(t)
	var paused atomic.Bool
	g.r.Paused = func() string { return map[bool]string{true: "手动断开（moonsage link down）"}[paused.Load()] }
	g.r.Clock = RealClock()
	g.r.Fetch = func(context.Context, string, Self) Outcome { return listOf(pNAS) }
	built := make(chan *fakeAwg1, 1)
	g.r.Awg1 = func(sf Self) (Awg1, error) { f := &fakeAwg1{self: sf.Address}; built <- f; return f, nil }
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	go g.r.Run(ctx)
	f := <-built
	time.Sleep(50 * time.Millisecond) // 让它进入等下一步
	paused.Store(true)
	at := time.Now()
	g.r.Kick()
	for g.r.Status().Iface != "" {
		if time.Since(at) > 500*time.Millisecond {
			t.Fatal("叫醒以后 0.5 秒还没拆 awg1")
		}
		time.Sleep(5 * time.Millisecond)
	}
	_ = f
}

// TestRunnerClosesAwg1OutsideLock（Z9d 审查低 2）：拆 awg1（Windows 上要写 WFP，最多等 5 秒）不拿着 Runner 的锁：名单撤了、
// Keep 回 false 两条路都核。
func TestRunnerClosesAwg1OutsideLock(t *testing.T) {
	for _, how := range []string{"名单撤了", "Keep 回 false"} {
		g := newRig(t)
		var made []*fakeAwg1
		held := false
		g.r.Awg1 = func(sf Self) (Awg1, error) {
			f := &fakeAwg1{self: sf.Address}
			f.onClose = func() {
				if g.r.mu.TryLock() {
					g.r.mu.Unlock()
				} else {
					held = true
				}
			}
			made = append(made, f)
			return f, nil
		}
		keepOK := true
		g.r.Keep = func(bool) bool { return keepOK }
		g.next = []Outcome{listOf(pNAS)}
		g.step(0)
		if len(made) != 1 {
			t.Fatalf("%s：该建 awg1", how)
		}
		if how == "名单撤了" {
			g.next = []Outcome{{Kind: Withdrawn, Why: "假的：撤了"}}
			g.step(DefaultPoll)
		} else {
			keepOK = false
			g.step(time.Second)
		}
		if !made[0].closed || held {
			t.Fatalf("%s：该拆、而且不拿着锁拆（拆了 %v，拿着锁 %v）", how, made[0].closed, held)
		}
	}
}

// TestRunnerKeepBeforeFetch（Z9d 审查低 4）：每一步开头先办一次 Keep，再取名单（取名单最多 10 秒，不让它拖慢补回）。
func TestRunnerKeepBeforeFetch(t *testing.T) {
	g := newRig(t)
	var order []string
	fetch := g.r.Fetch
	g.r.Fetch = func(ctx context.Context, url string, s Self) Outcome {
		order = append(order, "取名单")
		return fetch(ctx, url, s)
	}
	g.r.Keep = func(bool) bool { order = append(order, "Keep"); return true }
	g.next = []Outcome{listOf(pNAS)}
	g.step(0)
	if len(order) < 3 || order[0] != "Keep" || order[1] != "取名单" || order[len(order)-1] != "Keep" {
		t.Fatalf("先 Keep、再取名单、收尾再 Keep：%v", order)
	}
}

// TestRunnerRebuildAfterClose（Z9d 审查低 2）：锁外拆以后，本机地址变了拆了重建时，旧的拆完才建新的（Windows 上两张同一个
// 名字、同一个固定 GUID）。
func TestRunnerRebuildAfterClose(t *testing.T) {
	g := newRig(t)
	var order []string
	g.r.Awg1 = func(sf Self) (Awg1, error) {
		order = append(order, "建 "+sf.Address.String())
		f := &fakeAwg1{self: sf.Address}
		f.onClose = func() { order = append(order, "拆 "+sf.Address.String()) }
		return f, nil
	}
	me := self
	g.r.Facts = func() (Self, string, error) { return me, "http://10.20.0.1:9081/client/v1/direct", nil }
	g.next = []Outcome{listOf(pNAS)}
	g.step(0)
	me.Address = netip.MustParseAddr("10.20.0.106")
	l := listOf(pNAS)
	l.List.Address = me.Address
	g.next = []Outcome{l}
	g.step(DefaultPoll)
	want := "建 " + self.Address.String() + "，拆 " + self.Address.String() + "，建 10.20.0.106"
	if got := strings.Join(order, "，"); got != want {
		t.Fatalf("旧的拆完才建新的：%s，要 %s", got, want)
	}
}
