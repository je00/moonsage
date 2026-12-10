package direct

// 每一对的打洞（方案 Z13d：D1、D2、D4、D8、D11，I3–I7）：假收发层、假路由、假钟一步一步驱动，核状态、先后和退避。

import (
	"context"
	"errors"
	"fmt"
	"net/netip"
	"reflect"
	"strings"
	"sync"
	"testing"
	"time"

	"moonsage/client/internal/ctl"
	"moonsage/client/internal/direct/punch"
)

type fakePaths struct {
	mu      sync.Mutex
	events  *[]string
	started map[netip.Addr]int
	remote  map[netip.Addr]punch.Token
	cands   map[netip.Addr][]netip.AddrPort
	state   map[netip.Addr]punch.State
	locals  [][]netip.Addr
	stun    [][]netip.AddrPort
	nat     string // 开一轮时报的映射判定（空是还在问）
	offers  map[netip.Addr]punch.Offer
	orders  map[netip.Addr][]string // 每次 Order 交来的「先发 对端打开了」
	err     error
	notify  func()
}

func (f *fakePaths) ev(s string) {
	if f.events != nil {
		*f.events = append(*f.events, s)
	}
}

func (f *fakePaths) Start(peer netip.Addr, locals []netip.Addr, stun []netip.AddrPort) (punch.Offer, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.err != nil {
		return punch.Offer{}, f.err
	}
	if f.started == nil {
		f.started, f.state = map[netip.Addr]int{}, map[netip.Addr]punch.State{}
	}
	f.started[peer]++
	f.locals = append(f.locals, locals)
	f.stun = append(f.stun, stun)
	f.state[peer] = punch.State{Phase: punch.Pinging}
	f.ev(fmt.Sprint("start ", peer))
	o := punch.Offer{Token: punch.NewToken(), NAT: f.nat}
	for i, l := range locals {
		o.Cands = append(o.Cands, netip.AddrPortFrom(l, uint16(41100+i)))
	}
	if f.offers == nil {
		f.offers = map[netip.Addr]punch.Offer{}
	}
	f.offers[peer] = o
	delete(f.orders, peer)
	return o, nil
}

func (f *fakePaths) Offer(peer netip.Addr) punch.Offer {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.offers[peer]
}

// setOffer 改收发层此刻报出去的（STUN 问完了、发了小 TTL）。
func (f *fakePaths) setOffer(peer netip.Addr, edit func(*punch.Offer)) {
	f.mu.Lock()
	defer f.mu.Unlock()
	o := f.offers[peer]
	o.Cands = append([]netip.AddrPort(nil), o.Cands...)
	edit(&o)
	f.offers[peer] = o
}

func (f *fakePaths) Order(peer netip.Addr, lead, peerOpen bool) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.orders == nil {
		f.orders = map[netip.Addr][]string{}
	}
	f.orders[peer] = append(f.orders[peer], fmt.Sprint(lead, peerOpen))
}

func (f *fakePaths) Remote(peer netip.Addr, tok punch.Token, cands []netip.AddrPort) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.remote == nil {
		f.remote, f.cands = map[netip.Addr]punch.Token{}, map[netip.Addr][]netip.AddrPort{}
	}
	f.remote[peer], f.cands[peer] = tok, cands
}

func (f *fakePaths) Stop(peer netip.Addr) {
	f.mu.Lock()
	defer f.mu.Unlock()
	delete(f.state, peer)
	f.ev(fmt.Sprint("stop ", peer))
}

func (f *fakePaths) State(peer netip.Addr) punch.State {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.state[peer]
}

func (f *fakePaths) Notify(fn func()) { f.notify = fn }

// set 改这一对的样子；验过路时 Seen 没写就照真的收发层，放验过的那条路。
func (f *fakePaths) set(peer netip.Addr, st punch.State) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if st.Phase == punch.Verified && st.Seen == nil {
		st.Seen = []netip.Addr{st.Path.Addr()}
	}
	f.state[peer] = st
}

// pairRig 是名单里只有 test-nas、建得起 awg1、路由和收发层都是假的台子。
type pairRig struct {
	*rig
	awg    *fakeAwg1
	made   int
	events []string
	routes map[netip.Addr]bool
	delErr error
	addErr error
	allow  [][]netip.Addr // 交给断网保护的 lan 表、wan 表（一次一份）
	allowW [][]netip.Addr
}

func newPairRig(t *testing.T) *pairRig {
	p := &pairRig{rig: newRig(t), routes: map[netip.Addr]bool{}}
	p.r.Awg1 = func(sf Self) (Awg1, error) {
		me := sf.Address
		p.made++
		p.awg = &fakeAwg1{self: me, hs: map[netip.Addr]time.Time{}, events: &p.events}
		return p.awg, nil
	}
	p.r.Route = func(iface string, a netip.Addr, add bool) error {
		if iface != "awg1" {
			t.Errorf("主机路由要指向直连网卡：%q", iface)
		}
		if add {
			p.events = append(p.events, fmt.Sprint("route add ", a))
			if p.addErr != nil {
				return p.addErr
			}
			p.routes[a] = true
			return nil
		}
		p.events = append(p.events, fmt.Sprint("route del ", a))
		if p.delErr != nil {
			return p.delErr
		}
		delete(p.routes, a)
		return nil
	}
	p.r.AllowOut = func(lan, wan []netip.Addr, applied func()) {
		p.allow = append(p.allow, lan)
		p.allowW = append(p.allowW, wan)
		if applied != nil {
			applied() // 假的断网保护当场换好
		}
	}
	for i := 0; i < 2000; i++ {
		p.next = append(p.next, listOf(pNAS))
	}
	return p
}

func (p *pairRig) paths() *fakePaths { return p.awg.Paths().(*fakePaths) }

// up 把 test-nas 带到直连：听到它（带令牌的 hello）→ 开一轮 → 验出路（IPv6）→ 握上手 → 加路由。
func (p *pairRig) up(t *testing.T) {
	t.Helper()
	p.step(0)
	p.r.handle(nasPort, "awg0", helloFrom(t, 1, 0))
	p.step(busyWait)
	if p.paths().started[pNAS.Address] == 0 {
		t.Fatal("听到它、它在打：本机开一轮")
	}
	if got := p.paths().remote[pNAS.Address]; got != nasTok {
		t.Fatal("对端的令牌交给收发层")
	}
	p.paths().set(pNAS.Address, punch.State{Phase: punch.Verified, Path: nasV6, RTT: 7 * time.Millisecond})
	p.step(busyWait)
	if !reflect.DeepEqual(p.awg.sets[len(p.awg.sets)-1], []netip.Addr{pNAS.Address}) {
		t.Fatalf("路验过：awg1 上配上它：%v", p.awg.sets)
	}
	if p.routes[pNAS.Address] {
		t.Fatal("没握上手不加路由")
	}
	p.awg.hs[pNAS.Address] = p.clock.wall.Add(time.Millisecond)
	p.step(busyWait)
	if !p.routes[pNAS.Address] {
		t.Fatal("握上手：加 /32 主机路由")
	}
}

// TestPairUp（D1）：听到对端、它在打 → 本机开一轮、马上发带令牌的 hello → 路验过配上 awg1 → 握上手加路由；状态里写走直连、IPv6。
func TestPairUp(t *testing.T) {
	p := newPairRig(t)
	p.step(0)
	p.conn().take()
	p.r.handle(nasPort, "awg0", helloFrom(t, 1, 0))
	p.step(busyWait)
	var ours Hello
	for _, s := range p.conn().take() {
		if h, err := DecodeHello(s.b, self); err == nil && !h.Token.IsZero() {
			ours = h
		}
	}
	if ours.Token.IsZero() || len(ours.V6) != 1 || len(ours.V4) != 1 {
		t.Fatalf("开一轮马上发 hello，带本机这一轮的令牌和候选：%+v", ours)
	}
	if l := p.paths().locals[0]; len(l) != 2 || l[0] != a("2001:db8:5::5") || l[1] != a("192.168.0.5") {
		t.Fatalf("收发层拿到本机候选（IPv6 在前）：%v", l)
	}
	if len(p.allow) == 0 || !reflect.DeepEqual(p.allow[len(p.allow)-1], []netip.Addr{nasV4.Addr(), nasV6.Addr()}) {
		t.Fatalf("对端的候选交给断网保护：%v", p.allow)
	}
	if st := p.r.Status().Peers[0]; st.Path != ctl.DirectTrying {
		t.Fatalf("在打：%+v", st)
	}
	p.paths().set(pNAS.Address, punch.State{Phase: punch.Verified, Path: nasV6, RTT: 7 * time.Millisecond})
	p.step(busyWait)
	if st := p.r.Status().Peers[0]; st.Path != ctl.DirectShaking || st.Via != ctl.DirectViaIPv6 {
		t.Fatalf("在握手：%+v", st)
	}
	p.awg.hs[pNAS.Address] = p.clock.wall.Add(time.Millisecond)
	p.step(busyWait)
	st := p.r.Status().Peers[0]
	if st.Path != ctl.DirectUp || st.Via != ctl.DirectViaIPv6 || st.DirectRTTms != 7 || !p.routes[pNAS.Address] {
		t.Fatalf("直连：%+v %v", st, p.routes)
	}
	// 本机 10.20.0.105 比 test-nas 大：是应答的那头，配上 awg1 时不开保活（不发起握手），握上手以后再开（同一个对端只改保活）
	want := []string{"start 10.20.0.103", "set [10.20.0.103]", "set [10.20.0.103]", "route add 10.20.0.103"}
	if got := p.events[len(p.events)-4:]; !reflect.DeepEqual(got, want) {
		t.Fatalf("先后：%v", p.events)
	}
	if ka := p.awg.kas; len(ka) < 2 || ka[len(ka)-2][0] || !ka[len(ka)-1][0] {
		t.Fatalf("保活：握手前关、握上以后开：%v", ka)
	}
}

// TestPairOldHandshakeNotEnough：awg1 上的握手时刻要晚于这次配上它（上一回直连留下的握手不算）。
func TestPairOldHandshakeNotEnough(t *testing.T) {
	p := newPairRig(t)
	p.step(0)
	p.r.handle(nasPort, "awg0", helloFrom(t, 1, 0))
	p.step(busyWait)
	p.awg.hs[pNAS.Address] = p.clock.wall.Add(-time.Minute)
	p.paths().set(pNAS.Address, punch.State{Phase: punch.Verified, Path: nasV6})
	p.step(busyWait)
	p.step(busyWait)
	if p.routes[pNAS.Address] {
		t.Fatal("旧的握手不算：不加路由")
	}
}

// TestPairWithdrawOrder（I4、D3）：直连中探测连丢 → 先撤路由、再从 awg1 删掉、再关套接字；马上开下一轮。
func TestPairWithdrawOrder(t *testing.T) {
	p := newPairRig(t)
	p.up(t)
	p.step(punch.RoundLen) // 直连用了一阵（这一轮开了 12 秒以上）
	p.events = nil
	p.paths().set(pNAS.Address, punch.State{Phase: punch.Lost})
	p.step(busyWait)
	want := []string{"route del 10.20.0.103", "set []", "stop 10.20.0.103"}
	if !reflect.DeepEqual(p.events[:3], want) {
		t.Fatalf("退路的先后：%v", p.events)
	}
	if p.routes[pNAS.Address] {
		t.Fatal("路由撤了")
	}
	p.step(0) // 撤完叫醒自己，下一步就开（同一步里不开：撤的那几样在锁外办完以前，新套接字会被关掉）
	if len(p.events) != 4 || p.events[3] != "start 10.20.0.103" {
		t.Fatalf("断了马上试下一轮：%v", p.events)
	}
	if st := p.r.Status().Peers[0]; st.Path != ctl.DirectTrying {
		t.Fatalf("状态：%+v", st)
	}
}

// TestPairListWithdraw（D4、I4）：直连中名单里没它了 → 撤路由、删对端、关套接字；名单撤空 → 拆 awg1。
func TestPairListWithdraw(t *testing.T) {
	p := newPairRig(t)
	p.up(t)
	p.events = nil
	p.next = []Outcome{listOf(pPi), {Kind: Withdrawn, Why: "VPS 回了 404"}}
	p.step(DefaultPoll)
	want := []string{"route del 10.20.0.103", "set []", "stop 10.20.0.103"}
	if !reflect.DeepEqual(p.events, want) {
		t.Fatalf("出了名单：%v", p.events)
	}
	p.step(DefaultPoll)
	if !p.awg.closed {
		t.Fatal("名单撤了：拆 awg1")
	}
	if len(p.allow) == 0 || len(p.allow[len(p.allow)-1]) != 0 || len(p.allowW[len(p.allowW)-1]) != 0 {
		t.Fatalf("断网保护那两张表清空：%v %v", p.allow, p.allowW)
	}
}

// TestPairPausedAndKeyChange（D11）：手动断开 → awg1 整张拆（路由跟着没）；换了钥匙的对端照出了名单撤。
func TestPairPausedAndKeyChange(t *testing.T) {
	p := newPairRig(t)
	p.up(t)
	p.events = nil
	nk := pNAS
	nk.PublicKey = [32]byte{7}
	p.next = []Outcome{listOf(nk)}
	p.step(DefaultPoll)
	if len(p.events) < 3 || p.events[0] != "route del 10.20.0.103" || p.events[2] != "stop 10.20.0.103" {
		t.Fatalf("换了钥匙：%v", p.events)
	}
	p.paused = true
	p.step(time.Second)
	if !p.awg.closed {
		t.Fatal("断开：拆 awg1")
	}
}

// TestPairPeerRestarted：对端换了一轮（令牌变了、或不打了）→ 这头马上撤，跟着它开新的一轮。
func TestPairPeerRestarted(t *testing.T) {
	p := newPairRig(t)
	p.up(t)
	p.step(punch.RoundLen)
	p.events = nil
	p.r.handle(nasPort, "awg0", helloTok(t, 2, 0, punch.Token{5}, nasV6))
	p.step(busyWait)
	p.step(0)
	if len(p.events) < 4 || p.events[0] != "route del 10.20.0.103" || p.events[3] != "start 10.20.0.103" {
		t.Fatalf("对端换了一轮：%v", p.events)
	}
	if p.paths().remote[pNAS.Address] != (punch.Token{5}) {
		t.Fatal("新一轮用对端的新令牌")
	}
	// 同样的 hello 再来（隔 30 秒的那种）：不算换了一轮
	p.paths().set(pNAS.Address, punch.State{Phase: punch.Verified, Path: nasV6})
	p.step(busyWait)
	p.awg.hs[pNAS.Address] = p.clock.wall.Add(time.Millisecond)
	p.step(busyWait)
	p.events = nil
	p.r.handle(nasPort, "awg0", helloTok(t, 3, 0, punch.Token{5}, nasV6))
	p.step(busyWait)
	if len(p.events) != 0 {
		t.Fatalf("同一轮的 hello 不该撤：%v", p.events)
	}
}

// TestPairBackoff（D8）：一轮一轮都没打通：前 4 轮接着来，之后隔 2、5、15、30、30 分钟。
func TestPairBackoff(t *testing.T) {
	p := newPairRig(t)
	p.step(0)
	p.r.handle(nasPort, "awg0", helloFrom(t, 1, 0))
	var starts []time.Duration
	t0 := p.clock.mono
	last := 0
	for el := time.Duration(0); el < 90*time.Minute; el += time.Second {
		if el%(20*time.Second) == 0 { // 对端一直在（每 20 秒一个 hello，同一个令牌）
			p.r.handle(nasPort, "awg0", helloFrom(t, uint32(el/time.Second)+2, 0))
		}
		p.step(time.Second)
		if n := p.paths().started[pNAS.Address]; n != last {
			last = n
			starts = append(starts, p.clock.mono-t0)
		}
		if p.paths().State(pNAS.Address).Phase == punch.Pinging && p.clock.mono-t0-starts[len(starts)-1] >= punch.RoundLen {
			p.paths().set(pNAS.Address, punch.State{Phase: punch.Failed})
		}
	}
	var gaps []time.Duration
	for i := 1; i < len(starts); i++ {
		gaps = append(gaps, (starts[i] - starts[i-1] - punch.RoundLen).Round(time.Minute))
	}
	want := []time.Duration{0, 0, 0, 2 * time.Minute, 5 * time.Minute, 15 * time.Minute, 30 * time.Minute}
	if len(gaps) < len(want) || !reflect.DeepEqual(gaps[:len(want)], want) {
		t.Fatalf("两轮之间（去掉一轮的 12 秒）：%v", gaps)
	}
	if st := p.r.Status().Peers[0]; st.Fails < 7 || st.Retry.IsZero() {
		t.Fatalf("状态里写连着几轮没打通、下一轮什么时候：%+v", st)
	}
}

// TestPairJoinOnPeerRound（D8「任一头候选变了马上从头来」）：退避中对端开了新的一轮 → 马上跟上；
// 对端再怎么频繁换令牌，本机一轮（12 秒）最多开一次（I9：作恶的对端不能让本机不停地打）。
func TestPairJoinOnPeerRound(t *testing.T) {
	p := newPairRig(t)
	p.step(0)
	p.r.handle(nasPort, "awg0", helloFrom(t, 1, 0))
	p.step(busyWait)
	for i := 0; i < 4; i++ { // 4 轮没打通，进退避
		p.paths().set(pNAS.Address, punch.State{Phase: punch.Failed})
		p.step(busyWait)
		p.step(punch.RoundLen) // 一轮 12 秒
	}
	n := p.paths().started[pNAS.Address]
	if n != 4 || p.paths().State(pNAS.Address).Phase != punch.Idle {
		t.Fatalf("前 4 轮接着来，之后退避：开了 %d 轮，%v", n, p.paths().State(pNAS.Address))
	}
	p.step(time.Minute)
	if p.paths().started[pNAS.Address] != n {
		t.Fatal("退避中不开")
	}
	for i := 0; i < 20; i++ { // 对端每秒换一次令牌
		p.r.handle(nasPort, "awg0", helloTok(t, uint32(10+i), 0, punch.Token{byte(i + 1)}, nasV6))
		p.step(time.Second)
		if p.paths().State(pNAS.Address).Phase == punch.Pinging {
			p.paths().set(pNAS.Address, punch.State{Phase: punch.Failed})
		}
	}
	if got := p.paths().started[pNAS.Address] - n; got < 1 || got > 2 {
		t.Fatalf("对端开新一轮：跟上，20 秒里最多 2 次：开了 %d 次", got)
	}
}

// TestPairHandshakeTimeout：路验过、配上 awg1，10 秒没握上手 → 照退路撤，算一轮没打通。
func TestPairHandshakeTimeout(t *testing.T) {
	p := newPairRig(t)
	p.step(0)
	p.r.handle(nasPort, "awg0", helloFrom(t, 1, 0))
	p.step(busyWait)
	p.paths().set(pNAS.Address, punch.State{Phase: punch.Verified, Path: nasV4})
	p.step(busyWait)
	p.events = nil
	p.step(HandshakeWait)
	if len(p.events) < 2 || p.events[0] != "set []" || p.events[1] != "stop 10.20.0.103" {
		t.Fatalf("握不上手：删对端、关套接字（没加过路由不撤）：%v", p.events)
	}
	if st := p.r.Status().Peers[0]; st.Fails != 1 {
		t.Fatalf("算一轮没打通：%+v", st)
	}
}

// TestPairNotHeard：名单里有、但听不到它（没装新版、不在线）：不开打，不往外发包。
func TestPairNotHeard(t *testing.T) {
	p := newPairRig(t)
	for i := 0; i < 10; i++ {
		p.step(DefaultPoll)
	}
	if p.awg == nil || p.paths().started[pNAS.Address] != 0 {
		t.Fatal("听不到它不开打")
	}
	// 听到了、可它不在打（旧消息、没令牌）：本机先开（它听到后跟上）
	p.r.handle(nasPort, "awg0", helloTok(t, 1, 0, punch.Token{}))
	p.step(busyWait)
	if p.paths().started[pNAS.Address] != 1 {
		t.Fatal("听到它：本机开一轮")
	}
	if len(p.paths().remote) != 0 {
		t.Fatal("它没给令牌：先不交给收发层")
	}
}

// TestPairRouteDelFails：撤路由失败 → 整张 awg1 拆掉（系统跟着撤它的路由，包全回 awg0）。
func TestPairRouteDelFails(t *testing.T) {
	p := newPairRig(t)
	p.up(t)
	p.delErr = errors.New("ip: 超时")
	p.paths().set(pNAS.Address, punch.State{Phase: punch.Lost})
	p.step(busyWait)
	if !p.awg.closed {
		t.Fatal("撤不掉路由：拆 awg1")
	}
	if st := p.r.Status(); st.Iface != "" || !strings.Contains(st.IfaceErr, "超时") {
		t.Fatalf("状态：%+v", st)
	}
}

// TestPairRouteAddFails：加不上路由 → 下一步照退路撤。
func TestPairRouteAddFails(t *testing.T) {
	p := newPairRig(t)
	p.step(0)
	p.r.handle(nasPort, "awg0", helloFrom(t, 1, 0))
	p.step(busyWait)
	p.paths().set(pNAS.Address, punch.State{Phase: punch.Verified, Path: nasV6})
	p.step(busyWait)
	p.addErr = errors.New("RTNETLINK answers: No such device")
	p.awg.hs[pNAS.Address] = p.clock.wall.Add(time.Millisecond)
	p.step(busyWait)
	p.events = nil
	p.step(busyWait)
	if len(p.events) < 3 || p.events[0] != "route del 10.20.0.103" || p.events[1] != "set []" {
		t.Fatalf("加不上路由：撤：%v", p.events)
	}
}

// TestPairNoLocals：本机没有候选（没有全局 IPv6、没有私网地址）：开不了打，记一行，1 分钟后再试。
func TestPairNoLocals(t *testing.T) {
	p := newPairRig(t)
	p.r.Local = func() ([]AddrInfo, error) { return nil, nil }
	p.step(0)
	p.paths().err = errors.New("本机没有能用的候选地址")
	p.r.handle(nasPort, "awg0", helloFrom(t, 1, 0))
	for i := 0; i < 50; i++ {
		p.step(busyWait)
	}
	n := 0
	for _, l := range p.logs {
		if strings.Contains(l, "没有能用的候选") {
			n++
		}
	}
	if n != 1 {
		t.Fatalf("记一行：%d", n)
	}
}

// TestHostRoutes：主机路由的命令（Linux ip，macOS route）。
func TestHostRoutes(t *testing.T) {
	var got []string
	var out []byte
	var fail error
	run := func(_ context.Context, name string, args ...string) ([]byte, error) {
		got = append(got, name+" "+strings.Join(args, " "))
		return out, fail
	}
	nas := pNAS.Address
	HostRoutes("linux", run)("moonsage-p2p", nas, true)
	HostRoutes("linux", run)("moonsage-p2p", nas, false)
	HostRoutes("darwin", run)("utun7", nas, true)
	HostRoutes("darwin", run)("utun7", nas, false)
	want := []string{
		"ip -4 route replace 10.20.0.103/32 dev moonsage-p2p",
		"ip -4 route del 10.20.0.103/32 dev moonsage-p2p",
		"route -q -n add -inet 10.20.0.103/32 -interface utun7",
		"route -q -n delete -inet 10.20.0.103/32 -interface utun7",
	}
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("%q", got)
	}
	got, out, fail = nil, []byte("route: writing to routing socket: File exists"), errors.New("exit 1")
	HostRoutes("darwin", run)("utun7", nas, true)
	if len(got) != 2 || !strings.Contains(got[1], "change") {
		t.Fatalf("已经有一条：改成指向这张：%q", got)
	}
	out = []byte("RTNETLINK answers: No such process")
	if err := HostRoutes("linux", run)("moonsage-p2p", nas, false); err != nil {
		t.Fatal("本来就没有：不算错")
	}
	if err := HostRoutes("linux", run)("", nas, true); err == nil {
		t.Fatal("没有网卡名要报错")
	}
}

// TestPairLocalCandsChanged（D8「任一头候选变了马上重来」）：退避中本机换了网（候选变了）→ 不等退避，马上开一轮。
func TestPairLocalCandsChanged(t *testing.T) {
	p := newPairRig(t)
	p.step(0)
	p.r.handle(nasPort, "awg0", helloFrom(t, 1, 0))
	p.step(busyWait)
	for i := 0; i < 4; i++ {
		p.paths().set(pNAS.Address, punch.State{Phase: punch.Failed})
		p.step(busyWait)
		p.step(punch.RoundLen) // 一轮 12 秒
	}
	n := p.paths().started[pNAS.Address]
	p.step(30 * time.Second)
	if p.paths().started[pNAS.Address] != n {
		t.Fatal("退避中、候选没变：不开")
	}
	p.r.Local = func() ([]AddrInfo, error) {
		return []AddrInfo{{Iface: "en0", Up: true, Addr: a("2001:db8:7::7")}}, nil
	}
	p.step(gatherEvery - time.Second)
	p.r.handle(nasPort, "awg0", helloFrom(t, 2, 0)) // 对端还在（同一个令牌，不算它换了一轮）
	p.step(time.Second)
	p.step(0)
	if p.paths().started[pNAS.Address] != n+1 {
		t.Fatal("候选变了：马上开一轮")
	}
}

// TestRunnerKeep：每一步告诉平台此刻有没有 awg1（Linux 靠它在 awg1 建着时把 awg0 的 rp_filter 设宽松，拆了改回）。
func TestRunnerKeep(t *testing.T) {
	p := newPairRig(t)
	var got []bool
	p.r.Keep = func(on bool) bool { got = append(got, on); return true }
	p.step(0)
	if len(got) == 0 || !got[len(got)-1] {
		t.Fatalf("建了 awg1：%v", got)
	}
	p.paused = true
	p.step(time.Second)
	if got[len(got)-1] {
		t.Fatalf("断开、拆了 awg1：%v", got)
	}
}

// TestRunnerKeepFails（Z9 D11 的 B，主线 11-19）：awg1 建着、平台设置补不上（Keep 回 false）：拆掉 awg1，记下错，
// 名单没变、没到 Awg1Retry 不再建；到了再建。
func TestRunnerKeepFails(t *testing.T) {
	p := newPairRig(t)
	ok := true
	p.r.Keep = func(bool) bool { return ok }
	p.step(0)
	if p.r.awg1 == nil {
		t.Fatal("名单不空，该建 awg1")
	}
	ok = false
	p.step(time.Second)
	if p.r.awg1 != nil || p.r.awg1Err == "" {
		t.Fatalf("补不上该拆 awg1、记下错：awg1=%v err=%q", p.r.awg1, p.r.awg1Err)
	}
	ok = true
	p.step(2 * time.Second)
	if p.r.awg1 != nil {
		t.Fatal("没到 Awg1Retry 不该再建")
	}
	p.step(2*time.Second + Awg1Retry)
	if p.r.awg1 == nil {
		t.Fatal("到了 Awg1Retry 该再建")
	}
}

// TestHelloBackoff（实验台 D1，11-18）：还没听到对方时 hello 隔 2、4、8、16 秒、之后 30 秒发；起来那一刻 awg0 还没握上手，
// 第一个 hello 会丢，不退避就要等对方 30 秒一次的 hello 才接上。听到以后照旧 30 秒一次。
func TestHelloBackoff(t *testing.T) {
	g := newRig(t)
	g.next = []Outcome{listOf(pNAS)}
	g.step(0)
	var at []time.Duration
	t0 := g.clock.mono
	for i := 0; i < 70; i++ {
		if len(g.conn().take()) > 0 {
			at = append(at, g.clock.mono-t0)
		}
		g.step(time.Second)
	}
	want := []time.Duration{0, 2 * time.Second, 6 * time.Second, 14 * time.Second, 30 * time.Second, 60 * time.Second}
	if !reflect.DeepEqual(at, want) {
		t.Fatalf("没回音时发 hello 的时刻：%v", at)
	}
	g.r.handle(nasPort, "awg0", helloFrom(t, 1, 0))
	g.conn().take()
	var after []time.Duration
	for i := 0; i < 70; i++ {
		g.step(time.Second)
		if len(g.conn().take()) > 0 {
			after = append(after, g.clock.mono-t0)
		}
	}
	if len(after) != 2 || after[1]-after[0] != HelloEvery {
		t.Fatalf("听到以后 30 秒一个：%v", after)
	}
}

// TestPairStartRateLimited（审查顾问 11-18，实验台 D6 和 z8-mac 的日志：「对端换了一轮」每秒一条）：不管哪条路来的
// （对端换了一轮、探测连丢、退避到点、跟上），一对设备一轮 12 秒内最多开一次。作恶的对端每秒换令牌，本机也只是 12 秒重开一次。
func TestPairStartRateLimited(t *testing.T) {
	p := newPairRig(t)
	p.up(t)
	n := p.paths().started[pNAS.Address]
	for i := 0; i < 24; i++ { // 24 秒里对端每秒换一个令牌
		p.r.handle(nasPort, "awg0", helloTok(t, uint32(10+i), 0, punch.Token{byte(i + 1)}, nasV6))
		p.step(time.Second)
		if p.paths().State(pNAS.Address).Phase == punch.Pinging { // 每轮都马上验出路、握上手：最容易被一轮轮重开的样子
			p.paths().set(pNAS.Address, punch.State{Phase: punch.Verified, Path: nasV6})
			p.step(0)
			p.awg.hs[pNAS.Address] = p.clock.wall.Add(time.Millisecond)
			p.step(0)
		}
	}
	if got := p.paths().started[pNAS.Address] - n; got > 2 {
		t.Fatalf("24 秒里重开了 %d 轮（一轮 12 秒内最多一次）", got)
	}
}

// TestPairDroppedNoSameStepStart（Z13d 审查低 5）：对端换了钥匙，旧会话进了待撤的那一批；新会话刚好在同一步里听到了 hello。
// 这一步不许给同一个地址开新的一轮：锁外办「关套接字」时会用同一个地址把新开的也关掉。下一步再开，关在开之前。
func TestPairDroppedNoSameStepStart(t *testing.T) {
	p := newPairRig(t)
	p.up(t)
	p.step(punch.RoundLen)
	old := p.r.sessions[pNAS.Address]
	nk := pNAS
	nk.PublicKey = [32]byte{7}
	p.r.mu.Lock()
	p.r.book.Apply(listOf(nk), p.clock) // 名单换了钥匙
	p.r.syncSessionsLocked([]Peer{nk})  // 旧的进 dropped
	ns := p.r.sessions[pNAS.Address]
	ns.heard, ns.heardAt = true, p.clock.mono // 新会话刚好听到了 hello
	ns.peerTok, ns.peerCands, ns.peerNew = punch.Token{8}, []netip.AddrPort{nasV6}, true
	pl := p.r.planPairsLocked(self.Address, p.clock.mono)
	p.r.mu.Unlock()
	if old == ns || len(pl.stop) != 1 || pl.stop[0] != pNAS.Address {
		t.Fatalf("旧会话该撤：%+v", pl)
	}
	if ns.ph != phIdle {
		t.Fatal("同一步里不给同一个地址开新的一轮")
	}
	p.events = nil
	res := p.r.runPlan(pl)
	p.r.mu.Lock()
	p.r.applyPlanLocked(pl, res, p.clock.mono)
	p.r.mu.Unlock()
	p.next = nil
	for i := 0; i < 10; i++ {
		p.next = append(p.next, listOf(nk)) // 名单里就是换了钥匙的那份
	}
	p.step(0)
	want := []string{"route del 10.20.0.103", "set []", "stop 10.20.0.103", "start 10.20.0.103"}
	if len(p.events) < 4 || !reflect.DeepEqual(p.events[:4], want) {
		t.Fatalf("先关后开：%v", p.events)
	}
}

// TestPairInitiator（Z13d，查偶发红找到的）：路验过、配上 awg1 时只让隧道地址小的那头开保活（马上发起握手），另一头只应答；
// 两头同时发起握手会互相盖掉，偶尔一头的会话对不上、要等 5–15 秒。
func TestPairInitiator(t *testing.T) {
	p := newPairRig(t)
	pLow := Peer{Name: "low", Address: netip.MustParseAddr("10.20.0.200"), PublicKey: [32]byte{3}} // 比本机 .105 大：本机发起
	p.next = nil
	for i := 0; i < 20; i++ {
		p.next = append(p.next, listOf(pLow))
	}
	p.step(0)
	low := netip.AddrPortFrom(pLow.Address, CoordPort)
	p.r.handle(low, "awg0", helloTok(t, 1, 0, punch.Token{4}, nasV6))
	p.step(busyWait)
	p.paths().set(pLow.Address, punch.State{Phase: punch.Verified, Path: nasV6})
	p.step(busyWait)
	if ka := p.awg.kas; len(ka) == 0 || !ka[len(ka)-1][0] {
		t.Fatalf("本机地址小：配上就开保活、发起握手：%v", ka)
	}
}

// TestPairResponderFallback：应答的那头（本机地址大）配上对端以后 RespondAfter 还没握上手，就自己开保活发起握手
// （发起那头先配上时，它的头一个发起被这头丢了，要等 AWG 5 秒重试）。
func TestPairResponderFallback(t *testing.T) {
	p := newPairRig(t)
	p.step(0)
	p.r.handle(nasPort, "awg0", helloFrom(t, 1, 0))
	p.step(busyWait)
	p.paths().set(pNAS.Address, punch.State{Phase: punch.Verified, Path: nasV6})
	p.step(busyWait)
	if ka := p.awg.kas; ka[len(ka)-1][0] {
		t.Fatal("本机地址大：刚配上时只应答")
	}
	for i := 0; i < 4; i++ {
		p.step(busyWait)
	}
	if ka := p.awg.kas; ka[len(ka)-1][0] {
		t.Fatalf("不到 %v 还只应答：%v", RespondAfter, ka)
	}
	for i := 0; i < 6; i++ { // 兜底在 RespondAfter 到 2×RespondAfter 之间（随机抖动）
		p.step(busyWait)
	}
	if ka := p.awg.kas; !ka[len(ka)-1][0] {
		t.Fatalf("到了 2×%v 还没握上手：自己发起：%v", RespondAfter, ka)
	}
}
