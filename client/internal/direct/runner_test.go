package direct

// Runner 的离线题（方案 Z13c：取名单、协调口、hello；I2、I4、I11）：用假钟、假取名单、假协调口一步一步驱动。

import (
	"context"
	"encoding/json"
	"errors"
	"net/netip"
	"strings"
	"sync"
	"testing"
	"time"

	"moonsage/client/internal/direct/punch"
)

type sent struct {
	to netip.AddrPort
	b  []byte
}

type fakeConn struct {
	mu     sync.Mutex
	addr   netip.AddrPort
	out    []sent
	closed bool
	in     chan sent
}

func (f *fakeConn) ReadFrom(b []byte) (int, netip.AddrPort, string, error) {
	p, ok := <-f.in
	if !ok {
		return 0, netip.AddrPort{}, "", errors.New("关了")
	}
	return copy(b, p.b), p.to, "awg0", nil
}
func (f *fakeConn) WriteTo(b []byte, to netip.AddrPort) (int, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.out = append(f.out, sent{to, append([]byte(nil), b...)})
	return len(b), nil
}
func (f *fakeConn) Close() error {
	f.mu.Lock()
	defer f.mu.Unlock()
	if !f.closed {
		f.closed = true
		close(f.in)
	}
	return nil
}
func (f *fakeConn) take() []sent {
	f.mu.Lock()
	defer f.mu.Unlock()
	o := f.out
	f.out = nil
	return o
}

type rig struct {
	r         *Runner
	clock     *fakeClock
	paused    bool
	next      []Outcome // 依次交给 Fetch 的结果；用完了就一直是没续上
	fetches   int
	conns     []*fakeConn
	listenErr error
	logs      []string
}

func newRig(t *testing.T) *rig {
	g := &rig{clock: &fakeClock{wall: time.Date(2026, 11, 18, 12, 0, 0, 0, time.UTC), mono: time.Second}}
	g.r = &Runner{
		Facts: func() (Self, string, error) { return self, "http://10.20.0.1:9081/client/v1/direct", nil },
		Paused: func() string {
			if g.paused {
				return "手动断开（moonsage link down）"
			}
			return ""
		},
		Fetch: func(_ context.Context, url string, s Self) Outcome {
			g.fetches++
			if len(g.next) == 0 {
				return Outcome{Kind: NotRenewed, Why: "假的：超时"}
			}
			o := g.next[0]
			g.next = g.next[1:]
			return o
		},
		Listen: func(a netip.AddrPort) (PacketConn, error) {
			if g.listenErr != nil {
				return nil, g.listenErr
			}
			c := &fakeConn{addr: a, in: make(chan sent)}
			g.conns = append(g.conns, c)
			return c, nil
		},
		Local: func() ([]AddrInfo, error) {
			return []AddrInfo{{Iface: "en0", Up: true, Addr: a("2001:db8:5::5")}, {Iface: "en0", Up: true, Addr: a("192.168.0.5")}}, nil
		},
		Clock:  g.clock,
		Tunnel: func() string { return "awg0" },
		Log:    func(s string) { g.logs = append(g.logs, s) },
	}
	return g
}

func (g *rig) conn() *fakeConn {
	if len(g.conns) == 0 {
		return nil
	}
	return g.conns[len(g.conns)-1]
}

func (g *rig) step(d time.Duration) {
	g.clock.step(d, d)
	g.r.step(context.Background())
}

// nasTok、nasV6、nasV4 是 test-nas 这一轮报的令牌和候选。
var (
	nasTok = punch.Token{9, 9, 9, 9, 9, 9, 9, 9, 9, 9, 9, 9, 9, 9, 9, 9}
	nasV6  = netip.MustParseAddrPort("[2001:db8:9::9]:41009")
	nasV4  = netip.MustParseAddrPort("192.168.1.9:41009")
)

// helloFrom 是 test-nas 发来的一个 hello：在打（带令牌和候选）。
func helloFrom(t *testing.T, seq, ack uint32) []byte {
	return helloTok(t, seq, ack, nasTok, nasV6, nasV4)
}

func helloTok(t *testing.T, seq, ack uint32, tok punch.Token, cands ...netip.AddrPort) []byte {
	h := Hello{Seq: seq, Ack: ack, Token: tok}
	for _, c := range cands {
		if c.Addr().Is6() {
			h.V6 = append(h.V6, c)
		} else {
			h.V4 = append(h.V4, c)
		}
	}
	b, err := h.Encode()
	if err != nil {
		t.Fatal(err)
	}
	return b
}

var nasPort = netip.AddrPortFrom(netip.MustParseAddr("10.20.0.103"), CoordPort)

// TestRunnerOpensAndHellos：取到名单 → 协调口开在本机隧道地址的 9082 → 给名单里每台发 hello（没建 awg1、没在打：不带令牌和候选）。
func TestRunnerOpensAndHellos(t *testing.T) {
	g := newRig(t)
	g.next = []Outcome{renewed(t)}
	g.step(0)
	if g.fetches != 1 {
		t.Fatalf("起来马上取名单：取了 %d 次", g.fetches)
	}
	c := g.conn()
	if c == nil || c.addr != netip.AddrPortFrom(self.Address, CoordPort) {
		t.Fatalf("协调口要开在 %s:%d：%v", self.Address, CoordPort, c)
	}
	out := c.take()
	if len(out) != 2 {
		t.Fatalf("名单里两台，各发一个 hello：发了 %d 个", len(out))
	}
	for _, s := range out {
		h, err := DecodeHello(s.b, self)
		if err != nil || h.Ack != 0 || !h.Token.IsZero() || len(h.V6)+len(h.V4) != 0 {
			t.Fatalf("hello 不对：%+v %v", h, err)
		}
		if s.to.Port() != CoordPort {
			t.Fatalf("发到了 %s", s.to)
		}
	}
	// 没回应：每 HelloEvery 再发一次，不更密
	g.step(time.Second)
	if n := len(c.take()); n != 0 {
		t.Fatalf("1 秒后又发了 %d 个", n)
	}
	g.step(HelloEvery)
	if n := len(c.take()); n != 2 {
		t.Fatalf("过了 %v 该再发：发了 %d 个", HelloEvery, n)
	}
}

// TestRunnerAnswersHello：名单里的对端发来 hello → 回一个带 Ack 的；对端的候选记下；回 ack 的不再回（不来回打转）。
func TestRunnerAnswersHello(t *testing.T) {
	g := newRig(t)
	g.next = []Outcome{renewed(t)}
	g.step(0)
	c := g.conn()
	c.take()
	g.r.handle(nasPort, "awg0", helloFrom(t, 41, 0))
	out := c.take()
	if len(out) != 1 || out[0].to != nasPort {
		t.Fatalf("该回 nas 一个：%v", out)
	}
	h, _ := DecodeHello(out[0].b, self)
	if h.Ack != 41 {
		t.Fatalf("回的 Ack 是 %d，要 41", h.Ack)
	}
	g.r.handle(nasPort, "awg0", helloFrom(t, 42, 0)) // 1 秒内同一台再来：不回（每台每秒最多回一次）
	if n := len(c.take()); n != 0 {
		t.Fatalf("1 秒内回了第二次")
	}
	st := g.r.Status()
	p := findPeer(st, "test-nas")
	if p == nil || p.State != StateHeard || p.V6 != 1 || p.V4 != 1 {
		t.Fatalf("状态不对：%+v", p)
	}
	// 对端回我们的 hello（Ack 是我们发的序号）：量出往返，不再回
	g.clock.step(time.Second, time.Second)
	var ours uint32
	for _, s := range g.r.sessions {
		if s.peer.Name == "test-nas" {
			ours = s.sentSeq
		}
	}
	g.clock.step(200*time.Millisecond, 200*time.Millisecond)
	g.r.handle(nasPort, "awg0", helloFrom(t, 43, ours))
	if n := len(c.take()); n != 0 {
		t.Fatalf("对方回的 ack 不该再回")
	}
	if p := findPeer(g.r.Status(), "test-nas"); p == nil || p.RTTms <= 0 {
		t.Fatalf("没量出往返：%+v", p)
	}
}

func findPeer(s Status, name string) *PeerStatus {
	for i := range s.Peers {
		if s.Peers[i].Name == name {
			return &s.Peers[i]
		}
	}
	return nil
}

// TestRunnerIgnoresStrangers：不在名单的设备、VPS 发来别的内容、读不懂的消息：不回、不记。
func TestRunnerIgnoresStrangers(t *testing.T) {
	g := newRig(t)
	g.next = []Outcome{renewed(t)}
	g.step(0)
	c := g.conn()
	c.take()
	g.r.handle(netip.AddrPortFrom(netip.MustParseAddr("10.20.0.104"), CoordPort), "awg0", helloFrom(t, 1, 0))
	g.r.handle(netip.AddrPortFrom(self.VPS, 5555), "awg0", helloFrom(t, 1, 0))
	g.r.handle(nasPort, "awg0", []byte(`{"v":1,"t":"hello","seq":1,"v6":[],"v4":[],"x":1}`))
	if n := len(c.take()); n != 0 {
		t.Fatalf("回了 %d 个", n)
	}
	if p := findPeer(g.r.Status(), "test-nas"); p == nil || p.State == StateHeard {
		t.Fatalf("读不懂的消息不算对方在：%+v", p)
	}
}

// TestRunnerSignal：VPS 的信号让下一次取名单提前（隔满 2 秒）。
func TestRunnerSignal(t *testing.T) {
	g := newRig(t)
	g.next = []Outcome{renewed(t), renewed(t)}
	g.step(0)
	g.step(500 * time.Millisecond)
	if g.fetches != 1 {
		t.Fatal("没信号时不该这么快再取")
	}
	g.r.handle(netip.AddrPortFrom(self.VPS, 40000), "awg0", Poke)
	g.step(time.Second)
	if g.fetches != 1 {
		t.Fatal("离上次取不到 2 秒：等")
	}
	g.step(time.Second)
	if g.fetches != 2 {
		t.Fatalf("隔满 2 秒：该取了，取了 %d 次", g.fetches)
	}
}

// TestRunnerNoEndpoint：服务端没有名单口（404 当撤）→ 协调口不开（I2：和今天一样，什么都不开）；开着的关掉。
func TestRunnerNoEndpoint(t *testing.T) {
	g := newRig(t)
	g.next = []Outcome{{Kind: Withdrawn, Why: "VPS 回了 404"}}
	g.step(0)
	if g.conn() != nil {
		t.Fatal("404 时不该开协调口")
	}
	g.next = []Outcome{renewed(t), {Kind: Withdrawn, Why: "VPS 回了 404"}}
	g.step(DefaultPoll)
	c := g.conn()
	if c == nil || c.closed {
		t.Fatal("取到名单该开协调口")
	}
	g.step(DefaultPoll)
	if !c.closed {
		t.Fatal("撤了要关协调口")
	}
	if st := g.r.Status(); st.Coord || len(st.Peers) != 0 || !strings.Contains(st.List, "404") {
		t.Fatalf("状态不对：%+v", st)
	}
}

// TestRunnerNotRenewedKeepsGoing（主线 11-18）：一直 503（没续上）不撤也不延期：5 分钟内照旧协调，
// 到第 5 分钟撤掉对端、不再发 hello；协调口留着收信号（服务端有名单口，只是暂时取不到）。
func TestRunnerNotRenewedKeepsGoing(t *testing.T) {
	g := newRig(t)
	g.next = []Outcome{renewed(t)} // 之后一直是没续上
	g.step(0)
	c := g.conn()
	for i := 0; i < 19; i++ { // 每 15 秒取一次，取到 4 分 45 秒
		g.step(DefaultPoll)
	}
	if len(g.r.Status().Peers) != 2 || c.closed {
		t.Fatal("5 分钟内照旧")
	}
	g.step(DefaultPoll) // 第 5 分钟
	if st := g.r.Status(); len(st.Peers) != 0 || c.closed || !st.Coord {
		t.Fatalf("到第 5 分钟撤对端、协调口留着：%+v", st)
	}
	c.take()
	g.step(HelloEvery)
	if n := len(c.take()); n != 0 {
		t.Fatalf("撤了以后还发了 %d 个 hello", n)
	}
}

// TestRunnerPaused：手动断开（moonsage link down）→ 不取名单、关协调口、对端全撤；接上以后重新取。
func TestRunnerPaused(t *testing.T) {
	g := newRig(t)
	g.next = []Outcome{renewed(t), renewed(t)}
	g.step(0)
	c := g.conn()
	g.paused = true
	g.step(DefaultPoll)
	if g.fetches != 1 || !c.closed || len(g.r.Status().Peers) != 0 {
		t.Fatalf("断开期间：不取、关口、全撤（取了 %d 次，口关了 %v）", g.fetches, c.closed)
	}
	g.paused = false
	g.step(time.Second)
	if g.fetches != 2 || g.conn() == c || g.conn().closed {
		t.Fatalf("接上以后马上重新取、重新开口（取了 %d 次）", g.fetches)
	}
}

// TestRunnerListenFails：协调口开不了（隧道地址还没配上）→ 记一行，下一步再试，不退出。
func TestRunnerListenFails(t *testing.T) {
	g := newRig(t)
	g.next = []Outcome{renewed(t)}
	g.listenErr = errors.New("can't assign requested address")
	g.step(0)
	g.step(time.Second)
	if g.conn() != nil {
		t.Fatal("开不了还有口")
	}
	n := 0
	for _, l := range g.logs {
		if strings.Contains(l, "协调口") {
			n++
		}
	}
	if n != 1 {
		t.Fatalf("开不了只记一行，记了 %d 行：%v", n, g.logs)
	}
	g.listenErr = nil
	g.step(time.Second)
	if g.conn() == nil {
		t.Fatal("能开了就开")
	}
}

// TestRunnerStatusDoesNotLeak：状态里只有名字、地址、状态、个数和往返，不出对端的候选地址、钥匙。
func TestRunnerStatusDoesNotLeak(t *testing.T) {
	g := newRig(t)
	g.next = []Outcome{renewed(t)}
	g.step(0)
	g.r.handle(nasPort, "awg0", helloFrom(t, 1, 0))
	b, _ := json.Marshal(g.r.Status())
	s := string(b)
	for _, bad := range []string{"2001:db8:9::9", "192.168.1.9", key(1)} {
		if strings.Contains(s, bad) {
			t.Fatalf("状态里出现了 %s：%s", bad, s)
		}
	}
}

// TestRunnerPausedWhy（Z9e，主线 11-20 批的）：直连那句照 daemon 给的原因说。手动断开那格的字和以前一样（NAS、macOS 只会走这格）；
// 网卡没起来（Windows 上隧道地址被别的网卡占着）时说网卡没起来，不说手动断开。
func TestRunnerPausedWhy(t *testing.T) {
	for _, c := range []struct{ why, want string }{
		{"手动断开（moonsage link down）", "手动断开（moonsage link down）：不取名单、不协调"},
		{"网卡没起来（10.99.0.2 被网卡 awgA 占着）", "网卡没起来（10.99.0.2 被网卡 awgA 占着）：不取名单、不协调"},
	} {
		g := newRig(t)
		g.next = []Outcome{renewed(t)}
		g.step(0)
		g.r.Paused = func() string { return c.why }
		g.step(DefaultPoll)
		if got := g.r.Status().List; got != c.want {
			t.Errorf("直连那句：%q，要 %q", got, c.want)
		}
		if strings.Contains(c.want, "网卡没起来") && strings.Contains(g.r.Status().List, "link down") {
			t.Errorf("网卡没起来时不说手动断开：%q", g.r.Status().List)
		}
	}
}
