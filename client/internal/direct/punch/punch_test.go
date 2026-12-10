package punch

// 收发层的离线题（方案 Z13d：D2、D7、D9、I5、I7、I9）：真套接字开在回环上（127.0.0.1、::1），节奏调快。

import (
	"bytes"
	"errors"
	"net"
	"net/netip"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/amnezia-vpn/amneziawg-go/conn"
)

func fast() Config {
	return Config{PingEvery: 20 * time.Millisecond, RoundLen: 2 * time.Second, MaxPerAddr: 50,
		ProbeEvery: 50 * time.Millisecond} // 连丢 3 个探测、再等一拍（20 毫秒）算断：约 170 毫秒
}

var (
	peerA = netip.MustParseAddr("10.20.0.105")
	peerB = netip.MustParseAddr("10.20.0.103")
	lo4   = netip.MustParseAddr("127.0.0.1")
	lo6   = netip.MustParseAddr("::1")
)

// need6：检查机上没有 ::1（关了 IPv6）时醒目地跳过用 IPv6 回环的题。
func need6(t *testing.T) {
	t.Helper()
	c, err := net.ListenUDP("udp6", &net.UDPAddr{IP: net.IPv6loopback})
	if err != nil {
		t.Skipf("跳过：这台没有 IPv6 回环（%v）", err)
	}
	c.Close()
}

func waitFor(t *testing.T, what string, d time.Duration, f func() bool) {
	t.Helper()
	end := time.Now().Add(d)
	for !f() {
		if time.Now().After(end) {
			t.Fatalf("%v 内没等到：%s", d, what)
		}
		time.Sleep(5 * time.Millisecond)
	}
}

func TestWire(t *testing.T) {
	tok := NewToken()
	k, id, ok := open(encode(kindPing, tok, 42, 0), tok)
	if !ok || k != kindPing || id != 42 {
		t.Fatal("ping 读不回来")
	}
	b := encode(kindPong, tok, 7, 0)
	if bytes.Contains(b, tok[:]) {
		t.Fatal("包里不能有令牌原文（审查中 1）")
	}
	if _, _, ok := open(b, NewToken()); ok {
		t.Fatal("别的令牌核不过")
	}
	bad := append([]byte(nil), b...)
	bad[9] ^= 1 // 改了编号，HMAC 就对不上
	for name, x := range map[string][]byte{
		"短一个字节": b[:ProbeLen-1], "改了编号": bad,
		"种类不认识":   append(append([]byte(nil), b[:4]...), append([]byte{9}, b[5:]...)...),
		"保留位不是 0": append(append([]byte(nil), b[:5]...), append([]byte{1}, b[6:]...)...),
		"不是打洞包":   bytes.Repeat([]byte{1}, ProbeLen),
	} {
		if _, _, ok := open(x, tok); ok {
			t.Errorf("%s：该不认", name)
		}
	}
	// 补满的（Z13d 审查低 6）：后面多出来的都是 0，前 32 字节照样核
	big := encode(kindPing, tok, 9, 1452)
	if len(big) != 1452 || !bytes.Equal(big[:ProbeLen], encode(kindPing, tok, 9, 0)) {
		t.Fatal("补满的打洞包：前 32 字节和不补的一样，后面补到要的长度")
	}
	if k, id, ok := open(big, tok); !ok || k != kindPing || id != 9 {
		t.Fatal("补满的打洞包读不回来")
	}
	if _, err := ParseToken(tok.String()); err != nil {
		t.Fatal(err)
	}
	for _, s := range []string{"xyz", "00", "00000000000000000000000000000000"} {
		if _, err := ParseToken(s); err == nil {
			t.Errorf("%q 该不认", s)
		}
	}
}

func pairUp(t *testing.T, cfg Config, locals ...netip.Addr) (a, b *Bind, oa, ob Offer) {
	t.Helper()
	a, b = New(cfg), New(cfg)
	oa, ob = startPair(t, a, b, locals...)
	return
}

// startPair 让 A、B 各开一轮，经「隧道」（这里直接调）互换令牌和候选。
func startPair(t *testing.T, a, b *Bind, locals ...netip.Addr) (oa, ob Offer) {
	t.Helper()
	t.Cleanup(a.Shutdown)
	t.Cleanup(b.Shutdown)
	var err error
	if oa, err = a.Start(peerB, locals, nil); err != nil {
		t.Fatal(err)
	}
	if ob, err = b.Start(peerA, locals, nil); err != nil {
		t.Fatal(err)
	}
	a.Remote(peerB, ob.Token, ob.Cands)
	b.Remote(peerA, oa.Token, oa.Cands)
	return
}

// TestPunchVerifies（D1 在收发层的那半）：两头互换令牌和候选以后，各自用带令牌的回包验出对方套接字的地址；端口在 41000–41999。
func TestPunchVerifies(t *testing.T) {
	need6(t)
	for _, l := range []netip.Addr{lo4, lo6} {
		a, b, oa, ob := pairUp(t, fast(), l)
		for _, c := range append(oa.Cands, ob.Cands...) {
			if c.Port() < PortLo || c.Port() > PortHi || c.Addr() != l {
				t.Fatalf("套接字绑在 %v：要绑在候选地址上、端口在 %d–%d", c, PortLo, PortHi)
			}
		}
		waitFor(t, "两头都通", 2*time.Second, func() bool {
			return a.State(peerB).Phase == Verified && b.State(peerA).Phase == Verified
		})
		if a.State(peerB).Path != ob.Cands[0] || b.State(peerA).Path != oa.Cands[0] {
			t.Fatalf("验出的路不是对方的套接字：%v %v", a.State(peerB), b.State(peerA))
		}
	}
}

// counter 是一个假的「对端报的候选」：数收到几个包。
func counter(t *testing.T) (netip.AddrPort, *atomic.Int32) {
	c, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { c.Close() })
	var n atomic.Int32
	go func() {
		buf := make([]byte, 2048)
		for {
			if _, _, err := c.ReadFromUDPAddrPort(buf); err != nil {
				return
			}
			n.Add(1)
		}
	}()
	return c.LocalAddr().(*net.UDPAddr).AddrPort(), &n
}

// TestPunchCapsPerAddr（I9、D6）：对端报了一个不回包的地址：每 RoundLen 往它最多发 MaxPerAddr 个，到点算没打通；
// 对端不停换令牌、本机一轮一轮重开，窗口里加起来也不超过上限（实验台 D6 测出来的，11-18）；过了窗口又能发。
func TestPunchCapsPerAddr(t *testing.T) {
	cfg := fast()
	cfg.MaxPerAddr, cfg.RoundLen = 5, time.Second
	sink, n := counter(t)
	a := New(cfg)
	defer a.Shutdown()
	if _, err := a.Start(peerB, []netip.Addr{lo4}, nil); err != nil {
		t.Fatal(err)
	}
	a.Remote(peerB, NewToken(), []netip.AddrPort{sink})
	time.Sleep(300 * time.Millisecond)
	a.Remote(peerB, NewToken(), []netip.AddrPort{sink}) // 作恶的对端换令牌
	for i := 0; i < 3; i++ {                            // 本机跟着一轮一轮重开
		a.Start(peerB, []netip.Addr{lo4}, nil)
		a.Remote(peerB, NewToken(), []netip.AddrPort{sink})
		time.Sleep(100 * time.Millisecond)
	}
	if got := n.Load(); got != 5 {
		t.Fatalf("窗口里往那个地址发了 %d 个，上限 5", got)
	}
	waitFor(t, "这一轮没打通", 2*time.Second, func() bool { return a.State(peerB).Phase == Failed })
	a.Start(peerB, []netip.Addr{lo4}, nil)
	a.Remote(peerB, NewToken(), []netip.AddrPort{sink})
	time.Sleep(150 * time.Millisecond)
	if got := n.Load(); got <= 5 {
		t.Fatalf("过了窗口又能发：%d", got)
	}
}

// TestPunchWrongToken（I7）：不知道令牌的（不在名单的设备、上一轮的）发来的打洞包不回；对端没收到回包就验不出路。
func TestPunchWrongToken(t *testing.T) {
	cfg := fast()
	cfg.RoundLen = 300 * time.Millisecond
	a, b := New(cfg), New(cfg)
	defer a.Shutdown()
	defer b.Shutdown()
	oa, _ := a.Start(peerB, []netip.Addr{lo4}, nil)
	ob, _ := b.Start(peerA, []netip.Addr{lo4}, nil)
	a.Remote(peerB, NewToken(), ob.Cands) // A 拿着错的令牌
	b.Remote(peerA, oa.Token, oa.Cands)
	waitFor(t, "两头都没打通", time.Second, func() bool {
		return a.State(peerB).Phase == Failed && b.State(peerA).Phase == Failed
	})
}

// TestPunchOnlyVerifiedPathToAWG（I7）：只有这一轮拿令牌找过本机的来源（验过的路、发来对的 ping 的）的包交给 AWG；
// 别的地址发来的都丢。
func TestPunchOnlyVerifiedPathToAWG(t *testing.T) {
	a, b, oa, _ := pairUp(t, fast(), lo4)
	recv, _, _ := a.Open(0)
	got := make(chan []byte, 8)
	go func() {
		bufs, sizes, eps := [][]byte{make([]byte, 2048)}, []int{0}, make([]conn.Endpoint, 1)
		for {
			if _, err := recv[0](bufs, sizes, eps); err != nil {
				return
			}
			got <- append([]byte(nil), bufs[0][:sizes[0]]...)
			if e, ok := eps[0].(*Endpoint); !ok || e.Peer != peerB {
				t.Errorf("给 AWG 的 endpoint 要是对端的隧道地址：%v", eps[0])
			}
		}
	}()
	defer a.Close()
	stranger, _ := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	defer stranger.Close()
	stranger.WriteToUDPAddrPort([]byte("from stranger"), oa.Cands[0])
	waitFor(t, "两头都通", 2*time.Second, func() bool {
		return a.State(peerB).Phase == Verified && b.State(peerA).Phase == Verified
	})
	stranger.WriteToUDPAddrPort([]byte("from stranger again"), oa.Cands[0])
	if err := b.Send([][]byte{[]byte("from peer")}, &Endpoint{Peer: peerA}); err != nil {
		t.Fatal(err)
	}
	select {
	case p := <-got:
		if string(p) != "from peer" {
			t.Fatalf("交给 AWG 的是 %q", p)
		}
	case <-time.After(time.Second):
		t.Fatal("对端经验过的路发来的包没交给 AWG")
	}
	select {
	case p := <-got:
		t.Fatalf("别的地址发来的也交给了 AWG：%q", p)
	case <-time.After(100 * time.Millisecond):
	}
}

// TestPunchLostAndStop（D7、I5）：对端撤了就不再回探测，这头连丢 LostProbes 个探测后判断路。
func TestPunchLostAndStop(t *testing.T) {
	var notified atomic.Value
	a, b := New(fast()), New(fast())
	a.Notify(func() { notified.Store(a.State(peerB).Phase) })
	startPair(t, a, b, lo4)
	waitFor(t, "两头都通、这头已通知 direct", 2*time.Second, func() bool {
		return notified.Load() == Verified && a.State(peerB).Phase == Verified && b.State(peerA).Phase == Verified
	})
	time.Sleep(300 * time.Millisecond)
	if a.State(peerB).Phase != Verified {
		t.Fatal("探测一直有回音：路一直算通")
	}
	at := time.Now()
	b.Stop(peerA)
	waitFor(t, "这头判路断了", time.Second, func() bool { return a.State(peerB).Phase == Lost })
	if d := time.Since(at); d > 400*time.Millisecond {
		t.Fatalf("断了 %v 才发现（3 个探测 150 毫秒加一拍）", d)
	}
	waitFor(t, "这头已通知 direct 路断了", time.Second, func() bool { return notified.Load() == Lost })
	if b.State(peerA).Phase != Idle {
		t.Fatal("撤了的那头是 Idle")
	}
}

// TestPunchStartReplaces（D8、D9）：同一台开新一轮，换新套接字、新令牌，上一轮的套接字关掉；没有本机候选是错。
func TestPunchStartReplaces(t *testing.T) {
	need6(t)
	a := New(fast())
	defer a.Shutdown()
	o1, err := a.Start(peerB, []netip.Addr{lo4, lo6, netip.MustParseAddr("127.0.0.2")}, nil)
	if err != nil || len(o1.Cands) != 2 {
		t.Fatalf("每族一个套接字：%v %v", o1, err)
	}
	a.mu.Lock()
	old := a.pairs[peerB].socks
	a.mu.Unlock()
	o2, _ := a.Start(peerB, []netip.Addr{lo4}, nil)
	if o1.Token == o2.Token {
		t.Fatal("新一轮换新令牌")
	}
	// 上一轮的套接字关了：直接核它本身（原来把它的端口再绑一次，同一时间别的检查、或这一轮随机挑到同一个端口时会撞上，11-19 偶发红）
	for _, s := range old {
		if err := s.c.SetReadDeadline(time.Now()); !errors.Is(err, net.ErrClosed) {
			t.Fatalf("上一轮的套接字 %v 该关了：%v", s.c.LocalAddr(), err)
		}
	}
	if _, err := a.Start(peerB, nil, nil); err == nil {
		t.Fatal("没有候选该报错")
	}
	a.Shutdown()
	if _, err := a.Start(peerB, []netip.Addr{lo4}, nil); err == nil {
		t.Fatal("拆了以后不再开")
	}
}

// TestPunchPrefersBetterFamily（D7）：两族都通时挑好的那一条（局域网 > IPv6 > 公网 IPv4）。回环上 127.0.0.1 不是私网地址，
// 算公网 IPv4，所以两头都要挑 ::1 那一条。
func TestPunchPrefersBetterFamily(t *testing.T) {
	need6(t)
	for i := 0; i < 5; i++ {
		a, b, oa, ob := pairUp(t, fast(), lo4, lo6)
		waitFor(t, "两头都通", 2*time.Second, func() bool {
			return a.State(peerB).Phase == Verified && b.State(peerA).Phase == Verified
		})
		if a.State(peerB).Path != ob.Cands[0] || b.State(peerA).Path != oa.Cands[0] || !ob.Cands[0].Addr().Is6() {
			t.Fatalf("要挑 IPv6：%v %v", a.State(peerB), b.State(peerA))
		}
		a.Shutdown()
		b.Shutdown()
	}
	if rank(netip.MustParseAddrPort("192.168.0.5:41000")) != 0 || rank(netip.MustParseAddrPort("[2001:db8::1]:41000")) != 1 ||
		rank(netip.MustParseAddrPort("203.0.113.5:41000")) != 2 {
		t.Fatal("局域网 0、IPv6 1、公网 IPv4 2")
	}
}

// TestPunchAcceptsTrustedOtherPath（审查顾问 11-18）：两头认的路不一样时（A 认 IPv6，B 从局域网那个套接字发），
// 这一轮拿令牌找过本机的那个来源发来的 AWG 包也收；没找过的照旧丢。
func TestPunchAcceptsTrustedOtherPath(t *testing.T) {
	need6(t)
	a, b, oa, _ := pairUp(t, fast(), lo4, lo6)
	recv, _, _ := a.Open(0)
	defer a.Close()
	got := make(chan string, 4)
	go func() {
		bufs, sizes, eps := [][]byte{make([]byte, 2048)}, []int{0}, make([]conn.Endpoint, 1)
		for {
			if _, err := recv[0](bufs, sizes, eps); err != nil {
				return
			}
			got <- string(bufs[0][:sizes[0]])
		}
	}()
	waitFor(t, "两头都通", 2*time.Second, func() bool {
		return a.State(peerB).Phase == Verified && b.State(peerA).Phase == Verified
	})
	b.mu.Lock()
	var v4 *sock
	for _, s := range b.pairs[peerA].socks {
		if !s.v6() {
			v4 = s
		}
	}
	b.mu.Unlock()
	v4.c.WriteToUDPAddrPort([]byte("via v4"), oa.Cands[1]) // B 的 IPv4 套接字在这一轮给 A 的 IPv4 套接字发过带令牌的 ping
	select {
	case p := <-got:
		if p != "via v4" {
			t.Fatalf("收到 %q", p)
		}
	case <-time.After(time.Second):
		t.Fatal("拿令牌找过本机的来源，它的 AWG 包也要收")
	}
}

// TestPunchLogsPartialOpen：一族的套接字开不了、另一族开得了：照样打，记一行，同样的只记一次。
func TestPunchLogsPartialOpen(t *testing.T) {
	var logs []string
	cfg := fast()
	cfg.Log = func(s string) { logs = append(logs, s) }
	cfg.Open = func(l netip.Addr) (*net.UDPConn, error) {
		if l.Is6() {
			return nil, errors.New("绑不上 IPv6")
		}
		return Listen(l)
	}
	a := New(cfg)
	defer a.Shutdown()
	for i := 0; i < 3; i++ {
		o, err := a.Start(peerB, []netip.Addr{netip.MustParseAddr("2001:db8::1"), lo4}, nil)
		if err != nil || len(o.Cands) != 1 {
			t.Fatalf("IPv4 那一族照样打：%v %v", o, err)
		}
	}
	if len(logs) != 1 || !strings.Contains(logs[0], "绑不上 IPv6") {
		t.Fatalf("记一行：%q", logs)
	}
}

// ---- 审查中 1（主线 11-18）、复审（11-18）：反射器、来源筛子、只认候选、表的上界、重放、伪造 pong。直接喂 handle，
// 往外发的包由 write 记下（不真发）。

type sentPkt struct {
	b  []byte
	to netip.AddrPort
}

// sink 记往外发的包（钟在后台发 ping，读的时候要加锁）。
type sink struct {
	mu   sync.Mutex
	pkts []sentPkt
}

// probeRig：A 这头开了一轮（对 peerB），对端令牌已知、候选是 cands；往外发的都记进 out（钟会往候选发 ping，数的时候只数 pong）。
func probeRig(t *testing.T, sourceOK func(netip.AddrPort) bool, cands ...netip.AddrPort) (*Bind, *pair, *sock, Token, *sink) {
	t.Helper()
	cfg := fast()
	cfg.SourceOK = sourceOK
	return probeRigCfg(t, cfg, cands...)
}

func probeRigCfg(t *testing.T, cfg Config, cands ...netip.AddrPort) (*Bind, *pair, *sock, Token, *sink) {
	t.Helper()
	a := New(cfg)
	t.Cleanup(a.Shutdown)
	out := &sink{}
	a.write = func(_ *net.UDPConn, b []byte, to netip.AddrPort, _ int) {
		out.mu.Lock()
		out.pkts = append(out.pkts, sentPkt{append([]byte(nil), b...), to})
		out.mu.Unlock()
	}
	if _, err := a.Start(peerB, []netip.Addr{lo4}, nil); err != nil {
		t.Fatal(err)
	}
	remote := NewToken()
	a.Remote(peerB, remote, cands)
	a.mu.Lock()
	p := a.pairs[peerB]
	a.mu.Unlock()
	return a, p, p.socks[0], remote, out
}

// productionLike 照 direct 给的筛子的样子：端口不小于 1024（这里只挡低端口）。
func productionLike(a netip.AddrPort) bool { return a.Port() >= 1024 }

func pongs(out *sink) int {
	out.mu.Lock()
	defer out.mu.Unlock()
	n := 0
	for _, x := range out.pkts {
		if x.b[4] == kindPong {
			n++
		}
	}
	return n
}

func pongsTo(out *sink, to netip.AddrPort) int {
	out.mu.Lock()
	defer out.mu.Unlock()
	n := 0
	for _, x := range out.pkts {
		if x.to == to && x.b[4] == kindPong {
			n++
		}
	}
	return n
}

func ap(i int) netip.AddrPort {
	return netip.AddrPortFrom(netip.AddrFrom4([4]byte{192, 0, 2, byte(i % 250)}), uint16(2000+i))
}

// TestPunchForgedSource：来源伪造成 8.8.8.8:53 的 ping（HMAC 对，像是名单里作恶的对端发的；就算它把 8.8.8.8:53 报成了候选）：
// 一个都不回，也不当可信来源。
func TestPunchForgedSource(t *testing.T) {
	evil := netip.MustParseAddrPort("8.8.8.8:53")
	_, p, s, _, out := probeRig(t, productionLike, evil)
	for i := uint64(1); i <= 50; i++ {
		s.handle(evil, encode(kindPing, p.tok, 1000+i, 0))
	}
	s.handle(evil, []byte("AWG data from 53"))
	if n := pongs(out); n != 0 || len(p.trusted) != 0 {
		t.Fatalf("往 8.8.8.8:53 回了 %d 个，可信来源 %d 个", n, len(p.trusted))
	}
}

// TestPunchOnlyCandidates（复审中）：HMAC 对、来源也过得了筛子，可不是对端经隧道报过的候选：一个都不回、不当可信来源、它的包不交给 AWG。
func TestPunchOnlyCandidates(t *testing.T) {
	cand := netip.MustParseAddrPort("192.0.2.7:41000")
	_, p, s, _, out := probeRig(t, productionLike, cand)
	other := netip.MustParseAddrPort("192.0.2.8:41000")
	for i := uint64(1); i <= 20; i++ {
		s.handle(other, encode(kindPing, p.tok, i, 0))
	}
	if n := pongs(out); n != 0 || len(p.trusted) != 0 {
		t.Fatalf("不是候选：回了 %d 个，可信来源 %d 个", n, len(p.trusted))
	}
	s.handle(cand, encode(kindPing, p.tok, 100, 0))
	if n := pongsTo(out, cand); n != 1 {
		t.Fatalf("候选来的照回：%d", n)
	}
}

// TestPunchPongCap：同一个候选来 2000 个对的 ping（不同编号）：回的不超过 MaxPerAddr；8 个候选加上不是候选的来源一共来 2000 个：
// 这一对回的一共不超过 MaxPongs，不是候选的一个不回。
func TestPunchPongCap(t *testing.T) {
	src := netip.MustParseAddrPort("192.0.2.7:41000")
	_, p, s, _, out := probeRig(t, productionLike, src)
	for i := uint64(1); i <= 2000; i++ {
		s.handle(src, encode(kindPing, p.tok, i, 0))
	}
	if n := pongsTo(out, src); n != p.b.cfg.MaxPerAddr {
		t.Fatalf("2000 个 ping 回了 %d 个（一个去处上限 %d）", n, p.b.cfg.MaxPerAddr)
	}

	var cands []netip.AddrPort
	for i := 0; i < MaxCands; i++ {
		cands = append(cands, ap(i))
	}
	_, p, s, _, out = probeRig(t, productionLike, cands...)
	for i := 0; i < 2000; i++ {
		s.handle(ap(i%20), encode(kindPing, p.tok, uint64(5000+i), 0))
	}
	total, notCand := pongs(out), 0
	for i := MaxCands; i < 20; i++ {
		notCand += pongsTo(out, ap(i))
	}
	if total > p.b.cfg.MaxPongs || notCand != 0 {
		t.Fatalf("这一对回了 %d 个（总量上限 %d），不是候选的回了 %d 个", total, p.b.cfg.MaxPongs, notCand)
	}
}

// TestPunchTablesBounded（复审中；Z13e 来源放宽到候选 IP 的任意端口以后另给上界）：300 个来源（其中不少和候选同 IP、端口不同）
// 各打一个：回包计数的表最多 MaxPongDests 个键、可信来源最多 MaxTrusted 个、记下的来源最多 MaxLearned 个，都在候选的 IP 上；
// 过了窗口、撤了这一对以后，计数的表清空。
func TestPunchTablesBounded(t *testing.T) {
	var cands []netip.AddrPort
	for i := 0; i < MaxCands; i++ {
		cands = append(cands, ap(i*37))
	}
	a, p, s, _, _ := probeRig(t, productionLike, cands...)
	for i := 0; i < 300; i++ {
		s.handle(ap(i), encode(kindPing, p.tok, uint64(100+i), 0))
	}
	a.mu.Lock()
	nPongs, nAll, nTrusted, nLearned := len(a.pongs), len(a.pongAll), len(p.trusted), len(p.learned)
	for _, k := range p.trusted {
		if !p.isCand(k.from) {
			t.Errorf("不是候选的进了可信来源：%v", k.from)
		}
	}
	for k := range a.pongs {
		if !p.isCand(k.to) {
			t.Errorf("往不是候选的地方回了 pong：%v", k.to)
		}
	}
	a.mu.Unlock()
	if nPongs > MaxPongDests || nAll != 1 || nTrusted > MaxTrusted || nLearned > MaxLearned {
		t.Fatalf("回包计数 %d 个键（上限 %d），这一对的总数 %d 个键，可信来源 %d 个（上限 %d），记下的来源 %d 个（上限 %d）",
			nPongs, MaxPongDests, nAll, nTrusted, MaxTrusted, nLearned, MaxLearned)
	}
	time.Sleep(a.cfg.RoundLen)
	a.Stop(peerB)
	a.mu.Lock()
	defer a.mu.Unlock()
	if len(a.pongs) != 0 || len(a.pongAll) != 0 {
		t.Fatalf("过了窗口、撤了这一对：表该清空：%d %d", len(a.pongs), len(a.pongAll))
	}
}

// TestPunchReplay：嗅到的 ping 原样重放（同一个编号）不回；比窗口（64）还老的不回；乱序到的、窗口里没收过的照回。
// 防重放只看编号的低 32 位（高 32 位每个包随机）。
func TestPunchReplay(t *testing.T) {
	src := netip.MustParseAddrPort("192.0.2.9:41000")
	_, p, s, _, out := probeRig(t, productionLike, src)
	hi := uint64(0xdeadbeef) << 32
	s.handle(src, encode(kindPing, p.tok, hi|500, 0))
	s.handle(src, encode(kindPing, p.tok, hi|500, 0))    // 重放
	s.handle(src, encode(kindPing, p.tok, 7<<32|500, 0)) // 高 32 位换了，递增的那段一样：还是重放
	if n := pongsTo(out, src); n != 1 {
		t.Fatalf("重放也回了：%d 个", n)
	}
	s.handle(src, encode(kindPing, p.tok, hi|498, 0)) // 乱序到的
	if n := pongsTo(out, src); n != 2 {
		t.Fatalf("乱序到的该回：%d 个", n)
	}
	s.handle(src, encode(kindPing, p.tok, hi|700, 0))
	s.handle(src, encode(kindPing, p.tok, hi|600, 0)) // 比窗口还老
	s.handle(src, encode(kindPing, p.tok, hi|498, 0)) // 收过的
	if n := pongsTo(out, src); n != 3 {
		t.Fatalf("老的、收过的不该回：%d 个", n)
	}
}

// TestPunchNewRoundSmallerSeq（复审低 1）：对端换了一轮（换了令牌），新一轮的编号从更小的数起（比如它重启过）：防重放窗口跟着重来，照样回。
func TestPunchNewRoundSmallerSeq(t *testing.T) {
	src := netip.MustParseAddrPort("192.0.2.9:41000")
	a, p, s, _, out := probeRig(t, productionLike, src)
	s.handle(src, encode(kindPing, p.tok, 1_000_000, 0))
	a.Remote(peerB, NewToken(), []netip.AddrPort{src}) // 对端新一轮
	s.handle(src, encode(kindPing, p.tok, 5, 0))
	if n := pongsTo(out, src); n != 2 {
		t.Fatalf("新一轮的编号比旧的小也该回：%d 个", n)
	}
	// 同一个进程里，后开的一轮编号起点一定比先开的大（开轮时的单调时间，毫秒）
	b := New(fast())
	defer b.Shutdown()
	b.Start(peerA, []netip.Addr{lo4}, nil)
	b.mu.Lock()
	first := b.pairs[peerA].seq
	b.mu.Unlock()
	time.Sleep(5 * time.Millisecond)
	b.Start(peerA, []netip.Addr{lo4}, nil)
	b.mu.Lock()
	second := b.pairs[peerA].seq
	b.mu.Unlock()
	if second <= first {
		t.Fatalf("后开的一轮编号起点 %d 不比先开的 %d 大", second, first)
	}
}

// TestPunchPathNotEvicted（复审低 2）：通了以后，验过的那条路不会被挤出可信来源（候选里别的地址再怎么发 ping 也一样）。
func TestPunchPathNotEvicted(t *testing.T) {
	var cands []netip.AddrPort
	for i := 0; i < MaxCands; i++ {
		cands = append(cands, ap(i))
	}
	a, p, s, _, _ := probeRig(t, productionLike, cands...)
	a.mu.Lock()
	p.phase, p.path, p.pathTo = Verified, s, cands[0]
	p.trust(srcKey{s, cands[0]})
	for round := 0; round < 3; round++ {
		for i := 1; i < MaxCands; i++ {
			p.trust(srcKey{s, cands[i]})
		}
		p.trust(srcKey{s, netip.MustParseAddrPort("192.0.2.200:41000")}) // 第 9 个
	}
	in := p.isTrusted(srcKey{s, cands[0]})
	n := len(p.trusted)
	a.mu.Unlock()
	if !in || n != MaxTrusted {
		t.Fatalf("验过的路被挤掉了：%v（%d 个）", in, n)
	}
}

// TestPunchForgedPong：在路上的人嗅到了 A 的 ping（知道编号、目的地址），可不知道 A 的令牌：
// 自己算 HMAC 回不成；把 B 真回的 pong 换个来源转回来（就算那个来源也在候选里），也定不了路（pong 的来源要是当初 ping 的那个候选）。
func TestPunchForgedPong(t *testing.T) {
	cand := netip.MustParseAddrPort("192.0.2.20:41500")
	mitm := netip.MustParseAddrPort("192.0.2.66:41666")
	_, p, s, _, _ := probeRig(t, productionLike, cand, mitm)
	p.b.mu.Lock()
	p.txs = map[uint64]tx{} // 钟发的不算，只看下面这一个
	p.ping(s, cand, time.Now(), ProbeLen, 0)
	var id uint64
	for k := range p.txs {
		id = k
	}
	p.b.mu.Unlock()
	s.handle(mitm, encode(kindPong, NewToken(), id, 0)) // 拿错的令牌算的
	s.handle(mitm, encode(kindPong, p.tok, id, 0))      // 真 pong 换了来源（也在候选里）
	s.handle(cand, encode(kindPong, NewToken(), id, 0)) // 冒充候选的来源、令牌不对
	p.b.mu.Lock()
	ph, best := p.phase, p.best
	p.b.mu.Unlock()
	if ph != Pinging || best != nil {
		t.Fatalf("伪造的 pong 定了路：%v %+v", ph, best)
	}
	s.handle(cand, encode(kindPong, p.tok, id, 0)) // 真的：来源是候选、令牌对
	p.b.mu.Lock()
	best = p.best
	p.b.mu.Unlock()
	if best == nil || best.to != cand {
		t.Fatal("真的 pong 该认")
	}
}

// TestPunchProbesNotCapped：通了以后，往验过的那条路（对端自己）回的探测不算 pong 的上限：
// 一轮里对端已经打满了上限，之后的探测照样回，路不会被误判断了。
func TestPunchProbesNotCapped(t *testing.T) {
	cfg := fast()
	cfg.MaxPerAddr, cfg.MaxPongs = 3, 6 // 上限压得很低：探测 50 毫秒一个，没豁免的话不到 1 秒就断
	a, b := New(cfg), New(cfg)
	defer a.Shutdown()
	defer b.Shutdown()
	oa, _ := a.Start(peerB, []netip.Addr{lo4}, nil)
	ob, _ := b.Start(peerA, []netip.Addr{lo4}, nil)
	a.Remote(peerB, ob.Token, ob.Cands)
	b.Remote(peerA, oa.Token, oa.Cands)
	waitFor(t, "两头都通", 2*time.Second, func() bool {
		return a.State(peerB).Phase == Verified && b.State(peerA).Phase == Verified
	})
	time.Sleep(time.Second) // 20 个探测来回
	if a.State(peerB).Phase != Verified || b.State(peerA).Phase != Verified {
		t.Fatalf("探测被上限卡住、误判断了：%v %v", a.State(peerB), b.State(peerA))
	}
}

// TestPunchOversizePing（Z13e 审查阻断 1，主线 11-19）：HMAC 对、来源是候选的 ping，长过协议上限 MaxProbeLen 的一个都不回、
// 不当可信来源、不交给 AWG（原来 64KB 的 ping 回 64KB 的 pong，本机成了藏住来源的反射器）；正好 MaxProbeLen 的照回一样长的。
// 本机的 BigLen 也夹在上限以内：手写的大 MTU、大 S4 不会让本机发对端不认的补满包。
func TestPunchOversizePing(t *testing.T) {
	cand := netip.MustParseAddrPort("192.0.2.7:41000")
	a, p, s, _, out := probeRig(t, productionLike, cand)
	var delivered atomic.Int32
	fns, _, _ := a.Open(0)
	go func() {
		bufs, sizes, eps := [][]byte{make([]byte, 70000)}, []int{0}, []conn.Endpoint{nil}
		for {
			if _, err := fns[0](bufs, sizes, eps); err != nil {
				return
			}
			delivered.Add(1)
		}
	}()
	for i, size := range []int{65000, 9000 + 32 + 65535, MaxProbeLen + 1} {
		s.handle(cand, encode(kindPing, p.tok, uint64(100+i), min(size, 65507)))
	}
	time.Sleep(50 * time.Millisecond)
	if n := pongs(out); n != 0 || len(p.trusted) != 0 || delivered.Load() != 0 {
		t.Fatalf("超长的 ping：回了 %d 个，可信来源 %d 个，交给 AWG %d 个", n, len(p.trusted), delivered.Load())
	}
	s.handle(cand, encode(kindPing, p.tok, 200, MaxProbeLen))
	out.mu.Lock()
	var got []int
	for _, x := range out.pkts {
		if x.b[4] == kindPong {
			got = append(got, len(x.b))
		}
	}
	out.mu.Unlock()
	if len(got) != 1 || got[0] != MaxProbeLen {
		t.Fatalf("正好 %d 字节的 ping 该回一个一样长的 pong：%v", MaxProbeLen, got)
	}
	if _, _, ok := open(encode(kindPing, p.tok, 1, MaxProbeLen+1), p.tok); ok {
		t.Fatal("open 也不认超长的")
	}
	a.SetBigLen(9000 + 32 + 65535)
	a.mu.Lock()
	big := p.big()
	a.mu.Unlock()
	if big != MaxProbeLen {
		t.Fatalf("BigLen 要夹在 %d 以内：%d", MaxProbeLen, big)
	}
}

// TestPunchStateSeen（Z13e 审查中 2）：State.Seen 是验过的那条路和这一轮拿令牌找过本机的来源的 IP（去重）：断网保护的表在握手中、
// 直连中只放这些。两头认的路可以不一样（A 认 IPv6，B 从局域网那个套接字探），A 回 B 的 pong 是发往 B 探过来的那个来源的，
// 表里没有它的话 pf（no state）把 pong 拦了，B 6.5 秒后判断，两头来回断。
func TestPunchStateSeen(t *testing.T) {
	cands := []netip.AddrPort{netip.MustParseAddrPort("192.0.2.7:41000"), netip.MustParseAddrPort("[2001:db8::7]:41000"),
		netip.MustParseAddrPort("192.0.2.8:41000")}
	a, p, s, _, _ := probeRig(t, productionLike, cands...)
	a.mu.Lock()
	p.best = &tx{to: cands[1], s: s}
	p.verify(time.Now())
	p.trust(srcKey{s, cands[1]})
	p.trust(srcKey{s, cands[0]})
	a.mu.Unlock()
	s.handle(cands[0], encode(kindPing, p.tok, 77, 0)) // 已经在里面的来源再来一次：不重
	got := a.State(peerB).Seen
	want := []netip.Addr{cands[1].Addr(), cands[0].Addr()}
	if !slices.Equal(got, want) {
		t.Fatalf("Seen 要是验过的路加找过本机的来源：%v，要 %v", got, want)
	}
}
