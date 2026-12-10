package punch

// Z13e 独立审查（11-19）点名的几处测试缺口：两个变异要让题变红（只认候选的端口、STUN 的事务号和服务器）；三段原来没走到的代码
// （挤掉回 pong 的去处、记下来源的挤掉和挪动、真改 TTL 再改回）；几个上限要真顶满。

import (
	"net"
	"net/netip"
	"slices"
	"testing"
	"time"

	"golang.org/x/net/ipv4"
)

// TestPunchCandExactPort（I7，审查的变异一）：局域网、IPv6 的候选是对端套接字绑的，地址、端口都要对上；同一个 IP 别的端口来的
// ping 不回、不当可信来源、不记下。只有公网 IPv4（NAT 的映射）只核 IP。
func TestPunchCandExactPort(t *testing.T) {
	lan := netip.MustParseAddrPort("192.168.1.9:41009")
	v6 := netip.MustParseAddrPort("[2001:db8::9]:41009")
	pub := netip.MustParseAddrPort("203.0.113.9:51234")
	_, p, s, _, out := probeRig(t, productionLike, lan, v6, pub)
	for i, from := range []netip.AddrPort{
		netip.AddrPortFrom(lan.Addr(), 41010), netip.AddrPortFrom(v6.Addr(), 41010),
	} {
		s.handle(from, encode(kindPing, p.tok, uint64(100+i), 0))
		if n := pongsTo(out, from); n != 0 {
			t.Fatalf("%v：局域网、IPv6 的候选端口要对上，别的端口来的不回：%d", from, n)
		}
	}
	p.b.mu.Lock()
	nt, nl := len(p.trusted), len(p.learned)
	p.b.mu.Unlock()
	if nt != 0 || nl != 0 {
		t.Fatalf("也不当可信来源、不记下：%d %d", nt, nl)
	}
	other := netip.AddrPortFrom(pub.Addr(), 60000)
	s.handle(other, encode(kindPing, p.tok, 200, 0))
	if n := pongsTo(out, other); n != 1 {
		t.Fatalf("公网 IPv4 只核 IP：映射以外的端口照回：%d", n)
	}
}

// TestPunchSTUNTxChecked（D6，审查的变异二）：STUN 回包的事务号要是本机这一轮发给这台的：发给 A 的事务号从 B 回来的、
// 事务号对不上的都不认；对上的才记映射。
func TestPunchSTUNTxChecked(t *testing.T) {
	s1, s2 := netip.MustParseAddrPort("198.51.100.2:3478"), netip.MustParseAddrPort("198.51.100.3:3478")
	cfg := fast()
	cfg.STUNWait = time.Hour
	a := New(cfg)
	t.Cleanup(a.Shutdown)
	var reqs []sentPkt
	a.write = func(_ *net.UDPConn, b []byte, to netip.AddrPort, _ int) {
		if looksSTUN(b) {
			reqs = append(reqs, sentPkt{append([]byte(nil), b...), to})
		}
	}
	if _, err := a.Start(peerB, []netip.Addr{lo4}, []netip.AddrPort{s1, s2}); err != nil {
		t.Fatal(err)
	}
	var id1 stunID
	waitFor(t, "问 STUN", time.Second, func() bool {
		a.mu.Lock()
		defer a.mu.Unlock()
		for _, r := range reqs {
			if r.to == s1 {
				id1 = stunID(r.b[8:20])
				return true
			}
		}
		return false
	})
	a.mu.Lock()
	s := a.pairs[peerB].socks[0]
	a.mu.Unlock()
	m := netip.MustParseAddrPort("203.0.113.7:41003")
	answers := func() int {
		a.mu.Lock()
		defer a.mu.Unlock()
		return len(a.pairs[peerB].answers)
	}
	s.handle(s2, stunResponse(id1, m)) // 发给 s1 的事务号，从 s2 回来
	s.handle(s1, stunResponse(newStunID(), m))
	if n := answers(); n != 0 {
		t.Fatalf("事务号、服务器对不上的不认：记了 %d 个", n)
	}
	s.handle(s1, stunResponse(id1, m))
	if n := answers(); n != 1 {
		t.Fatalf("对上的认：%d", n)
	}
	s.handle(s1, stunResponse(id1, netip.MustParseAddrPort("203.0.113.8:41003"))) // 同一个事务号再来一个
	a.mu.Lock()
	got := a.pairs[peerB].answers[s1]
	a.mu.Unlock()
	if got != m {
		t.Fatalf("用过的事务号不再认：%v", got)
	}
}

// TestPunchLimitsReached（复审中、Z13e 审查）：作恶的对端拿 8 个公网候选 IP、每个 40 个端口一起打：回 pong 的去处、可信来源、
// 记下的来源都正好顶到上限（满了挤掉最老的）；回的 pong 一共正好顶到 MaxPongs；都在候选的 IP 上。
func TestPunchLimitsReached(t *testing.T) {
	var cands []netip.AddrPort
	for i := 0; i < MaxCands; i++ {
		cands = append(cands, netip.AddrPortFrom(netip.AddrFrom4([4]byte{203, 0, 113, byte(10 + i)}), 50000))
	}
	a, p, s, _, out := probeRig(t, productionLike, cands...)
	n := uint64(0)
	var lastFrom netip.AddrPort
	for port := 0; port < 40; port++ {
		for _, c := range cands {
			n++
			lastFrom = netip.AddrPortFrom(c.Addr(), uint16(51000+port))
			s.handle(lastFrom, encode(kindPing, p.tok, n, 0))
		}
	}
	a.mu.Lock()
	dests := 0
	for k := range a.pongs {
		if k.peer == peerB {
			dests++
		}
	}
	nt, nl := len(p.trusted), len(p.learned)
	inLearned := slices.Contains(p.learned, lastFrom)
	a.mu.Unlock()
	if dests != MaxPongDests || nt != MaxTrusted || nl != MaxLearned || !inLearned {
		t.Fatalf("回 pong 的去处 %d 个（上限 %d）、可信来源 %d 个（上限 %d）、记下的来源 %d 个（上限 %d，最新的在里面：%v）",
			dests, MaxPongDests, nt, MaxTrusted, nl, MaxLearned, inLearned)
	}
	if got := pongs(out); got != a.cfg.MaxPongs {
		t.Fatalf("320 个来源一共回了 %d 个 pong，要正好顶到 %d", got, a.cfg.MaxPongs)
	}
}

// TestPunchPongDestEvicted：回 pong 的去处满了（MaxPongDests 个），再来一个新去处挤掉最近一次回得最早的那个，新的照回。
func TestPunchPongDestEvicted(t *testing.T) {
	pub := netip.MustParseAddrPort("203.0.113.9:50000")
	a, p, s, _, out := probeRig(t, productionLike, pub)
	var froms []netip.AddrPort
	for i := 0; i <= MaxPongDests; i++ {
		from := netip.AddrPortFrom(pub.Addr(), uint16(51000+i))
		froms = append(froms, from)
		s.handle(from, encode(kindPing, p.tok, uint64(10+i), 0))
		time.Sleep(time.Millisecond) // 回的先后分得出来
	}
	a.mu.Lock()
	_, first := a.pongs[budgetKey{peerB, froms[0]}]
	_, last := a.pongs[budgetKey{peerB, froms[MaxPongDests]}]
	a.mu.Unlock()
	if first || !last || pongsTo(out, froms[MaxPongDests]) != 1 {
		t.Fatalf("第 %d 个去处挤掉最早的那个、自己照回：最早的还在 %v，新的在 %v", MaxPongDests+1, first, last)
	}
}

// TestPunchLearnedOrder：记下的来源满了挤掉最老的；已经在里面的再来一次挪到最新（不重复记）。
func TestPunchLearnedOrder(t *testing.T) {
	pub := netip.MustParseAddrPort("203.0.113.9:50000")
	a, p, s, _, _ := probeRig(t, productionLike, pub)
	port := func(i int) netip.AddrPort { return netip.AddrPortFrom(pub.Addr(), uint16(51000+i)) }
	for i := 1; i <= MaxLearned+2; i++ {
		s.handle(port(i), encode(kindPing, p.tok, uint64(i), 0))
	}
	s.handle(port(4), encode(kindPing, p.tok, 100, 0))
	a.mu.Lock()
	got := append([]netip.AddrPort(nil), p.learned...)
	a.mu.Unlock()
	want := []netip.AddrPort{port(3), port(5), port(6), port(4)}
	if !slices.Equal(got, want) {
		t.Fatalf("记下的来源：%v，要 %v", got, want)
	}
}

// TestPunchSmallTTLReal：真套接字上小 TTL 只落在那一个包上：收的那头看到 TTL 3，下一个包回到原来的值，套接字的 TTL 前后一样。
func TestPunchSmallTTLReal(t *testing.T) {
	rc, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatal(err)
	}
	defer rc.Close()
	rp := ipv4.NewPacketConn(rc)
	if err := rp.SetControlMessage(ipv4.FlagTTL, true); err != nil {
		t.Skipf("跳过：这台读不到收包的 TTL（%v）", err)
	}
	c, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	before, _ := ipv4.NewPacketConn(c).TTL()
	b := New(fast())
	defer b.Shutdown()
	to := rc.LocalAddr().(*net.UDPAddr).AddrPort()
	if err := b.send(c, []byte("small"), to, 3); err != nil {
		t.Fatal(err)
	}
	if err := b.send(c, []byte("normal"), to, 0); err != nil {
		t.Fatal(err)
	}
	rc.SetReadDeadline(time.Now().Add(time.Second))
	buf := make([]byte, 64)
	var ttls []int
	for i := 0; i < 2; i++ {
		_, cm, _, err := rp.ReadFrom(buf)
		if err != nil || cm == nil {
			t.Fatalf("收不到：%v", err)
		}
		ttls = append(ttls, cm.TTL)
	}
	after, _ := ipv4.NewPacketConn(c).TTL()
	if ttls[0] != 3 || ttls[1] != before || after != before {
		t.Fatalf("线上的 TTL %v（要 3 和 %d），套接字的 TTL 前 %d 后 %d", ttls, before, before, after)
	}
}

// TestPunchSeenOnlyCands（复审低 1）：这一轮对端换了令牌、换了候选，换之前找过本机的来源（可能是伪造来源时挑的地址）还在可信来源里，
// 可 State.Seen 只出还过得了此刻候选核对的：直连中断网保护的表留不住它们。
func TestPunchSeenOnlyCands(t *testing.T) {
	old := []netip.AddrPort{netip.MustParseAddrPort("198.51.100.66:5000"), netip.MustParseAddrPort("198.51.100.67:5000")}
	pub := netip.MustParseAddrPort("203.0.113.20:51000")
	a, p, s, _, _ := probeRig(t, productionLike, append(old, pub)...)
	for i, from := range old {
		s.handle(from, encode(kindPing, p.tok, uint64(10+i), 0))
	}
	a.Remote(peerB, NewToken(), []netip.AddrPort{pub}) // 对端换了令牌、候选只剩 pub
	a.mu.Lock()
	p.best = &tx{to: pub, s: s}
	p.verify(time.Now())
	a.mu.Unlock()
	if got := a.State(peerB).Seen; !slices.Equal(got, []netip.Addr{pub.Addr()}) {
		t.Fatalf("Seen 只出此刻还是候选的：%v", got)
	}
}
