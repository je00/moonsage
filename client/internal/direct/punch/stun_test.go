package punch

// IPv4 打洞的离线题（方案 Z13e 节，D6、D8、I9）：STUN 的编解码和判映射；先后（小 TTL、等对端打开）；对称型 NAT 后面的对端
// 从报的映射以外的端口来（来源放宽、表有上界）；补满到 MTU 的打洞包和探测（Z13d 审查低 6）。

import (
	"encoding/binary"
	"net"
	"net/netip"
	"slices"
	"sync/atomic"
	"testing"
	"time"
)

func TestSTUNWire(t *testing.T) {
	id := newStunID()
	req := stunRequest(id)
	if len(req) != 20 || !looksSTUN(req) || binary.BigEndian.Uint16(req) != stunBindReq {
		t.Fatalf("请求：%x", req)
	}
	m := netip.MustParseAddrPort("203.0.113.7:51234")
	got, mapped, ok := parseStunResp(stunResponse(id, m))
	if !ok || got != id || mapped != m {
		t.Fatalf("回包读回来：%v %v %v", got, mapped, ok)
	}
	// 只有 MAPPED-ADDRESS（老服务器）：照读；属性按 4 字节对齐跳
	b := make([]byte, 20+12+12)
	binary.BigEndian.PutUint16(b, stunBindResp)
	binary.BigEndian.PutUint16(b[2:], 24)
	binary.BigEndian.PutUint32(b[4:], stunMagic)
	copy(b[8:], id[:])
	binary.BigEndian.PutUint16(b[20:], 0x8022) // SOFTWARE，5 字节，补到 8
	binary.BigEndian.PutUint16(b[22:], 5)
	copy(b[24:], "moon\x00")
	binary.BigEndian.PutUint16(b[32:], attrMapped)
	binary.BigEndian.PutUint16(b[34:], 8)
	b[37] = 1
	binary.BigEndian.PutUint16(b[38:], 4000)
	copy(b[40:], []byte{198, 51, 100, 9})
	if _, mapped, ok := parseStunResp(b); !ok || mapped != netip.MustParseAddrPort("198.51.100.9:4000") {
		t.Fatalf("MAPPED-ADDRESS：%v %v", mapped, ok)
	}
	resp := stunResponse(id, m)
	for name, x := range map[string][]byte{
		"请求不是回包":   req,
		"长度对不上":    resp[:len(resp)-1],
		"没 cookie": append(append([]byte(nil), resp[:4]...), append([]byte{0, 0, 0, 0}, resp[8:]...)...),
		"打洞包":      encode(kindPong, NewToken(), 1, 0),
		"太短":       resp[:10],
	} {
		if _, _, ok := parseStunResp(x); ok {
			t.Errorf("%s：该不认", name)
		}
	}
	if looksProbe(resp) {
		t.Fatal("STUN 回包不能像打洞包")
	}
}

// TestClassify（D8）：几台（不同 IP）看到的一样是 EIM；不一样、只问到一台、一台都没问到按「不是 EIM」；只问到一台、看到的就是本机
// 地址（网卡上就是公网地址）算 EIM。
func TestClassify(t *testing.T) {
	s1, s2, s3 := netip.MustParseAddrPort("111.206.174.2:3478"), netip.MustParseAddrPort("111.206.174.3:3478"),
		netip.MustParseAddrPort("111.206.174.2:3479")
	local := netip.MustParseAddrPort("192.168.1.5:41003")
	m1, m2 := netip.MustParseAddrPort("203.0.113.7:41003"), netip.MustParseAddrPort("203.0.113.7:50001")
	for name, c := range map[string]struct {
		ans  map[netip.AddrPort]netip.AddrPort
		want string
	}{
		"两台一样":           {map[netip.AddrPort]netip.AddrPort{s1: m1, s2: m1}, NATEIM},
		"两台不一样（热点那种）":    {map[netip.AddrPort]netip.AddrPort{s1: m1, s2: m2}, NATOther},
		"同一个 IP 的两个端口一样": {map[netip.AddrPort]netip.AddrPort{s1: m1, s3: m1}, NATOther},
		"只问到一台":          {map[netip.AddrPort]netip.AddrPort{s1: m1}, NATOther},
		"一台都没问到":         {map[netip.AddrPort]netip.AddrPort{}, NATOther},
		"只问到一台、就是本机地址":   {map[netip.AddrPort]netip.AddrPort{s1: local}, NATEIM},
	} {
		if got := classify(local, c.ans); got != c.want {
			t.Errorf("%s：判成 %q，要 %q", name, got, c.want)
		}
	}
}

// fakeSTUN 在回环上开一台假 STUN：回 mapped（零值就照实回来源）；silent 不回。数收到几个请求。
type fakeSTUN struct {
	c      *net.UDPConn
	mapped netip.AddrPort
	n      atomic.Int32
	silent bool
}

func newFakeSTUN(t *testing.T, mapped netip.AddrPort, silent bool) (*fakeSTUN, netip.AddrPort) {
	t.Helper()
	c, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatal(err)
	}
	f := &fakeSTUN{c: c, mapped: mapped, silent: silent}
	t.Cleanup(func() { c.Close() })
	go func() {
		buf := make([]byte, 1500)
		for {
			n, from, err := c.ReadFromUDPAddrPort(buf)
			if err != nil {
				return
			}
			if n != 20 || !looksSTUN(buf[:n]) {
				continue
			}
			f.n.Add(1)
			if f.silent {
				continue
			}
			m := f.mapped
			if !m.IsValid() {
				m = netip.AddrPortFrom(from.Addr().Unmap(), from.Port())
			}
			c.WriteToUDPAddrPort(stunResponse(stunID(buf[8:20]), m), from)
		}
	}()
	return f, c.LocalAddr().(*net.UDPAddr).AddrPort()
}

func offerOf(b *Bind, peer netip.Addr) Offer { return b.Offer(peer) }

// TestPunchSTUN（D6、D8、对称型的几个映射都当候选）：IPv4 的打洞套接字一开就问名单给的 STUN（不等：开一轮时映射还在问），
// 都回了就判、把问到的映射加进候选；两台看到的不一样，两个映射都当候选。一台不回：每轮最多问 STUNTries 次，到 STUNWait 不等了。
func TestPunchSTUN(t *testing.T) {
	m1, m2 := netip.MustParseAddrPort("203.0.113.7:41003"), netip.MustParseAddrPort("203.0.113.7:50001")
	_, s1 := newFakeSTUN(t, m1, false)
	_, s2 := newFakeSTUN(t, m2, false)
	quiet, s3 := newFakeSTUN(t, netip.AddrPort{}, true)
	cfg := fast()
	cfg.STUNWait, cfg.STUNRetry = 300*time.Millisecond, 50*time.Millisecond
	a := New(cfg)
	t.Cleanup(a.Shutdown)
	o, err := a.Start(peerB, []netip.Addr{lo4}, []netip.AddrPort{s1, s2})
	if err != nil {
		t.Fatal(err)
	}
	if o.NAT != NATPending || len(o.Cands) != 1 {
		t.Fatalf("开一轮时映射还在问、候选只有本机的：%+v", o)
	}
	waitFor(t, "两台都回", time.Second, func() bool { return offerOf(a, peerB).NAT != NATPending })
	o = offerOf(a, peerB)
	if o.NAT != NATOther || !slices.Contains(o.Cands, m1) || !slices.Contains(o.Cands, m2) || len(o.Cands) != 3 {
		t.Fatalf("两台看到的不一样：不是 EIM，两个映射都当候选：%+v", o)
	}

	// 一台照实回、一台不回：问 STUNTries 次，到点按问到的判（回环上看到的就是本机地址：算 EIM，不重复加候选）
	_, real := newFakeSTUN(t, netip.AddrPort{}, false)
	o, _ = a.Start(peerB, []netip.Addr{lo4}, []netip.AddrPort{real, s3})
	waitFor(t, "到 STUNWait", time.Second, func() bool { return offerOf(a, peerB).NAT != NATPending })
	o2 := offerOf(a, peerB)
	if o2.NAT != NATEIM || len(o2.Cands) != 1 || o2.Token != o.Token {
		t.Fatalf("问到的就是本机地址：EIM、候选不多：%+v", o2)
	}
	time.Sleep(200 * time.Millisecond)
	if n := quiet.n.Load(); n == 0 || n > STUNTries {
		t.Fatalf("不回的那台每轮最多问 %d 次：%d", STUNTries, quiet.n.Load())
	}

	// 没给 STUN：不问，开一轮就判「不是 EIM」
	o, _ = a.Start(peerB, []netip.Addr{lo4}, nil)
	if o.NAT != NATOther {
		t.Fatalf("没给 STUN：%+v", o)
	}
}

// TestPunchSTUNCapAcrossPairs（I9）：每台 STUN 不论哪一对，RoundLen 里最多 MaxPerAddr 个请求。
func TestPunchSTUNCapAcrossPairs(t *testing.T) {
	quiet, s := newFakeSTUN(t, netip.AddrPort{}, true)
	cfg := fast()
	cfg.MaxPerAddr, cfg.STUNRetry, cfg.RoundLen = 5, 10*time.Millisecond, 5*time.Second
	a := New(cfg)
	t.Cleanup(a.Shutdown)
	for i := 0; i < 10; i++ {
		peer := netip.AddrFrom4([4]byte{10, 20, 0, byte(50 + i)})
		if _, err := a.Start(peer, []netip.Addr{lo4}, []netip.AddrPort{s}); err != nil {
			t.Fatal(err)
		}
	}
	time.Sleep(300 * time.Millisecond)
	if n := quiet.n.Load(); n != 5 {
		t.Fatalf("10 对各问 %d 次，那台一共只该收到 5 个：%d", STUNTries, n)
	}
}

type ttlPkt struct {
	b   []byte
	to  netip.AddrPort
	ttl int
}

// orderRig：A 这头开了一轮（对 peerB），对端令牌、公网候选已知；往外发的包连同 TTL 记下来。
func orderRig(t *testing.T, cfg Config, cands ...netip.AddrPort) (*Bind, *pair, *sock, func() []ttlPkt) {
	t.Helper()
	cfg.SourceOK = productionLike
	a := New(cfg)
	t.Cleanup(a.Shutdown)
	var mu = &a.mu // 钟在锁里发：读的时候同一把锁
	var out []ttlPkt
	a.write = func(_ *net.UDPConn, b []byte, to netip.AddrPort, ttl int) {
		out = append(out, ttlPkt{append([]byte(nil), b...), to, ttl})
	}
	if _, err := a.Start(peerB, []netip.Addr{lo4}, nil); err != nil {
		t.Fatal(err)
	}
	a.Remote(peerB, NewToken(), cands)
	a.mu.Lock()
	p := a.pairs[peerB]
	a.mu.Unlock()
	return a, p, p.socks[0], func() []ttlPkt {
		mu.Lock()
		defer mu.Unlock()
		return append([]ttlPkt(nil), out...)
	}
}

func pingsTo(ps []ttlPkt, to netip.AddrPort) (normal, small int) {
	for _, x := range ps {
		if x.to != to || x.b[4] != kindPing {
			continue
		}
		if x.ttl == 0 {
			normal++
		} else {
			small++
		}
	}
	return
}

// TestPunchOrderLead（D8）：公网 IPv4 的候选，先后没定之前不发；定了本机先发：对端说它用小 TTL 打开了马上发，没说最多等 LeadWait。
// 局域网、IPv6 的候选不等先后。
func TestPunchOrderLead(t *testing.T) {
	pub := netip.MustParseAddrPort("203.0.113.20:51000")
	cfg := fast()
	cfg.LeadWait = 300 * time.Millisecond
	a, _, _, out := orderRig(t, cfg, pub)
	time.Sleep(100 * time.Millisecond)
	if n, s := pingsTo(out(), pub); n+s != 0 {
		t.Fatalf("先后没定：公网候选一个都不发：%d %d", n, s)
	}
	a.Order(peerB, true, false)
	time.Sleep(100 * time.Millisecond)
	if n, _ := pingsTo(out(), pub); n != 0 {
		t.Fatal("本机先发：对端还没说它打开了，先等着")
	}
	waitFor(t, "LeadWait 到点照发", time.Second, func() bool { n, _ := pingsTo(out(), pub); return n > 0 })
	if _, s := pingsTo(out(), pub); s != 0 {
		t.Fatal("先发的那头不发小 TTL")
	}

	a2, _, _, out2 := orderRig(t, fast(), pub)
	a2.Order(peerB, true, true)
	waitFor(t, "对端说打开了：马上发", 200*time.Millisecond, func() bool { n, _ := pingsTo(out2(), pub); return n > 0 })
}

// TestPunchOrderFollow（D8、E2 的离线一半）：本机后发：先往对端每个公网候选各发一个 TTL 2、3、4 的打洞包，隔一拍再发一遍，
// 两遍发完 Offer 里记上冲对端这一轮打开了；
// 之后先发那头的打洞包到了才正式发，没到最多等 FollowWait。
func TestPunchOrderFollow(t *testing.T) {
	pub1, pub2 := netip.MustParseAddrPort("203.0.113.20:51000"), netip.MustParseAddrPort("203.0.113.20:51001")
	cfg := fast()
	cfg.FollowWait = time.Hour
	a, p, s, out := orderRig(t, cfg, pub1, pub2)
	a.Order(peerB, false, false)
	waitFor(t, "发小 TTL", time.Second, func() bool { return !a.Offer(peerB).OpenedFor.IsZero() })
	time.Sleep(100 * time.Millisecond)
	for _, to := range []netip.AddrPort{pub1, pub2} {
		var ttls []int
		for _, x := range out() {
			if x.to == to && x.ttl != 0 {
				ttls = append(ttls, x.ttl)
			}
		}
		if !slices.Equal(ttls, append(append([]int(nil), SmallTTL...), SmallTTL...)) {
			t.Fatalf("往 %v 的小 TTL 两遍，每遍 2、3、4 各一个：%v", to, ttls)
		}
		if n, _ := pingsTo(out(), to); n != 0 {
			t.Fatal("先发那头的包还没到：不正式发")
		}
	}
	// 先发那头的打洞包从它的映射进来（端口和报的不一样：对称型的那种也算）→ 正式发
	a.mu.Lock()
	tok := p.tok
	a.mu.Unlock()
	s.handle(netip.MustParseAddrPort("203.0.113.20:52000"), encode(kindPing, tok, 7, 0))
	waitFor(t, "先发那头的包到了：正式发", time.Second, func() bool { n, _ := pingsTo(out(), pub1); return n > 0 })

	cfg.FollowWait = 200 * time.Millisecond
	a3, _, _, out3 := orderRig(t, cfg, pub1)
	a3.Order(peerB, false, false)
	waitFor(t, "FollowWait 到点照发", time.Second, func() bool { n, _ := pingsTo(out3(), pub1); return n > 0 })
}

// TestPunchSymmetricPeer（方案 Z13e 节「来源放宽」）：对称型 NAT 后面的对端，打洞包从它报的映射 IP 上别的端口来：认（回 pong、
// 记下这个来源、之后也往它发），它回的 pong 验出这条路；端口低于 1024、IP 不是候选的照旧不认。
func TestPunchSymmetricPeer(t *testing.T) {
	pub := netip.MustParseAddrPort("203.0.113.20:51000")
	real := netip.MustParseAddrPort("203.0.113.20:52345")
	cfg := fast()
	a, p, s, out := orderRig(t, cfg, pub)
	a.Order(peerB, true, true)
	a.mu.Lock()
	tok := p.tok
	a.mu.Unlock()
	for _, bad := range []netip.AddrPort{netip.MustParseAddrPort("203.0.113.20:53"), netip.MustParseAddrPort("203.0.113.21:52345")} {
		s.handle(bad, encode(kindPing, tok, 3, 0))
		for _, x := range out() {
			if x.to == bad {
				t.Fatalf("%v 不该认：回了包", bad)
			}
		}
	}
	s.handle(real, encode(kindPing, tok, 5, 0))
	waitFor(t, "回 pong、往它发 ping", time.Second, func() bool {
		var pong, ping bool
		for _, x := range out() {
			pong = pong || (x.to == real && x.b[4] == kindPong)
			ping = ping || (x.to == real && x.b[4] == kindPing)
		}
		return pong && ping
	})
	var id uint64
	for _, x := range out() {
		if x.to == real && x.b[4] == kindPing {
			id = binary.BigEndian.Uint64(x.b[8:16])
		}
	}
	s.handle(real, encode(kindPong, tok, id, 0))
	waitFor(t, "验出这条路", time.Second, func() bool { return a.State(peerB).Phase == Verified })
	if st := a.State(peerB); st.Path != real {
		t.Fatalf("走对端真的那个端口：%v", st.Path)
	}
}

// TestPunchBigProbe（Z13d 审查低 6）：补满的 ping 回一样长的 pong（不放大）；两步验出路以后，每 BigEvery 个探测补满一个，
// 补满的连着没回音（小的照回）也算断。在打时的两步见 TestPunchTwoStep。
func TestPunchBigProbe(t *testing.T) {
	pub := netip.MustParseAddrPort("203.0.113.20:51000")
	cfg := fast()
	cfg.BigLen = 1452
	a, p, s, out := orderRig(t, cfg, pub)
	a.Order(peerB, true, true)
	waitFor(t, "发打洞包", time.Second, func() bool { n, _ := pingsTo(out(), pub); return n > 0 })
	a.mu.Lock()
	tok := p.tok
	a.mu.Unlock()
	s.handle(pub, encode(kindPing, tok, 11, 1452))
	var pongLen int
	for _, x := range out() {
		if x.to == pub && x.b[4] == kindPong {
			pongLen = len(x.b)
		}
	}
	if pongLen != 1452 {
		t.Fatalf("补满的 ping 回一样长的 pong：%d", pongLen)
	}
	last := func(size int) (id uint64) {
		for _, x := range out() {
			if x.to == pub && x.b[4] == kindPing && x.ttl == 0 && len(x.b) == size {
				id = binary.BigEndian.Uint64(x.b[8:16])
			}
		}
		return
	}
	s.handle(pub, encode(kindPong, tok, last(ProbeLen), ProbeLen))
	waitFor(t, "补满的 ping", time.Second, func() bool { return last(1452) != 0 })
	s.handle(pub, encode(kindPong, tok, last(1452), 1452))
	waitFor(t, "补满的 pong 验出路", 2*time.Second, func() bool { return a.State(peerB).Phase == Verified })
	// 通了：小探测照回，补满的不回 → 连着 LostBig 个没回算断
	stop := make(chan struct{})
	defer close(stop)
	go func() {
		seen := 0
		for {
			select {
			case <-stop:
				return
			case <-time.After(10 * time.Millisecond):
			}
			ps := out()
			for _, x := range ps[seen:] {
				if x.to == pub && x.b[4] == kindPing && len(x.b) == ProbeLen && x.ttl == 0 {
					s.handle(pub, encode(kindPong, tok, binary.BigEndian.Uint64(x.b[8:16]), ProbeLen))
				}
			}
			seen = len(ps)
		}
	}()
	waitFor(t, "补满的探测连着没回音：断", 3*time.Second, func() bool { return a.State(peerB).Phase == Lost })
	big := 0
	for _, x := range out() {
		if x.to == pub && x.b[4] == kindPing && len(x.b) == 1452 {
			big++
		}
	}
	if big < 2 {
		t.Fatalf("通了以后发过补满的探测：%d", big)
	}
}

// TestPunchPeerNewRoundResets（审查顾问 11-18）：后发的那头冲对端这一轮发了小 TTL 以后，对端换了一轮（新令牌）：这一轮里定的先后、
// 发过的小 TTL、对端说的打开都作废（Offer 里不再说打开了），direct 重新 Order 才往公网候选发；冲新令牌重新发小 TTL。
func TestPunchPeerNewRoundResets(t *testing.T) {
	pub := netip.MustParseAddrPort("203.0.113.20:51000")
	cfg := fast()
	cfg.FollowWait = time.Hour
	a, _, _, out := orderRig(t, cfg, pub)
	a.Order(peerB, false, false)
	waitFor(t, "发小 TTL", time.Second, func() bool { return !a.Offer(peerB).OpenedFor.IsZero() })
	old := a.Offer(peerB).OpenedFor
	tok2 := NewToken()
	a.Remote(peerB, tok2, []netip.AddrPort{pub})
	if o := a.Offer(peerB); !o.OpenedFor.IsZero() {
		t.Fatalf("对端换了一轮：冲它上一轮打开的不算：%v", o.OpenedFor)
	}
	n0 := len(out())
	time.Sleep(100 * time.Millisecond)
	for _, x := range out()[n0:] {
		if x.to == pub {
			t.Fatal("先后还没重新定：不往公网候选发")
		}
	}
	a.Order(peerB, false, false)
	waitFor(t, "冲新的一轮再发小 TTL", time.Second, func() bool { return a.Offer(peerB).OpenedFor == tok2 })
	if old == tok2 {
		t.Fatal("令牌该不一样")
	}
	a.Remote(peerB, NewToken(), []netip.AddrPort{pub})
	a.Order(peerB, true, true) // 新一轮里本机先发：重新定得了
	waitFor(t, "新一轮本机先发", time.Second, func() bool {
		a.mu.Lock()
		defer a.mu.Unlock()
		return a.pairs[peerB].role == roleLead
	})
}

// TestPunchSTUNMappedFiltered（Z13e 审查低）：STUN 回来的映射先过筛子（公网 IPv4、端口不小于 1024）：0.0.0.0、私网、内网段、
// 运营商级 NAT 段、低端口的都不进本机报出去的候选，也不拿来判映射；看到的就是本机套接字的地址（没有 NAT）照算。
func TestPunchSTUNMappedFiltered(t *testing.T) {
	cfg := fast()
	cfg.STUNWait, cfg.STUNRetry = 200*time.Millisecond, 50*time.Millisecond
	a := New(cfg)
	t.Cleanup(a.Shutdown)
	for _, bad := range []string{"10.20.0.5:40000", "192.168.1.5:40000", "100.64.1.1:40000", "203.0.113.5:80", "0.0.0.0:40000",
		"198.18.0.1:40000", "240.0.0.1:40000"} {
		m := netip.MustParseAddrPort(bad)
		_, s1 := newFakeSTUN(t, m, false)
		_, s2 := newFakeSTUN(t, m, false)
		o, err := a.Start(peerB, []netip.Addr{lo4}, []netip.AddrPort{s1, s2})
		if err != nil {
			t.Fatal(err)
		}
		waitFor(t, "问完", time.Second, func() bool { return offerOf(a, peerB).NAT != NATPending })
		if o = offerOf(a, peerB); slices.Contains(o.Cands, m) || o.NAT != NATOther {
			t.Fatalf("两台都看到 %v：不当候选、不算 EIM：%+v", m, o)
		}
	}
	good := netip.MustParseAddrPort("203.0.113.7:41003")
	_, s1 := newFakeSTUN(t, good, false)
	_, s2 := newFakeSTUN(t, netip.MustParseAddrPort("10.0.0.9:41003"), false)
	a.Start(peerB, []netip.Addr{lo4}, []netip.AddrPort{s1, s2})
	waitFor(t, "问完", time.Second, func() bool { return offerOf(a, peerB).NAT != NATPending })
	if o := offerOf(a, peerB); !slices.Contains(o.Cands, good) || len(o.Cands) != 2 || o.NAT != NATOther {
		t.Fatalf("一台看到公网映射、一台看到私网：公网的当候选，只问到一台按「不是 EIM」：%+v", o)
	}
}
