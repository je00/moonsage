package punch

// 两步验路和每对的总上限（Z13e 审查中 3，主线 11-19）：在打时往所有候选只发 32 字节的小包；哪个候选回了合格的小 pong，才往它发
// 补满的；补满的 pong 回来才算验过路。另加每对的上限：12 秒里往所有去处一共发多少个（换不换去处、换不换轮都一样）、其中补满的多少个，
// 回补满的 pong 多少个。

import (
	"encoding/binary"
	"net/netip"
	"sync"
	"testing"
	"time"
)

func idOf(b []byte) uint64 { return binary.BigEndian.Uint64(b[8:16]) }

// TestPunchTwoStep：在打时的打洞包都是 32 字节；回了小 pong 的那个候选才收到补满的 ping，别的候选一个补满的都没有；
// 补满的 pong 回来才验出路（小 pong 验不了）。
func TestPunchTwoStep(t *testing.T) {
	lan := netip.MustParseAddrPort("192.168.1.9:41009")
	pub := netip.MustParseAddrPort("203.0.113.20:51000")
	cfg := fast()
	cfg.BigLen = 1452
	a, p, s, out := orderRig(t, cfg, lan, pub)
	a.Order(peerB, true, true)
	waitFor(t, "两个候选都发了打洞包", time.Second, func() bool {
		n1, _ := pingsTo(out(), lan)
		n2, _ := pingsTo(out(), pub)
		return n1 > 2 && n2 > 2
	})
	var last uint64
	for _, x := range out() {
		if x.b[4] == kindPing && len(x.b) != ProbeLen {
			t.Fatalf("在打时没回过小 pong 的候选只发 32 字节：往 %v 发了 %d 字节", x.to, len(x.b))
		}
		if x.to == pub && x.b[4] == kindPing && x.ttl == 0 {
			last = idOf(x.b)
		}
	}
	a.mu.Lock()
	tok := p.tok
	a.mu.Unlock()
	s.handle(pub, encode(kindPong, tok, last, ProbeLen))
	waitFor(t, "回了小 pong 的候选收到补满的 ping", time.Second, func() bool {
		for _, x := range out() {
			if x.to == pub && x.b[4] == kindPing && len(x.b) == 1452 {
				return true
			}
		}
		return false
	})
	if a.State(peerB).Phase != Pinging {
		t.Fatal("小 pong 验不了路")
	}
	var big uint64
	for _, x := range out() {
		if x.b[4] == kindPing && len(x.b) > ProbeLen {
			if x.to != pub {
				t.Fatalf("补满的 ping 只发给回了小 pong 的候选：发给了 %v", x.to)
			}
			big = idOf(x.b)
		}
	}
	s.handle(pub, encode(kindPong, tok, big, ProbeLen)) // 补满的 ping 回了个小的：不认
	time.Sleep(3 * cfg.PingEvery)
	if a.State(peerB).Phase != Pinging {
		t.Fatal("补满的 ping 要一样长的 pong")
	}
	for _, x := range out() {
		if x.to == pub && x.b[4] == kindPing && len(x.b) > ProbeLen {
			big = idOf(x.b)
		}
	}
	s.handle(pub, encode(kindPong, tok, big, 1452))
	waitFor(t, "补满的 pong 验出路", time.Second, func() bool { return a.State(peerB).Phase == Verified })
	if st := a.State(peerB); st.Path != pub {
		t.Fatalf("验出的是回了补满的那个：%v", st.Path)
	}
}

// TestPunchPairCaps：作恶的对端每一拍换一套候选（同一个令牌、换令牌、本机重开一轮都一样），往所有去处一共发的 32 字节打洞包
// 不超过 MaxPerPair；它替每个候选伪造小 pong，补满的 ping 另算、一共不超过 MaxBigPerPair；它往本机打补满的 ping，补满的 pong
// 也不超过这个数。两个上限都要真顶满。
func TestPunchPairCaps(t *testing.T) {
	cfg := fast()
	cfg.BigLen = 1452
	a, p, s, out := orderRig(t, cfg, ap(0))
	a.mu.Lock()
	maxAll, maxBig := a.cfg.MaxPerPair, a.cfg.MaxBigPerPair
	tok := p.tok
	a.mu.Unlock()
	if maxAll != 8*cfg.MaxPerAddr || maxBig != cfg.MaxPerAddr/2 {
		t.Fatalf("默认：每对 8×MaxPerAddr、补满的 MaxPerAddr/2（产品 192、12）：%d %d", maxAll, maxBig)
	}
	remote := NewToken()
	end := time.Now().Add(cfg.RoundLen - 200*time.Millisecond) // 都在同一个窗口里
	answered := map[uint64]bool{}
	for i := 0; time.Now().Before(end); i++ {
		// 替发过的每个 ping 伪造一个小 pong（来源就是当初的去处，这时还是候选）：逼本机往它们发补满的
		for _, x := range out() {
			if x.b[4] == kindPing && len(x.b) == ProbeLen && x.ttl == 0 && !answered[idOf(x.b)] {
				answered[idOf(x.b)] = true
				s.handle(x.to, encode(kindPong, tok, idOf(x.b), ProbeLen))
			}
		}
		var cands []netip.AddrPort
		for j := 0; j < MaxCands; j++ {
			cands = append(cands, ap(i*MaxCands+j))
		}
		switch i % 3 {
		case 1:
			remote = NewToken() // 换令牌
		case 2:
			if i%30 == 2 { // 隔一阵本机重开一轮（上限挂在收发层上，不随一轮清零）
				a.Start(peerB, []netip.Addr{lo4}, nil)
				a.mu.Lock()
				p = a.pairs[peerB]
				s, tok = p.socks[0], p.tok
				a.mu.Unlock()
			}
		}
		a.Remote(peerB, remote, cands)
		a.Order(peerB, true, true) // 公网候选：本机先发、对端说打开了（Remote 换了令牌会清掉先后）
		time.Sleep(cfg.PingEvery)
	}
	all, big := 0, 0
	for _, x := range out() {
		switch {
		case x.b[4] != kindPing:
		case len(x.b) > ProbeLen:
			big++
		default:
			all++
		}
	}
	if all > maxAll || big > maxBig {
		t.Fatalf("一个窗口里这一对发了 %d 个 32 字节的打洞包（上限 %d），补满的 %d 个（另算，上限 %d）", all, maxAll, big, maxBig)
	}
	if all < maxAll/2 || big < maxBig {
		t.Fatalf("这道题要真把上限顶满：一共 %d 个、补满的 %d 个", all, big)
	}

	// 补满的 pong：同一个去处来 200 个补满的 ping（编号不同）：回 2×BigPerPath 个；候选 IP 上 50 个端口各来 4 个：一共回 MaxBigPerPair 个
	bigCfg := func() Config { c := fast(); c.BigLen = 1452; c.SourceOK = productionLike; return c }()
	pub := netip.MustParseAddrPort("203.0.113.9:50000")
	_, p2, s2, _, sk := probeRigCfg(t, bigCfg, pub)
	for i := uint64(1); i <= 200; i++ {
		s2.handle(pub, encode(kindPing, p2.tok, i, 1452))
	}
	bigPongs := func() int {
		sk.mu.Lock()
		defer sk.mu.Unlock()
		n := 0
		for _, x := range sk.pkts {
			if x.b[4] == kindPong && len(x.b) > ProbeLen {
				n++
			}
		}
		return n
	}
	if n := bigPongs(); n != 2*BigPerPath {
		t.Fatalf("同一个去处 200 个补满的 ping 回了 %d 个补满的 pong（每个去处 %d 个）", n, 2*BigPerPath)
	}
	id := uint64(1000)
	for port := 0; port < 50; port++ {
		from := netip.AddrPortFrom(pub.Addr(), uint16(51000+port))
		for k := 0; k < 4; k++ {
			id++
			s2.handle(from, encode(kindPing, p2.tok, id, 1452))
		}
	}
	if n := bigPongs(); n != maxBig {
		t.Fatalf("换着端口打：补满的 pong 一共回了 %d 个（每对 %d 个）", n, maxBig)
	}
}

// TestPunchTwoStepReal：两头都设了 BigLen（产品就是这样），真套接字上两步验出路、通了以后补满的探测照回，一直通着。
func TestPunchTwoStepReal(t *testing.T) {
	cfg := fast()
	cfg.BigLen = 1452
	a, b, _, _ := pairUp(t, cfg, lo4)
	waitFor(t, "两头都通", 2*time.Second, func() bool {
		return a.State(peerB).Phase == Verified && b.State(peerA).Phase == Verified
	})
	time.Sleep(20 * cfg.ProbeEvery) // 4 个补满的探测来回
	if a.State(peerB).Phase != Verified || b.State(peerA).Phase != Verified {
		t.Fatalf("补满的探测照回，路一直通：%v %v", a.State(peerB), b.State(peerA))
	}
}

// TestPunchRouteNote（Z13e 审查低，主线 11-19 接受 rp_filter 那条限制）：对端报的公网 IPv4 候选交来时，平台查一次「绑的网卡
// rp_filter 严格、去这个 IP 的路由又走别的网卡」（Linux 上才查得到）：查出来只记一次，写清楚为什么 IPv4 直连多半不通；
// 局域网、IPv6 的候选不查，同一个地址不重复查。
func TestPunchRouteNote(t *testing.T) {
	var mu sync.Mutex
	var asked []netip.Addr
	var logs []string
	cfg := fast()
	cfg.Log = func(s string) { mu.Lock(); logs = append(logs, s); mu.Unlock() }
	a := New(cfg)
	t.Cleanup(a.Shutdown)
	a.route = func(local, to netip.Addr) string {
		mu.Lock()
		asked = append(asked, to)
		mu.Unlock()
		if to == netip.MustParseAddr("203.0.113.20") {
			return "IPv4 直连多半不通：rp_filter 严格"
		}
		return ""
	}
	pub, other, lan := netip.MustParseAddrPort("203.0.113.20:51000"), netip.MustParseAddrPort("198.51.100.9:51000"),
		netip.MustParseAddrPort("192.168.1.9:41009")
	for i := 0; i < 3; i++ { // 三轮、每轮两次 Remote
		a.Start(peerB, []netip.Addr{lo4}, nil)
		a.Remote(peerB, NewToken(), []netip.AddrPort{lan, pub, other})
		a.Remote(peerB, NewToken(), []netip.AddrPort{lan, pub, other})
	}
	waitFor(t, "查完", time.Second, func() bool {
		mu.Lock()
		defer mu.Unlock()
		return len(asked) >= 2 && len(logs) >= 1
	})
	time.Sleep(50 * time.Millisecond)
	mu.Lock()
	defer mu.Unlock()
	if len(asked) != 2 || len(logs) != 1 {
		t.Fatalf("两个公网候选各查一次（局域网的不查）、查出来的记一行：查了 %v，记了 %q", asked, logs)
	}
}

// TestPunchBadBigPathNoStarve（Z13e 复审新中 1，回退）：局域网那条小包过、大包丢（MTU 黑洞），它不用等先后、最先开打；公网 IPv4 那条是好的，
// 晚 LeadWait 才轮到发。补满的名额不能被坏的那条吃光：每条路在打时补满的最多 BigPerPath 个、有一个在路上就不再发，
// 这一轮要验出公网 IPv4。连打 4 轮（每轮换令牌）轮轮都通。原来（补满的每对 6 个、坏路每回一个小 pong 就发一个）4 轮全不通。
func TestPunchBadBigPathNoStarve(t *testing.T) {
	lan := netip.MustParseAddrPort("192.168.1.9:41009")
	pub := netip.MustParseAddrPort("203.0.113.20:51000")
	cfg := fast()
	cfg.BigLen, cfg.LeadWait = 1452, 300*time.Millisecond
	a, _, _, out := orderRig(t, cfg, lan, pub)
	for round := 0; round < 4; round++ {
		if round > 0 {
			a.Start(peerB, []netip.Addr{lo4}, nil)
			a.Remote(peerB, NewToken(), []netip.AddrPort{lan, pub})
		}
		a.Order(peerB, true, false) // 本机先发，对端没说打开：公网那条最多等 LeadWait
		a.mu.Lock()
		p := a.pairs[peerB]
		s, tok := p.socks[0], p.tok
		a.mu.Unlock()
		seen := len(out())
		start := seen
		end := time.Now().Add(cfg.RoundLen)
		for time.Now().Before(end) && a.State(peerB).Phase != Verified {
			ps := out()
			for _, x := range ps[seen:] {
				if x.b[4] != kindPing || x.ttl != 0 {
					continue
				}
				big := len(x.b) > ProbeLen
				if big && x.to == lan {
					continue // 坏的那条：大包丢了
				}
				s.handle(x.to, encode(kindPong, tok, idOf(x.b), len(x.b)))
			}
			seen = len(ps)
			time.Sleep(5 * time.Millisecond)
		}
		if st := a.State(peerB); st.Phase != Verified || st.Path != pub {
			t.Fatalf("第 %d 轮：局域网那条丢大包，要验出公网 IPv4：%v", round+1, st)
		}
		bigLan := 0
		for _, x := range out()[start:] {
			if x.to == lan && x.b[4] == kindPing && len(x.b) > ProbeLen {
				bigLan++
			}
		}
		if bigLan > BigPerPath {
			t.Fatalf("第 %d 轮：往丢大包的那条发了 %d 个补满的（每条路最多 %d 个）", round+1, bigLan, BigPerPath)
		}
	}
}
