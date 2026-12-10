package direct

// IPv4 打洞在 direct 这一层的离线题（方案 Z13e 节，D6、D8、E5）：谁先发、hello 带映射和轮次、同一轮里候选变了不算换一轮、
// STUN 地址怎么挑、断网保护的两张表、对端公网候选的端口。

import (
	"net/netip"
	"reflect"
	"slices"
	"strings"
	"testing"
	"time"

	"moonsage/client/internal/direct/punch"
)

// TestLead（D8）：一头 EIM、一头不是：EIM 的先发；一样时第一轮隧道地址小的先发，第二轮反过来。两头拿同一份数，答案总相反。
func TestLead(t *testing.T) {
	lo, hi := netip.MustParseAddr("10.20.0.103"), netip.MustParseAddr("10.20.0.105")
	E, O := punch.NATEIM, punch.NATOther
	for _, c := range []struct {
		loNAT, hiNAT string
		loRound      uint32
		loLeads      bool
	}{
		{E, O, 1, true}, {O, E, 1, false}, {E, O, 2, true}, {O, E, 2, false}, // EIM 的先发，不看轮次
		{E, E, 1, true}, {E, E, 2, false}, {E, E, 3, true}, // 一样：小的那头单数轮先发
		{O, O, 1, true}, {O, O, 2, false},
	} {
		// 大的那头的轮次随它（它看小的那头 hello 里报的）
		gotLo := Lead(lo, hi, c.loNAT, c.hiNAT, c.loRound, 7)
		gotHi := Lead(hi, lo, c.hiNAT, c.loNAT, 7, c.loRound)
		if gotLo != c.loLeads || gotHi == gotLo {
			t.Errorf("%+v：小的那头 %v、大的那头 %v", c, gotLo, gotHi)
		}
	}
}

var (
	stunA   = netip.MustParseAddrPort("111.206.174.2:3478")
	stunB   = netip.MustParseAddrPort("111.206.174.3:3478")
	nasPub  = netip.MustParseAddrPort("203.0.113.9:51234") // 对端 NAT 的映射
	homePub = netip.MustParseAddrPort("198.51.100.5:41100")
)

func logged(g *rig, s string) bool {
	for _, l := range g.logs {
		if strings.Contains(l, s) {
			return true
		}
	}
	return false
}

func withSTUN(o Outcome, stun ...netip.AddrPort) Outcome {
	l := *o.List
	l.STUN = stun
	o.List = &l
	return o
}

func stunRig(t *testing.T, stun ...netip.AddrPort) *pairRig {
	p := newPairRig(t)
	for i := range p.next {
		p.next[i] = withSTUN(p.next[i], stun...)
	}
	return p
}

// lastHello 是本机最近发给对端的、带令牌的 hello。
func (p *pairRig) lastHello(t *testing.T) Hello {
	t.Helper()
	var h Hello
	for _, s := range p.conn().take() {
		if x, err := DecodeHello(s.b, self); err == nil && !x.Token.IsZero() {
			h = x
		}
	}
	return h
}

func helloV3(t *testing.T, seq uint32, h Hello) []byte {
	t.Helper()
	h.Seq = seq
	b, err := h.Encode()
	if err != nil {
		t.Fatal(err)
	}
	return b
}

// TestPairOrder（D8、接口三）：开一轮时把名单口的 STUN 交给收发层；STUN 问完（Offer 变了）马上发 hello，带映射判定、轮次；
// 两头的判定都有了才定先后（本机 EIM、对端不是：本机先发），对端说它用小 TTL 打开了也交过去。
func TestPairOrder(t *testing.T) {
	p := stunRig(t, stunA, stunB, netip.MustParseAddrPort("111.206.174.4:80"))
	p.step(0)
	p.r.handle(nasPort, "awg0", helloV3(t, 1, Hello{Token: nasTok, V4: []netip.AddrPort{nasV4}, Round: 1}))
	p.step(busyWait)
	f := p.paths()
	if got := f.stun[len(f.stun)-1]; !reflect.DeepEqual(got, []netip.AddrPort{stunA, stunB}) {
		t.Fatalf("STUN 交给收发层（低于 1024 的端口不要）：%v", got)
	}
	h := p.lastHello(t)
	if h.NAT != punch.NATPending || h.Round != 1 {
		t.Fatalf("开一轮的 hello：映射还在问、第 1 轮：%+v", h)
	}
	if len(f.orders[pNAS.Address]) != 0 {
		t.Fatal("两头的判定都没有：不定先后")
	}
	f.setOffer(pNAS.Address, func(o *punch.Offer) { o.NAT, o.Cands = punch.NATEIM, append(o.Cands, homePub) })
	p.step(busyWait)
	h = p.lastHello(t)
	if h.NAT != punch.NATEIM || !slices.Contains(h.V4, homePub) {
		t.Fatalf("STUN 问完马上发 hello，带映射判定和映射：%+v", h)
	}
	if len(f.orders[pNAS.Address]) != 0 {
		t.Fatal("对端的判定还没来：不定先后")
	}
	p.r.handle(nasPort, "awg0", helloV3(t, 2, Hello{Token: nasTok, V4: []netip.AddrPort{nasV4, nasPub}, NAT: punch.NATOther, Round: 1}))
	p.step(busyWait)
	if got := f.orders[pNAS.Address]; len(got) == 0 || got[len(got)-1] != "true false" {
		t.Fatalf("本机 EIM、对端不是：本机先发：%v", got)
	}
	if !slices.Contains(f.cands[pNAS.Address], nasPub) {
		t.Fatal("对端同一轮里多报的映射交给收发层")
	}
	if f.started[pNAS.Address] != 1 {
		t.Fatal("同一轮里对端候选变了：不重开")
	}
	// 对端说它打开了，可冲的是本机别的一轮（旧的）：不算
	stale := Hello{Token: nasTok, V4: []netip.AddrPort{nasV4, nasPub}, NAT: punch.NATOther, Round: 1, Opened: [4]byte{1, 2, 3, 4}}
	p.r.handle(nasPort, "awg0", helloV3(t, 3, stale))
	p.step(busyWait)
	if got := f.orders[pNAS.Address]; got[len(got)-1] != "true false" {
		t.Fatalf("冲本机别的一轮打开的不算：%v", got)
	}
	mine := f.Offer(pNAS.Address).Token
	stale.Opened = [4]byte(mine[:4])
	p.r.handle(nasPort, "awg0", helloV3(t, 4, stale))
	p.step(busyWait)
	if got := f.orders[pNAS.Address]; got[len(got)-1] != "true true" {
		t.Fatalf("对端说它冲本机这一轮打开了：交给收发层：%v", got)
	}
	// 本机发小 TTL（后发的时候）：hello 里带冲对端哪一轮（对端令牌的前 4 字节）
	f.setOffer(pNAS.Address, func(o *punch.Offer) { o.OpenedFor = nasTok })
	p.step(busyWait)
	if h := p.lastHello(t); h.Opened != [4]byte(nasTok[:4]) {
		t.Fatalf("hello 带冲对端哪一轮打开的：%+v", h)
	}
	if !logged(p.rig, "本机先发") {
		t.Fatal("先后记一行日志")
	}
}

// TestPairSameRoundNoRestart（审查顾问 11-18 提的坑）：已经验过路、在握手、在直连时，对端同一轮（同一个令牌）的 hello 多了映射、
// 变了判定、Opened：不算对端换了一轮，不撤；换了令牌才撤。
func TestPairSameRoundNoRestart(t *testing.T) {
	p := stunRig(t, stunA, stunB)
	p.up(t)
	p.events = nil
	p.r.handle(nasPort, "awg0", helloV3(t, 5, Hello{Token: nasTok, V6: []netip.AddrPort{nasV6}, V4: []netip.AddrPort{nasV4, nasPub},
		NAT: punch.NATOther, Round: 1, Opened: [4]byte{9, 9, 9, 9}}))
	p.step(busyWait)
	p.step(busyWait)
	if len(p.events) != 0 || !p.routes[pNAS.Address] {
		t.Fatalf("同一轮里对端报的变了：不撤：%v", p.events)
	}
	p.r.handle(nasPort, "awg0", helloV3(t, 6, Hello{Token: punch.Token{7}, V6: []netip.AddrPort{nasV6}, Round: 2}))
	p.step(busyWait)
	if len(p.events) == 0 || p.events[0] != "route del 10.20.0.103" {
		t.Fatalf("换了令牌：撤：%v", p.events)
	}
}

// TestPairAllowTables（D16、I10）：断网保护的两张表：对端的 IPv6、私网 IPv4 候选进 lan；对端的公网映射进 wan，
// 名单口给的 STUN 也进 wan（审查低起：有 awg1 时一直在，开一轮前先换好）；验过路以后对端的候选只剩验过的那条。
func TestPairAllowTables(t *testing.T) {
	p := stunRig(t, stunA, stunB)
	p.step(0)
	p.r.handle(nasPort, "awg0", helloV3(t, 1, Hello{Token: nasTok, V6: []netip.AddrPort{nasV6}, V4: []netip.AddrPort{nasV4, nasPub}, Round: 1}))
	p.step(busyWait)
	lan, wan := p.allow[len(p.allow)-1], p.allowW[len(p.allowW)-1]
	if !reflect.DeepEqual(lan, []netip.Addr{nasV4.Addr(), nasV6.Addr()}) {
		t.Fatalf("lan 表：%v", lan)
	}
	if !reflect.DeepEqual(wan, []netip.Addr{stunA.Addr(), stunB.Addr(), nasPub.Addr()}) {
		t.Fatalf("wan 表：对端映射、在打时的 STUN：%v", wan)
	}
	p.paths().set(pNAS.Address, punch.State{Phase: punch.Verified, Path: nasPub})
	p.step(busyWait)
	if lan, wan := lastAllow(p); !reflect.DeepEqual(wan, []netip.Addr{stunA.Addr(), stunB.Addr(), nasPub.Addr()}) || len(lan) != 0 {
		t.Fatalf("验过路：对端只剩验过的那条，STUN 留着：%v %v", lan, wan)
	}
}

// TestE5Rounds（E5，假钟）：没打通的每一轮，hello 里的轮次加 1（两头照小的那头的轮次轮着先发）；节奏照 D8（TestPairBackoff 核
// 2、5、15、30 分钟）；本机候选一变，退避中的马上从头来、轮次回到 1。
func TestE5Rounds(t *testing.T) {
	p := stunRig(t, stunA)
	p.step(0)
	p.r.handle(nasPort, "awg0", helloV3(t, 1, Hello{Token: nasTok, V4: []netip.AddrPort{nasPub}, Round: 1}))
	var rounds []uint32
	for i := 0; i < 6; i++ {
		// 对端一直在（同一个令牌：它那头不换轮，本机照退避一轮一轮开）
		p.r.handle(nasPort, "awg0", helloV3(t, uint32(10+i), Hello{Token: nasTok, V4: []netip.AddrPort{nasPub}, Round: 1}))
		p.step(busyWait)
		if h := p.lastHello(t); h.Round != 0 {
			rounds = append(rounds, h.Round)
		}
		p.paths().set(pNAS.Address, punch.State{Phase: punch.Failed})
		p.step(busyWait)
		p.step(punch.RoundLen)
		p.step(30 * time.Minute) // 退避也过了
	}
	if !reflect.DeepEqual(rounds, []uint32{1, 2, 3, 4, 5, 6}) {
		t.Fatalf("每一轮的轮次：%v", rounds)
	}
	// 第 7 轮也没打通，进 30 分钟的退避；退避中本机候选变了：从头来（退避清零，轮次回到 1）
	p.r.handle(nasPort, "awg0", helloV3(t, 30, Hello{Token: nasTok, V4: []netip.AddrPort{nasPub}, Round: 1}))
	p.step(busyWait)
	p.paths().set(pNAS.Address, punch.State{Phase: punch.Failed})
	p.step(busyWait)
	p.step(time.Minute)
	n := p.paths().started[pNAS.Address]
	p.r.handle(nasPort, "awg0", helloV3(t, 31, Hello{Token: nasTok, V4: []netip.AddrPort{nasPub}, Round: 1}))
	p.step(busyWait)
	if p.paths().started[pNAS.Address] != n {
		t.Fatal("退避中：同一个令牌的 hello 不开新一轮")
	}
	old := p.r.Local
	p.r.Local = func() ([]AddrInfo, error) {
		in, err := old()
		return append(in, AddrInfo{Iface: "en5", Addr: netip.MustParseAddr("192.168.77.7"), Up: true}), err
	}
	p.step(gatherEvery)
	p.step(busyWait)
	if p.paths().started[pNAS.Address] != n+1 {
		t.Fatal("本机候选变了：马上开一轮")
	}
	if h := p.lastHello(t); h.Round != 1 {
		t.Fatalf("从头来：第 1 轮：%+v", h)
	}
}

// TestCleanPeerCandsPublicPorts（Z13d 审查留下的：候选端口放开）：公网 IPv4 的映射什么端口都收，只挡低于 1024 的（53 在里面）；
// 私网 IPv4、IPv6 照旧只认打洞那一段；重复的只算一次。
func TestCleanPeerCandsPublicPorts(t *testing.T) {
	v6, v4 := CleanPeerCands([]string{"[2001:db8:9::9]:51234", "[2001:db8:9::9]:41009"},
		[]string{"203.0.113.9:53", "203.0.113.9:1023", "203.0.113.9:1024", "203.0.113.9:65535", "203.0.113.9:65535",
			"192.168.1.9:51234", "192.168.1.9:41009"}, self)
	mp := func(xs ...string) (out []netip.AddrPort) {
		for _, x := range xs {
			out = append(out, netip.MustParseAddrPort(x))
		}
		return
	}
	if !reflect.DeepEqual(v6, mp("[2001:db8:9::9]:41009")) {
		t.Fatalf("IPv6：%v", v6)
	}
	if !reflect.DeepEqual(v4, mp("203.0.113.9:1024", "203.0.113.9:65535", "192.168.1.9:41009")) {
		t.Fatalf("IPv4：%v", v4)
	}
}

// TestHelloV3（接口三）：映射判定、轮次、Opened 来回读得回来；没有令牌的不带这几样；Z13d 的版本 2 不认；判定只认那几个字。
func TestHelloV3(t *testing.T) {
	in := Hello{Seq: 4, Token: nasTok, V4: []netip.AddrPort{nasV4, nasPub}, NAT: punch.NATEIM, Round: 3, Opened: [4]byte{1, 2, 3, 4}}
	b, err := in.Encode()
	if err != nil {
		t.Fatal(err)
	}
	got, err := DecodeHello(b, self)
	if err != nil || !reflect.DeepEqual(got, in) {
		t.Fatalf("读回来：%+v %v", got, err)
	}
	for name, s := range map[string]string{
		"Z13d 的版本 2":    `{"v":2,"t":"hello","seq":1,"c6":[],"c4":[]}`,
		"判定不认识":         `{"v":3,"t":"hello","seq":1,"tok":"` + nasTok.String() + `","c6":[],"c4":[],"nat":"full-cone"}`,
		"打开了不是 8 位十六进制": `{"v":3,"t":"hello","seq":1,"tok":"` + nasTok.String() + `","c6":[],"c4":[],"o":"zz"}`,
	} {
		if _, err := DecodeHello([]byte(s), self); err == nil {
			t.Errorf("%s：该拒", name)
		}
	}
	h, err := DecodeHello([]byte(`{"v":3,"t":"hello","seq":1,"c6":[],"c4":["203.0.113.9:51234"],"nat":"eim","n":4,"o":"01020304"}`), self)
	if err != nil || h.NAT != "" || h.Round != 0 || h.Opened != ([4]byte{}) || len(h.V4) != 0 {
		t.Fatalf("没令牌的不带候选、判定、轮次：%+v %v", h, err)
	}
	if strings.Contains(string(b), "192.168") == false {
		t.Fatal("候选照写")
	}
}

// TestStunLocked（D6、I9）：名单口给的 STUN 只要公网 IPv4、端口不小于 1024 的，最多 punch.MaxSTUN 台。
func TestStunLocked(t *testing.T) {
	var many []netip.AddrPort
	for i := 0; i < 6; i++ {
		many = append(many, netip.AddrPortFrom(netip.AddrFrom4([4]byte{111, 206, 174, byte(i + 1)}), 3478))
	}
	p := stunRig(t, append([]netip.AddrPort{netip.MustParseAddrPort("111.206.174.9:53")}, many...)...)
	p.step(0)
	p.r.mu.Lock()
	got := p.r.stunLocked()
	p.r.mu.Unlock()
	if !reflect.DeepEqual(got, many[:punch.MaxSTUN]) {
		t.Fatalf("挑出来的 STUN：%v", got)
	}
}

// TestPairPeerNewRoundReorders（审查顾问 11-18）：在打时对端换了一轮（新令牌、新判定）：照新的重新定先后交给收发层；
// 它上一轮说的「打开了」不带到这一轮。
func TestPairPeerNewRoundReorders(t *testing.T) {
	p := stunRig(t, stunA, stunB)
	p.step(0)
	f := (*fakePaths)(nil)
	p.r.handle(nasPort, "awg0", helloV3(t, 1, Hello{Token: nasTok, V4: []netip.AddrPort{nasPub}, NAT: punch.NATOther, Round: 1}))
	p.step(busyWait)
	f = p.paths()
	f.setOffer(pNAS.Address, func(o *punch.Offer) { o.NAT = punch.NATEIM })
	p.step(busyWait)
	mine := f.Offer(pNAS.Address).Token
	p.r.handle(nasPort, "awg0", helloV3(t, 2, Hello{Token: nasTok, V4: []netip.AddrPort{nasPub}, NAT: punch.NATOther, Round: 1,
		Opened: [4]byte(mine[:4])}))
	p.step(busyWait)
	if got := f.orders[pNAS.Address]; got[len(got)-1] != "true true" {
		t.Fatalf("本机 EIM、对端不是：本机先发，对端打开了：%v", got)
	}
	// 对端开了新一轮（离它上一个令牌至少半轮：正常的对端一轮至少 12 秒）：这回它报 EIM、没说打开（它那头的新套接字还没发小 TTL）
	p.step(punch.RoundLen / 2)
	p.r.handle(nasPort, "awg0", helloV3(t, 3, Hello{Token: punch.Token{4}, V4: []netip.AddrPort{nasPub}, NAT: punch.NATEIM, Round: 2}))
	p.step(busyWait)
	if f.remote[pNAS.Address] != (punch.Token{4}) {
		t.Fatal("对端的新令牌交给收发层")
	}
	// 两头都 EIM：照小的那头（test-nas，10.20.0.103）的轮次：第 2 轮它不先发，本机先发；对端没说冲本机这一轮打开
	if got := f.orders[pNAS.Address]; got[len(got)-1] != "true false" {
		t.Fatalf("照对端新报的重新定：%v", got)
	}
}

// TestPairOrderAcrossRounds（审查顾问 11-18 提的两种）：
//   - 在打时对端先换了令牌（它先开了下一轮），本机这一轮随后没通、开下一轮：照对端手上那个令牌定先后；
//   - 直连中对端换了令牌：撤了、跟着开一轮，照新令牌定。
//
// 本机先开下一轮、对端还拿着上一轮的令牌时也照定（可能算岔），对端换了令牌再照新的定一次，以新的为准（收发层那头清掉旧的）。
func TestPairOrderAcrossRounds(t *testing.T) {
	p := stunRig(t, stunA)
	p.step(0)
	p.r.handle(nasPort, "awg0", helloV3(t, 1, Hello{Token: nasTok, V4: []netip.AddrPort{nasPub}, NAT: punch.NATEIM, Round: 1}))
	p.step(busyWait)
	f := p.paths()
	f.setOffer(pNAS.Address, func(o *punch.Offer) { o.NAT = punch.NATEIM })
	p.step(busyWait)
	if got := f.orders[pNAS.Address]; len(got) == 0 || got[len(got)-1] != "false false" {
		t.Fatalf("第 1 轮：两头 EIM，小的那头（对端）先发：%v", got)
	}
	// 对端先开了第 2 轮（新令牌先到），本机这一轮随后没通
	tok2 := punch.Token{8}
	p.r.handle(nasPort, "awg0", helloV3(t, 2, Hello{Token: tok2, V4: []netip.AddrPort{nasPub}, NAT: punch.NATEIM, Round: 2}))
	p.step(busyWait)
	f.set(pNAS.Address, punch.State{Phase: punch.Failed})
	p.step(busyWait)
	p.step(punch.RoundLen) // 本机开第 2 轮
	f.setOffer(pNAS.Address, func(o *punch.Offer) { o.NAT = punch.NATEIM })
	p.step(busyWait)
	if f.remote[pNAS.Address] != tok2 {
		t.Fatal("对端的新令牌交给新一轮")
	}
	if got := f.orders[pNAS.Address]; len(got) == 0 || got[len(got)-1] != "true false" {
		t.Fatalf("对端在用的令牌照样定：第 2 轮，本机先发：%v", got)
	}
	// 本机先开了第 3 轮、对端还拿着第 2 轮的令牌：照它第 2 轮的定（算岔：本机后发）；它换到第 3 轮再定一次，以新的为准
	f.set(pNAS.Address, punch.State{Phase: punch.Failed})
	p.step(busyWait)
	p.step(punch.RoundLen)
	f.setOffer(pNAS.Address, func(o *punch.Offer) { o.NAT = punch.NATEIM })
	p.step(busyWait)
	if got := f.orders[pNAS.Address]; len(got) == 0 || got[len(got)-1] != "true false" {
		t.Fatalf("对端还拿着第 2 轮的令牌：照它定：%v", got)
	}
	p.r.handle(nasPort, "awg0", helloV3(t, 3, Hello{Token: punch.Token{9}, V4: []netip.AddrPort{nasPub}, NAT: punch.NATEIM, Round: 3}))
	p.step(busyWait)
	if got := f.orders[pNAS.Address]; got[len(got)-1] != "false false" {
		t.Fatalf("对端换到第 3 轮：照新的再定（小的那头先发）：%v", got)
	}
	// 每一轮、对端每个令牌一行，不随每一步重复：第 1 轮两行（对端在这一轮里换了令牌）、第 2 轮一行、第 3 轮两行
	if n := strings.Count(strings.Join(p.logs, "\n"), "IPv4 映射"); n != 5 {
		t.Fatalf("先后的日志每一轮、对端每个令牌一行：%d", n)
	}

	// 直连中对端换了令牌：撤了、跟着开一轮，照新令牌定
	q := stunRig(t, stunA)
	q.up(t)
	g := q.paths()
	q.r.handle(nasPort, "awg0", helloV3(t, 7, Hello{Token: punch.Token{6}, V4: []netip.AddrPort{nasPub}, NAT: punch.NATOther, Round: 1}))
	q.step(busyWait)
	q.step(punch.RoundLen) // 一对 12 秒内最多开一轮
	g.setOffer(pNAS.Address, func(o *punch.Offer) { o.NAT = punch.NATEIM })
	q.step(busyWait)
	if g.remote[pNAS.Address] != (punch.Token{6}) {
		t.Fatal("对端的新令牌交给新一轮")
	}
	if got := g.orders[pNAS.Address]; len(got) == 0 || got[len(got)-1] != "true false" {
		t.Fatalf("本机 EIM、对端不是：本机先发：%v", got)
	}
}
