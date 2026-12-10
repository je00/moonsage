package punch

import (
	"errors"
	"net"
	"net/netip"
	"slices"
	"sync"
	"time"
)

// 节奏（方案 D7、D8、I9）。
const (
	PingEvery  = 500 * time.Millisecond // 一轮里往每个候选多久发一个打洞包
	RoundLen   = 12 * time.Second       // 一轮多长：这么久没验出一条路算这一轮没打通
	MaxPerAddr = 24                     // 每个候选地址每一轮最多发几个打洞包（I9）
	// 每一对的上限（Z13e 审查中 3，主线 11-19）：RoundLen 里往所有去处一共发几个 32 字节的打洞包（小的、小 TTL 的；通了以后往验过的
	// 路发的探测、STUN 不算），换不换去处、换不换令牌、本机重开几轮都一样（挂在收发层上）。8 个去处各 24 个：对端报满 8 个候选
	// （每族 4 个）的一轮也顶不到（复审低 3：原来 6×24，7–9 个去处时没打通的一轮约第 9 秒顶满，排在最后的公网 IPv4 被挤掉）。
	// 原来只有「每个去处 24 个」，对端每一拍换一套候选就绕过去了。
	MaxPerPair = 8 * MaxPerAddr
	// MaxBigPerPair：补满的打洞包另算，每对最多几个（不被小包挤掉，也成不了新的 40 倍）；本机回补满的 pong 也最多这么多个
	// （往验过的路回的不算）。补满的只发给回了小 pong 的路，每条路在打时最多 BigPerPath 个、有一个在路上（发出不到 BigWait、
	// 没回）就不再发：一条小包过、大包丢的路（MTU 黑洞）吃不光这个名额，好的那条照样验得出来（复审新中 1，主线 11-19）。
	// 回补满的 pong 每个去处也最多 2×BigPerPath 个。
	MaxBigPerPair = MaxPerAddr / 2
	BigPerPath    = 2
	BigWait       = time.Second
	ProbeEvery    = 2 * time.Second // 直连在用时多久探一次（D7）
	// 判路断数个数，不按墙上的窗口算（Z13e 审查中 1，主线 11-19）：上次收到回包以后连着发了 LostProbes 个探测都没回、
	// 最后那个发出以后也等过 ProbeWait，算断了。探测 2 秒一个，最多 3×2+0.5=6.5 秒发现（同原来的 LostAfter），加上撤路由，D3 的 8 秒以内。
	// 原来按「6.5 秒没回包」判，钟一抖探测间隔落在 2 或 2.5 秒，有时丢 2 个就断；补满的更糟（见 BigEvery）。
	LostProbes = 3
	LostBig    = 2                      // 补满的探测连着这么多个没回（小的照回）也算断：小包能过、大包被丢的路
	ProbeWait  = 500 * time.Millisecond // 最后那个没回的探测发出以后再等这么久才判（一拍）
	Settle     = time.Second
	// Settle：先到的回包不是最好的那一族时（局域网 > IPv6 > 公网 IPv4），再等这么久看有没有更好的（D7：两台在一个网段走局域网）。

	// IPv4 打洞（Z13e，D6、D8）：
	STUNWait  = 1500 * time.Millisecond // 一轮开头问 STUN 最多等多久，到点没回的当没问到
	STUNRetry = 500 * time.Millisecond  // 没回的隔多久再问一次
	STUNTries = 3                       // 每台 STUN 每一轮最多问几次（I9）
	MaxSTUN   = 4                       // 每一轮最多问几台（名单口给的前几台）
	// LeadWait：先发的那头，对端还没说「我这头用小 TTL 打开了」时最多等多久就照发（对端是旧的、hello 丢了）。
	LeadWait = 2 * time.Second
	// FollowWait：后发的那头用小 TTL 打开自己这头以后，没收到先发那头的打洞包时，最多等多久就照发（12.3：晚 1.5 秒）。
	FollowWait = 1500 * time.Millisecond
	// BigEvery：直连在用时每几个探测里有一个补满到 MTU（Z13d 审查低 6：小包能过、大包被丢的路上，32 字节的探测照样回），
	// 连着 LostBig 个没回算断（约 20 秒发现）。在打时两步验路（先小的、回了再补满的，审查中 3），验路本身就核了大包。
	BigEvery = 5
	// MaxLearned：每一对最多记几个「对端候选 IP 上、报的端口以外」来的打洞包来源（对称型 NAT 后面的对端，端口和 STUN 看到的不一样，
	// 方案 Z13e 节），满了挤掉最老的。
	MaxLearned = 4
	// MaxPongDests：每一对最多往几个不同的去处回 pong（来源放宽到候选 IP 的任意端口以后，回包计数的表另给上界），满了挤掉最老的。
	MaxPongDests = 16
)

// SmallTTL 是后发的那头先打开自己这头 NAT 用的 TTL（12.3 实测 2–4）：只走到本机这头的 NAT、运营商的头几跳，到不了对端的路由器，
// 对端那头的 NAT 就不会先记下一条「外面来的」连接、换掉映射端口。
var SmallTTL = []int{2, 3, 4}

// SmallBursts 是小 TTL 发几遍（隔 PingEvery）才算打开（见 smallTTL）。
const SmallBursts = 2

// Phase 是一对设备的路走到哪了。
type Phase int

const (
	Idle     Phase = iota // 没开打
	Pinging               // 这一轮在打：往对端的候选发打洞包，等带令牌的回包
	Verified              // 验出一条路：AWG 的包走它，每 ProbeEvery 探一次
	Failed                // 这一轮到点没验出路
	Lost                  // 路验过，后来探测连丢
)

func (p Phase) String() string {
	return [...]string{"没开打", "在打", "通了", "没打通", "断了"}[p]
}

// State 是一对设备此刻的样子。Path 是对端的地址（只给 direct 看是哪一族、是不是局域网，不进状态显示）。
// Seen 是验过的那条路和这一轮拿令牌找过本机的来源的 IP（去重，最多 1+MaxTrusted 个；来源只出此刻还过得了 isCand 的）：
// 握手中、直连中断网保护的表只放这些（审查中 2、复审低 1）。两头认的路可以不一样，本机回对端探测的 pong 发往对端探过来的那个来源，它也得在表里。
type State struct {
	Phase Phase
	Path  netip.AddrPort
	RTT   time.Duration
	Seen  []netip.Addr
}

// Offer 是本机这一轮给对端的：令牌、候选（套接字绑的地址和端口，加上 STUN 问到的映射）、映射判成什么、后发的那头冲对端哪一轮
// （对端的令牌）用小 TTL 打开了本机这头（零是还没有）。开一轮时只有前两样里的本机地址；STUN 问完、小 TTL 发了，由 Offer(peer) 拿新的。
// OpenedFor 带着对端的令牌：对端换了一轮以后，冲它上一轮打开的不算数（审查顾问 11-18：不然它看到旧的「打开了」就马上发）。
type Offer struct {
	Token     Token
	Cands     []netip.AddrPort
	NAT       string // NATPending（还在问）、NATEIM、NATOther
	OpenedFor Token
}

// Equal：两份一样（direct 比，变了马上发 hello）。
func (o Offer) Equal(x Offer) bool {
	return o.Token == x.Token && o.NAT == x.NAT && o.OpenedFor == x.OpenedFor && slices.Equal(o.Cands, x.Cands)
}

// MaxOfferV4 是本机报出去的 IPv4 候选最多几个（本机地址加 STUN 问到的映射；同 direct 每族最多 4 个）。
const MaxOfferV4 = 4

// Config 是收发层的参数；零值用上面的默认值。Open 开一个绑在 local 上、本地端口在 41000–41999 的 UDP 套接字（D16），
// macOS 上还绑物理网卡（IP_BOUND_IF），平台各一份（Listen）；测试里换成别的。
type Config struct {
	Open       func(local netip.Addr) (*net.UDPConn, error)
	PingEvery  time.Duration
	RoundLen   time.Duration
	MaxPerAddr int
	// MaxPerPair、MaxBigPerPair：每一对的上限（默认 8×MaxPerAddr、MaxPerAddr/2，产品是 192、12）。
	MaxPerPair    int
	MaxBigPerPair int
	BigWait       time.Duration
	ProbeEvery    time.Duration
	ProbeWait     time.Duration
	// MaxPongs：每一对 RoundLen 里最多回几个 pong（每个去处另有 MaxPerAddr 的上限），默认 2×MaxPerAddr。
	MaxPongs int
	// BigLen：补满的打洞包、探测多长（awg1 上最大的 AWG 包：MTU 加 32 字节的头和校验）。0 或不大于 ProbeLen 是不补（只给测试）。
	BigLen     int
	STUNWait   time.Duration
	STUNRetry  time.Duration
	LeadWait   time.Duration
	FollowWait time.Duration
	// SourceOK 核打洞包的来源（direct 给：D14 那道筛子，不是内网段、不是 VPS、不在保留段、端口不小于 1024）：
	// 不过的不回、不认路、它来的 AWG 包也不收（审查中 1）。nil 是都过（只给测试）。
	SourceOK func(netip.AddrPort) bool
	Log      func(string)
}

// MaxTrusted 是每一对最多记几个「这一轮拿令牌找过本机的来源」，满了挤掉最老的（审查中 1：不设上限能把 moonsaged 撑爆）。
const MaxTrusted = 8

// Bind 是 awg1 的收发层（实现 amneziawg-go 的 conn.Bind）。每个对端一个 pair，由 direct 用 Start、Remote、Stop 管；
// AWG 只看到每个对端一个固定的 Endpoint（对端的隧道地址），往哪发、收谁的由验过的路定（I7）。
type Bind struct {
	cfg    Config
	settle time.Duration
	mu     sync.Mutex
	pairs  map[netip.Addr]*pair
	notify func()
	recv   chan packet
	open   chan struct{} // 打开着时不是 nil；Close 关掉它，收包函数返回 net.ErrClosed
	shut   bool
	// sent：往每个对端的每个候选地址最近 RoundLen 里发的打洞包（I9 的上限）。挂在收发层上、不挂在一轮上：
	// 对端不停换令牌、让本机一轮一轮重开，也绕不过去（实验台 D6 测出来的，11-18）。探测包（只发往验过的路）不算。
	sent      map[budgetKey][]time.Time
	pairSent  map[netip.Addr][]time.Time // 每一对往所有去处发的 32 字节的打洞包（MaxPerPair）
	bigSent   map[netip.Addr][]time.Time // 每一对发的补满的打洞包（MaxBigPerPair）
	pongs     map[budgetKey][]time.Time  // 往每个去处回的 pong（同 sent 的窗口和上限）
	pongAll   map[netip.Addr][]time.Time // 每一对回的 pong 总数（MaxPongs）
	bigPongs  map[netip.Addr][]time.Time // 其中补满的（MaxBigPerPair）
	bigPongTo map[budgetKey][]time.Time  // 往每个去处回的补满的 pong（2×BigPerPath）；键多了整张清一遍过期的
	lastLog   string
	// routeSeen：查过 routeCheck 的（本机地址、对端公网 IPv4），同一对不再查；noted：记过的那几句（只记一次）。各最多 256 个，满了清空。
	routeSeen map[[2]netip.Addr]bool
	noted     map[string]bool
	// route 是平台查「rp_filter 严格、去对端的路由又走别的网卡」的那一步（Linux 才查，见 routeNote；测试换掉它）。
	route func(local, to netip.Addr) string
	// write 是往外发一个包，ttl 不是 0 时这一个包用它（测试换掉它：伪造来源的题不能真往 8.8.8.8 发）。
	write func(c *net.UDPConn, b []byte, to netip.AddrPort, ttl int)
	// seqStart 是新一轮编号递增那一段的起点：开这一轮时的单调时间（毫秒，测试换掉它）。49 天绕一圈；绕回来时新一轮比旧的小，
	// 对端换令牌时清了防重放窗口，照样打得通。
	seqStart func() uint32
}

var processStart = time.Now()

func monoMillis() uint32 { return uint32(time.Since(processStart) / time.Millisecond) }

func (b *Bind) sourceOK(a netip.AddrPort) bool { return b.cfg.SourceOK == nil || b.cfg.SourceOK(a) }

type packet struct {
	b  []byte
	ep *Endpoint
}

// New 建一个收发层。
func New(cfg Config) *Bind {
	if cfg.Open == nil {
		cfg.Open = Listen
	}
	if cfg.PingEvery == 0 {
		cfg.PingEvery = PingEvery
	}
	if cfg.RoundLen == 0 {
		cfg.RoundLen = RoundLen
	}
	if cfg.MaxPerAddr == 0 {
		cfg.MaxPerAddr = MaxPerAddr
	}
	if cfg.ProbeEvery == 0 {
		cfg.ProbeEvery = ProbeEvery
	}
	if cfg.ProbeWait == 0 {
		cfg.ProbeWait = min(ProbeWait, cfg.PingEvery)
	}
	if cfg.MaxPongs == 0 {
		cfg.MaxPongs = 2 * cfg.MaxPerAddr
	}
	if cfg.MaxPerPair == 0 {
		cfg.MaxPerPair = 8 * cfg.MaxPerAddr
	}
	if cfg.MaxBigPerPair == 0 {
		cfg.MaxBigPerPair = max(cfg.MaxPerAddr/2, 1)
	}
	if cfg.BigWait == 0 {
		cfg.BigWait = BigWait
	}
	for _, d := range []struct {
		p *time.Duration
		v time.Duration
	}{{&cfg.STUNWait, STUNWait}, {&cfg.STUNRetry, STUNRetry}, {&cfg.LeadWait, LeadWait}, {&cfg.FollowWait, FollowWait}} {
		if *d.p == 0 {
			*d.p = d.v
		}
	}
	return &Bind{seqStart: monoMillis, cfg: cfg, settle: min(Settle, 2*cfg.PingEvery), pairs: map[netip.Addr]*pair{}, recv: make(chan packet, 256),
		sent: map[budgetKey][]time.Time{}, pongs: map[budgetKey][]time.Time{}, pongAll: map[netip.Addr][]time.Time{},
		pairSent: map[netip.Addr][]time.Time{}, bigSent: map[netip.Addr][]time.Time{}, bigPongs: map[netip.Addr][]time.Time{},
		bigPongTo: map[budgetKey][]time.Time{},
		routeSeen: map[[2]netip.Addr]bool{}, noted: map[string]bool{}, route: routeNote}
}

// SetBigLen 设补满的打洞包、探测多长（awg1 起来以后照它的 MTU 设：MTU 加 32，AWG 数据包最长就这么长），夹在 MaxProbeLen 以内：
// 手写的大 MTU、大 S4 照协议上限补（对端不认更长的，阻断 1）。
func (b *Bind) SetBigLen(n int) {
	b.mu.Lock()
	b.cfg.BigLen = min(n, MaxProbeLen)
	b.mu.Unlock()
}

// Notify 设一个函数：哪一对的路通了、断了、这一轮没打通时调（direct 用它叫醒自己）。不拿着锁调。
func (b *Bind) Notify(f func()) {
	b.mu.Lock()
	b.notify = f
	b.mu.Unlock()
}

func (b *Bind) log(s string) {
	if b.cfg.Log != nil {
		b.cfg.Log(s)
	}
}

// logOnce：同一句只记一次（每轮都会再开套接字）。
func (b *Bind) logOnce(s string) {
	b.mu.Lock()
	dup := s == b.lastLog
	b.lastLog = s
	b.mu.Unlock()
	if !dup {
		b.log(s)
	}
}

type pair struct {
	b         *Bind
	peer      netip.Addr
	ep        *Endpoint
	tok       Token // 本机这一轮的
	socks     []*sock
	remote    Token // 对端这一轮的；零是还没收到
	cands     []netip.AddrPort
	txs       map[uint64]tx // 发出去还没回的 ping
	phase     Phase
	path      *sock
	pathTo    netip.AddrPort
	started   time.Time
	lastProbe time.Time // 通了以后最近一个探测的发出时刻
	rtt       time.Duration
	stop      chan struct{}
	// trusted：这一轮拿本机令牌找过本机的来源（发来对的 ping、回了对的 pong，来源过了筛子），最多 MaxTrusted 个，满了挤掉最老的。
	// 它们来的 AWG 包都收：两族都通时两头可能各认一条路（A 认 IPv6、B 认局域网），只收自己认的那一条就两头都丢（审查顾问 11-18）。
	// 发照旧只走验过的那一条（I7）。
	trusted []srcKey
	// 防重放（审查中 1：嗅到的旧 ping 重放不回）：对端的 ping 编号逐个递增，这里记收到过的最大编号和它下面 64 个的收没收过，
	// 比窗口还老的、窗口里收过的都不认（同 IPsec 的做法）。整段直连期间都管用，不随时间攒东西。
	maxSeen  uint32
	seenBits uint64
	anySeen  bool
	// seq 是本机发的 ping 编号里递增的那一段（低 32 位，高 32 位每个包随机，复审低 3）。起点是开这一轮时的单调时间（毫秒），
	// 同一个进程里新一轮的编号一定比旧的大，对端的防重放窗口不会把新一轮的 ping 当成重放（复审低 1）。
	seq    uint32
	best   *tx // 在打时到过的最好的那个回包（等 Settle 看有没有更好的）
	bestAt time.Time

	// IPv4 打洞（Z13e）
	offer     Offer                             // 本机这一轮报出去的（Offer 拿它的副本）
	stun      []netip.AddrPort                  // 这一轮问哪几台 STUN（名单口给的，direct 筛过）
	stunTx    map[stunID]netip.AddrPort         // 发出去还没回的 STUN 请求 → 发给哪台
	stunTries map[netip.AddrPort]int            // 每台这一轮问了几次
	stunLast  map[netip.AddrPort]time.Time      // 每台上次问的时刻
	answers   map[netip.AddrPort]netip.AddrPort // 每台看到的映射（过了 mappedOK 的）
	duds      map[netip.AddrPort]bool           // 回了、看到的映射过不了筛子的那几台：不再问，也不算进判定
	role      role
	orderedAt time.Time
	peerOpen  bool      // 对端说它用小 TTL 打开它那头了（hello 里的）
	bursts    int       // 本机（后发的那头）冲对端这一轮发过几遍小 TTL（发 SmallBursts 遍才算打开）
	openedAt  time.Time // 最近一遍小 TTL 的时刻
	leadSeen  bool      // 收到过对端从公网 IPv4 来的打洞包：先发那头的 NAT 已经开了
	learned   []netip.AddrPort
	probes    int       // 通了以后发了几个探测（每 BigEvery 个补满一个）
	miss      int       // 上次收到验过的路上的回包以后发了几个探测（中 1：数个数判断）
	bigMiss   int       // 上次收到补满的回包以后发了几个补满的探测
	lastBigAt time.Time // 最近一个补满的探测的发出时刻
	// smallOK：在打时回了合格小 pong 的那几条路（套接字、去处）：只往它们发补满的 ping，补满的 pong 回来才算验过（中 3：两步验路，
	// 假候选的代价回到 Z13d 的 32 字节）。去处只能是本机发过 ping 的地方（pong 的来源要是当初的去处），最多 MaxCands+MaxLearned 个。
	smallOK  []srcKey
	bigTries map[srcKey]int       // 这一轮往每条路发了几个补满的（最多 BigPerPath）
	bigAt    map[srcKey]time.Time // 最近一个的发出时刻（不到 BigWait 不再发）
}

// role 是这一对在公网 IPv4 这一族上谁先发（D8，direct 照两头的映射、轮次定，Order 交来）。
type role int

const (
	roleNone   role = iota // 还没定：不往公网 IPv4 的候选发（局域网、IPv6 照发）
	roleLead               // 先发
	roleFollow             // 后发：先用小 TTL 打开本机这头
)

// ordered：发往它要照先后来（公网 IPv4）。局域网、IPv6 两头同时发（D8）；回环只在离线题里出现，同局域网。
func ordered(a netip.AddrPort) bool {
	ip := a.Addr()
	return ip.Is4() && !ip.IsPrivate() && !ip.IsLoopback()
}

type srcKey struct {
	s    *sock
	from netip.AddrPort
}

// rank 是路的好坏：局域网（私网 IPv4）0，IPv6 1，别的（公网 IPv4）2。
func rank(a netip.AddrPort) int {
	switch {
	case a.Addr().Is4() && a.Addr().IsPrivate():
		return 0
	case a.Addr().Is6():
		return 1
	}
	return 2
}

type tx struct {
	at   time.Time
	to   netip.AddrPort
	s    *sock
	size int // 发出去的 ping 多长：pong 要一样长才认（补满的 ping 回补满的 pong，大包两个方向都核了）
}

type sock struct {
	c *net.UDPConn
	p *pair
}

func (s *sock) v6() bool { return s.c.LocalAddr().(*net.UDPAddr).AddrPort().Addr().Is6() }

// Start 给 peer 开新的一轮（D8、D9：每轮换新套接字）：上一轮的套接字先关掉；每个地址族用 locals 里的第一个地址开一个套接字。
// IPv4 的套接字接着问 stun 里的前 MaxSTUN 台（不等：问完了 Offer 里多出映射和判定，Notify 叫 direct）。
// 返回本机这一轮的令牌和候选，由 direct 经隧道告诉对端。一个套接字都开不了是错。
func (b *Bind) Start(peer netip.Addr, locals []netip.Addr, stun []netip.AddrPort) (Offer, error) {
	b.Stop(peer)
	var v4, v6 netip.Addr
	for _, l := range locals {
		switch {
		case l.Is4() && !v4.IsValid():
			v4 = l
		case l.Is6() && !l.Is4In6() && !v6.IsValid():
			v6 = l
		}
	}
	p := &pair{b: b, peer: peer, ep: &Endpoint{Peer: peer}, tok: NewToken(),
		txs: map[uint64]tx{}, phase: Pinging, started: time.Now(), stop: make(chan struct{}), seq: b.seqStart(),
		stunTx: map[stunID]netip.AddrPort{}, stunTries: map[netip.AddrPort]int{}, stunLast: map[netip.AddrPort]time.Time{},
		answers: map[netip.AddrPort]netip.AddrPort{}, duds: map[netip.AddrPort]bool{},
		bigTries: map[srcKey]int{}, bigAt: map[srcKey]time.Time{}}
	var errs []error
	var offer Offer
	has4 := false
	for _, l := range []netip.Addr{v6, v4} {
		if !l.IsValid() {
			continue
		}
		c, err := b.cfg.Open(l)
		if err != nil {
			errs = append(errs, err)
			continue
		}
		p.socks = append(p.socks, &sock{c: c, p: p})
		offer.Cands = append(offer.Cands, c.LocalAddr().(*net.UDPAddr).AddrPort())
		has4 = has4 || l.Is4()
	}
	if len(p.socks) == 0 {
		if len(errs) == 0 {
			errs = append(errs, errors.New("本机没有能用的候选地址"))
		}
		return Offer{}, errors.Join(errs...)
	}
	if len(errs) > 0 { // 一族开得了、另一族开不了：照样打，记一行（同样的只记一次），不然 IPv6 绑不上时看不出来
		b.logOnce("有一族的打洞套接字开不了，只用开得了的那一族：" + errors.Join(errs...).Error())
	}
	offer.Token = p.tok
	if has4 {
		for _, x := range stun {
			if x.Addr().Is4() && len(p.stun) < MaxSTUN && !slices.Contains(p.stun, x) {
				p.stun = append(p.stun, x)
			}
		}
	}
	if len(p.stun) == 0 {
		offer.NAT = NATOther // 没有 IPv4 套接字、名单口没给 STUN：不问，按「不是 EIM」
	}
	p.offer = offer
	b.mu.Lock()
	if b.shut {
		b.mu.Unlock()
		p.closeSocks()
		return Offer{}, net.ErrClosed
	}
	b.pairs[peer] = p
	b.mu.Unlock()
	for _, s := range p.socks {
		go s.read()
	}
	go p.tick()
	return p.offer.clone(), nil
}

func (o Offer) clone() Offer {
	o.Cands = append([]netip.AddrPort(nil), o.Cands...)
	return o
}

// Offer 是 peer 这一轮本机此刻报出去的（STUN 问完多了映射、判定，后发的那头发了小 TTL 多了 Opened）；没有这一对是零值。
func (b *Bind) Offer(peer netip.Addr) Offer {
	b.mu.Lock()
	defer b.mu.Unlock()
	if p := b.pairs[peer]; p != nil {
		return p.offer.clone()
	}
	return Offer{}
}

// Order 交来这一轮公网 IPv4 这一族谁先发（D8：direct 照两头的映射判定、轮次定）和对端用小 TTL 打开它那头了没有。
// 先后一轮里只定一次（第一次交来的算）；peerOpen 只会从否变成是。
func (b *Bind) Order(peer netip.Addr, lead, peerOpen bool) {
	b.mu.Lock()
	defer b.mu.Unlock()
	p := b.pairs[peer]
	if p == nil {
		return
	}
	if p.role == roleNone {
		p.role, p.orderedAt = roleFollow, time.Now()
		if lead {
			p.role = roleLead
		}
	}
	p.peerOpen = p.peerOpen || peerOpen
}

// Remote 记下对端这一轮的令牌和候选（经隧道收到的，direct 已照 D14 筛过）。上限不按轮算（spend）：
// 对端换得再勤、本机重开几轮，往一个地址 RoundLen 里也最多发 MaxPerAddr 个。对端的公网 IPv4 候选在锁外查一次路由（routeCheck）。
func (b *Bind) Remote(peer netip.Addr, tok Token, cands []netip.AddrPort) {
	b.mu.Lock()
	local, check := b.remoteLocked(peer, tok, cands)
	b.mu.Unlock()
	if len(check) > 0 {
		go b.checkRoutes(local, check)
	}
}

// checkRoutes 在锁外查（connect 一下、读两个 /proc 文件），查出来的那句只记一次。
func (b *Bind) checkRoutes(local netip.Addr, tos []netip.Addr) {
	b.mu.Lock()
	route := b.route
	b.mu.Unlock()
	for _, to := range tos {
		msg := route(local, to)
		if msg == "" {
			continue
		}
		b.mu.Lock()
		dup := b.noted[msg]
		if !dup {
			if len(b.noted) >= 256 {
				b.noted = map[string]bool{}
			}
			b.noted[msg] = true
		}
		b.mu.Unlock()
		if !dup {
			b.log(msg)
		}
	}
}

func (b *Bind) remoteLocked(peer netip.Addr, tok Token, cands []netip.AddrPort) (netip.Addr, []netip.Addr) {
	p := b.pairs[peer]
	if p == nil {
		return netip.Addr{}, nil
	}
	if len(cands) > MaxCands {
		cands = cands[:MaxCands]
	}
	if tok != p.remote {
		p.anySeen = false // 对端换了一轮（换了令牌）：它的编号可能从更小的数起（重启过），防重放窗口重来（复审低 1）
	}
	if tok != p.remote {
		// 对端换了一轮：它的映射、先后、它那头打开没有都是新的，这一轮里定过的先后、发过的小 TTL、记下的来源都作废，
		// direct 照对端新报的重新 Order（审查顾问 11-18）
		p.learned, p.role, p.orderedAt, p.bursts, p.openedAt = nil, roleNone, time.Time{}, 0, time.Time{}
		p.peerOpen, p.leadSeen, p.offer.OpenedFor = false, false, Token{}
	}
	p.remote, p.cands = tok, append([]netip.AddrPort(nil), cands...)
	s := p.sock4()
	if s == nil {
		return netip.Addr{}, nil
	}
	local := s.c.LocalAddr().(*net.UDPAddr).AddrPort().Addr().Unmap()
	var check []netip.Addr
	for _, c := range p.cands {
		k := [2]netip.Addr{local, c.Addr()}
		if !ordered(c) || b.routeSeen[k] {
			continue
		}
		if len(b.routeSeen) >= 256 {
			b.routeSeen = map[[2]netip.Addr]bool{}
		}
		b.routeSeen[k] = true
		check = append(check, c.Addr())
	}
	return local, check
}

// MaxCands 是每一对最多认几个对端候选（direct 那头每族最多 4 个）。来源只认这几个，回包、可信来源的表都以它为界。
const MaxCands = 8

// Stop 撤掉 peer 的这一对：关套接字、忘掉路。之后 AWG 往它发的包都丢。
func (b *Bind) Stop(peer netip.Addr) {
	b.mu.Lock()
	p := b.pairs[peer]
	delete(b.pairs, peer)
	now := time.Now() // 早就过了窗口的不留着（对端报过的地址不会越攒越多）
	for k := range b.sent {
		prune(b.sent, k, now, b.cfg.RoundLen)
	}
	for k := range b.pongs {
		prune(b.pongs, k, now, b.cfg.RoundLen)
	}
	for k := range b.bigPongTo {
		prune(b.bigPongTo, k, now, b.cfg.RoundLen)
	}
	for _, m := range []map[netip.Addr][]time.Time{b.pongAll, b.pairSent, b.bigSent, b.bigPongs} {
		for k := range m {
			prune(m, k, now, b.cfg.RoundLen)
		}
	}
	b.mu.Unlock()
	if p != nil {
		close(p.stop)
		p.closeSocks()
	}
}

// State 是 peer 此刻的样子；没有这一对是 Idle。
func (b *Bind) State(peer netip.Addr) State {
	b.mu.Lock()
	defer b.mu.Unlock()
	p := b.pairs[peer]
	if p == nil {
		return State{}
	}
	st := State{Phase: p.phase, Path: p.pathTo, RTT: p.rtt}
	add := func(a netip.Addr) {
		if !slices.Contains(st.Seen, a) {
			st.Seen = append(st.Seen, a)
		}
	}
	if p.phase == Verified {
		add(p.pathTo.Addr())
	}
	for _, k := range p.trusted {
		if p.isCand(k.from) { // 对端换令牌带进来的旧来源（换之前找过本机的）不出（复审低 1）
			add(k.from.Addr())
		}
	}
	return st
}

// Shutdown 撤掉所有对端（awg1 拆的时候）。之后 Start 都报错。
func (b *Bind) Shutdown() {
	b.mu.Lock()
	b.shut = true
	var all []netip.Addr
	for k := range b.pairs {
		all = append(all, k)
	}
	b.mu.Unlock()
	for _, k := range all {
		b.Stop(k)
	}
}

func (p *pair) closeSocks() {
	for _, s := range p.socks {
		s.c.Close()
	}
}

func (b *Bind) changed() {
	b.mu.Lock()
	f := b.notify
	b.mu.Unlock()
	if f != nil {
		f()
	}
}
