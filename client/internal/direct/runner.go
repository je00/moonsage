package direct

import (
	"context"
	"fmt"
	"net/netip"
	"slices"
	"sync"
	"time"

	"moonsage/client/internal/ctl"
	"moonsage/client/internal/direct/punch"
)

// 取名单、开协调口、和名单里的对端互发 hello（Z13c）；名单不空时建 awg1，和听得到的对端一轮一轮地打洞，
// 验出路、握上手以后加一条 /32 主机路由，包就走直连；探测连丢、撤了、断开了照 I4 一条退路回 VPS（Z13d，pairs.go）。
const (
	HelloEvery  = 30 * time.Second // 给名单里每台发 hello 的间隔
	replyGap    = time.Second      // 同一台的 hello 最快每秒回一次（对端发得再密，回的也不比它多）
	heardFor    = 90 * time.Second // 这么久以内收到过它的 hello，算它在
	silentAfter = 3                // 连发这么多次没回音，算它不回
	gatherEvery = 60 * time.Second // 每分钟重收一次本机候选（IPv6 前缀会换）
	minWait     = time.Second
	maxWait     = 5 * time.Second
	// Awg1Retry：建 awg1 失败以后，名单不变也隔这么久再试一次（审查低 4：ip 一时超时这类错不该一直不试）。
	Awg1Retry = 3 * time.Minute
)

// StateHeard 等是对端的协调状态（ctl 里定义，moonsage status 显示）。
const (
	StateWaiting = ctl.DirectWaiting
	StateHeard   = ctl.DirectHeard
	StateSilent  = ctl.DirectSilent
)

// Status、PeerStatus 是给控制口的现状。
type (
	Status     = ctl.DirectStatus
	PeerStatus = ctl.DirectPeer
)

// Awg1 是直连网卡。SetPeers 配上的只有在握手、在用的对端（路验过的，I4）；Handshake 是和它最近一次握上手的时刻（没有是零值）；
// Paths 是它的收发层（punch.Bind）。
type Awg1 interface {
	SetPeers([]Peer) error
	Handshake(Peer) time.Time
	Paths() Paths
	Close()
	Name() string
}

// Paths 是 awg1 的收发层对 direct 给的那几样（punch.Bind 实现）：开一轮（IPv4 那个套接字顺带问 stun）、本机这一轮此刻报出去的、
// 记对端的令牌和候选、定公网 IPv4 谁先发、撤、看路通没通。
type Paths interface {
	Start(peer netip.Addr, locals []netip.Addr, stun []netip.AddrPort) (punch.Offer, error)
	Offer(peer netip.Addr) punch.Offer
	Remote(peer netip.Addr, tok punch.Token, cands []netip.AddrPort)
	Order(peer netip.Addr, lead, peerOpen bool)
	Stop(peer netip.Addr)
	State(peer netip.Addr) punch.State
	Notify(func())
}

// PacketConn 是协调口的套接字（真的是开在隧道地址上的 UDP 套接字）。ReadFrom 还给出包从哪张网卡进来（认不出是空，Z13c 审查中 2）。
type PacketConn interface {
	ReadFrom(b []byte) (n int, from netip.AddrPort, iface string, err error)
	WriteTo(b []byte, to netip.AddrPort) (int, error)
	Close() error
}

type session struct {
	peer      Peer
	sentSeq   uint32 // 最近一个主动发的 hello 的序号（回别人的不算）
	sentAt    time.Duration
	sends     int // 上次收到它以后主动发了几次
	heard     bool
	heardAt   time.Duration
	heardWall time.Time
	replied   bool
	replyAt   time.Duration
	rtt       time.Duration
	v6, v4    int

	// 打洞（pairs.go）：只由 step 那个 goroutine 改，handle 只记对端报来的
	ph        phase
	offer     punch.Offer      // 本机这一轮的令牌和候选；没在打是零
	peerTok   punch.Token      // 对端最近报的令牌；零是它没在打
	peerCands []netip.AddrPort // 和令牌一起报的候选（筛过）
	peerNew   bool             // 对端报的令牌或候选变了，还没交给收发层
	tokNew    bool             // 对端换了令牌（换了一轮、不打了）：在握手、直连中的这一对作废
	peerNAT   string           // 对端这一轮的映射判定（punch.NATEIM 那几个；还在问是空）
	peerRound uint32           // 对端这一轮是它的第几轮
	peerOpen  [4]byte          // 对端说它冲本机哪一轮（本机令牌的前 4 字节）用小 TTL 打开了它那头
	// 交给收发层的（Remote）：在打时断网保护的表照它放（审查中 2）。同一个令牌只许追加候选；对端换令牌太勤（离上一个不为零的令牌
	// 听到不满 RoundLen/2）时新令牌先不交，到 tokHold 再交（正常的对端一轮至少 12 秒，作恶的才这样换，审查中 2、中 3）。
	boundTok   punch.Token
	boundCands []netip.AddrPort
	tokHeard   time.Duration // 最近一个不为零的新令牌是什么时候听到的（单调钟）
	tokHold    time.Duration // 到这一刻之前新令牌不交给收发层
	round      uint32        // 本机这一轮是第几轮（连着没打通的轮数加 1；定先后用，D8）
	ledFor     punch.Token   // 先后的那行日志是冲对端哪个令牌记的（同一对令牌只记一行）
	helloNow   bool          // 本机的令牌变了：马上发 hello，不等 HelloEvery
	// helloAgain：本机报出去的变了以后到这一刻再补发一个 hello（单调钟，0 是不补）：带映射判定的那个丢了，对端这一轮定不了先后（审查低）
	helloAgain time.Duration
	lastStart  time.Duration // 上一轮什么时候开的（单调钟）
	nextRound  time.Duration // 到这一刻（单调钟）才开下一轮（D8 的退避）
	fails      int           // 连着几轮没打通
	startErr   string        // 上次开不了一轮的原因（同样的只记一行）
	shakeWall  time.Time     // 加上 awg1 的时刻（墙上钟，和 AWG 记的握手时刻比）
	shakeAt    time.Duration
	respondAt  time.Duration  // 应答的那头到这一刻还没握上手就自己发起（RespondAfter 加抖动）
	routed     bool           // 加了 /32 主机路由
	broken     bool           // 主机路由加不上：下一步撤
	path       netip.AddrPort // 验出的路（只用来判是哪一族、是不是局域网）
}

// Runner 是 moonsaged 里管直连的那个 goroutine。外面给的都是函数，测试换成假的。
type Runner struct {
	Facts  func() (Self, string, error)                          // 本机事实和名单口地址（从档案）；出错时这一轮不取
	Paused func() string                                         // 停着的原因（空是没停）：手动断开（moonsage link down），或网卡没起来（Z9e，主线 11-20 批的）
	Fetch  func(ctx context.Context, url string, s Self) Outcome // 取一次名单
	Listen func(netip.AddrPort) (PacketConn, error)              // 开协调口
	Local  func() ([]AddrInfo, error)                            // 本机网卡上的地址
	// Awg1 建直连网卡：本机地址给网卡和过滤层同一个（Z13c 审查低 6）；内网网段、VPS 的地址给收发层核打洞包的来源（SourceOK，Z13d 审查中 1）。
	Awg1 func(self Self) (Awg1, error)
	// Route 加（add）、删一条指向直连网卡 iface 的 /32 主机路由（HostRoutes）。只有 direct 加删指向 awg1 的路由（方案第八节）。
	Route func(iface string, peer netip.Addr, add bool) error
	// AllowOut 把打洞要发往的地址交给断网保护（macOS 的 pf 表，D16、I10）；没有断网保护的平台是 nil。
	// lan 是对端套接字绑的地址（IPv6、私网 IPv4：端口在打洞那一段）；wan 是公网 IPv4（对端 NAT 的映射、名单口给的 STUN：
	// 端口不小于 1024，Z13e）。表换好了（或断网保护没开、不拦）调 applied（可以是 nil）：开一轮问 STUN 要等 STUN 的地址换进表（审查低）。
	AllowOut func(lan, wan []netip.Addr, applied func())
	// Keep 每一步调一次，on 是此刻有没有 awg1（Linux：awg1 建着时 awg0 的 rp_filter 设成宽松，拆了改回原来的；Windows：
	// awg1 建着时 awg0 开弱主机发，见 daemon）；macOS 是 nil。回 false 是「awg1 建着，可平台设置补不上」：直连的包在 IP 层就丢、
	// 探测发现不了，照 I4 拆掉 awg1、照旧经 VPS，Awg1Retry 后再试（Z9 方案 D11 的 B，主线 11-19）。
	Keep   func(on bool) bool
	Clock  Clock
	Tunnel func() string // 取 awg0 此刻的网卡名
	Log    func(string)

	once      sync.Once
	mu        sync.Mutex
	book      Book
	sched     Schedule
	served    bool // 服务端有名单口：最近一个确定的回答是 200
	last      Outcome
	conn      PacketConn
	connAddr  netip.AddrPort
	listenErr string // 上次开协调口的错：同样的只记一行
	self      Self
	cands     Cands
	gathered  bool
	gatherAt  time.Duration
	seq       uint32
	sessions  map[netip.Addr]*session
	kick      chan struct{}
	awg1      Awg1
	awg1Self  netip.Addr    // awg1 是照哪个本机地址建的：变了就拆了重建
	awg1Facts string        // 建 awg1 时的本机事实（selfKey）：内网网段、VPS 的地址变了也拆了重建（收发层的来源筛子照它）
	awg1Key   string        // 上次配给 awg1 的名单
	closing   []Awg1        // 摘下来、还没拆的 awg1：锁外拆（审查低 2，closePending）
	awg1Err   string        // 上次建 awg1 的错
	awg1Tried string        // 那次试的是哪份名单：名单没变、没到 awg1Retry 不再试
	awg1Retry time.Duration // 到这一刻（单调钟）名单没变也再试
	dropped   []*session    // 出了名单的对端：下一次 planPairsLocked 照 I4 撤
	allowed   []netip.Addr  // 上次交给 AllowOut 的（lan、wan 两份）
	allowedW  []netip.Addr
	allowSent bool
	allowGen  int           // 交了第几份
	allowAt   time.Duration // 最近一次交的时刻（单调钟）：没换好的隔 allowRetry 再交
	ackGen    int           // 断网保护说换好了的是第几份
	// STUN 的地址这一回是随第几份表（stunGen）、什么时候（stunAt）头一回交出去的（stunSet 是那几个 IP）：开一轮等 ackGen 到 stunGen。
	// awg1 拆了、link down 时表里的 STUN 撤了，stunSet 跟着清，下次建起来从新交的那份算起：旧的回执、旧的起点都用不上（复审低 2）。
	stunSet  []netip.Addr
	stunGen  int
	stunAt   time.Duration
	stunLate bool          // 等过了 stunGate、照开了（这一份只记一行）
	nextWake time.Duration // 有一对在等开轮的限速到点（单调钟）；0 是没有
}

func (r *Runner) init() {
	r.once.Do(func() {
		r.kick = make(chan struct{}, 1)
		r.sessions = map[netip.Addr]*session{}
	})
}

// Kick 叫醒那个 goroutine 马上走一步（审查低 7：moonsage link down 以后马上撤，不等下一步）。
func (r *Runner) Kick() {
	r.init()
	select {
	case r.kick <- struct{}{}:
	default:
	}
}

func (r *Runner) log(s string) {
	if r.Log != nil {
		r.Log(s)
	}
}

// Run 一直跑到 ctx 取消；退出时关协调口。
func (r *Runner) Run(ctx context.Context) {
	r.init()
	defer func() {
		r.mu.Lock()
		r.closeConnLocked()
		r.closeAwg1Locked()
		r.mu.Unlock()
		r.closePending()
		if r.Keep != nil {
			r.Keep(false) // 正常退出：跟着 awg1 改的平台设置改回去
		}
		if r.AllowOut != nil {
			r.AllowOut(nil, nil, nil) // 断网保护那两张表也清掉（Z13d 审查低 4）；被 kill -9 时清不了，下次起来时清
		}
	}()
	for {
		r.step(ctx)
		t := time.NewTimer(r.wait())
		select {
		case <-ctx.Done():
			t.Stop()
			return
		case <-t.C:
		case <-r.kick:
			t.Stop()
		}
	}
}

// wait 是到下一步要等多久：取名单到点了就短，最长 maxWait（hello 的节奏靠它）。
func (r *Runner) wait() time.Duration {
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.busyLocked() {
		return busyWait // 在打、在握手：勤着看
	}
	now := r.Clock.Mono()
	w := r.sched.Wait(now, r.pollLocked())
	if r.nextWake != 0 {
		w = min(w, max(r.nextWake-now, 0))
	}
	if r.conn != nil {
		for _, ss := range r.sessions { // 还没听到回音的那几台，hello 退避得比 maxWait 勤
			if ss.sentSeq != 0 {
				w = min(w, max(ss.sentAt+helloGap(ss, now)-now, 0))
			}
		}
	}
	return min(max(w, minWait), maxWait)
}

func (r *Runner) pollLocked() time.Duration {
	if l := r.book.Current(r.Clock); l != nil {
		return l.Poll
	}
	return DefaultPoll
}

// pausedWhy：停着的原因（daemon 给，照它说）；没接 Paused、没停是空。
func (r *Runner) pausedWhy() string {
	if r.Paused == nil {
		return ""
	}
	return r.Paused()
}

// step 走一步：到点就取名单；服务端有名单口就开着协调口、照名单对齐每一对、到点发 hello。
func (r *Runner) step(ctx context.Context) {
	r.init()
	r.keep()
	if why := r.pausedWhy(); why != "" {
		r.mu.Lock()
		r.resetLocked(why + "：不取名单、不协调")
		r.mu.Unlock()
		r.after()
		return
	}
	s, url, err := r.Facts()
	if err != nil {
		// 读档案出错按撤（审查中 1）：不知道本机是谁、名单口在哪，手上的名单也就无从续，不能留着等它过期
		r.mu.Lock()
		r.resetLocked("档案里取不到名单口（" + err.Error() + "），直连全撤")
		r.mu.Unlock()
		r.after()
		return
	}
	now := r.Clock.Mono()
	r.mu.Lock()
	r.self = s
	due := r.sched.Wait(now, r.pollLocked()) == 0
	r.mu.Unlock()
	if due {
		o := r.Fetch(ctx, url, s) // 不拿着锁：协调口照收
		r.mu.Lock()
		r.book.Apply(o, r.Clock)
		r.sched.Fetched(now)
		switch o.Kind {
		case Renewed:
			r.served = true
		case Withdrawn:
			r.served = false
		}
		r.noteLocked(o)
		r.mu.Unlock()
	}

	r.mu.Lock()
	gather := r.served && (!r.gathered || now-r.gatherAt >= gatherEvery)
	r.mu.Unlock()
	var cands Cands
	if gather && r.Local != nil {
		if in, err := r.Local(); err == nil {
			cands = Pick(in, s)
		}
	}

	r.mu.Lock()
	if gather {
		if r.gathered && (!slices.Equal(cands.V6, r.cands.V6) || !slices.Equal(cands.V4, r.cands.V4)) {
			// 本机候选变了（换网、IPv6 前缀换了）：没在打、在退避的对端马上从头来（D8「任一头候选变了马上重来」）
			for _, ss := range r.sessions {
				if ss.ph == phIdle {
					ss.nextRound, ss.fails = now, 0
				}
			}
		}
		r.cands, r.gathered, r.gatherAt = cands, true, now
	}
	if !r.served {
		r.closeConnLocked()
		r.closeAwg1Locked()
		r.sessions = map[netip.Addr]*session{}
		r.dropped = nil
		r.mu.Unlock()
		r.after()
		return
	}
	r.ensureConnLocked(s)
	peers := r.book.Peers(r.Clock)
	r.syncSessionsLocked(peers)
	build := r.planAwg1Locked(peers, s, now)
	r.mu.Unlock()

	// 建网卡要跑 ip、ifconfig，最长 15 秒：不拿着锁建（审查低 5），status、协调口收包照常。摘下来的旧网卡先拆完（同一个名字、GUID）
	r.closePending()
	var built Awg1
	var berr error
	if build {
		built, berr = r.Awg1(s)
	}

	r.mu.Lock()
	if build {
		r.installAwg1Locked(built, berr, s, now)
	}
	r.nextWake = 0
	pl := r.planPairsLocked(s.Address, now)
	r.mu.Unlock()

	// 加删路由要跑 ip、route：不拿着锁（同建网卡）
	res := r.runPlan(pl)

	r.mu.Lock()
	r.applyPlanLocked(pl, res, now)
	if r.conn != nil {
		for _, ss := range r.sessions {
			again := ss.helloAgain != 0 && now >= ss.helloAgain
			if again {
				ss.helloAgain = 0
			}
			if again || ss.helloNow || ss.sentSeq == 0 || now-ss.sentAt >= helloGap(ss, now) {
				r.sendHelloLocked(ss, 0, now)
			}
		}
	}
	r.mu.Unlock()
	r.after()
}

// after 是每一步最后、锁外办的：拆摘下来的 awg1、断网保护那张表（syncAllow）、平台要跟着 awg1 走的设置（Keep）。
func (r *Runner) after() {
	r.closePending()
	r.syncAllow()
	r.keep()
}

// keep 调平台的 Keep（每一步开头、收尾各一次：开头那次在取名单之前，取名单最多 10 秒，不让它拖慢补回，审查低 4）。awg1 建着、
// Keep 回 false（平台设置补不上、LUID 交不上）就照 I4 拆 awg1、照旧经 VPS，Awg1Retry 后再试。
func (r *Runner) keep() {
	if r.Keep == nil {
		return
	}
	r.mu.Lock()
	on := r.awg1 != nil
	r.mu.Unlock()
	if r.Keep(on) || !on {
		return
	}
	r.mu.Lock()
	if r.awg1 != nil {
		const why = "直连网卡要的平台设置补不上"
		if r.awg1Err != why {
			r.log(why + "：拆掉直连网卡、照旧经 VPS（I4），名单变了或 " + Awg1Retry.String() + " 后再试")
		}
		r.closeAwg1Locked()
		r.awg1Err, r.awg1Tried, r.awg1Retry = why, peersKey(r.self.Address, r.book.Peers(r.Clock)), r.Clock.Mono()+Awg1Retry
	}
	r.mu.Unlock()
	r.closePending()
}

// helloGap 是给 ss 主动发 hello 的间隔：最近听到过它是 HelloEvery；还没听到回音时退避着发（隔 2、4、8、16 秒，之后 HelloEvery）。
// 起来的那一刻 awg0 多半还没握上手，第一个 hello 会丢；不退避的话要等对方 30 秒一次的 hello 才接上（实验台 D1，11-18）。
func helloGap(ss *session, now time.Duration) time.Duration {
	if ss.heard && now-ss.heardAt < heardFor {
		return HelloEvery
	}
	return min(time.Second<<min(ss.sends, 5), HelloEvery)
}

// noteLocked 记下最近一次的结果；变了才写日志（平时 15 秒取一次，不刷屏）。
func (r *Runner) noteLocked(o Outcome) {
	if o.Kind != r.last.Kind || o.Why != r.last.Why {
		r.log("直连名单：" + o.Why)
	}
	r.last = o
}

// resetLocked 是全撤（I4）：手动断开、读档案出错时用。关协调口、拆 awg1、撤名单、忘掉每一对，下次能取时马上重新取。
func (r *Runner) resetLocked(why string) {
	r.closeConnLocked()
	r.closeAwg1Locked()
	r.awg1Err, r.awg1Tried = "", ""
	r.book.Apply(Outcome{Kind: Withdrawn}, r.Clock)
	r.sched = Schedule{}
	r.served = false
	r.sessions = map[netip.Addr]*session{}
	r.dropped = nil
	r.noteLocked(Outcome{Kind: Withdrawn, Why: why})
}

func (r *Runner) closeConnLocked() {
	if r.conn != nil {
		r.conn.Close()
		r.conn = nil
	}
}

// planAwg1Locked 看要不要建 awg1（I2、I4、I6）：名单空了就拆；本机地址变了拆了重建（审查低 6）；没有就建。
// 上次建不了（C7：NAS 的容器没有 tun、Linux 没有 /dev/net/tun）的，名单变了马上再试，名单不变隔 Awg1Retry 再试（审查低 4）。
func (r *Runner) planAwg1Locked(peers []Peer, s Self, now time.Duration) bool {
	me := s.Address
	if len(peers) == 0 || r.Awg1 == nil {
		r.closeAwg1Locked()
		r.awg1Err, r.awg1Tried = "", ""
		return false
	}
	if r.awg1 != nil && r.awg1Self != me {
		r.log("本机隧道地址从 " + r.awg1Self.String() + " 换成了 " + me.String() + "：直连网卡拆了重建")
		r.closeAwg1Locked()
	} else if r.awg1 != nil && r.awg1Facts != selfKey(s) {
		r.log("档案里的内网网段、VPS 地址变了：直连网卡拆了重建")
		r.closeAwg1Locked()
	}
	if r.awg1 != nil {
		return false
	}
	return r.awg1Err == "" || peersKey(me, peers) != r.awg1Tried || now >= r.awg1Retry
}

// installAwg1Locked 装上刚建好的 awg1；建的时候断开了（link down）、撤了，就马上拆，不装（审查低 5）。
func (r *Runner) installAwg1Locked(a Awg1, err error, s Self, now time.Duration) {
	me := s.Address
	key := peersKey(me, r.book.Peers(r.Clock))
	if err != nil {
		if err.Error() != r.awg1Err {
			r.log("直连网卡没建起来（" + err.Error() + "），不开直连、照旧经 VPS；名单变了或 " + Awg1Retry.String() + " 后再试")
		}
		r.awg1Err, r.awg1Tried, r.awg1Retry = err.Error(), key, now+Awg1Retry
		return
	}
	if !r.served || r.pausedWhy() != "" {
		r.closing = append(r.closing, a)
		return
	}
	r.awg1, r.awg1Self, r.awg1Facts, r.awg1Key = a, me, selfKey(s), "" // 上次的错留到配上对端才清：同样的错不再记
	a.Paths().Notify(r.Kick)                                           // 哪一对的路通了、断了，马上走一步
}

// closeAwg1Locked 拆 awg1：网卡没了，指向它的路由跟着没了（系统撤），收发层的套接字全关；每一对回到没开打。
// 锁里只摘下来，真拆（Close：Windows 上要写 WFP，最多等 5 秒）放到锁外的 closePending（审查低 2：拿着锁写 WFP 的话 status、
// 协调口收包都要等）。
func (r *Runner) closeAwg1Locked() {
	if r.awg1 != nil {
		r.closing = append(r.closing, r.awg1)
		r.awg1, r.awg1Key = nil, ""
	}
	for _, ss := range r.sessions {
		ss.resetPair()
	}
}

// closePending 在锁外拆摘下来的 awg1。建新的之前、每一步收尾（after）、退出时都调：新的 awg1 用同一个固定 GUID（Windows），
// 旧的没拆完不能建。
func (r *Runner) closePending() {
	r.mu.Lock()
	cs := r.closing
	r.closing = nil
	r.mu.Unlock()
	for _, a := range cs {
		a.Close()
	}
}

// selfKey 是本机事实的样子（比较变没变用）。
func selfKey(s Self) string { return fmt.Sprint(s.Address, s.Network, s.VPS, s.Avoid) }

// peersKey 是一份名单的样子（本机地址，每台的地址加钥匙），比较名单变没变用。本机地址也算进去（审查低 6）。
func peersKey(me netip.Addr, ps []Peer) string {
	b := me.AsSlice()
	for _, p := range ps {
		b = append(b, p.Address.AsSlice()...)
		b = append(b, p.PublicKey[:]...)
		if p.Keepalive {
			b = append(b, 1)
		} else {
			b = append(b, 0)
		}
	}
	return string(b)
}

func (r *Runner) ensureConnLocked(s Self) {
	want := netip.AddrPortFrom(s.Address, CoordPort)
	if r.conn != nil && r.connAddr == want {
		return
	}
	r.closeConnLocked()
	c, err := r.Listen(want)
	if err != nil {
		if err.Error() != r.listenErr {
			r.log("开不了协调口 " + want.String() + "（" + err.Error() + "），下一步再试")
			r.listenErr = err.Error()
		}
		return
	}
	r.conn, r.connAddr, r.listenErr = c, want, ""
	go r.readLoop(c)
}

func (r *Runner) readLoop(c PacketConn) {
	buf := make([]byte, MaxMessage+1)
	for {
		n, from, iface, err := c.ReadFrom(buf)
		if err != nil {
			r.mu.Lock()
			mine := r.conn == c
			r.mu.Unlock()
			if !mine {
				return // 关掉了
			}
			time.Sleep(100 * time.Millisecond) // ICMP 不可达之类：照收
			continue
		}
		r.handle(from, iface, buf[:n])
	}
}

// syncSessionsLocked 照名单对齐每一对：名单里没有了的忘掉（I4），新来的从「等回音」开始。
func (r *Runner) syncSessionsLocked(peers []Peer) {
	keep := map[netip.Addr]*session{}
	for _, p := range peers {
		if ss, ok := r.sessions[p.Address]; ok && ss.peer.PublicKey == p.PublicKey {
			ss.peer = p
			keep[p.Address] = ss
		} else {
			keep[p.Address] = &session{peer: p} // 换了钥匙也从头来
		}
	}
	for a, ss := range r.sessions {
		if keep[a] != ss && ss.ph != phIdle {
			r.dropped = append(r.dropped, ss) // 出了名单、换了钥匙：照 I4 撤（planPairsLocked）
		}
	}
	r.sessions = keep
}

// sendHelloLocked 给 ss 发一个 hello，带本机候选；ack 不是 0 时是回对方那个序号的。
func (r *Runner) sendHelloLocked(ss *session, ack uint32, now time.Duration) {
	r.seq++
	if r.seq == 0 {
		r.seq = 1
	}
	h := Hello{Seq: r.seq, Ack: ack, Token: ss.offer.Token, NAT: ss.offer.NAT}
	if !ss.offer.OpenedFor.IsZero() {
		h.Opened = [4]byte(ss.offer.OpenedFor[:4])
	}
	if !ss.offer.Token.IsZero() {
		h.Round = ss.round
	}
	for _, c := range ss.offer.Cands {
		if c.Addr().Is6() {
			h.V6 = append(h.V6, c)
		} else {
			h.V4 = append(h.V4, c)
		}
	}
	b, err := h.Encode()
	if err != nil || r.conn == nil {
		return
	}
	r.conn.WriteTo(b, netip.AddrPortFrom(ss.peer.Address, CoordPort))
	ss.helloNow = false
	if ack == 0 {
		ss.sentSeq, ss.sentAt = r.seq, now
		ss.sends++
	}
}

// handle 处理协调口收到的一个包（Classify 判谁发的；iface 是从哪张网卡进来的）。
func (r *Runner) handle(from netip.AddrPort, iface string, b []byte) {
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.conn == nil {
		return
	}
	var t Tunnels
	if r.Tunnel != nil {
		t.Awg0 = r.Tunnel()
	}
	if r.awg1 != nil {
		t.Awg1 = r.awg1.Name()
	}
	switch Classify(from, iface, b, r.self, r.book.Peers(r.Clock), t) {
	case Signal:
		r.sched.Signal()
		r.Kick()
	case Message:
		h, err := DecodeHello(b, r.self)
		ss := r.sessions[from.Addr().Unmap()]
		if err != nil || ss == nil {
			return
		}
		now := r.Clock.Mono()
		first := !ss.heard || now-ss.heardAt >= heardFor
		ss.heard, ss.heardAt, ss.heardWall, ss.sends = true, now, r.Clock.Wall(), 0
		ss.v6, ss.v4 = len(h.V6), len(h.V4)
		cands := append(append([]netip.AddrPort(nil), h.V6...), h.V4...)
		if h.Token != ss.peerTok {
			ss.tokNew = true
			if !h.Token.IsZero() {
				if ss.tokHeard != 0 && now-ss.tokHeard < punch.RoundLen/2 {
					ss.tokHold = now + punch.RoundLen/2
				}
				ss.tokHeard = now
			}
		}
		if h.Token != ss.peerTok || !slices.Equal(cands, ss.peerCands) || h.NAT != ss.peerNAT || h.Round != ss.peerRound ||
			h.Opened != ss.peerOpen {
			// 同一轮里候选、映射判定会变（对端 STUN 问完了）、Opened 会变（对端发了小 TTL）：交给收发层，不算对端换了一轮
			ss.peerTok, ss.peerCands, ss.peerNew = h.Token, cands, true
			ss.peerNAT, ss.peerRound, ss.peerOpen = h.NAT, h.Round, h.Opened
			first = true
		}
		if first {
			r.Kick() // 刚听到它、它换了一轮：马上走一步（开打、跟上、或撤）
		}
		if h.Ack != 0 && h.Ack == ss.sentSeq {
			ss.rtt = now - ss.sentAt
		}
		if h.Ack == 0 && (!ss.replied || now-ss.replyAt >= replyGap) {
			ss.replied, ss.replyAt = true, now
			r.sendHelloLocked(ss, h.Seq, now)
		}
	}
}

// Status 是现状：名单照名单里的顺序；只有名字、地址、状态、个数和往返。
func (r *Runner) Status() Status {
	r.init()
	r.mu.Lock()
	defer r.mu.Unlock()
	st := Status{List: r.last.Why, Coord: r.conn != nil, LocalV6: len(r.cands.V6), LocalV4: len(r.cands.V4), Peers: []PeerStatus{},
		IfaceErr: r.awg1Err}
	if r.awg1 != nil {
		st.Iface = r.awg1.Name()
	}
	st.Fetched, st.LeaseEnd = r.book.Fetched(r.Clock), r.book.Until(r.Clock) // Book 自己的锁（审查低 10）
	now := r.Clock.Mono()
	for _, p := range r.book.Peers(r.Clock) {
		ps := PeerStatus{Name: p.Name, Address: p.Address.String(), State: StateWaiting}
		if ss := r.sessions[p.Address]; ss != nil {
			switch {
			case ss.heard && now-ss.heardAt < heardFor:
				ps.State = StateHeard
			case ss.sends >= silentAfter:
				ps.State = StateSilent
			}
			if ss.heard {
				ps.Heard, ps.V6, ps.V4 = ss.heardWall, ss.v6, ss.v4
			}
			ps.RTTms = int(ss.rtt / time.Millisecond)
			r.pairStatusLocked(ss, &ps, now)
		}
		st.Peers = append(st.Peers, ps)
	}
	return st
}
