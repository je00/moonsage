package direct

import (
	"fmt"
	"math/rand/v2"
	"net/netip"
	"slices"
	"sort"
	"time"

	"moonsage/client/internal/ctl"
	"moonsage/client/internal/direct/punch"
)

// 每一对设备的打洞（方案 Z13d 节，D7、D8、I3–I7）：
//
//	没开打 ──开一轮──▶ 在打 ──验出路──▶ 在握手（awg1 上配了它）──握上手──▶ 直连（加了 /32 主机路由）
//	   ▲                  │没打通（退避）         │握不上、路断了                  │探测连丢、对端换了一轮、出了名单
//	   └──────────────────┴───────────────────────┴────────────── 退路（withdraw，I4）┘
//
// 退路只有一条（withdraw）：先撤 /32 路由（包回 awg0），再从 awg1 删掉这个对端，再关这一对的套接字。原因不分路。
// 加删路由、配 awg1 在锁外跑（plan → runPlan → applyPlanLocked）：status、协调口收包不等 ip、route 命令。
type phase int

const (
	phIdle  phase = iota // 没开打
	phRound              // 在打（收发层在发打洞包）
	phShake              // 路验过，awg1 上配了它，等握手
	phUp                 // 直连：加了主机路由
)

const (
	busyWait      = 200 * time.Millisecond // 有一对在打、在握手时，多久走一步
	HandshakeWait = 10 * time.Second       // 路验过以后这么久没握上手，算这一轮没打通（AWG 5 秒重试一次握手）
	startRetry    = time.Minute            // 开不了一轮（本机没有候选）多久再试
	// RespondAfter：应答的那头配上对端以后这么久（再加 0–RespondAfter 的随机抖动，复审低 7）还没握上手，就自己发起（见 planPairsLocked）
	RespondAfter = time.Second
	// HelloAgain：本机报出去的变了（STUN 问完、发了小 TTL）马上发 hello 以后，隔这么久再补发一个（只补一次）
	HelloAgain = 2 * time.Second
	// stunGate：开一轮前最多等多久 STUN 的地址换进断网保护的表；allowRetry：交了表没回「换好了」，隔多久再交一次（审查低）
	stunGate   = 3 * time.Second
	allowRetry = 2 * time.Second
)

// Backoff 是连着 fails 轮没打通以后，隔多久开下一轮（D8）：前 4 轮接着来，之后 2、5、15、30 分钟，再往后一直 30 分钟。
func Backoff(fails int) time.Duration {
	switch {
	case fails < 4:
		return 0
	case fails == 4:
		return 2 * time.Minute
	case fails == 5:
		return 5 * time.Minute
	case fails == 6:
		return 15 * time.Minute
	}
	return 30 * time.Minute
}

func (ss *session) resetPair() {
	if ss.ph != phIdle {
		ss.helloNow = true // 本机不打了：告诉对端（hello 不带令牌）
	}
	ss.ph, ss.offer, ss.routed, ss.broken, ss.path, ss.ledFor = phIdle, punch.Offer{}, false, false, netip.AddrPort{}, punch.Token{}
	ss.boundTok, ss.boundCands, ss.helloAgain = punch.Token{}, nil, 0
}

// remoteLocked 把对端的令牌和候选交给收发层，记下交了什么（断网保护的表在打时照它放）。名单里的 STUN 地址、本机网卡上的地址
// 不交（Z13e 审查低：不然本机往 STUN 服务器发打洞包、往自己发；按 IP 比，照此刻的名单核）。
func (r *Runner) remoteLocked(ss *session, paths Paths) {
	stun := r.stunLocked()
	var cands []netip.AddrPort
	for _, c := range ss.peerCands {
		ip := c.Addr()
		if slices.Contains(r.cands.V4, ip) || slices.Contains(r.cands.V6, ip) ||
			slices.ContainsFunc(stun, func(x netip.AddrPort) bool { return x.Addr() == ip }) {
			continue
		}
		cands = append(cands, c)
	}
	paths.Remote(ss.peer.Address, ss.peerTok, cands)
	ss.boundTok, ss.boundCands = ss.peerTok, cands
	ss.peerNew, ss.tokNew = false, false
}

// peerUpdateLocked：在打时对端报的变了，交不交给收发层（审查中 2）：
//   - 换了令牌：不为零、又在 tokHold 之前的先不交（到点再交最新的）；别的交；
//   - 同一个令牌：候选只许追加（STUN 问完多了映射），换掉的不认、丢掉这次的变化；映射判定、轮次、Opened 不经收发层，照用。
func (r *Runner) peerUpdateLocked(ss *session, paths Paths, now time.Duration) {
	if ss.peerTok != ss.boundTok {
		if !ss.peerTok.IsZero() && now < ss.tokHold {
			r.wakeAt(ss.tokHold)
			return
		}
		r.remoteLocked(ss, paths)
		return
	}
	for _, c := range ss.boundCands {
		if !slices.Contains(ss.peerCands, c) {
			ss.peerNew, ss.tokNew = false, false
			return
		}
	}
	r.remoteLocked(ss, paths)
}

// Lead 定这一轮公网 IPv4 这一族本机先不先发（D8），两头照交换来的同一份数算出相反的答案：
//   - 一头的映射是 EIM、另一头不是：EIM 的那头先发（家里那种 NAT 先收到外面的包会换映射端口，12.3）；
//   - 两头一样：隧道地址小的那头的轮次是单数时它先发，双数时对方先发（第一轮小的先发，第二轮反过来）。
//     轮次只用小的那头的（它自己的、或它 hello 里报的），两头算的是同一个数。
//
// 判不出映射的按「不是 EIM」（punch.NATOther），不另分路。
func Lead(me, peer netip.Addr, myNAT, peerNAT string, myRound, peerRound uint32) bool {
	mine, theirs := myNAT == punch.NATEIM, peerNAT == punch.NATEIM
	if mine != theirs {
		return mine
	}
	lower := me.Less(peer)
	n := peerRound
	if lower {
		n = myRound
	}
	return lower == (n%2 == 1)
}

func (r *Runner) busyLocked() bool {
	for _, ss := range r.sessions {
		if ss.ph == phRound || ss.ph == phShake {
			return true
		}
	}
	return false
}

// plan 是这一步在锁外要办的事，照这个先后：撤路由 → 配 awg1 上的对端 → 关撤了的那几对的套接字 → 加路由。
type plan struct {
	a        Awg1
	iface    string
	routeDel []netip.Addr
	doSet    bool
	set      []Peer
	setKey   string
	stop     []netip.Addr
	routeAdd []netip.Addr
}

type planResult struct {
	delErr    error
	setErr    error
	addFailed map[netip.Addr]error
}

// planPairsLocked 让每一对往前走一步，定这一步要在锁外办的事。没有 awg1 时什么都不办（名单外的、建不了网卡的，照旧经 VPS）。
func (r *Runner) planPairsLocked(me netip.Addr, now time.Duration) *plan {
	pl := &plan{a: r.awg1}
	if r.awg1 == nil {
		r.dropped = nil
		return pl
	}
	pl.iface = r.awg1.Name()
	paths := r.awg1.Paths()
	for _, ss := range r.dropped {
		r.withdrawLocked(ss, pl, "出了名单")
	}
	r.dropped = nil
	for _, ss := range r.sortedLocked() {
		r.stepPairLocked(ss, paths, pl, now)
	}
	var active []Peer
	for _, ss := range r.sortedLocked() {
		if ss.ph == phShake || ss.ph == phUp {
			p := ss.peer
			// 握上手之前只让隧道地址小的那头发起握手（开保活，配上就发一个保活、发起握手），另一头只应答；握上手以后两头都开。
			// 两头同时发起时，AWG 每个对端只有一份握手状态，回应对方的发起会把自己正在进行的那次盖掉，偶尔落到一头的会话对不上，
			// 要等 5–15 秒的重试（Z13d 离线题 40 遍红 1、2 遍，收发层的记录看得到两头在同一毫秒各发了一个发起）。
			// 应答的那头配上以后 RespondAfter 还没握上手，也自己发起：发起那头要是先配上，它的头一个发起已经被这头（那时还没配上
			// 对端）丢了，要等 AWG 5 秒一次的重试（实验台 D1 测到 7 秒多）；这时它离重试还早，两头不会撞上。
			p.Keepalive = ss.ph == phUp || me.Less(p.Address) || now >= ss.respondAt
			active = append(active, p)
		}
	}
	if key := peersKey(me, active); key != r.awg1Key {
		pl.doSet, pl.set, pl.setKey = true, active, key
	}
	return pl
}

func (r *Runner) sortedLocked() []*session {
	out := make([]*session, 0, len(r.sessions))
	for _, ss := range r.sessions {
		out = append(out, ss)
	}
	sort.Slice(out, func(i, j int) bool { return out[i].peer.Address.Less(out[j].peer.Address) })
	return out
}

// stepPairLocked：一对往前走一步（见文件开头的图）。
func (r *Runner) stepPairLocked(ss *session, paths Paths, pl *plan, now time.Duration) {
	addr := ss.peer.Address
	name := "直连 " + ss.peer.Name + "："
	var st punch.State
	if ss.ph != phIdle {
		st = paths.State(addr)
	}
	// 对端换了一轮（令牌变了、或不打了）：在握手、直连中的这一对作废，照退路撤，马上跟着它开新的一轮。
	// 只看令牌：同一轮里对端的候选、映射判定还会变（STUN 问完、小 TTL 发了），那不是换了一轮（Z13e）
	restarted := ss.tokNew && (ss.ph == phShake || ss.ph == phUp)
	switch {
	case ss.ph == phIdle:
		if !ss.heard || now-ss.heardAt >= heardFor {
			return // 听不到它：没人回打洞包
		}
		if slices.Contains(pl.stop, addr) {
			// 这一步里要撤的旧会话（出了名单、换了钥匙）用的是同一个地址：锁外「关套接字」那一步会把新开的也关掉。
			// 下一步再开（同 restarted 那条路，Z13d 审查低 5）
			r.Kick()
			return
		}
		if ss.lastStart != 0 && now-ss.lastStart < punch.RoundLen {
			// 一轮 12 秒内最多开一次，不管哪条路来的（对端换了一轮、探测连丢、退避到点、跟上）：作恶的对端每秒换令牌，
			// 本机也只是 12 秒重开一次（审查顾问 11-18，实验台上「对端换了一轮」每秒一条）
			r.wakeAt(ss.lastStart + punch.RoundLen)
			return
		}
		join := ss.tokNew && !ss.peerTok.IsZero()
		if !join && now < ss.nextRound {
			return
		}
		stun := r.stunLocked()
		if !r.stunAllowedLocked(stun, now) {
			return
		}
		offer, err := paths.Start(addr, append(append([]netip.Addr(nil), r.cands.V6...), r.cands.V4...), stun)
		if err != nil {
			if err.Error() != ss.startErr {
				r.log(name + "开不了打洞（" + err.Error() + "），照旧经 VPS，" + startRetry.String() + " 后再试")
			}
			ss.startErr, ss.nextRound = err.Error(), now+startRetry
			return
		}
		ss.startErr = ""
		ss.ph, ss.offer, ss.lastStart, ss.helloNow, ss.round = phRound, offer, now, true, uint32(ss.fails)+1
		if !ss.peerTok.IsZero() {
			r.remoteLocked(ss, paths)
		}
		ss.peerNew, ss.tokNew = false, false
		r.orderLocked(ss, paths, now)
	case restarted:
		ss.tokNew = false
		r.withdrawLocked(ss, pl, "对端换了一轮")
		ss.nextRound = now
		r.Kick() // 下一步马上跟上（这一步里不开：撤的那几样还没在锁外办完，同一对的新套接字会被它关掉）
	case ss.ph == phRound:
		if ss.peerNew {
			r.peerUpdateLocked(ss, paths, now)
		}
		r.orderLocked(ss, paths, now)
		switch st.Phase {
		case punch.Pinging:
		case punch.Verified:
			ss.ph, ss.shakeWall, ss.shakeAt, ss.path = phShake, r.Clock.Wall(), now, st.Path
			ss.respondAt = now + RespondAfter + rand.N(RespondAfter) // 抖动：两头都等兜底时不会又在同一刻发起
		default:
			r.failLocked(ss, pl, now, "这一轮没打通")
		}
	case ss.ph == phShake:
		switch hs := r.awg1.Handshake(ss.peer); {
		case st.Phase != punch.Verified:
			r.failLocked(ss, pl, now, "路验过又断了，没握上手")
		case !hs.IsZero() && !hs.Before(ss.shakeWall):
			ss.ph, ss.routed, ss.fails = phUp, true, 0
			pl.routeAdd = append(pl.routeAdd, addr)
			r.log(fmt.Sprintf("%s通了，走%s，往返 %d 毫秒", name, viaText(ss.path), st.RTT.Milliseconds()))
		case now-ss.shakeAt >= HandshakeWait:
			r.failLocked(ss, pl, now, "路通了，"+HandshakeWait.String()+" 没握上手")
		}
	case ss.ph == phUp:
		switch {
		case ss.broken:
			r.withdrawLocked(ss, pl, "加不上主机路由")
			ss.nextRound = now + startRetry
		case st.Phase != punch.Verified:
			r.withdrawLocked(ss, pl, "探测连丢")
			ss.nextRound = now // 退避后重打：这条路刚才还通，马上试一轮
			r.Kick()
		}
	}
}

// orderLocked：在打的这一对，本机报出去的变了（STUN 问完了、发了小 TTL）就马上发 hello；两头的映射判定都有了，
// 照 Lead 定公网 IPv4 谁先发交给收发层（收发层这一轮、对端这一轮只记第一次的），对端说它冲本机这一轮打开了也交过去。
func (r *Runner) orderLocked(ss *session, paths Paths, now time.Duration) {
	addr := ss.peer.Address
	if cur := paths.Offer(addr); cur.Token == ss.offer.Token && !cur.Equal(ss.offer) {
		ss.offer, ss.helloNow = cur, true
		ss.helloAgain = now + HelloAgain // 这一个丢了的话 2 秒内再补一个（审查低）
		r.wakeAt(ss.helloAgain)
		r.Kick() // hello 在这一步末尾发；对端等着它定先后
	}
	if ss.offer.NAT == punch.NATPending || ss.peerNAT == punch.NATPending || ss.peerTok.IsZero() {
		return
	}
	// 本机先开了下一轮、对端还拿着上一轮的令牌时，这里照它上一轮的判定、轮次定，可能和对端算岔；对端换了令牌，收发层清掉这一轮定的
	// 先后（Remote），这里照新的再定一次，以新的为准。不等它换令牌再定：分不清对端手上的令牌是它上一轮的、还是它先开的这一轮的
	lead := Lead(r.self.Address, addr, ss.offer.NAT, ss.peerNAT, ss.round, ss.peerRound)
	// 对端说的「打开了」要是冲本机这一轮的（它换轮、本机换轮以后，旧的那句不算：审查顾问 11-18）
	paths.Order(addr, lead, ss.peerOpen != ([4]byte{}) && ss.peerOpen == [4]byte(ss.offer.Token[:4]))
	if ss.ledFor != ss.peerTok {
		ss.ledFor = ss.peerTok
		who := "对端先发、本机先用小 TTL 打开自己这头"
		if lead {
			who = "本机先发"
		}
		r.log(fmt.Sprintf("直连 %s：第 %d 轮，IPv4 映射本机%s、对端%s，%s", ss.peer.Name, max(ss.round, ss.peerRound),
			natText(ss.offer.NAT), natText(ss.peerNAT), who))
	}
}

func natText(n string) string {
	if n == punch.NATEIM {
		return "是 EIM"
	}
	return "不是 EIM"
}

// stunLocked 是这一轮问哪几台 STUN：名单口给的（核过是公网 IPv4 字面量），端口不小于 1024（断网保护只放这一段），
// 最多 punch.MaxSTUN 台（D6、I9）。
func (r *Runner) stunLocked() []netip.AddrPort {
	l := r.book.Current(r.Clock)
	if l == nil {
		return nil
	}
	var out []netip.AddrPort
	for _, x := range l.STUN {
		if x.Port() >= 1024 && publicV4(x.Addr(), r.self) && len(out) < punch.MaxSTUN {
			out = append(out, x)
		}
	}
	return out
}

// stunAllowedLocked：这一轮要问的 STUN 的地址在断网保护的表里换好了没有（macOS：被 pf 拦掉的 sendto 照样返回成功，不等的话
// 一开钟发的 STUN 白发，审查低）。没有断网保护、没有 STUN 不等；等过 stunGate 还没换好照开（记一行），下一份换好了再照常等。
func (r *Runner) stunAllowedLocked(stun []netip.AddrPort, now time.Duration) bool {
	if r.AllowOut == nil || len(stun) == 0 {
		return true
	}
	if !slices.Equal(stunIPs(stun), r.stunSet) {
		return false // 这一份还没交（这一步末尾交，回执来了叫醒）
	}
	if r.ackGen >= r.stunGen {
		return true
	}
	if now-r.stunAt >= stunGate {
		if !r.stunLate {
			r.log("断网保护的表 " + stunGate.String() + " 还没换好：照开一轮，问 STUN 可能被拦（问不到映射按「不是 EIM」）")
			r.stunLate = true
		}
		return true
	}
	r.wakeAt(r.stunAt + stunGate)
	return false
}

// stunIPs 是这几台 STUN 的 IP（排好、去重），和表里的比。
func stunIPs(stun []netip.AddrPort) []netip.Addr {
	var out []netip.Addr
	for _, x := range stun {
		if !slices.Contains(out, x.Addr()) {
			out = append(out, x.Addr())
		}
	}
	slices.SortFunc(out, func(a, b netip.Addr) int { return a.Compare(b) })
	return out
}

// wakeAt 记下最早什么时候该再走一步（限速到点了马上开，不等 maxWait）。锁里调。
func (r *Runner) wakeAt(at time.Duration) {
	if r.nextWake == 0 || at < r.nextWake {
		r.nextWake = at
	}
}

// failLocked：这一轮没成（没打通、握不上手），照退路撤，下一轮照 D8 退避。
func (r *Runner) failLocked(ss *session, pl *plan, now time.Duration, why string) {
	ss.fails++
	wait := Backoff(ss.fails)
	r.withdrawLocked(ss, pl, fmt.Sprintf("%s（连着 %d 轮）", why, ss.fails))
	ss.nextRound = now + wait
	if wait == 0 {
		r.Kick()
	}
}

// withdrawLocked 是唯一的退路（I4）：撤 /32 路由，从 awg1 删掉（planPairsLocked 末尾按在用的对端重配），关这一对的套接字。
func (r *Runner) withdrawLocked(ss *session, pl *plan, why string) {
	if ss.ph == phIdle {
		return
	}
	if ss.routed {
		pl.routeDel = append(pl.routeDel, ss.peer.Address)
	}
	pl.stop = append(pl.stop, ss.peer.Address)
	if ss.ph == phShake || ss.ph == phUp {
		r.log("直连 " + ss.peer.Name + "：" + why + "，回 VPS")
	} else {
		r.log("直连 " + ss.peer.Name + "：" + why + "，照旧经 VPS")
	}
	ss.resetPair()
}

// runPlan 在锁外办 plan 里的事。撤路由失败就不往下办（applyPlanLocked 整张 awg1 拆掉，系统跟着撤它的路由）。
func (r *Runner) runPlan(pl *plan) planResult {
	var res planResult
	if pl.a == nil {
		return res
	}
	for _, a := range pl.routeDel {
		if err := r.route(pl.iface, a, false); err != nil {
			res.delErr = fmt.Errorf("撤 %s 的主机路由：%w", a, err)
			return res
		}
	}
	if pl.doSet {
		res.setErr = pl.a.SetPeers(pl.set)
	}
	for _, a := range pl.stop {
		pl.a.Paths().Stop(a)
	}
	if res.setErr != nil {
		return res
	}
	for _, a := range pl.routeAdd {
		if err := r.route(pl.iface, a, true); err != nil {
			if res.addFailed == nil {
				res.addFailed = map[netip.Addr]error{}
			}
			res.addFailed[a] = err
		}
	}
	return res
}

func (r *Runner) route(iface string, a netip.Addr, add bool) error {
	if r.Route == nil {
		return nil
	}
	return r.Route(iface, a, add)
}

// applyPlanLocked 记下锁外办的结果。撤路由、配 awg1 失败：整张 awg1 拆掉（网卡没了路由就没了，包全回 awg0），照建不了网卡那样退避。
func (r *Runner) applyPlanLocked(pl *plan, res planResult, now time.Duration) {
	if pl.a == nil || pl.a != r.awg1 {
		return
	}
	if err := res.delErr; err == nil && res.setErr != nil {
		res.delErr = fmt.Errorf("配不上直连网卡的对端：%w", res.setErr)
	}
	if res.delErr != nil {
		if res.delErr.Error() != r.awg1Err {
			r.log("直连网卡出错（" + res.delErr.Error() + "），整张拆掉，直连全回 VPS；名单变了或 " + Awg1Retry.String() + " 后再建")
		}
		r.awg1Err, r.awg1Tried, r.awg1Retry = res.delErr.Error(), peersKey(r.awg1Self, r.book.Peers(r.Clock)), now+Awg1Retry
		r.closeAwg1Locked()
		return
	}
	if pl.doSet {
		r.awg1Key, r.awg1Err = pl.setKey, ""
	}
	for a, err := range res.addFailed {
		if ss := r.sessions[a]; ss != nil && ss.ph == phUp {
			r.log("直连 " + ss.peer.Name + "：加不上主机路由（" + err.Error() + "）")
			ss.broken = true
			r.Kick()
		}
	}
}

// syncAllow 把在打、在用的那几对要发往的地址交给断网保护（macOS pf 的表，D16）：变了才交，交了 allowRetry 还没回「换好了」
// 再交一次；不拿着锁（pfctl 慢）。lan 表：IPv6、私网 IPv4（端口在打洞那一段）；wan 表：公网 IPv4（NAT 的映射，端口随它），
// 加上名单口给的 STUN：有 awg1 时一直在表里，开一轮前先换好（审查低：原来只在开着一轮时放，一轮开头的 STUN 赶在表换好之前）。
// 在打时放交给收发层的候选（同一轮只许追加）；握手中、直连中只放收发层报的那几个：验过的路、这一轮拿令牌找过本机的来源
// （审查中 2：原来放对端此刻报的全部候选，直连中作恶的对端能把 wan 表随时换成任意 4 个公网地址、一直留到直连断开）。
func (r *Runner) syncAllow() {
	if r.AllowOut == nil {
		return
	}
	r.mu.Lock()
	var lan, wan []netip.Addr
	add := func(to *[]netip.Addr, a netip.Addr) {
		if !slices.Contains(*to, a) {
			*to = append(*to, a)
		}
	}
	var stun []netip.Addr
	if r.awg1 != nil {
		stun = stunIPs(r.stunLocked())
		for _, a := range stun {
			add(&wan, a)
		}
	}
	for _, ss := range r.sessions {
		var to []netip.Addr
		switch ss.ph {
		case phIdle:
			continue
		case phRound:
			for _, c := range ss.boundCands {
				to = append(to, c.Addr())
			}
		default:
			if r.awg1 != nil {
				to = r.awg1.Paths().State(ss.peer.Address).Seen
			}
		}
		for _, a := range to {
			if a.Is4() && !a.IsPrivate() {
				add(&wan, a)
			} else {
				add(&lan, a)
			}
		}
	}
	cmp := func(a, b netip.Addr) int { return a.Compare(b) }
	slices.SortFunc(lan, cmp)
	slices.SortFunc(wan, cmp)
	now := r.Clock.Mono()
	same := r.allowSent && slices.Equal(lan, r.allowed) && slices.Equal(wan, r.allowedW)
	if same && (r.ackGen == r.allowGen || now-r.allowAt < allowRetry) {
		r.mu.Unlock()
		return
	}
	r.allowGen++
	gen := r.allowGen
	r.allowed, r.allowedW, r.allowSent, r.allowAt = lan, wan, true, now
	if !slices.Equal(stun, r.stunSet) { // STUN 这一回头一次随这份交（或撤了）：开一轮从这份算起
		r.stunSet, r.stunGen, r.stunAt, r.stunLate = stun, gen, now, false
	}
	r.mu.Unlock()
	r.AllowOut(lan, wan, func() {
		r.mu.Lock()
		if gen > r.ackGen {
			r.ackGen = gen
		}
		r.mu.Unlock()
		r.Kick() // 有一对在等 STUN 的地址换进表：马上走一步
	})
}

// viaText 是走的哪条路（给日志看）：IPv6、局域网（私网 IPv4）、公网 IPv4。
func viaText(p netip.AddrPort) string {
	switch {
	case p.Addr().Is6():
		return "IPv6"
	case p.Addr().IsPrivate():
		return "局域网"
	}
	return "公网 IPv4"
}

func viaWord(p netip.AddrPort) string {
	switch {
	case !p.IsValid():
		return ""
	case p.Addr().Is6():
		return ctl.DirectViaIPv6
	case p.Addr().IsPrivate():
		return ctl.DirectViaLAN
	}
	return ctl.DirectViaIPv4
}

// pairStatusLocked 填一对的打洞现状：到哪一步、走哪条路、直连的往返、下一轮什么时候（不出地址、令牌）。
func (r *Runner) pairStatusLocked(ss *session, ps *PeerStatus, now time.Duration) {
	switch ss.ph {
	case phRound:
		ps.Path = ctl.DirectTrying
	case phShake:
		ps.Path, ps.Via = ctl.DirectShaking, viaWord(ss.path)
	case phUp:
		ps.Path, ps.Via = ctl.DirectUp, viaWord(ss.path)
		if r.awg1 != nil {
			ps.DirectRTTms = int(r.awg1.Paths().State(ss.peer.Address).RTT / time.Millisecond)
		}
	default:
		if ss.fails > 0 {
			ps.Fails = ss.fails
		}
		if ss.nextRound > now {
			ps.Retry = r.Clock.Wall().Add(ss.nextRound - now)
		}
	}
}
