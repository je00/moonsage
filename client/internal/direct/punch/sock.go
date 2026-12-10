// 打洞套接字的收发：发（含小 TTL）、收包分拣（打洞包、STUN 回答、AWG 的包）、认来源和防重放。

package punch

import (
	"errors"
	"net"
	"net/netip"
	"slices"
	"time"

	"golang.org/x/net/ipv4"
)

// send 往外发一个包；ttl 不是 0 时只这一个包用它（小 TTL）。锁里调：往打洞套接字写的除了 AWG 的包都在锁里，
// AWG 的包（Send）只在这一对通了以后发，小 TTL 只在在打时发，同一个套接字上碰不到一起，改了又改回的 TTL 不会落到 AWG 的包上。
// 返回写没写出去（小 TTL 要写出去了才算打开：macOS 上断网保护的表是另一个 goroutine 换的，头一下可能被拦）。
func (b *Bind) send(c *net.UDPConn, pkt []byte, to netip.AddrPort, ttl int) error {
	if b.write != nil {
		b.write(c, pkt, to, ttl)
		return nil
	}
	if ttl == 0 {
		_, err := c.WriteToUDPAddrPort(pkt, to)
		return err
	}
	pc := ipv4.NewPacketConn(c)
	old, err := pc.TTL()
	if err != nil {
		return err
	}
	if err := pc.SetTTL(ttl); err != nil {
		return err
	}
	_, werr := c.WriteToUDPAddrPort(pkt, to)
	if err := pc.SetTTL(old); err != nil {
		b.log("打洞套接字的 TTL 改不回来（" + err.Error() + "），关掉它") // 宁可这一轮不打，也不让 AWG 的包带着小 TTL
		c.Close()
		return err
	}
	return werr
}

// read 收这个套接字上的包：打洞包自己处理，验过的那条路上来的别的包交给 AWG，别的丢（I7）。
func (s *sock) read() {
	buf := make([]byte, 65535)
	for {
		n, from, err := s.c.ReadFromUDPAddrPort(buf)
		if err != nil {
			if errors.Is(err, net.ErrClosed) {
				return
			}
			select {
			case <-s.p.stop:
				return
			case <-time.After(50 * time.Millisecond): // ICMP 不可达之类：照收
			}
			continue
		}
		s.handle(netip.AddrPortFrom(from.Addr().Unmap(), from.Port()), buf[:n])
	}
}

func (s *sock) handle(from netip.AddrPort, b []byte) {
	p := s.p
	bd := p.b
	bd.mu.Lock()
	if bd.pairs[p.peer] != p { // 撤了、换了下一轮
		bd.mu.Unlock()
		return
	}
	if slices.Contains(p.stun, from) { // STUN 那几台来的：只认对得上的 Binding 回包，不交给 AWG
		changed := p.stunAnswer(from, b)
		bd.mu.Unlock()
		if changed {
			bd.changed()
		}
		return
	}
	if !looksProbe(b) {
		ok := (p.phase == Pinging || p.phase == Verified) && p.isTrusted(srcKey{s, from})
		bd.mu.Unlock()
		if ok {
			bd.deliver(append([]byte(nil), b...), p.ep)
		}
		return
	}
	defer bd.mu.Unlock()
	if p.phase != Pinging && p.phase != Verified || len(b) > MaxProbeLen {
		return // 这一轮已经没打通或断了：不回（I5）；长过协议上限的不回、不认、不交给 AWG（阻断 1）
	}
	kind, id, ok := open(b, p.tok)
	if !ok || !bd.sourceOK(from) || !p.isCand(from) {
		// HMAC 不对（不知道本机这一轮令牌的、上一轮的）、来源过不了筛子（伪造成 8.8.8.8:53 这类）、不是对端经隧道报过的候选
		// （公网 IPv4 只认候选的 IP，端口放宽：对称型 NAT 后面的对端，打洞包的来源端口和它报的映射不一样，Z13e）：
		// 不回、不认（I7、审查中 1）。和 pf 的表一个意思（表按地址），回包和可信来源的表都有了界。
		return
	}
	now := time.Now()
	switch kind {
	case kindPing:
		if !p.fresh(uint32(id)) {
			return // 重放（嗅到的旧包）：不回
		}
		p.trust(srcKey{s, from}) // 它知道本机这一轮的令牌：只能是经隧道拿到的对端
		if !slices.Contains(p.cands, from) {
			p.learn(from) // 候选 IP 上别的端口来的：之后也往它发打洞包，不然本机这头验不出这条路
		}
		if ordered(from) {
			p.leadSeen = true // 先发那头的包进来了：它那头的 NAT 开着，后发的这头可以照发（D8）
		}
		// 回包用对端的令牌算：还没从隧道收到它就回不了，对端过半秒再发。回包算上限（每个去处、每一对各一个），
		// 往验过的那条路回的不算：那就是对端自己，它每 2 秒的探测一定要回（算进上限的话，一轮里对端打满 24 个 ping，
		// 这 12 秒里剩下的探测就回不了，6.5 秒后误判路断）。补满的 ping 回一样长的 pong（不放大）
		onPath := p.phase == Verified && s == p.path && from == p.pathTo
		if !p.remote.IsZero() && (onPath || bd.spendPong(p.peer, from, now, len(b) > ProbeLen)) {
			bd.send(s.c, encode(kindPong, p.remote, id, len(b)), from, 0)
		}
	case kindPong:
		x, ok := p.txs[id]
		if !ok || x.s != s || from != x.to || len(b) != x.size {
			return // 不是本机发的、发给别处的、长短对不上：在路上的人拿嗅到的编号换个来源回，定不了路（审查中 1）
		}
		delete(p.txs, id)
		p.trust(srcKey{s, from})
		switch {
		case p.phase == Pinging && x.size == ProbeLen && p.big() > ProbeLen:
			// 两步验路的头一步（中 3）：小包通了，马上往它发一个补满的；补满的 pong 回来才算验过
			// 只在这条路头一回进 smallOK 时当场发（复审新中 1：原来对端每回一个小 pong 就发一个），之后由钟照 bigPing 的规矩发
			if k := (srcKey{s, from}); !slices.Contains(p.smallOK, k) {
				p.smallOK = append(p.smallOK, k)
				if p.best == nil || rank(from) < rank(p.best.to) {
					p.bigPing(k, now)
				}
			}
		case p.phase == Pinging:
			c := tx{at: x.at, to: from, s: s, size: x.size}
			if p.best == nil || rank(from) < rank(p.best.to) {
				p.best, p.bestAt = &c, now
				p.rtt = now.Sub(x.at)
			}
			if rank(from) == 0 { // 局域网：没有更好的了
				p.verify(now)
				go bd.changed()
			}
		case s == p.path && from == p.pathTo:
			p.miss, p.rtt = 0, now.Sub(x.at) // 晚到的也清零：路是通的
			if x.size > ProbeLen {
				p.bigMiss = 0 // 小的回包不清它：小包能过、大包被丢的路照样判断
			}
		}
	}
}

// stunAnswer：一台 STUN 回了。事务号要是本机这一轮发给它的（发给别的那台的不认），映射要过 mappedOK（看到的就是本机套接字的地址、
// 没有 NAT 的照算）。返回 Offer 变没变（都回齐了当场判）。
func (p *pair) stunAnswer(from netip.AddrPort, b []byte) bool {
	id, m, ok := parseStunResp(b)
	if !ok || p.stunTx[id] != from || p.offer.NAT != NATPending {
		return false
	}
	delete(p.stunTx, id)
	local := p.sock4().c.LocalAddr().(*net.UDPAddr).AddrPort()
	if m == netip.AddrPortFrom(local.Addr().Unmap(), local.Port()) || mappedOK(m) {
		p.answers[from] = m
	} else {
		p.duds[from] = true
	}
	if len(p.answers)+len(p.duds) == len(p.stun) {
		p.finishSTUN(p.sock4())
		return true
	}
	return false
}

// learn 记下一个候选 IP 上、报的端口以外来的打洞包来源（最多 MaxLearned 个，满了挤掉最老的）。
func (p *pair) learn(a netip.AddrPort) {
	if i := slices.Index(p.learned, a); i >= 0 {
		p.learned = append(slices.Delete(p.learned, i, i+1), a)
		return
	}
	p.learned = append(p.learned, a)
	if len(p.learned) > MaxLearned {
		p.learned = p.learned[1:]
	}
}

// fresh：对端的 ping 编号 id 是不是头一回见、又不太老（防重放窗口 64）；是就记上。锁里调。
func (p *pair) fresh(seq uint32) bool {
	switch {
	case !p.anySeen:
		p.anySeen, p.maxSeen, p.seenBits = true, seq, 1
	case seq > p.maxSeen:
		if d := seq - p.maxSeen; d >= 64 {
			p.seenBits = 1
		} else {
			p.seenBits = p.seenBits<<d | 1
		}
		p.maxSeen = seq
	default:
		d := p.maxSeen - seq
		if d >= 64 || p.seenBits&(1<<d) != 0 {
			return false
		}
		p.seenBits |= 1 << d
	}
	return true
}

// trust 记下一个可信来源；满了挤掉最老的（锁里调）。
func (p *pair) trust(k srcKey) {
	for i, x := range p.trusted {
		if x == k {
			p.trusted = append(append(p.trusted[:i:i], p.trusted[i+1:]...), k) // 挪到最新
			return
		}
	}
	p.trusted = append(p.trusted, k)
	if len(p.trusted) > MaxTrusted {
		for i, x := range p.trusted { // 挤掉最老的那个，验过的那条路不挤（复审低 2）
			if p.phase == Verified && x.s == p.path && x.from == p.pathTo {
				continue
			}
			p.trusted = append(p.trusted[:i:i], p.trusted[i+1:]...)
			break
		}
	}
}

// isCand：a 是不是对端经隧道报过的候选。公网 IPv4 只核 IP（端口在不小于 1024 的范围里随它：SourceOK 管），
// 局域网、IPv6 的要地址、端口都对上（那是对端套接字绑的，不经 NAT）。
func (p *pair) isCand(a netip.AddrPort) bool {
	for _, c := range p.cands {
		if c == a || (ordered(a) && c.Addr() == a.Addr()) {
			return true
		}
	}
	return false
}

func (p *pair) isTrusted(k srcKey) bool {
	for _, x := range p.trusted {
		if x == k {
			return true
		}
	}
	return false
}

func (b *Bind) deliver(pkt []byte, ep *Endpoint) {
	b.mu.Lock()
	open := b.open != nil
	b.mu.Unlock()
	if !open {
		return
	}
	select {
	case b.recv <- packet{pkt, ep}:
	default: // AWG 收不过来：丢，同网卡满了
	}
}
