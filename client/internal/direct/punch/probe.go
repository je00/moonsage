// 每一对的钟：在打时发打洞包、小 TTL、问 STUN，通了以后探路、判路断（方案 D7、D8）。

package punch

import (
	"crypto/rand"
	"encoding/binary"
	"net"
	"net/netip"
	"slices"
	"time"
)

func newTx() uint64 {
	var x [8]byte
	rand.Read(x[:])
	return binary.BigEndian.Uint64(x[:])
}

// tick 是这一对的钟：在打时每 PingEvery 往每个候选发一个打洞包（有上限），到点没验出路算没打通；通了以后每 ProbeEvery 探一次，
// 连着 LostProbes 个没回音（补满的 LostBig 个）算断了。
func (p *pair) tick() {
	t := time.NewTicker(p.b.cfg.PingEvery)
	defer t.Stop()
	for {
		p.b.mu.Lock()
		changed := p.step(time.Now())
		p.b.mu.Unlock()
		if changed {
			p.b.changed()
		}
		select {
		case <-p.stop:
			return
		case <-t.C:
		}
	}
}

// step 在锁里走一步，返回状态变没变（含本机报出去的 Offer 变了）。
func (p *pair) step(now time.Time) bool {
	cfg := p.b.cfg
	keep := LostProbes*cfg.ProbeEvery + cfg.ProbeWait
	for id, x := range p.txs { // 早就该回了的 ping 不留着（留够判断的那一段：晚到的回包照样清零）
		if now.Sub(x.at) > keep {
			delete(p.txs, id)
		}
	}

	switch p.phase {
	case Pinging:
		changed := p.askSTUN(now)
		if p.best != nil && now.Sub(p.bestAt) >= p.b.settle {
			p.verify(now)
			return true
		}
		if now.Sub(p.started) >= cfg.RoundLen {
			p.phase = Failed
			return true
		}
		if p.remote.IsZero() {
			return changed
		}
		targets := append(append([]netip.AddrPort(nil), p.cands...), p.learned...)
		if p.role == roleFollow && p.bursts < SmallBursts && (p.bursts == 0 || now.Sub(p.openedAt) >= cfg.PingEvery) {
			changed = p.smallTTL(targets, now) || changed
		}
		for _, to := range targets {
			s := p.sockFor(to)
			if s == nil || !p.mayPing(to, now) || !p.b.spend(p.peer, to, now, false) {
				continue
			}
			p.ping(s, to, now, ProbeLen, 0)
		}
		for _, k := range p.smallOK { // 回了小 pong 的：发补满的，直到补满的 pong 回来（比已经验过的好的才发）
			if p.best == nil || rank(k.from) < rank(p.best.to) {
				p.bigPing(k, now)
			}
		}
		return changed
	case Verified:
		if p.miss >= LostProbes && now.Sub(p.lastProbe) >= cfg.ProbeWait ||
			p.bigMiss >= LostBig && now.Sub(p.lastBigAt) >= cfg.ProbeWait {
			p.phase = Lost
			return true
		}
		// 「该发了」留半拍余量：钟早到一点也照发，间隔稳在 ProbeEvery，不会一会儿 2 秒、一会儿 2.5 秒
		if now.Sub(p.lastProbe) >= cfg.ProbeEvery-cfg.PingEvery/2 {
			p.lastProbe = now
			p.probes++
			p.miss++
			size := ProbeLen
			if p.probes%BigEvery == 0 && p.big() > ProbeLen {
				size = p.big()
				p.bigMiss++
				p.lastBigAt = now
			}
			p.ping(p.path, p.pathTo, now, size, 0)
		}
	}
	return false
}

// bigPing 往回了小 pong 的那条路发一个补满的 ping：这一轮这条路发满 BigPerPath 个、上一个发出不到 BigWait（还在路上）的不发；
// 再过这个去处、这一对补满的上限（spend）。
func (p *pair) bigPing(k srcKey, now time.Time) {
	if p.bigTries[k] >= BigPerPath || !p.bigAt[k].IsZero() && now.Sub(p.bigAt[k]) < p.b.cfg.BigWait {
		return
	}
	if p.b.spend(p.peer, k.from, now, true) {
		p.bigTries[k]++
		p.bigAt[k] = now
		p.ping(k.s, k.from, now, p.big(), 0)
	}
}

// big 是补满的打洞包、探测多长。
func (p *pair) big() int { return min(max(p.b.cfg.BigLen, ProbeLen), MaxProbeLen) }

// mayPing：这一刻能不能往 to 发正式的打洞包（D8 的先后）。局域网、IPv6 两头同时发；公网 IPv4 照 Order 定的先后：
// 还没定不发；先发的等对端说它那头打开了（最多 LeadWait）；后发的发过小 TTL 以后，等先发那头的包到了（最多 FollowWait）。
func (p *pair) mayPing(to netip.AddrPort, now time.Time) bool {
	if !ordered(to) {
		return true
	}
	switch p.role {
	case roleLead:
		return p.peerOpen || now.Sub(p.orderedAt) >= p.b.cfg.LeadWait
	case roleFollow:
		return p.bursts >= SmallBursts && (p.leadSeen || now.Sub(p.openedAt) >= p.b.cfg.FollowWait)
	}
	return false
}

// smallTTL：后发的那头往对端每个公网 IPv4 候选各发一个 TTL 2、3、4 的打洞包，只打开本机这头的 NAT（12.3）；隔 PingEvery 再发一遍，
// 两遍都写出去了才在 Offer 里记上冲对端哪一轮打开的，direct 马上经隧道告诉先发的那头。一个都没写出去（对端还没报公网候选、
// 上限到了）就下一步再试。发两遍：macOS 断网保护的表是另一个 goroutine 换的，第一遍可能赶在表换好之前被 pf 拦了，
// 而被 pf 拦的 UDP 写照样返回成功（z8-mac 实测，11-18），看不出来。
func (p *pair) smallTTL(targets []netip.AddrPort, now time.Time) bool {
	sent := false
	for _, to := range targets {
		s := p.sockFor(to)
		if s == nil || !ordered(to) {
			continue
		}
		for _, ttl := range SmallTTL {
			if p.b.spend(p.peer, to, now, false) && p.ping(s, to, now, ProbeLen, ttl) == nil {
				sent = true
			}
		}
	}
	if !sent {
		return false
	}
	p.bursts, p.openedAt = p.bursts+1, now
	if p.bursts < SmallBursts {
		return false
	}
	p.offer.OpenedFor = p.remote
	return true
}

// askSTUN：一轮开头往每台 STUN 问映射（每台最多 STUNTries 次，隔 STUNRetry；每台不论哪一对，RoundLen 里最多 MaxPerAddr 个）；
// 都回了或到了 STUNWait，判映射、把问到的映射加进候选。返回 Offer 变没变。
func (p *pair) askSTUN(now time.Time) bool {
	if p.offer.NAT != NATPending {
		return false
	}
	s := p.sock4()
	if s == nil || len(p.answers)+len(p.duds) == len(p.stun) || now.Sub(p.started) >= p.b.cfg.STUNWait {
		p.finishSTUN(s)
		return true
	}
	for _, srv := range p.stun {
		if _, ok := p.answers[srv]; ok || p.duds[srv] || p.stunTries[srv] >= STUNTries {
			continue
		}
		if last, ok := p.stunLast[srv]; ok && now.Sub(last) < p.b.cfg.STUNRetry {
			continue
		}
		if !p.b.spend(netip.Addr{}, srv, now, false) {
			continue
		}
		id := newStunID()
		p.stunTx[id] = srv
		p.stunTries[srv]++
		p.stunLast[srv] = now
		p.b.send(s.c, stunRequest(id), srv, 0)
	}
	return false
}

// finishSTUN：判映射（classify），问到的映射去重后加进候选（IPv4 一共最多 MaxOfferV4 个）。
func (p *pair) finishSTUN(s *sock) {
	p.stunTx = map[stunID]netip.AddrPort{}
	if s == nil {
		p.offer.NAT = NATOther
		return
	}
	local := s.c.LocalAddr().(*net.UDPAddr).AddrPort()
	local = netip.AddrPortFrom(local.Addr().Unmap(), local.Port())
	p.offer.NAT = classify(local, p.answers)
	n4 := 0
	for _, c := range p.offer.Cands {
		if c.Addr().Is4() {
			n4++
		}
	}
	for _, srv := range p.stun { // 照名单口给的先后，结果才稳定
		m, ok := p.answers[srv]
		if ok && n4 < MaxOfferV4 && !slices.Contains(p.offer.Cands, m) {
			p.offer.Cands = append(p.offer.Cands, m)
			n4++
		}
	}
}

func (p *pair) sock4() *sock {
	for _, s := range p.socks {
		if !s.v6() {
			return s
		}
	}
	return nil
}

func (p *pair) sockFor(to netip.AddrPort) *sock {
	for _, s := range p.socks {
		if s.v6() == to.Addr().Is6() {
			return s
		}
	}
	return nil
}

// ping 往 to 发一个打洞包：size 字节（补满的只是后面多了 0），ttl 不是 0 时用小 TTL（到不了对端，不等它的回包）。
// 返回写没写出去。
func (p *pair) ping(s *sock, to netip.AddrPort, now time.Time, size, ttl int) error {
	p.seq++
	id := newTx()&^0xffffffff | uint64(p.seq) // 高 32 位每个包随机（猜不到哪个 pong 对得上），低 32 位递增（防重放只看它）
	if ttl == 0 {
		p.txs[id] = tx{at: now, to: to, s: s, size: size}
	}
	return p.b.send(s.c, encode(kindPing, p.remote, id, size), to, ttl)
}

// verify：在打时到过的最好的那条路定下来（锁里）。
func (p *pair) verify(now time.Time) {
	p.phase, p.path, p.pathTo, p.lastProbe = Verified, p.best.s, p.best.to, now
	p.probes, p.miss, p.bigMiss = 0, 0, 0
}
