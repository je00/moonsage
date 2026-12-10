// 发包的上限和配额：每个去处、每一对、补满的、pong 的（方案 D7、I9），都在锁里记账。

package punch

import (
	"net/netip"
	"time"
)

type budgetKey struct {
	peer netip.Addr
	to   netip.AddrPort
}

// spend：往 peer 的 to 再发一个打洞包行不行（最近 RoundLen 里往这个去处不到 MaxPerAddr 个；这一对 32 字节的一共不到 MaxPerPair 个，
// 补满的另算、不到 MaxBigPerPair 个），行就记上。peer 是零的是 STUN（只管每台的上限）。锁里调。
func (b *Bind) spend(peer netip.Addr, to netip.AddrPort, now time.Time, big bool) bool {
	k := budgetKey{peer, to}
	ts := prune(b.sent, k, now, b.cfg.RoundLen)
	if len(ts) >= b.cfg.MaxPerAddr {
		return false
	}
	if peer.IsValid() {
		m, limit := b.pairSent, b.cfg.MaxPerPair
		if big {
			m, limit = b.bigSent, b.cfg.MaxBigPerPair
		}
		got := prune(m, peer, now, b.cfg.RoundLen)
		if len(got) >= limit {
			return false
		}
		m[peer] = append(got, now)
	}
	b.sent[k] = append(ts, now)
	return true
}

// spendPong：回一个 pong 行不行：这一对最近 RoundLen 里一共不到 MaxPongs 个、往这个去处不到 MaxPerAddr 个（审查中 1：
// 原来一个 ping 换一个 pong、不限量）。先核这一对的总量，再记每个去处的那一笔；来源本来就只能是对端报过的候选（handle），
// 所以这两张表的键有上界（每对最多 MaxCands 个去处），空了的键当场删（复审中，主线 11-18）。锁里调。
func (b *Bind) spendPong(peer netip.Addr, to netip.AddrPort, now time.Time, big bool) bool {
	all := prune(b.pongAll, peer, now, b.cfg.RoundLen)
	if len(all) >= b.cfg.MaxPongs {
		return false
	}
	var bigs, bigTo []time.Time
	k := budgetKey{peer, to}
	if big { // 补满的 pong 另有小上限（中 3、复审新中 1）：每对、每个去处；伪造来源的补满 ping 换不来多少字节
		if bigs = prune(b.bigPongs, peer, now, b.cfg.RoundLen); len(bigs) >= b.cfg.MaxBigPerPair {
			return false
		}
		if len(b.bigPongTo) > 64 {
			for x := range b.bigPongTo {
				prune(b.bigPongTo, x, now, b.cfg.RoundLen)
			}
		}
		if bigTo = prune(b.bigPongTo, k, now, b.cfg.RoundLen); len(bigTo) >= 2*BigPerPath {
			return false
		}
	}
	per := prune(b.pongs, k, now, b.cfg.RoundLen)
	if len(per) >= b.cfg.MaxPerAddr {
		return false
	}
	if per == nil {
		b.evictPongDest(peer, now)
	}
	b.pongAll[peer], b.pongs[k] = append(all, now), append(per, now)
	if big {
		b.bigPongs[peer], b.bigPongTo[k] = append(bigs, now), append(bigTo, now)
	}
	return true
}

// evictPongDest：这一对要往一个新去处回 pong 时，去处已经有 MaxPongDests 个，就挤掉最近一次回得最早的那个（Z13e：来源放宽到
// 候选 IP 的任意端口以后，这张表的键不再以对端报的候选为界）。锁里调。
func (b *Bind) evictPongDest(peer netip.Addr, now time.Time) {
	var oldest budgetKey
	var at time.Time
	n := 0
	for k := range b.pongs {
		if k.peer != peer {
			continue
		}
		if len(prune(b.pongs, k, now, b.cfg.RoundLen)) == 0 {
			continue
		}
		n++
		if last := b.pongs[k][len(b.pongs[k])-1]; n == 1 || last.Before(at) {
			oldest, at = k, last
		}
	}
	if n >= MaxPongDests {
		delete(b.pongs, oldest)
	}
}

// prune 去掉 m[k] 里比 d 还老的时刻，返回剩下的；一个不剩就把键删掉（表不会越攒越大）。
func prune[K comparable](m map[K][]time.Time, k K, now time.Time, d time.Duration) []time.Time {
	keep := m[k][:0]
	for _, t := range m[k] {
		if now.Sub(t) < d {
			keep = append(keep, t)
		}
	}
	if len(keep) == 0 {
		delete(m, k)
		return nil
	}
	m[k] = keep
	return keep
}
