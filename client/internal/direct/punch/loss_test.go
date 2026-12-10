package punch

// 通了以后判路断（Z13e 审查中 1，主线 11-19）：数「连着没回的探测」，不按墙上的窗口算。用假钟照产品的节奏（PingEvery 0.5 秒、
// ProbeEvery 2 秒、每 5 个补满一个）一拍一拍走 step，钟的间隔故意一会儿早一点、一会儿晚一点（真 ticker 就是这样）：
// 原来「离上次满 2 秒才发」会让间隔落在 2 或 2.5 秒，补满的探测 10–12.5 秒一个，20.5 秒的窗口里等不到第二个，丢一个就判断。

import (
	"encoding/binary"
	"math/rand/v2"
	"net/netip"
	"testing"
	"time"
)

// lossRig：A 这头对 peerB 已经验出一条路（cand），钟停在 base；往外发的包记进 out（不真发）。
func lossRig(t *testing.T) (*Bind, *pair, *sock, netip.AddrPort, *sink, time.Time) {
	t.Helper()
	cand := netip.MustParseAddrPort("192.0.2.7:41000")
	cfg := Config{BigLen: 200, SourceOK: productionLike} // 节奏都用产品的默认值
	a, p, s, _, out := probeRigCfg(t, cfg, cand)
	base := time.Now().Add(time.Hour) // 后台真钟的那一步（开轮时）早于它，碰不到假钟的这几步
	a.mu.Lock()
	p.best = &tx{to: cand, s: s}
	p.verify(base)
	a.mu.Unlock()
	return a, p, s, cand, out, base
}

// lossSim 从 at 起走到 until：每一拍 step 一次，钟的间隔在 PingEvery 上下抖；新发的探测交给 answer，它说回就当对端回一个一样长的 pong。
// 返回走到哪了、这一对的样子、每个探测的发出时刻。
type lossSim struct {
	a      *Bind
	p      *pair
	s      *sock
	cand   netip.AddrPort
	out    *sink
	now    time.Time
	seen   int
	tick   int
	sentAt []time.Time
	sizes  []int
	rng    *rand.Rand
}

func (m *lossSim) run(t *testing.T, d time.Duration, answer func(i, size int) bool) Phase {
	t.Helper()
	end := m.now.Add(d)
	for m.now.Before(end) {
		m.tick++
		// 钟每拍在 PingEvery 上下随机抖 ±3 毫秒（种子固定，每次一样）：「该发了」不留余量的话，四拍加起来不满 2 秒的那些间隔
		// 拖成 2.5 秒（复审低 4：原来一早一晚交替，四拍正好 2 秒，钉不住）
		jitter := time.Duration(m.rng.IntN(7)-3) * time.Millisecond
		m.now = m.now.Add(PingEvery + jitter)
		m.a.mu.Lock()
		m.p.step(m.now)
		ph := m.p.phase
		m.a.mu.Unlock()
		if ph != Verified {
			return ph
		}
		m.out.mu.Lock()
		fresh := append([]sentPkt(nil), m.out.pkts[m.seen:]...)
		m.seen = len(m.out.pkts)
		m.out.mu.Unlock()
		for _, x := range fresh {
			if x.to != m.cand || x.b[4] != kindPing {
				continue
			}
			i := len(m.sentAt)
			m.sentAt, m.sizes = append(m.sentAt, m.now), append(m.sizes, len(x.b))
			if answer(i, len(x.b)) {
				m.s.handle(m.cand, encode(kindPong, m.p.tok, binary.BigEndian.Uint64(x.b[8:16]), len(x.b)))
			}
		}
	}
	m.a.mu.Lock()
	defer m.a.mu.Unlock()
	return m.p.phase
}

func newLossSim(t *testing.T) *lossSim {
	a, p, s, cand, out, base := lossRig(t)
	return &lossSim{a: a, p: p, s: s, cand: cand, out: out, now: base, rng: rand.New(rand.NewPCG(1, 2))}
}

// TestPunchProbeSpacing：钟一抖，探测的间隔照样稳在 ProbeEvery（判「该发了」留半拍余量），补满的每 BigEvery 个一个。
func TestPunchProbeSpacing(t *testing.T) {
	m := newLossSim(t)
	if ph := m.run(t, 60*time.Second, func(int, int) bool { return true }); ph != Verified {
		t.Fatalf("全回的路判断了：%v", ph)
	}
	for i := 1; i < len(m.sentAt); i++ {
		if gap := m.sentAt[i].Sub(m.sentAt[i-1]); gap > ProbeEvery+PingEvery/2 {
			t.Fatalf("第 %d 个探测隔了 %v（要稳在 %v）", i, gap, ProbeEvery)
		}
	}
	for i, n := range m.sizes {
		if want := (i+1)%BigEvery == 0; want != (n > ProbeLen) {
			t.Fatalf("第 %d 个探测 %d 字节：每 %d 个补满一个", i+1, n, BigEvery)
		}
	}
}

// TestPunchLossCounts：丢 1 个补满的不断、小的连丢 2 个不断（审查复现的那种）；补满的连丢 2 个断、小的连丢 3 个断，
// 而且断得不比原来慢（最后一个没回的探测发出以后 ProbeWait 加一拍以内）。
func TestPunchLossCounts(t *testing.T) {
	t.Run("丢一个补满的", func(t *testing.T) {
		m := newLossSim(t)
		firstBig := -1
		ph := m.run(t, 90*time.Second, func(i, size int) bool {
			if size > ProbeLen && firstBig < 0 {
				firstBig = i
				return false
			}
			return true
		})
		if ph != Verified || firstBig < 0 {
			t.Fatalf("丢了一个补满的探测就判断了：%v（丢的是第 %d 个）", ph, firstBig+1)
		}
	})
	t.Run("小的连丢两个", func(t *testing.T) {
		m := newLossSim(t)
		if ph := m.run(t, 60*time.Second, func(i, _ int) bool { return i != 1 && i != 2 }); ph != Verified {
			t.Fatalf("小的连丢 2 个就判断了：%v", ph)
		}
	})
	t.Run("补满的连丢两个", func(t *testing.T) {
		m := newLossSim(t)
		ph := m.run(t, 60*time.Second, func(_, size int) bool { return size == ProbeLen })
		bigs := 0
		for _, n := range m.sizes {
			if n > ProbeLen {
				bigs++
			}
		}
		if ph != Lost || bigs != LostBig {
			t.Fatalf("补满的连丢 %d 个：要在第 %d 个之后断：%v（发了 %d 个补满的）", LostBig, LostBig, ph, bigs)
		}
	})
	t.Run("小的连丢三个", func(t *testing.T) {
		m := newLossSim(t)
		m.run(t, 10*time.Second, func(int, int) bool { return true })
		n := len(m.sentAt)
		ph := m.run(t, 20*time.Second, func(int, int) bool { return false })
		if ph != Lost || len(m.sentAt)-n != LostProbes {
			t.Fatalf("连丢 %d 个要断：%v（断之前又发了 %d 个）", LostProbes, ph, len(m.sentAt)-n)
		}
		last := m.sentAt[len(m.sentAt)-1]
		if d := m.now.Sub(last); d > ProbeWait+PingEvery {
			t.Fatalf("最后一个没回的探测发出以后 %v 才判断（要 %v 以内）", d, ProbeWait+PingEvery)
		}
		// 从最后一个回了的探测发出算起，断开最多 3 个间隔加 ProbeWait（原来 LostAfter 6.5 秒），D3 的 8 秒以内
		if d := m.now.Sub(m.sentAt[n-1]); d > LostProbes*ProbeEvery+ProbeWait+PingEvery {
			t.Fatalf("从最后一个回了的探测算起 %v 才判断", d)
		}
	})
}
