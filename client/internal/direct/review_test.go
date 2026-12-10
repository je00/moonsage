package direct

// Z13e 独立审查（审 4930abb，主线 11-19 定修法）在 direct 这一层的题：断网保护的表在握手中、直连中只放验过的路和这一轮找过本机的来源；
// 同一轮里对端的候选只许追加；对端换令牌太勤的先不交给收发层。

import (
	"net/netip"
	"reflect"
	"testing"
	"time"

	"moonsage/client/internal/direct/punch"
)

var (
	evil1 = netip.MustParseAddrPort("198.51.100.66:5000")
	evil2 = netip.MustParseAddrPort("198.51.100.67:5000")
	evil3 = netip.MustParseAddrPort("198.51.100.68:5000")
)

func lastAllow(p *pairRig) (lan, wan []netip.Addr) {
	return p.allow[len(p.allow)-1], p.allowW[len(p.allowW)-1]
}

// TestPairAllowFrozen（审查中 2）：
//   - 在打时，同一个令牌的 hello 只许追加候选（STUN 问完多了映射）：追加的进收发层、进表；换掉的不认，收发层、表都不变；
//   - 握手中、直连中，表里只放收发层报的那几个（验过的路、这一轮找过本机的来源），对端再报新候选不进表、不交给收发层；
//   - 回到没开打、下一轮才用对端新报的。
func TestPairAllowFrozen(t *testing.T) {
	p := newPairRig(t)
	p.step(0)
	p.r.handle(nasPort, "awg0", helloV3(t, 1, Hello{Token: nasTok, V6: []netip.AddrPort{nasV6}, V4: []netip.AddrPort{nasV4}, Round: 1}))
	p.step(busyWait)
	f := p.paths()
	p.r.handle(nasPort, "awg0", helloV3(t, 2, Hello{Token: nasTok, V6: []netip.AddrPort{nasV6}, V4: []netip.AddrPort{nasV4, nasPub},
		NAT: punch.NATEIM, Round: 1}))
	p.step(busyWait)
	if got := f.cands[pNAS.Address]; !reflect.DeepEqual(got, []netip.AddrPort{nasV6, nasV4, nasPub}) {
		t.Fatalf("同一轮追加的候选交给收发层：%v", got)
	}
	if _, wan := lastAllow(p); !reflect.DeepEqual(wan, []netip.Addr{nasPub.Addr()}) {
		t.Fatalf("追加的公网映射进 wan 表：%v", wan)
	}
	// 同一个令牌，把候选换成别的（不是追加）：不认
	p.r.handle(nasPort, "awg0", helloV3(t, 3, Hello{Token: nasTok, V4: []netip.AddrPort{evil1}, NAT: punch.NATEIM, Round: 1}))
	p.step(busyWait)
	if got := f.cands[pNAS.Address]; !reflect.DeepEqual(got, []netip.AddrPort{nasV6, nasV4, nasPub}) {
		t.Fatalf("同一轮里换掉的候选不交给收发层：%v", got)
	}
	if lan, wan := lastAllow(p); !reflect.DeepEqual(wan, []netip.Addr{nasPub.Addr()}) || !reflect.DeepEqual(lan, []netip.Addr{nasV4.Addr(), nasV6.Addr()}) {
		t.Fatalf("同一轮里换掉的候选不进表：%v %v", lan, wan)
	}
	// 验过路（公网 IPv4），这一轮找过本机的还有对端的 IPv6：握手中表里只放这两个
	f.set(pNAS.Address, punch.State{Phase: punch.Verified, Path: nasPub, Seen: []netip.Addr{nasPub.Addr(), nasV6.Addr()}})
	p.step(busyWait)
	if lan, wan := lastAllow(p); !reflect.DeepEqual(lan, []netip.Addr{nasV6.Addr()}) || !reflect.DeepEqual(wan, []netip.Addr{nasPub.Addr()}) {
		t.Fatalf("握手中：表里只放验过的路和找过本机的来源：%v %v", lan, wan)
	}
	n := len(p.allow)
	p.r.handle(nasPort, "awg0", helloV3(t, 4, Hello{Token: nasTok, V6: []netip.AddrPort{nasV6}, V4: []netip.AddrPort{nasV4, nasPub, evil2},
		NAT: punch.NATEIM, Round: 1}))
	p.step(busyWait)
	p.awg.hs[pNAS.Address] = p.clock.wall.Add(punch.RoundLen)
	p.step(busyWait)
	if !p.routes[pNAS.Address] {
		t.Fatal("握上手：直连")
	}
	p.r.handle(nasPort, "awg0", helloV3(t, 5, Hello{Token: nasTok, V6: []netip.AddrPort{nasV6}, V4: []netip.AddrPort{nasV4, nasPub, evil2, evil3},
		NAT: punch.NATEIM, Round: 1}))
	p.step(busyWait)
	p.step(busyWait)
	if len(p.allow) != n {
		t.Fatalf("握手中、直连中对端再报新候选：表不变（不跑 pfctl）：%v", p.allow[n:])
	}
	if got := f.cands[pNAS.Address]; !reflect.DeepEqual(got, []netip.AddrPort{nasV6, nasV4, nasPub}) {
		t.Fatalf("握手中、直连中对端的新候选不交给收发层：%v", got)
	}
	// 断了：下一轮用对端新报的
	f.set(pNAS.Address, punch.State{Phase: punch.Lost})
	p.step(busyWait)
	p.step(punch.RoundLen)
	if got := f.cands[pNAS.Address]; !reflect.DeepEqual(got, []netip.AddrPort{nasV6, nasV4, nasPub, evil2, evil3}) {
		t.Fatalf("下一轮才用对端新报的候选：%v", got)
	}
}

// TestPairPeerTokenChurn（审查中 2、中 3）：在打时对端换令牌太勤（正常的对端一轮至少 12 秒，令牌不会 6 秒内换两次）：
// 新令牌先不交给收发层、不进表，等离上一个令牌听到满 RoundLen/2 再交；换成零（对端不打了）照交。
// 对端每个 hello 都换令牌，本机一对 12 秒内也最多开一轮（不跳过）。
func TestPairPeerTokenChurn(t *testing.T) {
	p := newPairRig(t)
	p.step(0)
	p.r.handle(nasPort, "awg0", helloV3(t, 1, Hello{Token: nasTok, V4: []netip.AddrPort{nasV4}, Round: 1}))
	p.step(busyWait)
	f := p.paths()
	allows := len(p.allow)
	for i := 0; i < 20; i++ { // 每 0.2 秒换一个令牌、换一个候选
		p.r.handle(nasPort, "awg0", helloV3(t, uint32(10+i), Hello{Token: punch.Token{byte(i + 1)}, V4: []netip.AddrPort{ap4(i)}, Round: 1}))
		p.step(busyWait)
	}
	if f.remote[pNAS.Address] != nasTok {
		t.Fatalf("6 秒内换了 20 次令牌：一个都不交给收发层：%v", f.remote[pNAS.Address])
	}
	if len(p.allow) != allows {
		t.Fatalf("表不跟着换：%d 次", len(p.allow)-allows)
	}
	p.step(punch.RoundLen / 2)
	if got := f.remote[pNAS.Address]; got != (punch.Token{20}) {
		t.Fatalf("对端停下来满 RoundLen/2：交最新的那个：%v", got)
	}
	if got := f.cands[pNAS.Address]; !reflect.DeepEqual(got, []netip.AddrPort{ap4(19)}) {
		t.Fatalf("候选也跟着交最新的：%v", got)
	}

	// 一对 12 秒内最多开一轮：对端在直连中每个 hello 都换令牌
	q := newPairRig(t)
	q.up(t)
	g := q.paths()
	start := g.started[pNAS.Address]
	for i := 0; i < 60; i++ {
		q.r.handle(nasPort, "awg0", helloV3(t, uint32(100+i), Hello{Token: punch.Token{byte(i + 1), 1}, V6: []netip.AddrPort{nasV6}, Round: 1}))
		q.step(busyWait)
	}
	if n := g.started[pNAS.Address] - start; n > 1 {
		t.Fatalf("12 秒里开了 %d 轮（对端每个 hello 换令牌也只开一轮）", n)
	}
}

func ap4(i int) netip.AddrPort {
	return netip.AddrPortFrom(netip.AddrFrom4([4]byte{203, 0, 113, byte(100 + i)}), uint16(5000+i))
}

// TestPairDropsSTUNAndOwnCands（Z13e 审查低）：对端报的候选要是名单里的 STUN 地址（本机会往 STUN 服务器发打洞包，可能被人家封 IP）、
// 或本机网卡上的地址，交给收发层、进表之前丢掉（按 IP 比；用的时候按此刻的名单核）。
func TestPairDropsSTUNAndOwnCands(t *testing.T) {
	p := stunRig(t, stunA, stunB)
	p.step(0)
	own := netip.MustParseAddrPort("192.168.0.5:41005")
	stunCand := netip.AddrPortFrom(stunB.Addr(), 41234)
	p.r.handle(nasPort, "awg0", helloV3(t, 1, Hello{Token: nasTok, V6: []netip.AddrPort{nasV6}, V4: []netip.AddrPort{stunCand, own, nasV4, nasPub}, Round: 1}))
	p.step(busyWait)
	if got := p.paths().cands[pNAS.Address]; !reflect.DeepEqual(got, []netip.AddrPort{nasV6, nasV4, nasPub}) {
		t.Fatalf("STUN 的地址、本机的地址不交给收发层：%v", got)
	}
	if lan, _ := lastAllow(p); slicesHas(lan, own.Addr()) {
		t.Fatalf("本机的地址也不进表：%v", lan)
	}
}

func slicesHas(xs []netip.Addr, a netip.Addr) bool {
	for _, x := range xs {
		if x == a {
			return true
		}
	}
	return false
}

// TestPairHelloAgain（Z13e 审查低）：本机报出去的变了（STUN 问完多了映射和判定、发了小 TTL）马上发一个 hello，2 秒内再补发一次
// （带判定的那个 hello 丢了的话，对端这一轮定不了先后、不往公网 IPv4 发，白打一轮）；只补一次，不每一步都发。
func TestPairHelloAgain(t *testing.T) {
	p := stunRig(t, stunA, stunB)
	p.step(0)
	p.r.handle(nasPort, "awg0", helloV3(t, 1, Hello{Token: nasTok, V4: []netip.AddrPort{nasPub}, Round: 1}))
	p.step(busyWait)
	p.conn().take()
	p.paths().setOffer(pNAS.Address, func(o *punch.Offer) { o.NAT = punch.NATEIM; o.Cands = append(o.Cands, homePub) })
	p.step(busyWait)
	if h := p.lastHello(t); h.NAT != punch.NATEIM {
		t.Fatalf("判定有了马上发：%+v", h)
	}
	sent := 0
	for i := 0; i < 25; i++ { // 5 秒
		p.step(busyWait)
		if h := p.lastHello(t); h.NAT == punch.NATEIM && len(h.V4) == 2 {
			sent++
		}
	}
	if sent != 1 {
		t.Fatalf("2 秒内补发一次、只补一次：补了 %d 次", sent)
	}
}

// TestPairSTUNAllowedFirst（Z13e 审查低）：macOS 开着断网保护时，STUN 的地址要先进 <direct_wan>、换好了才开一轮发 STUN
// （被 pf 拦掉的 sendto 照样返回成功，原来一开钟就发，地址这一步末尾才交、后台才换）。有 awg1 时 STUN 的地址一直在表里；
// 断网保护换好表回一个「换好了」，开一轮等它；3 秒还没换好照开（记一行）。没有断网保护（Linux）不等。
func TestPairSTUNAllowedFirst(t *testing.T) {
	p := stunRig(t, stunA, stunB)
	var pending []func()
	p.r.AllowOut = func(lan, wan []netip.Addr, applied func()) {
		p.allow, p.allowW = append(p.allow, lan), append(p.allowW, wan)
		pending = append(pending, applied)
	}
	p.step(0)
	p.r.handle(nasPort, "awg0", helloV3(t, 1, Hello{Token: nasTok, V4: []netip.AddrPort{nasPub}, Round: 1}))
	p.step(busyWait)
	if n := p.paths().started[pNAS.Address]; n != 0 {
		t.Fatal("STUN 的地址还没换进表：不开一轮")
	}
	if _, wan := lastAllow(p); !reflect.DeepEqual(wan, []netip.Addr{stunA.Addr(), stunB.Addr()}) {
		t.Fatalf("有 awg1 时 STUN 的地址就进 wan 表：%v", wan)
	}
	for _, f := range pending {
		f()
	}
	pending = nil
	p.step(busyWait)
	if n := p.paths().started[pNAS.Address]; n != 1 || len(p.paths().stun[0]) != 2 {
		t.Fatalf("换好了：开一轮、问 STUN：%d", n)
	}
	// 一轮打完回到没开打：STUN 的地址留在表里（下一轮不用再等）
	p.paths().set(pNAS.Address, punch.State{Phase: punch.Failed})
	p.step(busyWait)
	if _, wan := lastAllow(p); !slicesHas(wan, stunA.Addr()) {
		t.Fatalf("没开打时 STUN 的地址也留着：%v", wan)
	}

	// 复审低 2，旧的回执：link down 时撤表的那一份还没回执（pfctl 慢），up 以后不能拿 down 之前那份「换好了」开轮
	p.paused = true
	p.step(busyWait)
	pending = nil // 撤表那份一直没回
	p.paused = false
	p.step(busyWait)
	started := p.paths().started[pNAS.Address]
	p.r.handle(nasPort, "awg0", helloV3(t, 2, Hello{Token: punch.Token{5}, V4: []netip.AddrPort{nasPub}, Round: 1}))
	for i := 0; i < 10; i++ { // 2 秒，回执扣着
		p.step(busyWait)
	}
	if n := p.paths().started[pNAS.Address]; n != started {
		t.Fatalf("link up 以后第一轮要等 STUN 的地址重新换进表：开了 %d 轮", n-started)
	}
	for _, f := range pending {
		f()
	}
	pending = nil
	p.step(busyWait)
	if n := p.paths().started[pNAS.Address]; n != started+1 {
		t.Fatalf("换好了：开一轮：%d", n-started)
	}

	// 复审低 2，旧的起点：等了 2 秒时 link down，1.5 秒后 up：新的一轮从 up 以后交表那一刻起等，不因为离头一回等已过 3 秒就照开
	w := stunRig(t, stunA)
	var held []func()
	w.r.AllowOut = func(lan, wan []netip.Addr, applied func()) { held = append(held, applied) }
	w.step(0)
	w.r.handle(nasPort, "awg0", helloV3(t, 1, Hello{Token: nasTok, V4: []netip.AddrPort{nasPub}, Round: 1}))
	for i := 0; i < 10; i++ {
		w.step(busyWait)
	}
	w.paused = true
	w.step(busyWait)
	w.step(1500 * time.Millisecond)
	w.paused = false
	w.step(busyWait)
	w.r.handle(nasPort, "awg0", helloV3(t, 2, Hello{Token: nasTok, V4: []netip.AddrPort{nasPub}, Round: 1}))
	w.step(busyWait)
	w.step(busyWait)
	if n := w.paths().started[pNAS.Address]; n != 0 || logged(w.rig, "还没换好") {
		t.Fatalf("up 以后才交的表，等的起点从那时算：开了 %d 轮，%v", n, w.logs)
	}

	// 一直换不好（pfctl 出错）：每 2 秒再交一次，3 秒后照开，记一行
	q := stunRig(t, stunA)
	asks := 0
	q.r.AllowOut = func(lan, wan []netip.Addr, applied func()) { asks++ }
	q.step(0)
	q.r.handle(nasPort, "awg0", helloV3(t, 1, Hello{Token: nasTok, V4: []netip.AddrPort{nasPub}, Round: 1}))
	for i := 0; i < 10 && q.paths().started[pNAS.Address] == 0; i++ {
		q.step(busyWait)
	}
	if q.paths().started[pNAS.Address] != 0 {
		t.Fatal("2 秒内不开")
	}
	for i := 0; i < 10 && q.paths().started[pNAS.Address] == 0; i++ {
		q.step(busyWait)
	}
	if q.paths().started[pNAS.Address] != 1 || !logged(q.rig, "STUN") || asks < 2 {
		t.Fatalf("3 秒还没换好：照开、记一行、再交过：开了 %d 轮，交了 %d 次，%v", q.paths().started[pNAS.Address], asks, q.logs)
	}
}

// TestPairAllowResend（复审低 4）：交了表一直没回「换好了」（pfctl 出错），表没变也每 allowRetry 再交一次；回了就不再交。
func TestPairAllowResend(t *testing.T) {
	p := stunRig(t, stunA)
	var calls int
	var last func()
	p.r.AllowOut = func(lan, wan []netip.Addr, applied func()) { calls++; last = applied }
	p.step(0)
	if calls != 1 {
		t.Fatalf("有 awg1 就交一份（STUN 的地址）：%d", calls)
	}
	for i := 0; i < 5; i++ { // 5 秒，什么都没变
		p.step(time.Second)
	}
	if calls < 3 {
		t.Fatalf("没回执：每 %v 再交一次：5 秒交了 %d 次", allowRetry, calls)
	}
	last()
	n := calls
	for i := 0; i < 5; i++ {
		p.step(time.Second)
	}
	if calls != n {
		t.Fatalf("回了就不再交：又交了 %d 次", calls-n)
	}
}
