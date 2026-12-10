package relay

import (
	"fmt"
	"net"
	"sync"
	"testing"
	"time"
)

// echo 是一个假的对端（VPS 的 UDP 入口、或 wstunnel 的本地口）：收到什么回什么，记下来源地址。
type echo struct {
	c     *net.UDPConn
	mu    sync.Mutex
	from  map[string]int
	quiet bool // 不回
}

func newEcho(t *testing.T) *echo {
	c, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatal(err)
	}
	e := &echo{c: c, from: map[string]int{}}
	go func() {
		buf := make([]byte, 2048)
		for {
			n, a, err := c.ReadFromUDP(buf)
			if err != nil {
				return
			}
			e.mu.Lock()
			e.from[a.String()]++
			q := e.quiet
			e.mu.Unlock()
			if !q {
				c.WriteToUDP(buf[:n], a)
			}
		}
	}()
	t.Cleanup(func() { c.Close() })
	return e
}

func (e *echo) addr() *net.UDPAddr { return e.c.LocalAddr().(*net.UDPAddr) }

func (e *echo) sources() int {
	e.mu.Lock()
	defer e.mu.Unlock()
	return len(e.from)
}

func (e *echo) setQuiet(q bool) {
	e.mu.Lock()
	e.quiet = q
	e.mu.Unlock()
}

// awg 是假的 AWG：往中转口发包，读回包。
type awg struct {
	t *testing.T
	c *net.UDPConn
	r *net.UDPAddr
}

func newAWG(t *testing.T, relayAddr string) *awg {
	c, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { c.Close() })
	ra, _ := net.ResolveUDPAddr("udp4", relayAddr)
	return &awg{t: t, c: c, r: ra}
}

// roundTrip 发一个包，等回包；返回回没回来。
func (a *awg) roundTrip(msg string) bool {
	a.c.WriteToUDP([]byte(msg), a.r)
	a.c.SetReadDeadline(time.Now().Add(500 * time.Millisecond))
	buf := make([]byte, 2048)
	for {
		n, _, err := a.c.ReadFromUDP(buf)
		if err != nil {
			return false
		}
		if string(buf[:n]) == msg {
			return true
		}
	}
}

func waitTrue(f func() bool) bool {
	for i := 0; i < 100; i++ {
		if f() {
			return true
		}
		time.Sleep(5 * time.Millisecond)
	}
	return false
}

func TestRelay_UDPTCPTryBack(t *testing.T) {
	vps, wst := newEcho(t), newEcho(t)
	r, err := Listen("127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer r.Close()
	a := newAWG(t, r.Addr())

	if a.roundTrip("没上游") {
		t.Fatal("没有上游时不该有回包")
	}
	if _, err := r.UseUDP(vps.addr()); err != nil {
		t.Fatal(err)
	}
	if !a.roundTrip("udp-1") || !waitTrue(r.UpRx) {
		t.Fatal("走 UDP 不通，或没记上当前上游收到包")
	}
	// 换端口：新套接字，VPS 看到另一个来源端口
	l1 := r.Stats().UDP.Local
	if _, err := r.UseUDP(vps.addr()); err != nil {
		t.Fatal(err)
	}
	if r.UpRx() {
		t.Fatal("换了上游，记号没清零")
	}
	if !a.roundTrip("udp-2") || r.Stats().UDP.Local == l1 || vps.sources() != 2 {
		t.Fatalf("换端口后没换来源端口：%v", r.Stats())
	}
	// 进 TCP：UDP 套接字关掉，包改往 wstunnel 发
	if err := r.UseTCP(wst.addr()); err != nil {
		t.Fatal(err)
	}
	if r.Stats().UDP != nil || r.Upstream() != "tcp" {
		t.Fatalf("进 TCP 后 UDP 套接字还在：%v", r.Stats())
	}
	if !a.roundTrip("tcp-1") || !waitTrue(r.UpRx) {
		t.Fatal("走 TCP 不通")
	}
	// 试切回 UDP：VPS 不回（UDP 不通），wstunnel 那边还在往回发 → 包照样交给 AWG，但不算 UDP 通了
	vps.setQuiet(true)
	if _, err := r.UseUDP(vps.addr()); err != nil {
		t.Fatal(err)
	}
	tcpLocal, _ := net.ResolveUDPAddr("udp4", r.Stats().TCP.Local)
	wst.c.WriteToUDP([]byte("经 TCP 来的"), tcpLocal)
	buf := make([]byte, 64)
	a.c.SetReadDeadline(time.Now().Add(500 * time.Millisecond))
	if n, _, err := a.c.ReadFromUDP(buf); err != nil || string(buf[:n]) != "经 TCP 来的" {
		t.Fatalf("试切时经 TCP 来的包没交给 AWG：%v", err)
	}
	a.roundTrip("try")
	if r.UpRx() {
		t.Fatal("经 TCP 回的包不该算成 UDP 通了")
	}
	if err := r.DropTCP(); err != nil {
		t.Fatalf("上游已是 UDP，应该能关 TCP 那个：%v", err)
	}
	// 退回 TCP：开新的 TCP 套接字（上一个刚关了）
	if err := r.UseTCP(wst.addr()); err != nil {
		t.Fatal(err)
	}
	if err := r.DropTCP(); err == nil {
		t.Fatal("上游是 TCP 时不该让关")
	}
	vps.setQuiet(false)
	// 再试切、试切失败退回：TCP 那个套接字不换，wstunnel 只看到一个来源
	before := wst.sources()
	for i := 0; i < 3; i++ {
		if _, err := r.UseUDP(vps.addr()); err != nil {
			t.Fatal(err)
		}
		if err := r.UseTCP(wst.addr()); err != nil {
			t.Fatal(err)
		}
		if !a.roundTrip("back") {
			t.Fatal("退回 TCP 后不通")
		}
	}
	if wst.sources() != before+1 {
		t.Fatalf("试切、退回之间往 wstunnel 发包的端口变了：%d 个来源", wst.sources()-before)
	}
}

func TestRelay_IgnoresStrangers(t *testing.T) {
	vps := newEcho(t)
	r, err := Listen("127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer r.Close()
	a := newAWG(t, r.Addr())
	r.UseUDP(vps.addr())
	a.roundTrip("让 AWG 的地址被认下")
	r.Mark()
	stranger := newEcho(t)
	udpLocal, _ := net.ResolveUDPAddr("udp4", r.Stats().UDP.Local)
	stranger.c.WriteToUDP([]byte("陌生人"), udpLocal)
	time.Sleep(50 * time.Millisecond)
	if r.UpRx() {
		t.Fatal("别处来的包不该算")
	}
	select {
	case <-r.UpRxCh():
		t.Fatal("别处来的包不该通知")
	default:
	}
	ch := r.UpRxCh()
	a.roundTrip("真的")
	select {
	case <-ch:
	case <-time.After(time.Second):
		t.Fatal("当前上游收到包没通知")
	}
}

// counted 包一层标准库的收发，数经过它的包：换收发层只换 Listener，中转别处不用动。
type counted struct {
	PacketConn
	n *atomicCounter
}

type atomicCounter struct {
	mu     sync.Mutex
	opens  int
	rx, tx int
}

func (c counted) ReadFrom(b []byte) (int, *net.UDPAddr, error) {
	n, a, err := c.PacketConn.ReadFrom(b)
	if err == nil {
		c.n.mu.Lock()
		c.n.rx++
		c.n.mu.Unlock()
	}
	return n, a, err
}

func (c counted) WriteTo(b []byte, to *net.UDPAddr) (int, error) {
	c.n.mu.Lock()
	c.n.tx++
	c.n.mu.Unlock()
	return c.PacketConn.WriteTo(b, to)
}

func TestRelay_ListenerSeam(t *testing.T) {
	vps, wst := newEcho(t), newEcho(t)
	n := &atomicCounter{}
	l := func(a *net.UDPAddr) (PacketConn, error) {
		c, err := StdListen(a)
		if err != nil {
			return nil, err
		}
		n.mu.Lock()
		n.opens++
		n.mu.Unlock()
		return counted{c, n}, nil
	}
	r, err := ListenWith("127.0.0.1:0", l)
	if err != nil {
		t.Fatal(err)
	}
	defer r.Close()
	a := newAWG(t, r.Addr())
	r.UseUDP(vps.addr())
	if !a.roundTrip("udp") {
		t.Fatal("走 UDP 不通")
	}
	r.UseTCP(wst.addr())
	if !a.roundTrip("tcp") {
		t.Fatal("走 TCP 不通")
	}
	n.mu.Lock()
	defer n.mu.Unlock()
	if n.opens != 3 || n.rx < 4 || n.tx < 4 {
		t.Fatalf("中转口、UDP、TCP 三个套接字都该经过换进来的收发层：开了 %d 个，收 %d 发 %d", n.opens, n.rx, n.tx)
	}
}

// 还没有上游时 AWG 发来的包（起来时的握手）留着，一有上游就补发；只留最近的 holdMax 个。
func TestRelay_HoldsUntilUpstream(t *testing.T) {
	vps := newEcho(t)
	r, err := Listen("127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer r.Close()
	a := newAWG(t, r.Addr())
	for i := 0; i < holdMax+4; i++ {
		a.c.WriteToUDP([]byte(fmt.Sprintf("p%02d", i)), a.r)
	}
	if !waitTrue(func() bool { return r.Stats().NoUp == holdMax+4 }) {
		t.Fatalf("没有上游时收到 %d 个", r.Stats().NoUp)
	}
	r.UseUDP(vps.addr())
	var got []string
	a.c.SetReadDeadline(time.Now().Add(500 * time.Millisecond))
	buf := make([]byte, 64)
	for {
		n, _, err := a.c.ReadFromUDP(buf)
		if err != nil {
			break
		}
		got = append(got, string(buf[:n]))
	}
	if len(got) != holdMax || got[0] != "p04" || got[holdMax-1] != fmt.Sprintf("p%02d", holdMax+3) {
		t.Fatalf("补发回来的：%q", got)
	}
	if !a.roundTrip("after") {
		t.Fatal("有了上游以后不通")
	}
}

// awgLoop 看到没有上游、还没走到 hold() 时，上游刚设好、留着的包刚被取走：这个包要直接发出去，不能落在 held 里等着过期。
func TestRelay_HoldAfterUpstreamSends(t *testing.T) {
	vps := newEcho(t)
	r, err := Listen("127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer r.Close()
	a := newAWG(t, r.Addr())
	r.UseUDP(vps.addr())
	if !a.roundTrip("first") { // 让中转记下 AWG 的地址
		t.Fatal("走 UDP 不通")
	}
	r.hold([]byte("late"))
	a.c.SetReadDeadline(time.Now().Add(500 * time.Millisecond))
	buf := make([]byte, 64)
	n, _, err := a.c.ReadFromUDP(buf)
	if err != nil || string(buf[:n]) != "late" {
		t.Fatalf("有了上游以后再 hold 的包没发出去：%q %v", buf[:n], err)
	}
	r.mu.Lock()
	left := len(r.held)
	r.mu.Unlock()
	if left != 0 {
		t.Fatalf("不该留在 held 里：%d 个", left)
	}
}
