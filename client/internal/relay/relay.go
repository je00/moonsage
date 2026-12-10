// Package relay 是本地中转（设计 4.5）：AWG 的对端地址固定写成中转口，中转把 AWG 发来的包转给当前上游，
// 回包交还 AWG。只搬字节，不解包、不碰密钥。
//
//	上游 UDP：一个 UDP 套接字直发 VPS 的入口。每次 UseUDP 都开新套接字，等于「换端口」。
//	上游 TCP：一个套接字发往 wstunnel 的本地口。这个套接字从 UseTCP 开到 DropTCP，中间不换，
//	          所以 wstunnel 只会为它开 1 条隧道（设计 4.4）。
//
// 试切回 UDP 时 TCP 那个套接字照收：VPS 还经 TCP 发来的包照样交给 AWG（试切失败几乎无缝）。
// 只认上游真回的包：UDP 套接字只收它连的 VPS 入口来的，TCP 那个只收 wstunnel 来的。
//
// 和 Z1 的原型（docs/client/实测/relay）比：只用标准库、一个包一次系统调用（T7 实测批量收发在弱 CPU 上没帮上忙），
// 不带控制口（由 moonsaged 在进程里调），多了「当前上游收到包」的记号，给试切、换端口判通用。
// 收发那一层隔在 PacketConn 后面（conn.go）：吞吐由 Z5 在 NAS 上实测，不够再换成批量收发，只改那一处。
package relay

import (
	"errors"
	"fmt"
	"net"
	"sync"
	"sync/atomic"
	"time"
)

const bufSize = 65535

// 还没有上游时 AWG 发来的包先留着，一有上游就补发：moonsaged 起来时 AWG 先发握手，状态机要过一会儿才给中转定上游。
// 以前直接丢，AWG 要 5 秒后才重发，正撞上状态机 5 秒的换端口，重发那次的回包落在被关掉的旧套接字上，就掉到 TCP
// （11-17 Z8a 在 macOS 虚拟机里重启 10 次有 2 次这样）。只留最近的 holdMax 个、holdFor 以内的。
const (
	holdMax = 16
	holdFor = 2 * time.Second
)

type heldPkt struct {
	b  []byte
	at time.Time
}

// Stats 是一条线路（一个套接字）的计数。
type Stats struct {
	Local   string    `json:"local"`
	Remote  string    `json:"remote"`
	TxPkts  uint64    `json:"tx_packets"`
	TxBytes uint64    `json:"tx_bytes"`
	RxPkts  uint64    `json:"rx_packets"`
	RxBytes uint64    `json:"rx_bytes"`
	LastRx  time.Time `json:"last_rx"`
}

// All 是整个中转的计数。
type All struct {
	Upstream string `json:"upstream"` // udp、tcp、空
	FromAWG  uint64 `json:"from_awg"`
	NoUp     uint64 `json:"no_upstream"` // AWG 发来、没有上游可发的包
	UDP      *Stats `json:"udp,omitempty"`
	TCP      *Stats `json:"tcp,omitempty"`
}

type sock struct {
	kind   string
	conn   PacketConn
	dst    *net.UDPAddr
	closed atomic.Bool
	tx, rx atomic.Uint64
	txB    atomic.Uint64
	rxB    atomic.Uint64
	lastRx atomic.Int64
}

func (s *sock) stats() *Stats {
	if s == nil {
		return nil
	}
	st := &Stats{Local: s.conn.LocalAddr().String(), Remote: s.dst.String(), TxPkts: s.tx.Load(), TxBytes: s.txB.Load(),
		RxPkts: s.rx.Load(), RxBytes: s.rxB.Load()}
	if n := s.lastRx.Load(); n > 0 {
		st.LastRx = time.Unix(0, n)
	}
	return st
}

// Relay 是一个本地中转。
type Relay struct {
	awg     PacketConn
	listen  Listener
	awgPeer atomic.Pointer[net.UDPAddr]
	up      atomic.Pointer[sock]
	fromAWG atomic.Uint64
	noUp    atomic.Uint64

	mu     sync.Mutex
	held   []heldPkt // 没有上游时留着的包（见 holdMax）
	udp    *sock
	tcp    *sock
	upRx   atomic.Bool
	notify chan struct{}
	closed bool
}

// Listen 在 addr（AWG 的对端地址，例 127.0.0.1:51900）上开中转，收发用标准库。起来时没有上游，AWG 的包先留着，
// 有了上游就补发（holdMax）。
func Listen(addr string) (*Relay, error) { return ListenWith(addr, StdListen) }

// ListenWith 同 Listen，收发那一层用 l 开。
func ListenWith(addr string, l Listener) (*Relay, error) {
	la, err := net.ResolveUDPAddr("udp4", addr)
	if err != nil {
		return nil, err
	}
	c, err := l(la)
	if err != nil {
		return nil, err
	}
	r := &Relay{awg: c, listen: l, notify: make(chan struct{})}
	go r.awgLoop()
	return r, nil
}

// Addr 是中转口。
func (r *Relay) Addr() string { return r.awg.LocalAddr().String() }

// markLocked：上游换了（或动作开始），「当前上游收到包」的记号清零。要拿着锁调。
func (r *Relay) markLocked() {
	r.upRx.Store(false)
	select {
	case <-r.notify:
		r.notify = make(chan struct{})
	default:
	}
}

// Mark 把「当前上游收到包」的记号清零（重启 wstunnel 这类不换上游的动作之前调）。
func (r *Relay) Mark() {
	r.mu.Lock()
	r.markLocked()
	r.mu.Unlock()
}

// UpRx：上次清零以后，当前上游的套接字收到过它的对端发来的包。
func (r *Relay) UpRx() bool { return r.upRx.Load() }

// UpRxCh 在当前上游收到包时关上（给探测提前收工用）。
func (r *Relay) UpRxCh() <-chan struct{} {
	r.mu.Lock()
	defer r.mu.Unlock()
	return r.notify
}

// UseUDP 开一个新 UDP 套接字发往 dst，当作上游；旧的 UDP 套接字关掉。TCP 那个不动（试切回 UDP 时它照收）。
// 返回新套接字的本地地址。
func (r *Relay) UseUDP(dst *net.UDPAddr) (string, error) {
	if dst == nil {
		return "", errors.New("没有 UDP 入口地址")
	}
	c, err := r.listen(&net.UDPAddr{})
	if err != nil {
		return "", err
	}
	s := &sock{kind: "udp", conn: c, dst: dst}
	r.mu.Lock()
	if r.closed {
		r.mu.Unlock()
		c.Close()
		return "", errors.New("中转已关")
	}
	old := r.udp
	r.udp = s
	r.up.Store(s)
	r.markLocked()
	pk := r.takeHeldLocked()
	r.mu.Unlock()
	go r.readLoop(s)
	r.sendHeld(s, pk)
	closeSock(old)
	return c.LocalAddr().String(), nil
}

// UseTCP 让上游换成发往 wstunnel 本地口 wst 的套接字（没有就开一个），关掉 UDP 套接字。
func (r *Relay) UseTCP(wst *net.UDPAddr) error {
	r.mu.Lock()
	if r.closed {
		r.mu.Unlock()
		return errors.New("中转已关")
	}
	if r.tcp == nil || r.tcp.dst.String() != wst.String() {
		c, err := r.listen(&net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
		if err != nil {
			r.mu.Unlock()
			return err
		}
		old := r.tcp
		r.tcp = &sock{kind: "tcp", conn: c, dst: wst}
		go r.readLoop(r.tcp)
		closeSock(old)
	}
	r.up.Store(r.tcp)
	r.markLocked()
	tcp, pk := r.tcp, r.takeHeldLocked()
	old := r.udp
	r.udp = nil
	r.mu.Unlock()
	r.sendHeld(tcp, pk)
	closeSock(old)
	return nil
}

// DropTCP 关掉发往 wstunnel 的套接字（停 wstunnel 之前）。上游还是它时不关。
func (r *Relay) DropTCP() error {
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.tcp == nil {
		return nil
	}
	if r.up.Load() == r.tcp {
		return errors.New("上游还是 TCP，先换到 UDP")
	}
	closeSock(r.tcp)
	r.tcp = nil
	return nil
}

// Upstream 是当前上游：udp、tcp、空。
func (r *Relay) Upstream() string {
	if s := r.up.Load(); s != nil {
		return s.kind
	}
	return ""
}

// Stats 是计数。
func (r *Relay) Stats() All {
	r.mu.Lock()
	defer r.mu.Unlock()
	return All{Upstream: r.Upstream(), FromAWG: r.fromAWG.Load(), NoUp: r.noUp.Load(), UDP: r.udp.stats(), TCP: r.tcp.stats()}
}

// Close 关掉中转的全部套接字。
func (r *Relay) Close() {
	r.mu.Lock()
	r.closed = true
	r.up.Store(nil)
	udp, tcp := r.udp, r.tcp
	r.udp, r.tcp = nil, nil
	r.mu.Unlock()
	closeSock(udp)
	closeSock(tcp)
	r.awg.Close()
}

func closeSock(s *sock) {
	if s == nil {
		return
	}
	s.closed.Store(true)
	s.conn.Close()
}

func (r *Relay) readLoop(s *sock) {
	buf := make([]byte, bufSize)
	for {
		n, from, err := s.conn.ReadFrom(buf)
		if err != nil {
			if s.closed.Load() {
				return
			}
			continue // ICMP 不可达之类，照收
		}
		if !from.IP.Equal(s.dst.IP) || from.Port != s.dst.Port {
			continue
		}
		s.rx.Add(1)
		s.rxB.Add(uint64(n))
		s.lastRx.Store(time.Now().UnixNano())
		if r.up.Load() == s && r.upRx.CompareAndSwap(false, true) {
			r.mu.Lock()
			if r.up.Load() == s {
				select {
				case <-r.notify:
				default:
					close(r.notify)
				}
			}
			r.mu.Unlock()
		}
		if a := r.awgPeer.Load(); a != nil {
			r.awg.WriteTo(buf[:n], a)
		}
	}
}

func (r *Relay) awgLoop() {
	buf := make([]byte, bufSize)
	for {
		n, from, err := r.awg.ReadFrom(buf)
		if err != nil {
			if errors.Is(err, net.ErrClosed) {
				return
			}
			continue
		}
		r.fromAWG.Add(1)
		if a := r.awgPeer.Load(); a == nil || a.Port != from.Port || !a.IP.Equal(from.IP) {
			r.awgPeer.Store(from) // AWG 换了端口（重拉网卡）：跟着它
		}
		s := r.up.Load()
		if s == nil || s.closed.Load() {
			r.noUp.Add(1)
			r.hold(buf[:n])
			continue
		}
		if _, err := s.conn.WriteTo(buf[:n], s.dst); err == nil {
			s.tx.Add(1)
			s.txB.Add(uint64(n))
		}
	}
}

// hold 留下一个还没有上游可发的包（拷一份）；满了丢最老的。
// 拿到锁以后再看一次上游：awgLoop 看到没有上游之后、走到这里之前，UseUDP、UseTCP 可能刚设好上游、把留着的包取走了，
// 这时还往 held 里放，这个包（多半正是要补发的握手）就要等下次切换、过了 holdFor 被丢（审查低 3）。
func (r *Relay) hold(b []byte) {
	r.mu.Lock()
	if s := r.up.Load(); s != nil && !s.closed.Load() {
		r.mu.Unlock()
		r.sendHeld(s, [][]byte{b})
		return
	}
	defer r.mu.Unlock()
	if len(r.held) >= holdMax {
		r.held = r.held[1:]
	}
	r.held = append(r.held, heldPkt{append([]byte(nil), b...), time.Now()})
}

// takeHeldLocked 取出留着的、还在 holdFor 以内的包，清空（调用时持有 r.mu）。
func (r *Relay) takeHeldLocked() [][]byte {
	var out [][]byte
	now := time.Now()
	for _, h := range r.held {
		if now.Sub(h.at) <= holdFor {
			out = append(out, h.b)
		}
	}
	r.held = nil
	return out
}

// sendHeld 把留着的包照原来的顺序发给新上游。
func (r *Relay) sendHeld(s *sock, pk [][]byte) {
	for _, b := range pk {
		if _, err := s.conn.WriteTo(b, s.dst); err == nil {
			s.tx.Add(1)
			s.txB.Add(uint64(len(b)))
		}
	}
}

// String 给日志看：上游和两个套接字的本地端口。
func (r *Relay) String() string {
	st := r.Stats()
	out := "上游 " + st.Upstream
	if st.UDP != nil {
		out += fmt.Sprintf("，UDP %s→%s", st.UDP.Local, st.UDP.Remote)
	}
	if st.TCP != nil {
		out += fmt.Sprintf("，TCP %s→%s", st.TCP.Local, st.TCP.Remote)
	}
	return out
}
