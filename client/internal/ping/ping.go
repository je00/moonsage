// Package ping 经隧道 ping 探测口（设计 5.1）：在进程里发 ICMP echo，不起 ping 子进程。
// 用原始套接字（要 root 或 CAP_NET_RAW；moonsaged 以 root 跑）。开不出来就当「不能发 ping」，状态机退回握手判断。
package ping

import (
	"crypto/rand"
	"encoding/binary"
	"errors"
	"net"
	"sync"
	"time"
)

const (
	typeEchoReply   = 0
	typeEchoRequest = 8
)

// Echo 拼一个 ICMP echo 请求。
func Echo(id, seq uint16, payload []byte) []byte {
	b := make([]byte, 8+len(payload))
	b[0] = typeEchoRequest
	binary.BigEndian.PutUint16(b[4:], id)
	binary.BigEndian.PutUint16(b[6:], seq)
	copy(b[8:], payload)
	binary.BigEndian.PutUint16(b[2:], Checksum(b))
	return b
}

// Checksum 是 ICMP 的校验和（RFC 1071）。
func Checksum(b []byte) uint16 {
	var s uint32
	for i := 0; i+1 < len(b); i += 2 {
		s += uint32(b[i])<<8 | uint32(b[i+1])
	}
	if len(b)%2 == 1 {
		s += uint32(b[len(b)-1]) << 8
	}
	for s>>16 != 0 {
		s = s&0xffff + s>>16
	}
	return ^uint16(s)
}

// ParseReply 认一个 echo 回包（不含 IP 头）：返回 id、seq。
func ParseReply(b []byte) (id, seq uint16, ok bool) {
	if len(b) < 8 || b[0] != typeEchoReply || b[1] != 0 {
		return 0, 0, false
	}
	return binary.BigEndian.Uint16(b[4:]), binary.BigEndian.Uint16(b[6:]), true
}

// stripIP：有的系统收原始套接字时带着 IPv4 头，去掉。
func stripIP(b []byte) []byte {
	if len(b) >= 20 && b[0]>>4 == 4 {
		hl := int(b[0]&0x0f) * 4
		if hl >= 20 && len(b) >= hl+8 {
			return b[hl:]
		}
	}
	return b
}

// Pinger 是一个 ICMP 原始套接字，回包按 seq 交给等着的人。
type Pinger struct {
	conn net.PacketConn
	id   uint16

	mu      sync.Mutex
	seq     uint16
	waiters map[uint16]waiter
	closed  bool
	replies uint64        // 收到的、认得出的回包（只发不等的那些也算）
	rtt     time.Duration // 最近一个回包的往返时间（上报用，设计 7.2）
	rttAt   time.Time     // 它是什么时候收到的；零值是还没收到过
}

// LastRTT 是最近一个回包的往返时间和收到的时刻；还没收到过时时刻是零值。
func (p *Pinger) LastRTT() (time.Duration, time.Time) {
	p.mu.Lock()
	defer p.mu.Unlock()
	return p.rtt, p.rttAt
}

// Replies 是一共收到几个回包。
func (p *Pinger) Replies() uint64 {
	p.mu.Lock()
	defer p.mu.Unlock()
	return p.replies
}

type waiter struct {
	dst  string
	ch   chan struct{}
	sent time.Time
}

// Open 开原始套接字。没有权限时返回错误。
func Open() (*Pinger, error) {
	c, err := net.ListenPacket("ip4:icmp", "0.0.0.0")
	if err != nil {
		return nil, err
	}
	var b [2]byte
	rand.Read(b[:])
	p := &Pinger{conn: c, id: binary.BigEndian.Uint16(b[:]), waiters: map[uint16]waiter{}}
	go p.readLoop()
	return p, nil
}

func (p *Pinger) readLoop() {
	buf := make([]byte, 1500)
	for {
		n, from, err := p.conn.ReadFrom(buf)
		if err != nil {
			if errors.Is(err, net.ErrClosed) {
				return
			}
			continue
		}
		id, seq, ok := ParseReply(stripIP(buf[:n]))
		if !ok || id != p.id {
			continue
		}
		p.mu.Lock()
		w, ok := p.waiters[seq]
		if ok && w.dst == ipOf(from) {
			delete(p.waiters, seq)
			close(w.ch)
			p.replies++
			p.rttAt = time.Now()
			p.rtt = p.rttAt.Sub(w.sent)
		}
		p.mu.Unlock()
	}
}

func ipOf(a net.Addr) string {
	if ia, ok := a.(*net.IPAddr); ok {
		return ia.IP.String()
	}
	return a.String()
}

// Send 发一个 echo，返回回包到了就关上的通道。
func (p *Pinger) Send(dst net.IP) (<-chan struct{}, error) {
	p.mu.Lock()
	if p.closed {
		p.mu.Unlock()
		return nil, net.ErrClosed
	}
	p.seq++
	seq := p.seq
	ch := make(chan struct{})
	p.waiters[seq] = waiter{dst: dst.String(), ch: ch, sent: time.Now()}
	if len(p.waiters) > 256 { // 没回的旧请求不留着
		for k := range p.waiters {
			if k != seq && len(p.waiters) > 64 {
				delete(p.waiters, k)
			}
		}
	}
	p.mu.Unlock()
	payload := []byte("moonsaged-probe!")
	_, err := p.conn.WriteTo(Echo(p.id, seq, payload), &net.IPAddr{IP: dst})
	if err != nil {
		p.mu.Lock()
		delete(p.waiters, seq)
		p.mu.Unlock()
		return nil, err
	}
	return ch, nil
}

// Ping 发一个 echo，最多等 wait。early 关上（例：中转的当前上游收到包）也提前返回；返回的是 ping 通没通。
// onReply 为 false 时 ping 回了也接着等到 wait 或 early（试切时经 TCP 回的 ping 不算，要等 UDP 那边）。
func (p *Pinger) Ping(dst net.IP, wait time.Duration, early <-chan struct{}, onReply bool) bool {
	ch, err := p.Send(dst)
	if err != nil {
		sleep(wait, early)
		return false
	}
	t := time.NewTimer(wait)
	defer t.Stop()
	got := false
	for {
		select {
		case <-ch:
			got = true
			if onReply {
				return true
			}
			ch = nil
		case <-early:
			return got
		case <-t.C:
			return got
		}
	}
}

func sleep(d time.Duration, early <-chan struct{}) {
	if d <= 0 {
		return
	}
	t := time.NewTimer(d)
	defer t.Stop()
	select {
	case <-t.C:
	case <-early:
	}
}

// Close 关掉套接字。
func (p *Pinger) Close() error {
	p.mu.Lock()
	p.closed = true
	p.mu.Unlock()
	return p.conn.Close()
}
