// Bind 对 AWG 的那一面：conn.Bind 和 conn.Endpoint。

package punch

import (
	"errors"
	"net"
	"net/netip"

	"github.com/amnezia-vpn/amneziawg-go/conn"
)

// Open 给 AWG 一个收包函数。套接字不归这里开关（归每一对），port 不用。
func (b *Bind) Open(port uint16) ([]conn.ReceiveFunc, uint16, error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	if b.open != nil {
		return nil, 0, conn.ErrBindAlreadyOpen
	}
	done := make(chan struct{})
	b.open = done
	recv := func(bufs [][]byte, sizes []int, eps []conn.Endpoint) (int, error) {
		select {
		case <-done:
			return 0, net.ErrClosed
		case p := <-b.recv:
			sizes[0] = copy(bufs[0], p.b)
			eps[0] = p.ep
			return 1, nil
		}
	}
	return []conn.ReceiveFunc{recv}, port, nil
}

// Close 关掉收包函数（AWG 下线、换收发层时调）。各对的套接字不动。
func (b *Bind) Close() error {
	b.mu.Lock()
	defer b.mu.Unlock()
	if b.open != nil {
		close(b.open)
		b.open = nil
	}
	return nil
}

func (b *Bind) SetMark(uint32) error { return nil }
func (b *Bind) BatchSize() int       { return 1 }

// Send 往 ep 那台发：这一对通了才发到验过的那条路上，没通丢掉（不报错：AWG 握手会自己重试）。
func (b *Bind) Send(bufs [][]byte, ep conn.Endpoint) error {
	e, ok := ep.(*Endpoint)
	if !ok {
		return conn.ErrWrongEndpointType
	}
	b.mu.Lock()
	p := b.pairs[e.Peer]
	if p == nil || p.phase != Verified {
		b.mu.Unlock()
		return nil
	}
	c, to := p.path.c, p.pathTo
	b.mu.Unlock()
	// 不在锁里写：只在通了以后发，和在打时才有的小 TTL 碰不到一起（send）
	for _, x := range bufs {
		c.WriteToUDPAddrPort(x, to)
	}
	return nil
}

// ParseEndpoint 认 direct 写给 AWG 的 endpoint：对端的隧道地址加随便一个端口（只是个名字，不往它发包）。
func (b *Bind) ParseEndpoint(s string) (conn.Endpoint, error) {
	ap, err := netip.ParseAddrPort(s)
	if err != nil || !ap.Addr().Is4() {
		return nil, errors.New("直连的 endpoint 要写成对端的隧道地址:端口")
	}
	return &Endpoint{Peer: ap.Addr()}, nil
}

// Endpoint 是 AWG 眼里的一个对端：只是它的隧道地址。收包时总给同一个，AWG 的漫游改不了往哪发（I7）。
type Endpoint struct{ Peer netip.Addr }

func (e *Endpoint) ClearSrc()           {}
func (e *Endpoint) SrcToString() string { return "" }
func (e *Endpoint) DstToString() string { return netip.AddrPortFrom(e.Peer, 0).String() }
func (e *Endpoint) DstToBytes() []byte  { return e.Peer.AsSlice() }
func (e *Endpoint) DstIP() netip.Addr   { return e.Peer }
func (e *Endpoint) SrcIP() netip.Addr   { return netip.Addr{} }
