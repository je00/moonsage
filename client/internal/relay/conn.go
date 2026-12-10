package relay

import "net"

// PacketConn 是中转收发 UDP 包的那一层。现在的实现（StdListen）是标准库、一个包一次系统调用；
// 吞吐由 Z5 在 NAS 上实测，不够再换成批量收发（recvmmsg/sendmmsg，或借 amneziawg-go 的收发层带 GSO/GRO），只换这一层。
type PacketConn interface {
	// ReadFrom 收一个包；套接字关了返回 net.ErrClosed。
	ReadFrom(b []byte) (n int, from *net.UDPAddr, err error)
	// WriteTo 发一个包。
	WriteTo(b []byte, to *net.UDPAddr) (int, error)
	LocalAddr() net.Addr
	Close() error
}

// Listener 在 laddr 上开一个 PacketConn（端口 0 是随便一个）。
type Listener func(laddr *net.UDPAddr) (PacketConn, error)

// StdListen 用标准库开 UDP 套接字，收发缓冲区设大。
func StdListen(laddr *net.UDPAddr) (PacketConn, error) {
	c, err := net.ListenUDP("udp4", laddr)
	if err != nil {
		return nil, err
	}
	bigBuf(c)
	return stdConn{c}, nil
}

type stdConn struct{ *net.UDPConn }

func (c stdConn) ReadFrom(b []byte) (int, *net.UDPAddr, error) { return c.ReadFromUDP(b) }

func (c stdConn) WriteTo(b []byte, to *net.UDPAddr) (int, error) { return c.WriteToUDP(b, to) }
