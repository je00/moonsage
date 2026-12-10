package direct

// 验收题 C3（方案 I8）：awg1 的 TUN 那一层，进本机的包（设备交给内核的）源必须是名单里的对端、目的必须是本机隧道地址；
// 出去的包（设备从内核读的）源必须是本机、目的必须是名单里的对端。别的丢，IPv6 一律丢。

import (
	"net/netip"
	"testing"
	"time"

	"github.com/amnezia-vpn/amneziawg-go/tun/tuntest"
)

var (
	me    = netip.MustParseAddr("10.20.0.105")
	nas   = netip.MustParseAddr("10.20.0.103")
	pi    = netip.MustParseAddr("10.20.0.110")
	other = netip.MustParseAddr("10.20.0.104")
	lan   = netip.MustParseAddr("192.168.0.5")
)

func v6() []byte {
	b := make([]byte, 40)
	b[0] = 0x60
	return b
}

func TestFilterInbound(t *testing.T) {
	ch := tuntest.NewChannelTUN()
	f := NewFilter(ch.TUN(), me)
	f.SetPeers([]netip.Addr{nas, pi})
	const off = 16
	cases := []struct {
		name string
		pkt  []byte
		ok   bool
	}{
		{"对端发给本机", tuntest.Ping(me, nas), true},
		{"另一个对端发给本机", tuntest.Ping(me, pi), true},
		{"对端发往本机局域网（想借本机转发）", tuntest.Ping(lan, nas), false},
		{"对端发往别的设备", tuntest.Ping(other, nas), false},
		{"不在名单的源", tuntest.Ping(me, other), false},
		{"源是本机自己", tuntest.Ping(me, me), false},
		{"IPv6", v6(), false},
		{"太短", []byte{0x45, 0, 0}, false},
	}
	for _, c := range cases {
		buf := make([]byte, off+len(c.pkt))
		copy(buf[off:], c.pkt)
		// ChannelTUN 的 Inbound 不带缓冲：放行的包要有人读，Write 才回来，所以在另一个 goroutine 里写
		go f.Write([][]byte{buf}, off)
		select {
		case got := <-ch.Inbound:
			if !c.ok {
				t.Errorf("%s：该丢，却交给了内核", c.name)
			} else if string(got) != string(c.pkt) {
				t.Errorf("%s：交给内核的包变了", c.name)
			}
		case <-time.After(50 * time.Millisecond):
			if c.ok {
				t.Errorf("%s：该收，却丢了", c.name)
			}
		}
	}
}

func TestFilterOutbound(t *testing.T) {
	ch := tuntest.NewChannelTUN()
	f := NewFilter(ch.TUN(), me)
	f.SetPeers([]netip.Addr{nas})
	pkts := [][]byte{
		tuntest.Ping(other, me), // 目的不在名单：丢
		tuntest.Ping(nas, me),   // 留
		tuntest.Ping(nas, lan),  // 源不是本机：丢
		v6(),                    // 丢
		tuntest.Ping(nas, me),   // 留
	}
	go func() {
		for _, p := range pkts {
			ch.Outbound <- p
		}
	}()
	const off = 16
	var got [][]byte
	for len(got) < 2 {
		bufs := [][]byte{make([]byte, 2048), make([]byte, 2048)}
		sizes := make([]int, 2)
		n, err := f.Read(bufs, sizes, off)
		if err != nil {
			t.Fatal(err)
		}
		for i := 0; i < n; i++ {
			got = append(got, bufs[i][off:off+sizes[i]])
		}
	}
	for _, g := range got {
		if string(g) != string(tuntest.Ping(nas, me)) {
			t.Fatalf("放出去了不该放的包：%x", g[:20])
		}
	}
}

// TestFilterSetPeers：名单变了马上生效；空名单什么都不放。
func TestFilterSetPeers(t *testing.T) {
	ch := tuntest.NewChannelTUN()
	f := NewFilter(ch.TUN(), me)
	write := func(p []byte) bool {
		go f.Write([][]byte{p}, 0)
		select {
		case <-ch.Inbound:
			return true
		case <-time.After(30 * time.Millisecond):
			return false
		}
	}
	if write(tuntest.Ping(me, nas)) {
		t.Fatal("还没给名单就放了")
	}
	f.SetPeers([]netip.Addr{nas})
	if !write(tuntest.Ping(me, nas)) {
		t.Fatal("名单里有它却丢了")
	}
	f.SetPeers(nil)
	if write(tuntest.Ping(me, nas)) {
		t.Fatal("撤了以后还放")
	}
}
