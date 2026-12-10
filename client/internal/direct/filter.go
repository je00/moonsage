package direct

import (
	"net/netip"
	"sync/atomic"

	"github.com/amnezia-vpn/amneziawg-go/tun"
)

// Filter 是 awg1 的 TUN 外面那一层（I8）：直连网卡只通本机和名单里的对端，不靠系统防火墙。
//   - 进本机的（设备解出来交给内核的，Write）：源要是名单里的对端，目的要是本机隧道地址。
//     作恶的对端改了自己的 allowed-ips、想借本机转发进局域网，在这里就丢了。
//   - 出去的（设备从内核读来要加密的，Read）：源要是本机，目的要是名单里的对端。
//
// awg1 只走 IPv4（内网是 10.20.0.0/24），IPv6 一律丢。
type Filter struct {
	tun.Device
	self  netip.Addr
	peers atomic.Pointer[map[netip.Addr]bool]
}

// NewFilter 包住 d。名单先是空的：什么都不放。
func NewFilter(d tun.Device, self netip.Addr) *Filter {
	f := &Filter{Device: d, self: self}
	f.SetPeers(nil)
	return f
}

// SetPeers 换名单里对端的地址，马上生效。
func (f *Filter) SetPeers(addrs []netip.Addr) {
	m := make(map[netip.Addr]bool, len(addrs))
	for _, a := range addrs {
		m[a] = true
	}
	f.peers.Store(&m)
}

func (f *Filter) allowed(p []byte, inbound bool) bool {
	if len(p) < 20 || p[0]>>4 != 4 {
		return false
	}
	src, dst := netip.AddrFrom4([4]byte(p[12:16])), netip.AddrFrom4([4]byte(p[16:20]))
	peers := *f.peers.Load()
	if inbound {
		return dst == f.self && peers[src]
	}
	return src == f.self && peers[dst]
}

// Write 只把放得进来的包交给内核；丢的不算错（设备那头当它写了）。
func (f *Filter) Write(bufs [][]byte, offset int) (int, error) {
	keep := make([][]byte, 0, len(bufs))
	for _, b := range bufs {
		if len(b) > offset && f.allowed(b[offset:], true) {
			keep = append(keep, b)
		}
	}
	if len(keep) == 0 {
		return len(bufs), nil
	}
	if _, err := f.Device.Write(keep, offset); err != nil {
		return 0, err
	}
	return len(bufs), nil
}

// Read 从内核读，只留放得出去的包，挪到前面（拷内容，不换 bufs 里的切片：每个缓冲归设备那头的一个元素）。
// 一批全丢了就接着读，不回 0。
func (f *Filter) Read(bufs [][]byte, sizes []int, offset int) (int, error) {
	for {
		n, err := f.Device.Read(bufs, sizes, offset)
		k := 0
		for i := 0; i < n; i++ {
			if !f.allowed(bufs[i][offset:offset+sizes[i]], false) {
				continue
			}
			if k != i {
				copy(bufs[k][offset:], bufs[i][offset:offset+sizes[i]])
				sizes[k] = sizes[i]
			}
			k++
		}
		if k > 0 || err != nil || n == 0 {
			return k, err
		}
	}
}
