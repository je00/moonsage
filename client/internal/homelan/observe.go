package homelan

import (
	"bufio"
	"encoding/binary"
	"encoding/hex"
	"io"
	"net"
	"net/netip"
	"strconv"
	"strings"
	"time"
)

// Obs 是一次观察：默认网关、它在邻居表里的 MAC、默认路由那张网卡上的 IPv4 地址。只读本机的表，不发包。
type Obs struct {
	Iface   string
	Gateway netip.Addr   // 没有默认路由时无效
	Local   []netip.Addr // Iface 上的 IPv4 地址
	MAC     string       // 规整过的网关 MAC；邻居表里还没有（或没解析出来）是空
}

// Settle 是网络变化后等多久不再变才判：换网时地址、路由会连着变好几下。
const Settle = time.Second

// ifaceIPv4 是网卡上的 IPv4 地址。
func ifaceIPv4(name string) []netip.Addr {
	ifc, err := net.InterfaceByName(name)
	if err != nil {
		return nil
	}
	addrs, _ := ifc.Addrs()
	return ipv4Addrs(addrs)
}

func ipv4Addrs(addrs []net.Addr) []netip.Addr {
	var out []netip.Addr
	for _, a := range addrs {
		if n, ok := a.(*net.IPNet); ok {
			if ip, ok := netip.AddrFromSlice(n.IP); ok && ip.Unmap().Is4() {
				out = append(out, ip.Unmap())
			}
		}
	}
	return out
}

// key 是这次观察对应的「哪个网络」：网卡、网关、网关 MAC 都一样就当是同一个网络。
func (o Obs) key() string { return o.Iface + "|" + o.Gateway.String() + "|" + o.MAC }

// parseRoute 读 /proc/net/route，返回 metric 最小的那条默认路由（目的和掩码都是 0、带网关）的网卡和网关。
// 网关列是内核按本机字节序打印的那个 32 位数（小端机器上 192.168.0.1 是 0100A8C0）。
func parseRoute(r io.Reader) (iface string, gw netip.Addr) {
	sc := bufio.NewScanner(r)
	best := -1
	for sc.Scan() {
		f := strings.Fields(sc.Text())
		// Iface Destination Gateway Flags RefCnt Use Metric Mask ...
		if len(f) < 8 || f[1] != "00000000" || f[7] != "00000000" {
			continue
		}
		flags, err := strconv.ParseUint(f[3], 16, 32)
		if err != nil || flags&0x1 == 0 || flags&0x2 == 0 { // RTF_UP、RTF_GATEWAY
			continue
		}
		metric, err := strconv.Atoi(f[6])
		if err != nil {
			continue
		}
		raw, err := hex.DecodeString(f[2])
		if err != nil || len(raw) != 4 {
			continue
		}
		var b [4]byte
		binary.NativeEndian.PutUint32(b[:], binary.BigEndian.Uint32(raw))
		a := netip.AddrFrom4(b)
		if !a.IsValid() || a.IsUnspecified() {
			continue
		}
		if best < 0 || metric < best {
			best, iface, gw = metric, f[0], a
		}
	}
	return iface, gw
}

// parseARP 读 /proc/net/arp，找 ip 在网卡 iface 上的 MAC：只认 Flags 带 0x2（ATF_COM，解析完成，包括过期待核的）的条目，
// 没解析出来的（全零）当没有。
func parseARP(r io.Reader, ip netip.Addr, iface string) string {
	sc := bufio.NewScanner(r)
	for sc.Scan() {
		// IP address  HW type  Flags  HW address  Mask  Device
		f := strings.Fields(sc.Text())
		if len(f) < 6 || f[0] != ip.String() || f[5] != iface {
			continue
		}
		flags, err := strconv.ParseUint(strings.TrimPrefix(f[2], "0x"), 16, 32)
		if err != nil || flags&0x2 == 0 {
			continue
		}
		if mac, err := NormalizeMAC(f[3]); err == nil {
			return mac
		}
	}
	return ""
}
