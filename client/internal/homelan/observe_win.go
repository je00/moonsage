package homelan

import (
	"encoding/binary"
	"net/netip"
)

// Windows 版读默认网关的纯逻辑（observe_windows.go 取数，这里挑、解；在 mac 上跑单元题）。

// WinRoute 是一条 IPv4 默认路由（0.0.0.0/0）和它那张网卡。
type WinRoute struct {
	LUID    uint64
	Gateway netip.Addr // 下一跳；0.0.0.0 是「挂在网卡上」（隧道网卡的 /0 就是这样）
	Metric  uint32     // 路由 metric 加网卡 metric（Windows 按这个和选）
	IfType  uint32     // IANA ifType；53 是虚拟网卡（Wintun：mihomo 的 Meta、我们的 MoonSage）
	Alias   string     // 网卡名
}

// PickDefault 挑物理网络的默认网关：去掉没有下一跳的（隧道网卡挂的 /0）和虚拟网卡上的，剩下 metric 最小的。
// mihomo 开 TUN 时 Meta 上有一条 metric 0 的 /0：不去掉的话在家判断看到的是隧道，不是家里的路由器。
func PickDefault(rs []WinRoute) (WinRoute, bool) {
	var best WinRoute
	ok := false
	for _, r := range rs {
		if !r.Gateway.IsValid() || r.Gateway.IsUnspecified() || r.IfType == 53 {
			continue
		}
		if !ok || r.Metric < best.Metric {
			best, ok = r, true
		}
	}
	return best, ok
}

// netRow2Size、netTableHead 是 MIB_IPNET_ROW2、MIB_IPNET_TABLE2 的 64 位布局：表头 4 字节条数，按 8 对齐以后是各条；
// 每条 88 字节：SOCKADDR_INET（28）、网卡号（4）、LUID（8，偏移 32）、物理地址（32，偏移 40）、长度（偏移 72）、
// 状态（偏移 76）、标志（偏移 80）、时间（偏移 84）。
const (
	netRow2Size  = 88
	netTableHead = 8
)

// 邻居状态（NL_NEIGHBOR_STATE）：不可达、还没解析出来的不算。
const (
	nlnsUnreachable = 1
	nlnsIncomplete  = 2
)

// MACFromNetTable 从 GetIpNetTable2 的表里找网关在那张网卡上的 MAC（规整过）；没有是空。
func MACFromNetTable(b []byte, gw netip.Addr, luid uint64) string {
	if len(b) < netTableHead || !gw.Is4() {
		return ""
	}
	want := gw.As4()
	n := binary.LittleEndian.Uint32(b)
	for i := uint32(0); i < n; i++ {
		off := netTableHead + int(i)*netRow2Size
		if off+netRow2Size > len(b) {
			break
		}
		r := b[off : off+netRow2Size]
		if binary.LittleEndian.Uint16(r[0:]) != 2 /* AF_INET */ || [4]byte(r[4:8]) != want {
			continue
		}
		if binary.LittleEndian.Uint64(r[32:]) != luid {
			continue
		}
		if st := binary.LittleEndian.Uint32(r[76:]); st == nlnsUnreachable || st == nlnsIncomplete {
			continue
		}
		l := binary.LittleEndian.Uint32(r[72:])
		if l != 6 {
			continue
		}
		m, err := NormalizeMAC(macString(r[40 : 40+6]))
		if err != nil {
			continue
		}
		return m
	}
	return ""
}

func macString(b []byte) string {
	const hex = "0123456789abcdef"
	out := make([]byte, 0, 17)
	for i, c := range b {
		if i > 0 {
			out = append(out, ':')
		}
		out = append(out, hex[c>>4], hex[c&15])
	}
	return string(out)
}
