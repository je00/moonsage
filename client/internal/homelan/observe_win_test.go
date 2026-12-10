package homelan

import (
	"encoding/binary"
	"net/netip"
	"testing"
)

// Windows：mihomo 开着 TUN 时 Meta 上那条 metric 0 的 /0 不算家里的网关。
func TestPickDefault(t *testing.T) {
	gw := netip.MustParseAddr("192.168.1.1")
	rs := []WinRoute{
		{LUID: 1, Gateway: netip.IPv4Unspecified(), Metric: 0, IfType: 53, Alias: "Meta"},
		{LUID: 2, Gateway: netip.MustParseAddr("10.0.0.1"), Metric: 5, IfType: 53, Alias: "别的隧道"},
		{LUID: 3, Gateway: gw, Metric: 35, IfType: 71, Alias: "WLAN"},
		{LUID: 4, Gateway: netip.MustParseAddr("192.168.9.1"), Metric: 50, IfType: 6, Alias: "以太网"},
	}
	r, ok := PickDefault(rs)
	if !ok || r.LUID != 3 || r.Gateway != gw {
		t.Fatalf("挑了 %+v", r)
	}
	if _, ok := PickDefault(rs[:2]); ok {
		t.Fatal("只有隧道时不该有默认网关")
	}
}

func netRow(ip [4]byte, luid uint64, mac []byte, state uint32) []byte {
	r := make([]byte, netRow2Size)
	binary.LittleEndian.PutUint16(r, 2)
	copy(r[4:], ip[:])
	binary.LittleEndian.PutUint64(r[32:], luid)
	copy(r[40:], mac)
	binary.LittleEndian.PutUint32(r[72:], uint32(len(mac)))
	binary.LittleEndian.PutUint32(r[76:], state)
	return r
}

// MIB_IPNET_TABLE2 按 64 位布局读对：认网卡（LUID）、跳过还没解析出来的、规整 MAC。
func TestMACFromNetTable(t *testing.T) {
	gw := netip.MustParseAddr("192.168.1.1")
	mac := []byte{0x00, 0x00, 0x5e, 0x00, 0x53, 0x01}
	b := make([]byte, netTableHead)
	binary.LittleEndian.PutUint32(b, 4)
	b = append(b, netRow([4]byte{192, 168, 1, 1}, 9, []byte{2, 0, 0, 0, 0, 9}, 5)...) // 别的网卡上
	b = append(b, netRow([4]byte{192, 168, 1, 1}, 3, make([]byte, 6), nlnsIncomplete)...)
	b = append(b, netRow([4]byte{192, 168, 1, 2}, 3, []byte{2, 0, 0, 0, 0, 2}, 5)...)
	b = append(b, netRow([4]byte{192, 168, 1, 1}, 3, mac, 5)...)
	if got := MACFromNetTable(b, gw, 3); got != "00:00:5e:00:53:01" {
		t.Fatalf("得 %q", got)
	}
	if got := MACFromNetTable(b[:netTableHead+2*netRow2Size], gw, 3); got != "" {
		t.Fatalf("截断的表读出了 %q", got)
	}
}
