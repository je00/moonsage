package homelan

import (
	"encoding/binary"
	"fmt"
	"net/netip"
	"strings"
	"testing"
)

// routeHex 照内核的写法：按本机字节序打印那个 32 位数。
func routeHex(a string) string {
	b := netip.MustParseAddr(a).As4()
	return fmt.Sprintf("%08X", binary.NativeEndian.Uint32(b[:]))
}

func TestParseRoute(t *testing.T) {
	head := "Iface\tDestination\tGateway \tFlags\tRefCnt\tUse\tMetric\tMask\t\tMTU\tWindow\tIRTT\n"
	route := func(iface, dst, gw, flags string, metric int, mask string) string {
		return fmt.Sprintf("%s\t%s\t%s\t%s\t0\t0\t%d\t%s\t0\t0\t0\n", iface, dst, gw, flags, metric, mask)
	}
	tab := head +
		route("wlan0", "00000000", routeHex("192.168.0.1"), "0003", 600, "00000000") +
		route("eth0", "00000000", routeHex("10.0.2.2"), "0003", 100, "00000000") + // metric 小的这条赢
		route("eth0", routeHex("10.0.2.0"), "00000000", "0001", 100, routeHex("255.255.255.0")) +
		route("moonsage", routeHex("10.20.0.0"), "00000000", "0001", 0, routeHex("255.255.255.0"))
	iface, gw := parseRoute(strings.NewReader(tab))
	if iface != "eth0" || gw.String() != "10.0.2.2" {
		t.Fatalf("得到 %s %s", iface, gw)
	}
	// 没在用（没有 RTF_UP）、没有网关的默认路由不算
	iface, gw = parseRoute(strings.NewReader(head +
		route("eth0", "00000000", routeHex("10.0.2.2"), "0002", 100, "00000000") +
		route("tun0", "00000000", "00000000", "0001", 0, "00000000")))
	if iface != "" || gw.IsValid() {
		t.Fatalf("不该有默认网关：%s %s", iface, gw)
	}
}

func TestParseARP(t *testing.T) {
	tab := `IP address       HW type     Flags       HW address            Mask     Device
192.168.0.105    0x1         0x2         00:00:5e:00:53:05     *        wlan0
192.168.0.1      0x1         0x0         00:00:00:00:00:00     *        eth9
192.168.0.1      0x1         0x2         00:00:5E:00:53:01     *        wlan0
10.0.2.2         0x1         0x0         00:00:00:00:00:00     *        eth0
`
	gw := netip.MustParseAddr("192.168.0.1")
	if got := parseARP(strings.NewReader(tab), gw, "wlan0"); got != "00:00:5e:00:53:01" {
		t.Fatalf("得到 %q", got)
	}
	// 别的网卡上的同一个地址不算；没解析完（Flags 0x0、全零）当没有
	if got := parseARP(strings.NewReader(tab), gw, "eth9"); got != "" {
		t.Fatalf("没解析完的不该算：%q", got)
	}
	if got := parseARP(strings.NewReader(tab), netip.MustParseAddr("10.0.2.2"), "eth0"); got != "" {
		t.Fatalf("没解析完的不该算：%q", got)
	}
}
