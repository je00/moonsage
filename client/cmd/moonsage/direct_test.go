package main

import (
	"testing"
	"time"

	"moonsage/client/internal/ctl"
)

func TestDirectLine(t *testing.T) {
	now := time.Date(2026, 11, 18, 12, 0, 0, 0, time.UTC)
	cases := []struct {
		d    *ctl.DirectStatus
		want string
	}{
		{nil, ""},
		{&ctl.DirectStatus{List: "VPS 回了 404（not_found）"}, "打洞直连：没开 · VPS 回了 404（not_found）\n"},
		{&ctl.DirectStatus{}, "打洞直连：没开 · 还没取过名单\n"},
		{&ctl.DirectStatus{Coord: true, List: "取到名单，0 个对端"}, "打洞直连：名单是空的（面板上没有和本机双向、全部端口都放行的设备）\n"},
		{&ctl.DirectStatus{Coord: true, LeaseEnd: now.Add(4 * time.Minute), IfaceErr: "NAS 上还不建直连网卡", Peers: []ctl.DirectPeer{
			{Name: "pi", Address: "10.20.0.110", State: ctl.DirectWaiting}}},
			"打洞直连：名单 1 台，租期还剩 4 分钟；本机候选 IPv6 0 个、IPv4 0 个\n" +
				"  直连网卡建不了：NAS 上还不建直连网卡\n" +
				"  pi（10.20.0.110）：等回音；包经 VPS\n"},
		{&ctl.DirectStatus{Coord: true, LeaseEnd: now.Add(42*time.Minute + 30*time.Second), Iface: "moonsage-p2p", LocalV6: 1, LocalV4: 2, Peers: []ctl.DirectPeer{
			{Name: "test-nas", Address: "10.20.0.103", State: ctl.DirectHeard, RTTms: 512, V6: 1, V4: 1},
			{Name: "pi", Address: "10.20.0.110", State: ctl.DirectWaiting},
			{Name: "old", Address: "10.20.0.111", State: ctl.DirectSilent},
		}}, "打洞直连：名单 3 台，租期还剩 42 分钟；本机候选 IPv6 1 个、IPv4 2 个\n" +
			"  直连网卡 moonsage-p2p\n" +
			"  test-nas（10.20.0.103）：对方在；包经 VPS（隧道里往返 512 毫秒）\n" +
			"  pi（10.20.0.110）：等回音；包经 VPS\n" +
			"  old（10.20.0.111）：没回音（多半没装新版或不在线）；包经 VPS\n"},
		{&ctl.DirectStatus{Coord: true, Iface: "utun7", LocalV6: 1, Peers: []ctl.DirectPeer{
			{Name: "test-nas", Address: "10.20.0.103", State: ctl.DirectHeard, Path: ctl.DirectUp, Via: ctl.DirectViaIPv6, DirectRTTms: 9},
			{Name: "pi", Address: "10.20.0.110", State: ctl.DirectHeard, Path: ctl.DirectShaking, Via: ctl.DirectViaLAN},
			{Name: "tv", Address: "10.20.0.112", State: ctl.DirectHeard, Path: ctl.DirectTrying},
			{Name: "far", Address: "10.20.0.113", State: ctl.DirectHeard, Fails: 5, Retry: now.Add(5 * time.Minute)},
		}}, "打洞直连：名单 4 台；本机候选 IPv6 1 个、IPv4 0 个\n" +
			"  直连网卡 utun7\n" +
			"  test-nas（10.20.0.103）：直连（IPv6），往返 9 毫秒\n" +
			"  pi（10.20.0.110）：路通了（局域网），在握手；包还经 VPS\n" +
			"  tv（10.20.0.112）：在打洞；包经 VPS\n" +
			"  far（10.20.0.113）：对方在；包经 VPS；连着 5 轮没打通，5 分钟后再打\n"},
	}
	for i, c := range cases {
		if got := directLine(c.d, now); got != c.want {
			t.Errorf("%d：\n%s\n要\n%s", i, got, c.want)
		}
	}
}
