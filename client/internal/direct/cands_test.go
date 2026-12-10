package direct

// 收候选（方案 D14）：IPv6 只用全局单播、不是临时的、没过期的；IPv4 用私网地址；隧道网卡、回环、内网段不算；每族最多 4 个。
// 对端发来的候选丢掉回环、链路本地、组播、内网段、VPS 的地址。地址都用文档前缀，不放真实地址。

import (
	"net/netip"
	"reflect"
	"slices"
	"testing"
)

func a(s string) netip.Addr { return netip.MustParseAddr(s) }

func TestPick(t *testing.T) {
	in := []AddrInfo{
		{Iface: "lo0", Addr: a("127.0.0.1"), Up: true, Loopback: true},
		{Iface: "lo0", Addr: a("::1"), Up: true, Loopback: true},
		{Iface: "en0", Addr: a("fe80::1"), Up: true},
		{Iface: "en0", Addr: a("2001:db8:1::10"), Up: true},                    // 稳定的：要
		{Iface: "en0", Addr: a("2001:db8:1::11"), Up: true, Temporary: true},   // 临时的：不要
		{Iface: "en0", Addr: a("2001:db8:1::12"), Up: true, Deprecated: true},  // 过期的：不要
		{Iface: "en0", Addr: a("2001:db8:1::13"), Up: true, Tentative: true},   // 还在查重：不要
		{Iface: "en0", Addr: a("fd00::5"), Up: true},                           // ULA：不要
		{Iface: "en0", Addr: a("192.168.0.5"), Up: true},                       // 要
		{Iface: "en0", Addr: a("203.0.113.9"), Up: true},                       // 公网 IPv4 在网卡上（少见）：Z13e 起要，排在私网的后面
		{Iface: "en0", Addr: a("100.64.0.9"), Up: true},                        // 运营商级 NAT 段：不要
		{Iface: "en1", Addr: a("172.16.3.4"), Up: false},                       // 网卡没开：不要
		{Iface: "utun9", Addr: a("10.20.0.105"), Up: true, PointToPoint: true}, // 隧道：不要
		{Iface: "en2", Addr: a("10.20.0.7"), Up: true},                         // 内网段的地址在物理网卡上：也不要
		{Iface: "en3", Addr: a("10.1.2.3"), Up: true},                          // 要
		{Iface: "en3", Addr: a("2001:db8:2::20"), Up: true},                    // 要
		{Iface: "en3", Addr: a("192.168.0.5"), Up: true},                       // 重了：只算一次
		{Iface: "en3", Addr: a("::ffff:192.168.9.9"), Up: true},                // IPv4 映射的写法：当 IPv4
	}
	got := Pick(in, self)
	want := Cands{
		V6: []netip.Addr{a("2001:db8:1::10"), a("2001:db8:2::20")},
		V4: []netip.Addr{a("192.168.0.5"), a("10.1.2.3"), a("192.168.9.9"), a("203.0.113.9")},
	}
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("挑出来 %v，要 %v", got, want)
	}
}

func TestPickAtMostFour(t *testing.T) {
	var in []AddrInfo
	for i := 1; i <= 6; i++ {
		in = append(in, AddrInfo{Iface: "en0", Up: true, Addr: netip.AddrFrom4([4]byte{192, 168, 0, byte(i)})})
		in = append(in, AddrInfo{Iface: "en0", Up: true, Addr: netip.AddrFrom16([16]byte{0x20, 0x01, 0x0d, 0xb8, 15: byte(i)})})
	}
	got := Pick(in, self)
	if len(got.V4) != MaxCands || len(got.V6) != MaxCands || got.V4[0] != a("192.168.0.1") {
		t.Fatalf("每族最多 %d 个、照顺序取：%v", MaxCands, got)
	}
}

// TestParseIfInet6：Linux 的 /proc/net/if_inet6，第五列是标记（0x01 临时、0x20 过期、0x40 还在查重）。
func TestParseIfInet6(t *testing.T) {
	text := `20010db8000100000000000000000010 02 40 00 00     eth0
20010db8000100000000000000000011 02 40 00 01     eth0
20010db8000100000000000000000012 02 40 00 20     eth0
20010db8000100000000000000000013 02 40 00 40     eth0
fe800000000000000000000000000001 02 40 20 80     eth0
00000000000000000000000000000001 01 80 10 80       lo
bad line
`
	got := parseIfInet6(text)
	want := map[netip.Addr]AddrInfo{
		a("2001:db8:1::10"): {Iface: "eth0", Addr: a("2001:db8:1::10")},
		a("2001:db8:1::11"): {Iface: "eth0", Addr: a("2001:db8:1::11"), Temporary: true},
		a("2001:db8:1::12"): {Iface: "eth0", Addr: a("2001:db8:1::12"), Deprecated: true},
		a("2001:db8:1::13"): {Iface: "eth0", Addr: a("2001:db8:1::13"), Tentative: true},
		a("fe80::1"):        {Iface: "eth0", Addr: a("fe80::1")},
		a("::1"):            {Iface: "lo", Addr: a("::1")},
	}
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("读成 %v，要 %v", got, want)
	}
}

// TestParseIfconfig：macOS 的 ifconfig，每行 inet6 后面的字样里看 temporary、deprecated、tentative、detached。
func TestParseIfconfig(t *testing.T) {
	text := `en0: flags=8863<UP,BROADCAST,SMART,RUNNING,SIMPLEX,MULTICAST> mtu 1500
	inet6 fe80::1%en0 prefixlen 64 secured scopeid 0x7
	inet6 2001:db8:1::10 prefixlen 64 autoconf secured
	inet6 2001:db8:1::11 prefixlen 64 deprecated autoconf temporary
	inet6 2001:db8:1::12 prefixlen 64 dynamic
	inet6 2001:db8:1::13 prefixlen 64 autoconf temporary
	inet6 2001:db8:1::14 prefixlen 64 tentative autoconf secured
	inet6 2001:db8:1::15 prefixlen 64 detached autoconf secured
	inet 192.168.0.5 netmask 0xffffff00 broadcast 192.168.0.255
utun9: flags=8051<UP,POINTOPOINT,RUNNING,MULTICAST> mtu 1280
	inet 10.20.0.105 --> 10.20.0.105 netmask 0xffffffff
`
	got := parseIfconfig(text)
	want := map[netip.Addr]AddrInfo{
		a("fe80::1"):        {Iface: "en0", Addr: a("fe80::1")},
		a("2001:db8:1::10"): {Iface: "en0", Addr: a("2001:db8:1::10")},
		a("2001:db8:1::11"): {Iface: "en0", Addr: a("2001:db8:1::11"), Temporary: true, Deprecated: true},
		a("2001:db8:1::12"): {Iface: "en0", Addr: a("2001:db8:1::12")},
		a("2001:db8:1::13"): {Iface: "en0", Addr: a("2001:db8:1::13"), Temporary: true},
		a("2001:db8:1::14"): {Iface: "en0", Addr: a("2001:db8:1::14"), Tentative: true},
		a("2001:db8:1::15"): {Iface: "en0", Addr: a("2001:db8:1::15"), Tentative: true},
	}
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("读成 %v，要 %v", got, want)
	}
}

// TestCleanPeerCands：对端报来的候选（D14），都带端口。
func TestCleanPeerCands(t *testing.T) {
	v6 := ports("2001:db8:9::1", "::1", "fe80::1", "ff02::1", "fd00::1", "::ffff:192.168.0.1", "2001:db8:9::2")
	v6 = append(v6, "not-an-ip:41000", "2001:db8:9::3")
	v4 := ports("192.168.0.9", "127.0.0.1", "169.254.1.1", "224.0.0.1", "10.20.0.103", "10.20.0.1", "255.255.255.255", "0.0.0.0", "203.0.113.7", "2001:db8::1")
	g6, g4 := CleanPeerCands(v6, v4, self)
	if !reflect.DeepEqual(g6, aps("2001:db8:9::1", "2001:db8:9::2")) {
		t.Fatalf("IPv6 剩 %v", g6)
	}
	// 公网 IPv4 也收（Z13e 的 STUN 映射就是公网地址）；内网段、VPS、回环、链路本地、组播、广播、0 都丢
	if !reflect.DeepEqual(g4, aps("192.168.0.9", "203.0.113.7")) {
		t.Fatalf("IPv4 剩 %v", g4)
	}
	many := ports("2001:db8::1", "2001:db8::2", "2001:db8::3", "2001:db8::4", "2001:db8::5")
	if g6, _ := CleanPeerCands(many, nil, self); len(g6) != MaxCands {
		t.Fatalf("对端报再多也只收 %d 个：%v", MaxCands, g6)
	}
}

// TestCleanPeerCandsPorts（D6、D16）：端口只认打洞套接字那一段：8.8.8.8:53、192.168.0.1:22 这类在这里就丢。
func TestCleanPeerCandsPorts(t *testing.T) {
	_, g4 := CleanPeerCands(nil, []string{"8.8.8.8:53", "192.168.0.1:22", "192.168.0.1:40999", "192.168.0.1:42000", "192.168.0.1:41000", "192.168.0.2:41999"}, self)
	if !reflect.DeepEqual(g4, aps("192.168.0.1", "192.168.0.2")) || g4[1].Port() != 41999 {
		t.Fatalf("剩 %v", g4)
	}
	g6, _ := CleanPeerCands([]string{"[2001:db8::1]:53", "[2001:db8::2]:41500"}, nil, self)
	if len(g6) != 1 || g6[0].Port() != 41500 {
		t.Fatalf("剩 %v", g6)
	}
}

// ports 给地址都配上打洞段里的一个端口（IPv6 加方括号）。
func ports(xs ...string) []string {
	var out []string
	for _, x := range xs {
		out = append(out, netip.AddrPortFrom(netip.MustParseAddr(x), 41000).String())
	}
	return out
}

func aps(xs ...string) []netip.AddrPort {
	var out []netip.AddrPort
	for i, x := range xs {
		p := uint16(41000)
		if i == 1 && x == "192.168.0.2" {
			p = 41999
		}
		out = append(out, netip.AddrPortFrom(netip.MustParseAddr(x), p))
	}
	return out
}

// TestCleanPeerCandsBadRanges（Z13c 审查低 8）：0/8、100.64/10（运营商级 NAT）、198.18/15（基准测试段，Clash 的 fake-ip 也用它）、
// 240/4 和 VPS 的公网地址（档案里 awg.endpoints 的 IP）都不当候选：往这些地址打洞要么不通，要么打到不该打的地方。
func TestCleanPeerCandsBadRanges(t *testing.T) {
	s := self
	s.Avoid = []netip.Addr{a("203.0.113.50"), a("2001:db8:ff::1")}
	v4 := ports("0.1.2.3", "100.64.1.1", "100.127.255.254", "198.18.0.5", "198.19.255.1", "240.0.0.1", "250.1.1.1", "203.0.113.50", "203.0.113.7", "198.20.0.1")
	v6 := ports("2001:db8:ff::1", "2001:db8:9::1")
	g6, g4 := CleanPeerCands(v6, v4, s)
	if !reflect.DeepEqual(g4, aps("203.0.113.7", "198.20.0.1")) {
		t.Fatalf("IPv4 剩 %v", g4)
	}
	if !reflect.DeepEqual(g6, aps("2001:db8:9::1")) {
		t.Fatalf("IPv6 剩 %v", g6)
	}
}

// TestPickBridgesLast（审查低 8）：docker、虚拟机这类网桥上的私网地址排在真的局域网地址后面，不挤掉它。
func TestPickBridgesLast(t *testing.T) {
	in := []AddrInfo{
		{Iface: "docker0", Up: true, Addr: a("172.17.0.1")},
		{Iface: "br-1a2b3c", Up: true, Addr: a("172.18.0.1")},
		{Iface: "bridge100", Up: true, Addr: a("192.168.64.1")},
		{Iface: "virbr0", Up: true, Addr: a("192.168.122.1")},
		{Iface: "vmnet8", Up: true, Addr: a("192.168.200.1")},
		{Iface: "en0", Up: true, Addr: a("192.168.0.5")},
		{Iface: "eth1", Up: true, Addr: a("10.1.2.3")},
	}
	got := Pick(in, self)
	want := []netip.Addr{a("192.168.0.5"), a("10.1.2.3"), a("172.17.0.1"), a("172.18.0.1")}
	if !reflect.DeepEqual(got.V4, want) {
		t.Fatalf("挑出来 %v，要 %v", got.V4, want)
	}
}

// TestSourceOK（审查中 1）：打洞包的来源先过这道筛子：伪造成 8.8.8.8:53、内网段、VPS、保留段、回环、链路本地的都不认。
func TestSourceOK(t *testing.T) {
	s := self
	s.Avoid = []netip.Addr{a("203.0.113.50")}
	ok := SourceOK(s)
	for _, x := range []string{"192.168.0.9:41000", "203.0.113.7:50000", "[2001:db8:9::1]:41000", "[::ffff:192.168.0.9]:41000", "203.0.113.7:1024"} {
		if !ok(netip.MustParseAddrPort(x)) {
			t.Errorf("%s 该认", x)
		}
	}
	for _, x := range []string{"8.8.8.8:53", "203.0.113.7:1023", "10.20.0.103:41000", "10.20.0.1:41000", "203.0.113.50:41000",
		"100.64.0.1:41000", "198.18.0.1:41000", "0.1.2.3:41000", "240.0.0.1:41000", "127.0.0.1:41000", "169.254.1.1:41000",
		"[fe80::1]:41000", "[fd00::1]:41000", "[::1]:41000", "224.0.0.1:41000"} {
		if ok(netip.MustParseAddrPort(x)) {
			t.Errorf("%s 该不认", x)
		}
	}
}

// TestPickPublicBeforeBridges（Z13e 审查低）：网卡上有公网 IPv4、又有 docker 网桥（Z13f 的 NAS 上就有 docker0 和两张 br-*）：
// 照「私网非网桥、公网非网桥、网桥」排，IPv4 打洞套接字绑在第一个上，不会绑到 docker0（Linux 还用 SO_BINDTODEVICE 绑死）。
func TestPickPublicBeforeBridges(t *testing.T) {
	in := []AddrInfo{
		{Iface: "docker0", Up: true, Addr: a("172.17.0.1")},
		{Iface: "br-1a2b", Up: true, Addr: a("172.18.0.1")},
		{Iface: "eth0", Up: true, Addr: a("203.0.113.5")},
	}
	if got := Pick(in, self).V4; !slices.Equal(got, []netip.Addr{a("203.0.113.5"), a("172.17.0.1"), a("172.18.0.1")}) {
		t.Fatalf("公网非网桥排在网桥前面：%v", got)
	}
	in = append(in, AddrInfo{Iface: "br-pub", Up: true, Addr: a("198.51.100.7")}, AddrInfo{Iface: "eth1", Up: true, Addr: a("192.168.1.5")})
	if got := Pick(in, self).V4; !slices.Equal(got, []netip.Addr{a("192.168.1.5"), a("203.0.113.5"), a("172.17.0.1"), a("172.18.0.1")}) {
		t.Fatalf("私网非网桥、公网非网桥、网桥（网桥上的公网地址也算网桥）：%v", got)
	}
}
