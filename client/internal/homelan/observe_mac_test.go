package homelan

import (
	"encoding/binary"
	"errors"
	"net/netip"
	"slices"
	"testing"
)

// sa4 是 sockaddr_in；mask4 是内核存掩码的写法：末尾的 0 截掉，全 0 时长度是 0。
func sa4(ip string) []byte {
	a := netip.MustParseAddr(ip).As4()
	return append([]byte{16, 2, 0, 0}, append(a[:], make([]byte, 8)...)...)
}

func mask4(bits int) []byte {
	if bits == 0 {
		return []byte{}
	}
	b := []byte{0, 0xff, 0xff, 0xff}
	for ; bits > 0; bits -= 8 {
		b = append(b, byte(0xff<<(8-min(bits, 8))))
	}
	b[0] = byte(len(b))
	return b
}

func sdl(index int, mac ...byte) []byte {
	b := []byte{20, 18, byte(index), 0, 6, 0, byte(len(mac)), 0}
	return append(append(b, mac...), make([]byte, 12-len(mac))...)
}

// ribmsg 拼 NET_RT_DUMP 里的一条：92 字节头加目的、网关、掩码（nil 是没有）。
func ribmsg(index int, flags uint32, dst, gw, mask []byte) []byte {
	b := make([]byte, 92)
	b[2], b[3] = 5, 4
	binary.LittleEndian.PutUint16(b[4:], uint16(index))
	binary.LittleEndian.PutUint32(b[8:], flags)
	var bits uint32
	for i, sa := range [][]byte{dst, gw, mask} {
		if sa == nil {
			continue
		}
		bits |= 1 << i
		b = append(b, sa...)
		b = append(b, make([]byte, max(4, (len(sa)+3)&^3)-len(sa))...)
	}
	binary.LittleEndian.PutUint32(b[12:], bits)
	binary.LittleEndian.PutUint16(b, uint16(len(b)))
	return b
}

const (
	fUGSc = 0x1 | 0x2 | 0x800 | 0x10000 // 带网关的网段路由
	fUSc  = 0x1 | 0x800 | 0x10000
	fARP  = 0x1 | 0x4 | 0x400 | 0x20000 | rtfIfscope
)

var (
	gwMAC    = []byte{0, 0, 0x5e, 0, 0x53, 1}
	physical = ribmsg(4, fUGSc|0x40000000, sa4("0.0.0.0"), sa4("192.168.0.1"), mask4(0))
	arpOK    = ribmsg(4, fARP, sa4("192.168.0.1"), sdl(4, gwMAC...), nil)
	// Clash auto-route 拆开的几段、AWG 的两半、内网黑洞
	tun = slices.Concat(
		ribmsg(9, fUGSc, sa4("1.0.0.0"), sa4("198.18.0.1"), mask4(8)),
		ribmsg(9, fUGSc, sa4("2.0.0.0"), sa4("198.18.0.1"), mask4(7)),
		ribmsg(9, fUGSc, sa4("128.0.0.0"), sa4("198.18.0.1"), mask4(1)),
		ribmsg(12, fUSc, sa4("10.99.0.0"), sdl(12), mask4(25)),
		ribmsg(12, fUSc, sa4("10.99.0.128"), sdl(12), mask4(25)),
		ribmsg(1, fUGSc|0x1000, sa4("10.99.0.0"), sa4("127.0.0.1"), mask4(24)))
)

func fakeIface(index int) (string, []netip.Addr, error) {
	switch index {
	case 4:
		return "en0", []netip.Addr{netip.MustParseAddr("192.168.0.23")}, nil
	case 5:
		return "en1", []netip.Addr{netip.MustParseAddr("192.168.7.23")}, nil
	case 12:
		return "utun3", nil, nil
	}
	return "", nil, errors.New("no such network interface")
}

func TestObserveRIB(t *testing.T) {
	const mac = "00:00:5e:00:53:01"
	for _, c := range []struct {
		name           string
		rib            []byte
		iface, gw, mac string
	}{
		{"只有物理网卡", slices.Concat(physical, arpOK), "en0", "192.168.0.1", mac},
		{"Clash 拆段路由和 utun 排在前面", slices.Concat(tun, physical, arpOK), "en0", "192.168.0.1", mac},
		{"拆段路由里有 0.0.0.0/1、0.0.0.0/8", slices.Concat(
			ribmsg(9, fUGSc, sa4("0.0.0.0"), sa4("198.18.0.1"), mask4(1)),
			ribmsg(9, fUGSc, sa4("0.0.0.0"), sa4("198.18.0.1"), mask4(8)), physical, arpOK), "en0", "192.168.0.1", mac},
		{"另一张网卡的 ifscope 默认路由", slices.Concat(
			ribmsg(5, fUGSc|rtfIfscope, sa4("0.0.0.0"), sa4("192.168.7.1"), mask4(0)), physical, arpOK), "en0", "192.168.0.1", mac},
		{"没有默认路由，Clash 还开着", slices.Concat(tun, arpOK), "", "", ""},
		{"只剩 ifscope 默认路由", ribmsg(5, fUGSc|rtfIfscope, sa4("0.0.0.0"), sa4("192.168.7.1"), mask4(0)), "", "", ""},
		{"空表", nil, "", "", ""},
		{"默认路由直连 utun（link#）", ribmsg(12, fUSc, sa4("0.0.0.0"), sdl(12), mask4(0)), "utun3", "", ""},
		{"邻居表里没有网关", physical, "en0", "192.168.0.1", ""},
		{"网关还没解析出来", slices.Concat(physical, ribmsg(4, fARP, sa4("192.168.0.1"), sdl(4), nil)), "en0", "192.168.0.1", ""},
		{"同一个地址在别的网卡上", slices.Concat(physical, ribmsg(5, fARP, sa4("192.168.0.1"), sdl(5, gwMAC...), nil)), "en0", "192.168.0.1", ""},
		{"别的地址", slices.Concat(physical, ribmsg(4, fARP, sa4("192.168.0.10"), sdl(4, gwMAC...), nil)), "en0", "192.168.0.1", ""},
		{"内核不让看的假 MAC", slices.Concat(physical, ribmsg(4, fARP, sa4("192.168.0.1"), sdl(4, 2, 0, 0, 0, 0, 0), nil)), "en0", "192.168.0.1", ""},
		{"广播 MAC", slices.Concat(physical, ribmsg(4, fARP, sa4("192.168.0.1"), sdl(4, 255, 255, 255, 255, 255, 255), nil)), "en0", "192.168.0.1", ""},
		{"不认得的版本、类型跳过", slices.Concat([]byte{8, 0, 4, 4, 0, 0, 0, 0}, []byte{8, 0, 5, 0x14, 0, 0, 0, 0}, physical, arpOK), "en0", "192.168.0.1", mac},
	} {
		o, err := observeRIB(c.rib, fakeIface)
		gw := ""
		if o.Gateway.IsValid() {
			gw = o.Gateway.String()
		}
		if err != nil || o.Iface != c.iface || gw != c.gw || o.MAC != c.mac || (gw != "") != (len(o.Local) > 0) {
			t.Errorf("%s：%+v %v", c.name, o, err)
		}
	}
	bad := slices.Clone(physical)
	bad[92] = 200 // 地址长度超出消息
	missing := slices.Clone(physical[:len(physical)-4])
	binary.LittleEndian.PutUint16(missing, uint16(len(missing)))
	for name, rib := range map[string][]byte{
		"消息头太短":     []byte{4, 0, 5, 4},
		"缺了掩码":      missing,
		"半截消息":      slices.Concat(tun, physical[:50]),
		"长度是 0":     slices.Concat(physical, make([]byte, 8)),
		"只剩两个字节":    slices.Concat(physical, []byte{92, 0}),
		"地址超出消息":    bad,
		"默认路由的网卡没了": ribmsg(77, fUGSc, sa4("0.0.0.0"), sa4("192.168.0.1"), mask4(0)),
	} {
		if o, err := observeRIB(rib, fakeIface); err == nil {
			t.Errorf("%s：要报错，不能当没联网：%+v", name, o)
		}
	}
}

// rtmsg 拼一条路由套接字消息的头（长度、版本 5、类型，rtm_flags 在第 8 字节）。
func rtmsg(typ byte, flags uint32) []byte {
	b := make([]byte, 92)
	binary.LittleEndian.PutUint16(b[0:2], uint16(len(b)))
	b[2], b[3] = 5, typ
	binary.LittleEndian.PutUint32(b[8:12], flags)
	return b
}

func TestRouteChanged(t *testing.T) {
	const up, static = 0x1, 0x800
	cases := []struct {
		name string
		msg  []byte
		want bool
	}{
		{"默认路由换了", rtmsg(rtmAdd, up|rtfGateway|static), true},
		{"默认路由删了", rtmsg(rtmDelete, up|rtfGateway|static), true},
		{"网卡拿到地址", rtmsg(rtmNewAddr, 0), true},
		{"网卡状态变了", rtmsg(rtmIfInfo, 0), true},
		{"按需克隆的主机路由", rtmsg(rtmAdd, up|rtfGateway|rtfHost|rtfWasCloned), false},
		{"邻居表项", rtmsg(rtmAdd, up|rtfHost|0x400), false},
		{"moonsaged 自己加的 utun 网段", rtmsg(rtmAdd, up|static), false},
		{"半截消息", []byte{92, 0, 5}, false},
	}
	for _, c := range cases {
		if got := routeChanged(c.msg); got != c.want {
			t.Errorf("%s：得到 %v", c.name, got)
		}
	}
	if !routeChanged(append(rtmsg(rtmAdd, up|rtfHost|rtfWasCloned), rtmsg(rtmNewAddr, 0)...)) {
		t.Error("一次读到两条，后一条算数")
	}
}
