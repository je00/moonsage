package homelan

import (
	"encoding/binary"
	"errors"
	"net/netip"
	"strings"
	"testing"
)

// 下面几段命令输出照 11-17 在 macOS 15.6.1 虚拟机里看到的样子。
const routeGetDefault = `   route to: default
destination: default
       mask: default
    gateway: 192.168.104.2
  interface: en0
      flags: <UP,GATEWAY,DONE,STATIC,PRCLONING,GLOBAL>
 recvpipe  sendpipe  ssthresh  rtt,msec    rttvar  hopcount      mtu     expire
       0         0         0         0         0         0      1500         0
`

func TestParseRouteGetDefault(t *testing.T) {
	iface, gw := parseRouteGetDefault([]byte(routeGetDefault))
	if iface != "en0" || gw.String() != "192.168.104.2" {
		t.Fatalf("得到 %s %s", iface, gw)
	}
	// 直连的默认路由（PPP、utun 这类）网关是 link#N：当没有网关
	iface, gw = parseRouteGetDefault([]byte("    gateway: link#12\n  interface: utun3\n"))
	if iface != "utun3" || gw.IsValid() {
		t.Fatalf("link# 不该当网关：%s %s", iface, gw)
	}
}

func TestParseArpN(t *testing.T) {
	gw := netip.MustParseAddr("192.168.104.2")
	got := parseArpN([]byte("? (192.168.104.2) at 5a:94:ef:e4:c:dd on en0 ifscope [ethernet]\n"), gw, "en0")
	if got != "5a:94:ef:e4:0c:dd" {
		t.Fatalf("省掉前导零的 MAC 没补上：%q", got)
	}
	for _, out := range []string{
		"? (192.168.104.2) at (incomplete) on en0 ifscope [ethernet]\n",
		"192.168.104.2 (192.168.104.2) -- no entry\n",
		"? (192.168.104.2) at 5a:94:ef:e4:c:dd on en1 ifscope [ethernet]\n",  // 别的网卡上的
		"? (192.168.104.20) at 5a:94:ef:e4:c:dd on en0 ifscope [ethernet]\n", // 别的地址
	} {
		if got := parseArpN([]byte(out), gw, "en0"); got != "" {
			t.Errorf("%q 不该认出 MAC：%q", out, got)
		}
	}
}

func TestObserveWith(t *testing.T) {
	addrs := func(string) []netip.Addr { return []netip.Addr{netip.MustParseAddr("192.168.104.3")} }
	run := func(name string, args ...string) ([]byte, error) {
		switch name + " " + strings.Join(args, " ") {
		case "route -n get default":
			return []byte(routeGetDefault), nil
		case "arp -n 192.168.104.2":
			return []byte("? (192.168.104.2) at 5a:94:ef:e4:c:dd on en0 ifscope [ethernet]\n"), nil
		}
		return nil, errors.New("没想到的命令")
	}
	o, err := observeWith(run, addrs)
	if err != nil || o.Iface != "en0" || o.Gateway.String() != "192.168.104.2" || o.MAC != "5a:94:ef:e4:0c:dd" || len(o.Local) != 1 {
		t.Fatalf("得到 %+v %v", o, err)
	}
	// 没有默认路由：不是错，网关无效（判「没联网」）
	none := func(string, ...string) ([]byte, error) {
		return []byte("route: writing to routing socket: not in table\n"), errors.New("exit status 1")
	}
	if o, err := observeWith(none, addrs); err != nil || o.Gateway.IsValid() {
		t.Fatalf("没有默认路由：%+v %v", o, err)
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
