package awgemb

// 第二张网卡 awg1（打洞直连，方案 D1、D2、I3、I6）：和 awg0 同一把私钥、同一套混淆参数、同一个 MTU，
// 不读写自己的配置文件、不加路由；对端在运行时配，allowed-ips 只放对方的 /32，不给对端地址。

import (
	"context"
	"fmt"
	"net"
	"net/netip"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/amnezia-vpn/amneziawg-go/conn"
	"github.com/amnezia-vpn/amneziawg-go/tun"
	"github.com/amnezia-vpn/amneziawg-go/tun/tuntest"
)

type peersNet struct {
	calls []string
}

func (p *peersNet) Configure(_ context.Context, iface string, addr netip.Prefix, mtu int, routes []netip.Prefix) error {
	p.calls = append(p.calls, fmt.Sprintf("%s %s %d %v", iface, addr, mtu, routes))
	return nil
}

func peersSetup(t *testing.T) (*Peers, *peersNet, *bool) {
	me, vps := newKey(t), newKey(t)
	conf := fmt.Sprintf(`[Interface]
PrivateKey = %s
Address = 10.20.0.105/32
MTU = 1280
Jc = 4
Jmin = 40
Jmax = 70
H1 = 100001

[Peer]
PublicKey = %s
PresharedKey = %s
Endpoint = 127.0.0.1:51900
AllowedIPs = 10.20.0.0/24
`, b64(me.priv), b64(vps.pub), b64(newKey(t).priv))
	path := filepath.Join(t.TempDir(), "awg0.conf")
	if err := os.WriteFile(path, []byte(conf), 0o600); err != nil {
		t.Fatal(err)
	}
	fn := &peersNet{}
	wrapped := false
	p := &Peers{Iface: "awg1", Conf: path, Net: fn,
		NewTUN:  func(name string, mtu int) (tun.Device, error) { return tuntest.NewChannelTUN().TUN(), nil },
		Wrap:    func(d tun.Device) tun.Device { wrapped = true; return d },
		NewBind: newDropBind}
	t.Cleanup(p.Close)
	return p, fn, &wrapped
}

func TestPeersUpSetClose(t *testing.T) {
	p, fn, wrapped := peersSetup(t)
	if err := p.Up(context.Background()); err != nil {
		t.Fatal(err)
	}
	if !*wrapped {
		t.Fatal("TUN 没交给 Wrap（直连的过滤，I8）")
	}
	if len(fn.calls) != 1 || fn.calls[0] != "loopbackTun1 10.20.0.105/32 1280 []" {
		t.Fatalf("配地址：只配和 awg0 同一个 /32 地址、同一个 MTU，不加路由：%v", fn.calls)
	}
	get := func() string {
		out, err := p.dev.IpcGet()
		if err != nil {
			t.Fatal(err)
		}
		return out
	}
	if g := get(); !strings.Contains(g, "jc=4") || !strings.Contains(g, "h1=100001") || strings.Contains(g, "public_key=") {
		t.Fatalf("起来时：混淆参数照 awg0、没有对端：\n%s", g)
	}
	k1, k2 := newKey(t), newKey(t)
	err := p.SetPeers([]PeerConf{
		{PublicKey: [32]byte(k1.pub), Address: netip.MustParseAddr("10.20.0.103"), Keepalive: true},
		{PublicKey: [32]byte(k2.pub), Address: netip.MustParseAddr("10.20.0.110")},
	})
	if err != nil {
		t.Fatal(err)
	}
	g := get()
	if strings.Count(g, "public_key=") != 2 || !strings.Contains(g, "allowed_ip=10.20.0.103/32") ||
		!strings.Contains(g, "allowed_ip=10.20.0.110/32") || strings.Count(g, "preshared_key="+strings.Repeat("0", 64)) != 2 ||
		!strings.Contains(g, "endpoint=10.20.0.103:0") || strings.Count(g, "persistent_keepalive_interval=25") != 1 {
		t.Fatalf("两个对端、各只放 /32、endpoint 只是隧道地址（给收发层认）、只有说了开的那个保活 25 秒、没有 PSK：\n%s", g)
	}
	before := p.Handshake([32]byte(k2.pub))
	if !before.IsZero() {
		t.Fatal("没握过手是零值")
	}
	if err := p.SetPeers([]PeerConf{{PublicKey: [32]byte(k2.pub), Address: netip.MustParseAddr("10.20.0.110")}}); err != nil {
		t.Fatal(err)
	}
	if g := get(); strings.Count(g, "public_key=") != 1 || strings.Contains(g, "10.20.0.103") {
		t.Fatalf("换名单：撤掉的对端要没了：\n%s", g)
	}
	// 没变的对端不碰：再配一样的，UAPI 一句不发（用 replace_peers 会把在用的会话重置）
	if err := p.SetPeers([]PeerConf{{PublicKey: [32]byte(k2.pub), Address: netip.MustParseAddr("10.20.0.110")}}); err != nil {
		t.Fatal(err)
	}
	// 只改保活（握上手以后应答的那头开）：update_only，对端还是那一个
	if err := p.SetPeers([]PeerConf{{PublicKey: [32]byte(k2.pub), Address: netip.MustParseAddr("10.20.0.110"), Keepalive: true}}); err != nil {
		t.Fatal(err)
	}
	if g := get(); strings.Count(g, "public_key=") != 1 || !strings.Contains(g, "persistent_keepalive_interval=25") ||
		!strings.Contains(g, "allowed_ip=10.20.0.110/32") {
		t.Fatalf("只改保活：\n%s", g)
	}
	if p.Name() == "" {
		t.Fatal("起着时有网卡名")
	}
	p.Close()
	if p.Name() != "" || p.SetPeers(nil) == nil {
		t.Fatal("关了以后没有网卡、不能再配")
	}
}

func TestPeersUpErrors(t *testing.T) {
	p, _, _ := peersSetup(t)
	p.NewTUN = func(string, int) (tun.Device, error) { return nil, fmt.Errorf("没有 /dev/net/tun") }
	if err := p.Up(context.Background()); err == nil || !strings.Contains(err.Error(), "/dev/net/tun") {
		t.Fatalf("建不了网卡要报出原因：%v", err)
	}
	p2, _, _ := peersSetup(t)
	p2.Conf = filepath.Join(t.TempDir(), "没有")
	if err := p2.Up(context.Background()); err == nil {
		t.Fatal("读不了 awg0 的配置要报错")
	}
	// 档案的本机地址和 awg0 配置里的对不上：不建（网卡和过滤层要用同一个地址，Z13c 审查低 6）
	p3, _, _ := peersSetup(t)
	p3.Address = netip.MustParseAddr("10.20.0.106")
	if err := p3.Up(context.Background()); err == nil || !strings.Contains(err.Error(), "对不上") {
		t.Fatalf("地址对不上要报错：%v", err)
	}
	p4, _, _ := peersSetup(t)
	p4.Address = netip.MustParseAddr("10.20.0.105")
	if err := p4.Up(context.Background()); err != nil {
		t.Fatalf("对得上照建：%v", err)
	}
}

// dropBind 是测试用的收发层：不开套接字，发什么都丢，收一直等到关。
type dropBind struct{ done chan struct{} }

func newDropBind() conn.Bind { return &dropBind{} }

func (b *dropBind) Open(port uint16) ([]conn.ReceiveFunc, uint16, error) {
	done := make(chan struct{})
	b.done = done
	return []conn.ReceiveFunc{func([][]byte, []int, []conn.Endpoint) (int, error) { <-done; return 0, net.ErrClosed }}, port, nil
}
func (b *dropBind) Close() error {
	if b.done != nil {
		close(b.done)
		b.done = nil
	}
	return nil
}
func (b *dropBind) SetMark(uint32) error               { return nil }
func (b *dropBind) Send([][]byte, conn.Endpoint) error { return nil }
func (b *dropBind) BatchSize() int                     { return 1 }
func (b *dropBind) ParseEndpoint(s string) (conn.Endpoint, error) {
	ap, err := netip.ParseAddrPort(s)
	return &conn.StdNetEndpoint{AddrPort: ap}, err
}

func TestHandshakeOf(t *testing.T) {
	uapi := "private_key=aa\npublic_key=01\nlast_handshake_time_sec=0\nlast_handshake_time_nsec=0\n" +
		"public_key=02\nlast_handshake_time_sec=1763460000\nlast_handshake_time_nsec=5\nallowed_ip=10.20.0.110/32\n"
	if !handshakeOf(uapi, "01").IsZero() || !handshakeOf(uapi, "03").IsZero() {
		t.Fatal("没握过、没这个对端是零值")
	}
	if got := handshakeOf(uapi, "02"); !got.Equal(time.Unix(1763460000, 5)) {
		t.Fatalf("读成 %v", got)
	}
}
