package daemon

import (
	"context"
	"crypto/rand"
	"encoding/base64"
	"net/netip"
	"strings"
	"testing"

	"github.com/amnezia-vpn/amneziawg-go/tun"
	"github.com/amnezia-vpn/amneziawg-go/tun/tuntest"

	"moonsage/client/internal/direct"
)

// recTUN 记下网卡什么时候被删（Close）。
type recTUN struct {
	tun.Device
	ev *[]string
}

func (r recTUN) Close() error { *r.ev = append(*r.ev, "删网卡"); return r.Device.Close() }

// recNet 记下什么时候配网卡（Windows 上两项弱主机设置在这一步回读）。
type recNet struct{ ev *[]string }

func (n recNet) Configure(context.Context, string, netip.Prefix, int, []netip.Prefix) error {
	*n.ev = append(*n.ev, "配网卡")
	return nil
}

func wireSrc(t *testing.T, ev *[]string) awg1Src {
	var k [32]byte
	rand.Read(k[:])
	k[0] &= 248
	k[31] = (k[31] & 127) | 64
	key := base64.StdEncoding.EncodeToString(k[:])
	conf := "[Interface]\nPrivateKey = " + key + "\nAddress = 10.20.0.105/32\nMTU = 1280\n\n[Peer]\nPublicKey = " + key +
		"\nPresharedKey = " + key + "\nEndpoint = 127.0.0.1:51900\nAllowedIPs = 10.20.0.0/24\n"
	return awg1Src{conf: "awg0.conf", read: func() ([]byte, error) { return []byte(conf), nil }, net: recNet{ev},
		newTUN: func(string, int) (tun.Device, error) { return recTUN{tuntest.NewChannelTUN().TUN(), ev}, nil }}
}

var wireSelf = direct.Self{Address: netip.MustParseAddr("10.20.0.105"), Network: netip.MustParsePrefix("10.20.0.0/24"),
	VPS: netip.MustParseAddr("10.20.0.1")}

// TestBuildAwg1Order（审查中 2）：建 awg1 时先配网卡、再交 LUID（hooks.up），之后才回给 Runner 配对端、加 /32；拆的时候先交 0
// （hooks.down：Windows 上先撤 /32 再交 0）、再删网卡；交不成就交 0、删网卡、不建。
func TestBuildAwg1Order(t *testing.T) {
	var ev []string
	ok := true
	hooks := p2pHooks{
		up:   func(iface string) bool { ev = append(ev, "交 LUID"); return iface != "" && ok },
		down: func() { ev = append(ev, "交 0") },
	}
	a, err := buildAwg1(wireSrc(t, &ev), wireSelf, func(string) {}, hooks)
	if err != nil {
		t.Fatal(err)
	}
	if got := strings.Join(ev, "，"); got != "配网卡，交 LUID" {
		t.Fatalf("建：先配网卡、再交 LUID，配对端之前就交完：%s", got)
	}
	if err := a.SetPeers([]direct.Peer{{Address: netip.MustParseAddr("10.20.0.103"), PublicKey: [32]byte{1}}}); err != nil {
		t.Fatal(err)
	}
	ev = nil
	a.Close()
	if got := strings.Join(ev, "，"); got != "交 0，删网卡" {
		t.Fatalf("拆：先交 0、再删网卡：%s", got)
	}

	ev, ok = nil, false
	if a, err := buildAwg1(wireSrc(t, &ev), wireSelf, func(string) {}, hooks); err == nil || a != nil {
		t.Fatalf("交不成不该建：%v %v", a, err)
	}
	if got := strings.Join(ev, "，"); got != "配网卡，交 LUID，交 0，删网卡" {
		t.Fatalf("交不成：交 0、删网卡：%s", got)
	}
}

// TestDirectWiring（审查中 2）：startDirect 交给 Runner 的 Keep 里包着 hooks：每一步重交，awg1 建着、LUID 没交成时回 false
// （Runner 照 I4 拆 awg1）；平台的 Keep 照样调。
func TestDirectWiring(t *testing.T) {
	retried, healthy := 0, false
	platform := 0
	_, keep := directWiring(Config{}, func(string) {}, p2pHooks{retry: func() { retried++ }, ok: func() bool { return healthy }},
		func(bool) bool { platform++; return true })
	if keep == nil {
		t.Fatal("Keep 是 nil")
	}
	if keep(true) || retried != 1 || platform != 1 {
		t.Fatalf("awg1 建着、LUID 没交成：该回 false、重交一次、平台的照调（重交 %d 次，平台 %d 次）", retried, platform)
	}
	healthy = true
	if !keep(true) || !keep(false) {
		t.Fatal("交成了、没有 awg1：该回 true")
	}
	if _, k := directWiring(Config{}, func(string) {}, p2pHooks{}, nil); k != nil {
		t.Fatal("macOS（没有 hooks、平台的 Keep 是 nil）：Runner 的 Keep 该是 nil")
	}
}
