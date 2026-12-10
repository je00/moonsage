//go:build !race

// 接真 amneziawg-go 的题不在 -race 下跑（Z13d 审查低 8）：amneziawg-go 运行中 IpcSet 把混淆头的指针原样写回一遍，
// 和它自己的收包协程读同一处，-race 一定报（值不变，产品里无害，见 awgemb/peers.go 的 SetPeers）。其余的题照样开 -race。
// pg check 不带 -race，这几道照跑。

package punch

// 收发层接上真的 amneziawg-go（D2）：两台设备各一个，endpoint 只写对端的隧道地址，握手、加密包、混淆的垃圾包都走验过的路；
// 路没验出来之前一个包都不发。

import (
	"encoding/hex"
	"fmt"
	"net/netip"
	"strings"
	"testing"
	"time"

	"github.com/amnezia-vpn/amneziawg-go/device"
	"github.com/amnezia-vpn/amneziawg-go/tun/tuntest"
	"golang.org/x/crypto/curve25519"
)

func keypair(t *testing.T) (priv, pub [32]byte) {
	priv = randKey()
	priv[0] &= 248
	priv[31] = (priv[31] & 127) | 64
	p, err := curve25519.X25519(priv[:], curve25519.Basepoint)
	if err != nil {
		t.Fatal(err)
	}
	copy(pub[:], p)
	return
}

func randKey() (k [32]byte) {
	a, b := NewToken(), NewToken()
	copy(k[:16], a[:])
	copy(k[16:], b[:])
	return
}

const obf = "jc=4\njmin=40\njmax=70\ns1=0\ns2=0\nh1=100001\nh2=200002\nh3=300003\nh4=400004\n"

func awgDev(t *testing.T, b *Bind, priv, peerPub [32]byte, peer netip.Addr) (*device.Device, *tuntest.ChannelTUN) {
	tn := tuntest.NewChannelTUN()
	d := device.NewDevice(tn.TUN(), b, device.NewLogger(device.LogLevelSilent, ""))
	t.Cleanup(d.Close)
	conf := fmt.Sprintf("private_key=%s\nlisten_port=0\n%spublic_key=%s\nendpoint=%s\nallowed_ip=%s/32\npersistent_keepalive_interval=25\n",
		hex.EncodeToString(priv[:]), obf, hex.EncodeToString(peerPub[:]), netip.AddrPortFrom(peer, 0), peer)
	if err := d.IpcSet(conf); err != nil {
		t.Fatal(err)
	}
	if err := d.Up(); err != nil {
		t.Fatal(err)
	}
	return d, tn
}

// readd 把对端删了重配一遍：同 direct 的先后（路验过才把对端配上 awg1），新配上的对端马上发保活、握手，
// 不用等 AWG 5 秒一次的重试（一开始就配着的那次握手赶在路验出来之前，被收发层丢了）。
func readd(t *testing.T, d *device.Device, peerPub [32]byte, peer netip.Addr, keepalive bool) {
	k := hex.EncodeToString(peerPub[:])
	ka := 0
	if keepalive {
		ka = 25
	}
	conf := fmt.Sprintf("public_key=%s\nremove=true\npublic_key=%s\nendpoint=%s\nallowed_ip=%s/32\npersistent_keepalive_interval=%d\n",
		k, k, netip.AddrPortFrom(peer, 0), peer, ka)
	if err := d.IpcSet(conf); err != nil {
		t.Fatal(err)
	}
}

func handshook(d *device.Device) bool {
	s, _ := d.IpcGet()
	for _, l := range strings.Split(s, "\n") {
		if strings.HasPrefix(l, "last_handshake_time_sec=") && l != "last_handshake_time_sec=0" {
			return true
		}
	}
	return false
}

func TestPunchWithAWG(t *testing.T) { punchWithAWG(t, lo4) }

// TestPunchWithAWGDualStack：两族都通（家里两台都有全局 IPv6、又在一个网段）：两头可能各认一条（A 认 IPv6、B 认局域网），
// 这时也要握得上手、过得了包（审查顾问 11-18：只收各自选的那一条就两头都丢）。
func TestPunchWithAWGDualStack(t *testing.T) { need6(t); punchWithAWG(t, lo6, lo4) }

func punchWithAWG(t *testing.T, locals ...netip.Addr) {
	cfg := fast()
	cfg.RoundLen = 5 * time.Second
	ba, bb := New(cfg), New(cfg)
	defer ba.Shutdown()
	defer bb.Shutdown()
	pa, ka := keypair(t)
	pb, kb := keypair(t)
	da, ta := awgDev(t, ba, pa, kb, peerB)
	db, tb := awgDev(t, bb, pb, ka, peerA)
	time.Sleep(300 * time.Millisecond)
	if handshook(da) || handshook(db) {
		t.Fatal("路没验出来之前不该握上手（一个包都没发）")
	}
	oa, err := ba.Start(peerB, locals, nil)
	if err != nil {
		t.Fatal(err)
	}
	ob, _ := bb.Start(peerA, locals, nil)
	ba.Remote(peerB, ob.Token, ob.Cands)
	bb.Remote(peerA, oa.Token, oa.Cands)
	waitFor(t, "两头都通", 2*time.Second, func() bool {
		return ba.State(peerB).Phase == Verified && bb.State(peerA).Phase == Verified
	})
	// 先两头都删掉、再两头都配上：一头先重配会和对面还挂着的旧对端握手，对面一重配就作废（见 direct/d6_test.go）
	for _, x := range []struct {
		d *device.Device
		k [32]byte
	}{{da, kb}, {db, ka}} {
		if err := x.d.IpcSet("public_key=" + hex.EncodeToString(x.k[:]) + "\nremove=true\n"); err != nil {
			t.Fatal(err)
		}
	}
	// 只让隧道地址小的那头（B，10.20.0.103）发起握手，同 direct.planPairsLocked：两头同时发起会互相盖掉
	readd(t, da, kb, peerB, false)
	readd(t, db, ka, peerA, true)
	waitFor(t, "握上手", 3*time.Second, func() bool { return handshook(da) && handshook(db) })
	pkt := tuntest.Ping(peerB, peerA)
	ta.Outbound <- pkt
	select {
	case got := <-tb.Inbound:
		if string(got) != string(pkt) {
			t.Fatal("收到的包不一样")
		}
	case <-time.After(3 * time.Second):
		t.Fatal("A 经直连发的包 B 没收到")
	}
	if ba.State(peerB).Phase != Verified {
		t.Fatal("AWG 的包、混淆的垃圾包不该把探测搅乱")
	}
}
