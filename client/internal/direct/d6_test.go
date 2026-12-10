//go:build !race

// 接真 amneziawg-go 的题不在 -race 下跑（Z13d 审查低 8）：amneziawg-go 运行中 IpcSet 把混淆头的指针原样写回一遍，
// 和它自己的收包协程读同一处，-race 一定报（值不变，产品里无害，见 awgemb/peers.go 的 SetPeers）。其余的题照样开 -race。
// pg check 不带 -race，这几道照跑。

package direct

// 验收题 D6 的最后一条（离线）：作恶的对端（它自己没有过滤层，allowed-ips 写成全部）经直连发别人源地址的包、
// 发往本机局域网地址的包，本机都不收：前一种 awg1 的 allowed-ips 丢，后一种 TUN 那层（I8）丢。
// 真 moonsaged 的对端发不出这种包（它自己的过滤层先丢），所以这道题用两台真 amneziawg-go 在回环上搭。

import (
	"crypto/rand"
	"encoding/hex"
	"fmt"
	"net/netip"
	"strings"
	"testing"
	"time"

	"github.com/amnezia-vpn/amneziawg-go/device"
	"github.com/amnezia-vpn/amneziawg-go/tun"
	"github.com/amnezia-vpn/amneziawg-go/tun/tuntest"
	"golang.org/x/crypto/curve25519"

	"moonsage/client/internal/direct/punch"
)

func wgKey(t *testing.T) (priv, pub [32]byte) {
	rand.Read(priv[:])
	priv[0] &= 248
	priv[31] = (priv[31] & 127) | 64
	p, err := curve25519.X25519(priv[:], curve25519.Basepoint)
	if err != nil {
		t.Fatal(err)
	}
	copy(pub[:], p)
	return
}

func wgDev(t *testing.T, td tun.Device, b *punch.Bind, priv, peerPub [32]byte, peer netip.Addr, allowed string) *device.Device {
	d := device.NewDevice(td, b, device.NewLogger(device.LogLevelSilent, ""))
	t.Cleanup(d.Close)
	conf := fmt.Sprintf("private_key=%s\nlisten_port=0\npublic_key=%s\nendpoint=%s\nallowed_ip=%s\npersistent_keepalive_interval=25\n",
		hex.EncodeToString(priv[:]), hex.EncodeToString(peerPub[:]), netip.AddrPortFrom(peer, 0), allowed)
	if err := d.IpcSet(conf); err != nil {
		t.Fatal(err)
	}
	if err := d.Up(); err != nil {
		t.Fatal(err)
	}
	return d
}

func TestD6EvilPeerOverDirect(t *testing.T) {
	cfg := punch.Config{PingEvery: 20 * time.Millisecond, RoundLen: 3 * time.Second, ProbeEvery: 50 * time.Millisecond, ProbeWait: 350 * time.Millisecond}
	ba, bb := punch.New(cfg), punch.New(cfg)
	defer ba.Shutdown()
	defer bb.Shutdown()
	pa, ka := wgKey(t)
	pb, kb := wgKey(t)
	ta, tb := tuntest.NewChannelTUN(), tuntest.NewChannelTUN()
	f := NewFilter(ta.TUN(), me) // 本机：有过滤层，allowed-ips 只放对端的 /32（同 awgemb.Peers）
	f.SetPeers([]netip.Addr{nas})
	da := wgDev(t, f, ba, pa, kb, nas, nas.String()+"/32")
	db := wgDev(t, tb.TUN(), bb, pb, ka, me, "0.0.0.0/0") // 作恶的对端：什么都发
	lo := netip.MustParseAddr("127.0.0.1")
	oa, err := ba.Start(nas, []netip.Addr{lo}, nil)
	if err != nil {
		t.Fatal(err)
	}
	ob, _ := bb.Start(me, []netip.Addr{lo}, nil)
	ba.Remote(nas, ob.Token, ob.Cands)
	bb.Remote(me, oa.Token, oa.Cands)
	for end := time.Now().Add(3 * time.Second); ba.State(nas).Phase != punch.Verified || bb.State(me).Phase != punch.Verified; {
		if time.Now().After(end) {
			t.Fatal("路没验出来")
		}
		time.Sleep(10 * time.Millisecond)
	}
	// 同 direct 的先后：路验过才把对端配上（先两头都删掉开头配着的），只让隧道地址小的那头（这里是对端 nas）开保活、发起握手，
	// 本机只应答：两头同时发起会互相盖掉，偶尔一头的会话对不上（direct.planPairsLocked）
	removePeer(t, da, kb)
	removePeer(t, db, ka)
	readdPeer(t, da, kb, nas, nas.String()+"/32", false)
	readdPeer(t, db, ka, me, "0.0.0.0/0", true)
	shook := func(d *device.Device) bool {
		s, _ := d.IpcGet()
		return strings.Contains(s, "last_handshake_time_sec=") && !strings.Contains(s, "last_handshake_time_sec=0\n")
	}
	end := time.Now().Add(5 * time.Second)
	for !shook(da) || !shook(db) {
		if time.Now().After(end) {
			t.Fatalf("没握上手：A=%v B=%v", ba.State(nas), bb.State(me))
		}
		time.Sleep(20 * time.Millisecond)
	}
	// 先让一个正常的包过去，再测下面那几种（这道题验过滤）
	for warm := time.Now().Add(2 * time.Second); ; {
		tb.Outbound <- tuntest.Ping(me, nas)
		select {
		case <-ta.Inbound:
		case <-time.After(500 * time.Millisecond):
			if time.Now().After(warm) {
				t.Fatal("对端正常发的包一直过不来")
			}
			continue
		}
		break
	}
	expectIn := func(pkt []byte, want bool, what string) {
		t.Helper()
		tb.Outbound <- pkt
		select {
		case got := <-ta.Inbound:
			if !want {
				t.Fatalf("%s：本机收进来了 %x", what, got[:20])
			}
		case <-time.After(500 * time.Millisecond):
			if want {
				t.Fatalf("%s：该收到", what)
			}
		}
	}
	expectIn(tuntest.Ping(me, other), false, "冒充别的设备（源 10.20.0.104）")
	expectIn(tuntest.Ping(lan, nas), false, "经直连进本机的局域网（目的 192.168.0.5，本机开着转发也不行）")
	expectIn(tuntest.Ping(me, nas), true, "对端自己发给本机")
	if !strings.Contains(fmt.Sprint(ba.State(nas)), "通了") {
		t.Fatal("A 那头的路一直通着")
	}
}

func readdPeer(t *testing.T, d *device.Device, peerPub [32]byte, peer netip.Addr, allowed string, keepalive bool) {
	k := hex.EncodeToString(peerPub[:])
	ka := 0
	if keepalive {
		ka = 25
	}
	conf := fmt.Sprintf("public_key=%s\nremove=true\npublic_key=%s\nendpoint=%s\nallowed_ip=%s\npersistent_keepalive_interval=%d\n",
		k, k, netip.AddrPortFrom(peer, 0), allowed, ka)
	if err := d.IpcSet(conf); err != nil {
		t.Fatal(err)
	}
}

func removePeer(t *testing.T, d *device.Device, peerPub [32]byte) {
	if err := d.IpcSet(fmt.Sprintf("public_key=%s\nremove=true\n", hex.EncodeToString(peerPub[:]))); err != nil {
		t.Fatal(err)
	}
}
