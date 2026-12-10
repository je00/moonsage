//go:build lab

// 建测试 Wintun 的几件：tun（替别人的隧道）、fwd（造转发）、p2p（「我们的 Wintun」和 SetP2P）。

package main

import (
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"strconv"
	"strings"
	"sync/atomic"
	"time"

	"github.com/amnezia-vpn/amneziawg-go/tun"
	"golang.org/x/sys/windows"

	"moonsage/client/internal/wfp"
	"moonsage/client/internal/winipcfg"
	"moonsage/client/internal/winnet"
	"moonsage/client/internal/winpaths"
	"moonsage/client/internal/winsec"
)

// fwd 建 Z9Fwd、配 192.168.77.1/24，每秒塞一个 192.168.77.2 → dst:9999 的 UDP 包（系统当成从这张网卡收到的），
// 打开了转发的话系统照路由转出去。
func fwd(dst, secs string) error {
	n, err := strconv.Atoi(secs)
	if err != nil {
		return err
	}
	to := netip.MustParseAddr(dst).As4()
	tun.WintunTunnelType = "Z9Lab"
	dev, err := tun.CreateTUN("Z9Fwd", 1420)
	if err != nil {
		return err
	}
	defer dev.Close()
	luid, err := winnet.LUIDOf("Z9Fwd")
	if err != nil {
		return err
	}
	if err := luid.SetIPAddressesForFamily(windows.AF_INET, []netip.Prefix{netip.MustParsePrefix("192.168.77.1/24")}); err != nil {
		return err
	}
	pkt := udpPacket([4]byte{192, 168, 77, 2}, to, 40000, 9999, []byte("z9fwd"))
	fmt.Printf("Z9Fwd 起来了（LUID 0x%x），塞 %d 个 192.168.77.2 → %s:9999 的包\n", uint64(luid), n, dst)
	for i := 0; i < n; i++ {
		time.Sleep(time.Second)
		if _, err := dev.Write([][]byte{pkt}, 0); err != nil {
			return err
		}
	}
	return nil
}

// udpPacket 拼一个 IPv4/UDP 包（IP 头校验和算好，UDP 校验和填 0）。
func udpPacket(src, dst [4]byte, sport, dport uint16, payload []byte) []byte {
	b := make([]byte, 28+len(payload))
	b[0], b[8], b[9] = 0x45, 64, 17
	binary.BigEndian.PutUint16(b[2:], uint16(len(b)))
	copy(b[12:], src[:])
	copy(b[16:], dst[:])
	var sum uint32
	for i := 0; i < 20; i += 2 {
		sum += uint32(binary.BigEndian.Uint16(b[i:]))
	}
	for sum > 0xffff {
		sum = sum&0xffff + sum>>16
	}
	binary.BigEndian.PutUint16(b[10:], ^uint16(sum))
	binary.BigEndian.PutUint16(b[20:], sport)
	binary.BigEndian.PutUint16(b[22:], dport)
	binary.BigEndian.PutUint16(b[24:], uint16(8+len(payload)))
	copy(b[28:], payload)
	return b
}

// testTun 建一张 Wintun（TunnelType Z9Lab），配地址和路由，读走进来的包（不回），留 secs 秒。
func testTun(name, addr, route, secs string) error {
	n, err := strconv.Atoi(secs)
	if err != nil {
		return err
	}
	tun.WintunTunnelType = "Z9Lab"
	dev, err := tun.CreateTUN(name, 1420)
	if err != nil {
		return err
	}
	defer dev.Close()
	luid, err := winnet.LUIDOf(name)
	if err != nil {
		return err
	}
	if err := luid.SetIPAddressesForFamily(windows.AF_INET, []netip.Prefix{netip.MustParsePrefix(addr)}); err != nil {
		return err
	}
	// 配地址时系统已经加了这段的直连路由（地址和路由同一段时）：再加报「已存在」，不算错
	if err := luid.AddRoute(netip.MustParsePrefix(route), netip.IPv4Unspecified(), 0); err != nil && !errors.Is(err, windows.ERROR_OBJECT_ALREADY_EXISTS) {
		return err
	}
	fmt.Printf("%s 起来了（LUID 0x%x，%s，路由 %s），留 %d 秒\n", name, uint64(luid), addr, route, n)
	got := 0
	go func() {
		bufs := [][]byte{make([]byte, 2048)}
		sizes := []int{0}
		for {
			if _, err := dev.Read(bufs, sizes, 0); err != nil {
				return
			}
			got++
		}
	}()
	time.Sleep(time.Duration(n) * time.Second)
	fmt.Printf("收到 %d 个包\n", got)
	return nil
}

// p2p：同 moonsaged 的 Guard（wfp.Base 加 ReplaceBase），只是 awg0 是接管现成的 MoonSage、awg1 是自己建的 Z9P2P。
func p2p(cidr, src string) error {
	routes := []netip.Prefix{netip.MustParsePrefix(cidr)}
	l := winpaths.Default()
	show := func(what string) {
		e, err := wfp.Open()
		if err != nil {
			fmt.Println(what, "：开不了 WFP", err)
			return
		}
		defer e.Close()
		list, _ := e.List()
		fmt.Printf("%s %s，转发层的放行：\n", time.Now().Format("15:04:05"), what)
		for _, f := range list {
			if (f.Layer == wfp.ForwardV4 || f.Layer == wfp.ForwardV6) && strings.Contains(f.Name, "我们的网卡") {
				fmt.Printf("  %s\n", f.Key())
			}
		}
	}
	var fail atomic.Bool // 注入（审查二轮中 3）：置上以后下一次交给 GuardFn 不写、直接回错
	aleIDs := func() map[uint64]bool {
		out := map[uint64]bool{}
		e, err := wfp.Open()
		if err != nil {
			return out
		}
		defer e.Close()
		list, _ := e.List()
		for _, f := range list {
			if f.Layer != wfp.ForwardV4 && f.Layer != wfp.ForwardV6 {
				out[f.ID] = true
			}
		}
		return out
	}
	net0 := &winnet.Net{GuardFn: func(_ context.Context, rs []netip.Prefix, luids []uint64) error {
		if fail.Swap(false) {
			return errors.New("注入：这一次不写")
		}
		fs, err := wfp.Base(wfp.Ours(l.Moonsaged(), l.Wstunnel(), rs, luids...))
		if err != nil {
			return err
		}
		e, err := wfp.Open()
		if err != nil {
			return err
		}
		defer e.Close()
		return e.ReplaceBase(winsec.ServiceName, fs)
	}}
	awg0, err := winnet.LUIDOf("MoonSage")
	if err != nil {
		return fmt.Errorf("找不到 MoonSage 网卡：%w", err)
	}
	ctx := context.Background()
	if err := net0.Adopt(ctx, routes, uint64(awg0)); err != nil {
		return err
	}
	tun.WintunTunnelType = "Z9Lab"
	dev, err := tun.CreateTUN("Z9P2P", 1420)
	if err != nil {
		return err
	}
	defer dev.Close()
	awg1, err := winnet.LUIDOf("Z9P2P")
	if err != nil {
		return err
	}
	if err := awg1.AddRoute(netip.MustParsePrefix("203.0.113.0/24"), netip.IPv4Unspecified(), 0); err != nil && !errors.Is(err, windows.ERROR_OBJECT_ALREADY_EXISTS) {
		return err
	}
	var got atomic.Int64
	go func() {
		bufs := [][]byte{make([]byte, 2048)}
		sizes := []int{0}
		for {
			if _, err := dev.Read(bufs, sizes, 0); err != nil {
				return
			}
			if sizes[0] >= 20 && bufs[0][0]>>4 == 4 && net.IP(bufs[0][16:20]).Equal(net.IPv4(203, 0, 113, 9)) {
				got.Add(1)
			}
		}
	}()
	try := func(what string) {
		show(what)
		before := got.Load()
		d := net.Dialer{Timeout: 3 * time.Second, LocalAddr: &net.TCPAddr{IP: net.ParseIP(src)}}
		_, err := d.Dial("tcp4", "203.0.113.9:80")
		time.Sleep(500 * time.Millisecond)
		fmt.Printf("  绑 %s 连 203.0.113.9:80：%v；Z9P2P（awg1）收到发往它的包 %d 个\n", src, err, got.Load()-before)
	}
	try(fmt.Sprintf("还没交 awg1（awg0 0x%x）", uint64(awg0)))
	ale0 := aleIDs()
	if err := net0.SetP2P(ctx, uint64(awg1)); err != nil {
		return err
	}
	ale1, kept := aleIDs(), 0
	for id := range ale0 {
		if ale1[id] {
			kept++
		}
	}
	fmt.Printf("  SetP2P 前后 ALE 层（连接、接收）我们的规则：前 %d 条，后 %d 条，规则号没变的 %d 条\n", len(ale0), len(ale1), kept)
	try(fmt.Sprintf("SetP2P(0x%x) 以后", uint64(awg1)))
	if err := net0.SetP2P(ctx, 0); err != nil {
		return err
	}
	try("SetP2P(0) 以后")
	// 审查二轮中 3：写失败以后再交同一个 LUID 要真交
	fail.Store(true)
	fmt.Printf("  注入失败，SetP2P(0x%x)：%v\n", uint64(awg1), net0.SetP2P(ctx, uint64(awg1)))
	try("写失败以后")
	fmt.Printf("  再交同一个 SetP2P(0x%x)：%v\n", uint64(awg1), net0.SetP2P(ctx, uint64(awg1)))
	try("再交以后")
	fail.Store(true)
	fmt.Printf("  注入失败，SetP2P(0)：%v\n", net0.SetP2P(ctx, 0))
	fmt.Printf("  再交 SetP2P(0)：%v\n", net0.SetP2P(ctx, 0))
	try("交 0 失败再交 0 以后")
	return nil
}

// fwdback：审查二轮清单第 8 条的替身（虚拟机里跑不了嵌套的 WSL2、Hyper-V）。本机下面的机器经我们的隧道去内网，回包源地址在
// 内网网段，要从本机转给它们：建「Z9In」当隧道那头（10.97.0.1/24，往里塞源地址 10.99.0.1 的包），「Z9Fwd」当下面的机器那头
// （192.168.77.1/24，另挂 203.0.113.0/24 的路由），两张都开转发。塞 3 个发往 192.168.77.2 的（目的在局域网，G2 的 13 该放）、
// 3 个发往 203.0.113.9 的（目的不在局域网，G2 的 12 该拦），数 Z9Fwd 读到几个。
func fwdback() error {
	tun.WintunTunnelType = "Z9Lab"
	mk := func(name, addr string) (tun.Device, winipcfg.LUID, error) {
		dev, err := tun.CreateTUN(name, 1420)
		if err != nil {
			return nil, 0, err
		}
		luid, err := winnet.LUIDOf(name)
		if err == nil {
			err = luid.SetIPAddressesForFamily(windows.AF_INET, []netip.Prefix{netip.MustParsePrefix(addr)})
		}
		if err == nil {
			var row *winipcfg.MibIPInterfaceRow
			if row, err = luid.IPInterface(windows.AF_INET); err == nil {
				row.ForwardingEnabled = true
				err = row.Set()
			}
		}
		if err != nil {
			dev.Close()
			return nil, 0, fmt.Errorf("%s：%w", name, err)
		}
		return dev, luid, nil
	}
	in, _, err := mk("Z9In", "10.97.0.1/24")
	if err != nil {
		return err
	}
	defer in.Close()
	out, outLUID, err := mk("Z9Fwd", "192.168.77.1/24")
	if err != nil {
		return err
	}
	defer out.Close()
	if err := outLUID.AddRoute(netip.MustParsePrefix("203.0.113.0/24"), netip.IPv4Unspecified(), 0); err != nil && !errors.Is(err, windows.ERROR_OBJECT_ALREADY_EXISTS) {
		return err
	}
	var lan, pub atomic.Int64
	go func() {
		bufs := [][]byte{make([]byte, 2048)}
		sizes := []int{0}
		for {
			if _, err := out.Read(bufs, sizes, 0); err != nil {
				return
			}
			b := bufs[0][:sizes[0]]
			if len(b) < 20 || b[0]>>4 != 4 || !net.IP(b[12:16]).Equal(net.IPv4(10, 99, 0, 1)) {
				continue
			}
			switch {
			case net.IP(b[16:20]).Equal(net.IPv4(192, 168, 77, 2)):
				lan.Add(1)
			case net.IP(b[16:20]).Equal(net.IPv4(203, 0, 113, 9)):
				pub.Add(1)
			}
		}
	}()
	time.Sleep(3 * time.Second) // 两张网卡的地址、路由生效
	for i := 0; i < 3; i++ {
		for _, dst := range [][4]byte{{192, 168, 77, 2}, {203, 0, 113, 9}} {
			if _, err := in.Write([][]byte{udpPacket([4]byte{10, 99, 0, 1}, dst, 40000, 9999, []byte("z9back"))}, 0); err != nil {
				return err
			}
		}
		time.Sleep(300 * time.Millisecond)
	}
	time.Sleep(time.Second)
	fmt.Printf("从 Z9In 塞进 10.99.0.1 发出的包，Z9Fwd 收到：发往 192.168.77.2（局域网）%d/3 个，发往 203.0.113.9（公网）%d/3 个\n", lan.Load(), pub.Load())
	return nil
}
