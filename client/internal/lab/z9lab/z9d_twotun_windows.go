//go:build lab

package main

// Z9d「开工第一件先测」和台子摸底用的子命令（方案 docs/client/z9-client-windows-方案.md D11）：
//
//	z9lab twotun <p32|p24|p24m> [hold]  两张 Wintun 配同一个地址（Z13c 开工先测定的 Windows 版）：A0、A1 是本机两张真网卡，
//	                                    地址都是 10.77.0.2，A0 的对端是假 VPS H（管 /24），A1 的对端是 B（只管 /32）；
//	                                    H、B0、B1 在进程里（ChannelTUN）。四种来回路径各 ping 3 个，再看绑在 10.77.0.2 上的
//	                                    UDP 套接字认不认得出包从哪张网卡进来（IP_PKTINFO）。p32：两张都配 /32、/24 路由手加在
//	                                    A0 上；p24：两张都配 /24（系统各建一条 /24）；p24m：同 p24，A1 的网卡 metric 设大。
//	                                    hold：配好、加上直连路由后一直等（kill 那道题）
//	z9lab ifaces                        每张网卡：名字、类型、状态、Go 给的标记；每个地址：前缀、来源、DAD 状态、首选寿命
//	z9lab ports <起> <止> [本机地址]     逐个绑 UDP 端口，按错误码分段报（保留端口段）
//	z9lab stun <本机地址> <STUN:端口>...  从一个绑在本机地址、IP_UNICAST_IF 绑了那张网卡的套接字，问几台 STUN 各自看到的映射

import (
	"crypto/rand"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"os"
	"os/exec"
	"sort"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/amnezia-vpn/amneziawg-go/conn"
	"github.com/amnezia-vpn/amneziawg-go/device"
	"github.com/amnezia-vpn/amneziawg-go/tun"
	"github.com/amnezia-vpn/amneziawg-go/tun/tuntest"
	"golang.org/x/crypto/curve25519"
	"golang.org/x/sys/windows"

	"moonsage/client/internal/winipcfg"
	"moonsage/client/internal/winnet"
)

var (
	labH    = netip.MustParseAddr("10.77.0.1")
	labA    = netip.MustParseAddr("10.77.0.2")
	labB    = netip.MustParseAddr("10.77.0.3")
	labNet  = netip.MustParsePrefix("10.77.0.0/24")
	labCoor = netip.AddrPortFrom(labA, 52100)
)

// 两张实验网卡用固定 GUID：被 kill 以后留下的设备节点按它删（pnputil /remove-device "SWD\WINTUN\{…}"，z9d.sh clean）。
var (
	labGUID0 = mustLabGUID("{01E4986A-1128-4E84-9653-26167B5395F3}")
	labGUID1 = mustLabGUID("{C17F08A8-A3CE-46C8-AA9C-A7B536A8AB5B}")
)

func mustLabGUID(s string) windows.GUID {
	g, err := windows.GUIDFromString(s)
	if err != nil {
		panic(err)
	}
	return g
}

const (
	lpH  = 52001
	lpA0 = 52002
	lpA1 = 52003
	lpB0 = 52004
	lpB1 = 52005
	lMTU = 1280
)

type labKey struct{ priv, pub string }

func newLabKey() labKey {
	var k [32]byte
	rand.Read(k[:])
	k[0] &= 248
	k[31] = (k[31] & 127) | 64
	p, _ := curve25519.X25519(k[:], curve25519.Basepoint)
	return labKey{hex.EncodeToString(k[:]), hex.EncodeToString(p)}
}

type labWorld struct {
	bound      *net.UDPConn // 绑在 10.77.0.2 上、一直开着的 UDP 套接字
	devs       []*device.Device
	tA0, tA1   tun.Device
	tH         *tuntest.ChannelTUN
	tB0, tB1   *tuntest.ChannelTUN
	hFwd       atomic.Int64
	bViaDirect atomic.Bool
	mu         sync.Mutex
	seen       map[string]int
}

func labUp(t tun.Device, name, uapi string) (*device.Device, error) {
	d := device.NewDevice(t, conn.NewStdNetBind(), device.NewLogger(device.LogLevelError, name+": ")) // 实验台用 StdNetBind：产品的 awg1 用自己的收发层（punch），不用 WinRingBind
	if err := d.IpcSet(uapi); err != nil {
		return nil, fmt.Errorf("配 %s：%w", name, err)
	}
	return d, d.Up()
}

func twotun(mode string, hold bool) error {
	if mode != "p32" && mode != "p24" && mode != "p24m" && mode != "weak" && mode != "weaksend" && mode != "diff" && mode != "weakboth" && mode != "weak0" {
		return errors.New("模式是 p32、p24、p24m、weak、weaksend 之一")
	}
	tun.WintunTunnelType = "Z9Lab"
	w := &labWorld{seen: map[string]int{}}
	var err error
	if w.tA0, err = tun.CreateTUNWithRequestedGUID("Z13A0", &labGUID0, lMTU); err != nil {
		return fmt.Errorf("建 A0：%w", err)
	}
	defer w.tA0.Close()
	if w.tA1, err = tun.CreateTUNWithRequestedGUID("Z13A1", &labGUID1, lMTU); err != nil {
		return fmt.Errorf("建 A1：%w", err)
	}
	defer w.tA1.Close()
	w.tH, w.tB0, w.tB1 = tuntest.NewChannelTUN(), tuntest.NewChannelTUN(), tuntest.NewChannelTUN()
	kA, kB, kH := newLabKey(), newLabKey(), newLabKey()
	ep := func(p int) string { return fmt.Sprintf("127.0.0.1:%d", p) }
	for _, x := range []struct {
		t    tun.Device
		name string
		uapi string
	}{
		{w.tH.TUN(), "H", fmt.Sprintf("private_key=%s\nlisten_port=%d\npublic_key=%s\nallowed_ip=%s/32\npublic_key=%s\nallowed_ip=%s/32\n", kH.priv, lpH, kA.pub, labA, kB.pub, labB)},
		{w.tA0, "A0", fmt.Sprintf("private_key=%s\nlisten_port=%d\npublic_key=%s\nendpoint=%s\npersistent_keepalive_interval=1\nallowed_ip=%s\n", kA.priv, lpA0, kH.pub, ep(lpH), labNet)},
		{w.tA1, "A1", fmt.Sprintf("private_key=%s\nlisten_port=%d\npublic_key=%s\nendpoint=%s\npersistent_keepalive_interval=1\nallowed_ip=%s/32\n", kA.priv, lpA1, kB.pub, ep(lpB1), labB)},
		{w.tB0.TUN(), "B0", fmt.Sprintf("private_key=%s\nlisten_port=%d\npublic_key=%s\nendpoint=%s\npersistent_keepalive_interval=1\nallowed_ip=%s\n", kB.priv, lpB0, kH.pub, ep(lpH), labNet)},
		// B1 不配对端地址、不开保活：两头同时发起握手会卡住好几秒（项目记忆 awg-simultaneous-handshake），只让 A1 发起
		{w.tB1.TUN(), "B1", fmt.Sprintf("private_key=%s\nlisten_port=%d\npublic_key=%s\nallowed_ip=%s/32\n", kB.priv, lpB1, kA.pub, labA)},
	} {
		d, err := labUp(x.t, x.name, x.uapi)
		if err != nil {
			return err
		}
		w.devs = append(w.devs, d)
	}
	defer func() {
		for _, d := range w.devs {
			d.Close()
		}
	}()
	go func() {
		for p := range w.tH.Inbound {
			w.hFwd.Add(1)
			w.tH.Outbound <- p
		}
	}()
	go w.answer("B0", w.tB0)
	go w.answer("B1", w.tB1)

	l0, err := winnet.LUIDOf("Z13A0")
	if err != nil {
		return err
	}
	l1, err := winnet.LUIDOf("Z13A1")
	if err != nil {
		return err
	}
	// 建好、还没配的时候读一遍（两张网卡是固定 GUID：上次被 kill、设备节点没删时，弱主机那两项会不会留着）
	for i, l := range []winipcfg.LUID{l0, l1} {
		if ipif, err := l.IPInterface(windows.AF_INET); err == nil {
			fmt.Printf("Z13A%d 建好时：弱主机发 %v、收 %v、metric %d（自动 %v）\n", i, ipif.WeakHostSend, ipif.WeakHostReceive, ipif.Metric, ipif.UseAutomaticMetric)
		}
	}
	if err := labConfigure(mode, l0, l1); err != nil {
		return err
	}
	if err := w.waitHandshakes(); err != nil {
		return err
	}
	fmt.Printf("模式 %s：两张网卡 Z13A0、Z13A1 都配了 %s\n", mode, labA)
	labRoutes()
	if hold {
		if err := labDirect(l1, true); err != nil {
			return err
		}
		fmt.Printf("ready pid=%d\n", os.Getpid())
		for i := 1; ; i++ {
			time.Sleep(60 * time.Second)
			out, _ := exec.Command("powershell", "-NoProfile", "-Command", "(Get-NetIPAddress -InterfaceAlias Z13A1 -ErrorAction SilentlyContinue | % { $_.IPAddress + '/' + $_.PrefixLength }) -join ','").CombinedOutput()
			fmt.Printf("第 %d 分钟：Z13A1 上的地址 [%s]，ping B 回 %d/3\n", i, strings.TrimSpace(string(out)), labPing(labB))
		}
	}
	bad := 0
	for _, c := range [][2]bool{{false, false}, {true, true}, {true, false}, {false, true}} {
		if !w.runCase(l1, c[0], c[1]) {
			bad++
		}
	}
	if err := w.pktinfo(l1); err != nil {
		fmt.Println("认入口网卡：", err)
		bad++
	}
	if mode == "weak0" {
		bad += w.b3(l1)
	}
	labDirect(l1, false)
	if bad > 0 {
		fmt.Printf("不符合预期：%d 项\n", bad)
		return nil
	}
	fmt.Println("符合预期")
	return nil
}

// labConfigure 照模式配两张网卡的地址、A0 的 /24 路由、A1 的网卡 metric。
// weak、weaksend：A0 照产品的 awg0 配 /24；A1 不配 IPv4 地址，网卡 metric 设大，打开弱主机发（weak 另开弱主机收；
// weaksend 只开发，是对照：B 直连回来的包该收不到）。
func labConfigure(mode string, l0, l1 winipcfg.LUID) error {
	if mode == "diff" { // 对照：A1 配另一个地址，只看握手、收发层本身通不通
		if err := l0.SetIPAddressesForFamily(windows.AF_INET, []netip.Prefix{netip.PrefixFrom(labA, 24)}); err != nil {
			return err
		}
		return l1.SetIPAddressesForFamily(windows.AF_INET, []netip.Prefix{netip.MustParsePrefix("10.78.0.2/32")})
	}
	if mode == "weak" || mode == "weaksend" || mode == "weakboth" || mode == "weak0" {
		if err := l0.SetIPAddressesForFamily(windows.AF_INET, []netip.Prefix{netip.PrefixFrom(labA, 24)}); err != nil {
			return fmt.Errorf("A0 配地址：%w", err)
		}
		for i, l := range []winipcfg.LUID{l0, l1} {
			ipif, err := l.IPInterface(windows.AF_INET)
			if err != nil {
				return err
			}
			ipif.RouterDiscoveryBehavior = winipcfg.RouterDiscoveryDisabled
			ipif.DadTransmits = 0
			ipif.NLMTU = lMTU
			if i == 1 {
				ipif.UseAutomaticMetric = false
				ipif.Metric = 5000
				ipif.WeakHostSend = mode != "weak0" // weak0：A1 只开弱主机收，弱主机发只在 A0 上
				ipif.WeakHostReceive = mode != "weaksend"
			}
			if i == 0 && (mode == "weakboth" || mode == "weak0") { // A0 也开弱主机发（会碰 awg0 的设置）
				ipif.WeakHostSend = true
			}
			if err := ipif.Set(); err != nil {
				return fmt.Errorf("设网卡 %d：%w", i, err)
			}
		}
		out, _ := exec.Command("powershell", "-NoProfile", "-Command", "Get-NetIPInterface -AddressFamily IPv4 -InterfaceAlias Z13A* | ft InterfaceAlias,InterfaceMetric,WeakHostSend,WeakHostReceive,ConnectionState -auto | Out-String; Get-NetIPAddress -AddressFamily IPv4 -InterfaceAlias Z13A* -ErrorAction SilentlyContinue | ft InterfaceAlias,IPAddress,PrefixLength -auto | Out-String").CombinedOutput()
		fmt.Println(strings.TrimSpace(string(out)))
		return nil
	}
	bits := 32
	if mode != "p32" {
		bits = 24
	}
	for i, l := range []winipcfg.LUID{l0, l1} {
		pf := netip.PrefixFrom(labA, bits)
		if err := l.SetIPAddressesForFamily(windows.AF_INET, []netip.Prefix{pf}); err != nil {
			fmt.Printf("Z13A%d 配 %s：iphlpapi 回 %v\n", i, pf, err)
			if i == 0 {
				return err
			}
			// 换两条系统自带的路再试一次，看是不是系统一概不许同一个 IPv4 配在两张网卡上
			mask := map[int]string{32: "255.255.255.255", 24: "255.255.255.0"}[bits]
			out, err2 := exec.Command("netsh", "interface", "ipv4", "add", "address", "Z13A1", labA.String(), mask).CombinedOutput()
			fmt.Printf("  netsh add address：%v %s\n", err2, strings.TrimSpace(string(out)))
			out, err3 := exec.Command("powershell", "-NoProfile", "-Command",
				fmt.Sprintf("New-NetIPAddress -InterfaceAlias Z13A1 -IPAddress %s -PrefixLength %d -ErrorAction Stop | Out-Null; 'ok'", labA, bits)).CombinedOutput()
			fmt.Printf("  New-NetIPAddress：%v %s\n", err3, strings.TrimSpace(string(out)))
			ips, _ := exec.Command("powershell", "-NoProfile", "-Command", "Get-NetIPAddress -AddressFamily IPv4 -InterfaceAlias Z13A* | ft InterfaceAlias,IPAddress,PrefixLength,AddressState -auto | Out-String").CombinedOutput()
			fmt.Println(strings.TrimSpace(string(ips)))
			if err2 != nil && err3 != nil {
				return errors.New("第二张网卡配不上同一个地址")
			}
		}
		ipif, err := l.IPInterface(windows.AF_INET)
		if err != nil {
			return err
		}
		ipif.RouterDiscoveryBehavior = winipcfg.RouterDiscoveryDisabled
		ipif.DadTransmits = 0
		ipif.NLMTU = lMTU
		if mode == "p24m" && l == l1 {
			ipif.UseAutomaticMetric = false
			ipif.Metric = 5000
		}
		if err := ipif.Set(); err != nil {
			return fmt.Errorf("设网卡：%w", err)
		}
	}
	if mode == "p32" {
		if err := l0.AddRoute(labNet, netip.IPv4Unspecified(), 0); err != nil && !errors.Is(err, windows.ERROR_OBJECT_ALREADY_EXISTS) {
			return fmt.Errorf("加 /24：%w", err)
		}
	}
	return nil
}

func labDirect(l1 winipcfg.LUID, on bool) error {
	dst := netip.PrefixFrom(labB, 32)
	if on {
		err := l1.AddRoute(dst, netip.IPv4Unspecified(), 0)
		if errors.Is(err, windows.ERROR_OBJECT_ALREADY_EXISTS) {
			return nil
		}
		return err
	}
	err := l1.DeleteRoute(dst, netip.IPv4Unspecified())
	if errors.Is(err, windows.ERROR_NOT_FOUND) {
		return nil
	}
	return err
}

// labRoutes 打出 10.77 的路由：前缀、哪张网卡、路由 metric 加网卡 metric。
func labRoutes() {
	rows, err := winipcfg.GetIPForwardTable2(windows.AF_INET)
	if err != nil {
		fmt.Println("读路由表：", err)
		return
	}
	for _, r := range rows {
		p := r.DestinationPrefix.Prefix()
		if !labNet.Overlaps(p) {
			continue
		}
		name, im := "?", uint32(0)
		if row, err := r.InterfaceLUID.Interface(); err == nil {
			name = row.Alias()
		}
		if ipif, err := r.InterfaceLUID.IPInterface(windows.AF_INET); err == nil {
			im = ipif.Metric
		}
		fmt.Printf("  路由 %-16s → %-6s 路由 metric %d、网卡 metric %d\n", p, name, r.Metric, im)
	}
}

func (w *labWorld) answer(name string, c *tuntest.ChannelTUN) {
	for p := range c.Inbound {
		if len(p) >= 28 && p[0]>>4 == 4 && p[9] == 17 && netip.AddrFrom4([4]byte(p[16:20])) == labB {
			w.mu.Lock()
			ihl := int(p[0]&15) * 4
			w.seen[fmt.Sprintf("%s UDP→%d %s", name, binary.BigEndian.Uint16(p[ihl+2:]), netip.AddrFrom4([4]byte(p[12:16])))]++
			w.mu.Unlock()
			continue
		}
		if len(p) < 28 || p[0]>>4 != 4 || p[9] != 1 {
			continue
		}
		ihl := int(p[0]&15) * 4
		if len(p) < ihl+8 || p[ihl] != 8 || netip.AddrFrom4([4]byte(p[16:20])) != labB {
			continue
		}
		w.mu.Lock()
		w.seen[name+" "+netip.AddrFrom4([4]byte(p[12:16])).String()]++
		w.mu.Unlock()
		r := append([]byte(nil), p...)
		copy(r[12:16], p[16:20])
		copy(r[16:20], p[12:16])
		r[8] = 64
		r[ihl] = 0
		binary.BigEndian.PutUint16(r[ihl+2:], 0)
		binary.BigEndian.PutUint16(r[ihl+2:], labCsum(r[ihl:]))
		binary.BigEndian.PutUint16(r[10:], 0)
		binary.BigEndian.PutUint16(r[10:], labCsum(r[:ihl]))
		if w.bViaDirect.Load() {
			w.tB1.Outbound <- r
		} else {
			w.tB0.Outbound <- r
		}
	}
}

func labCsum(b []byte) uint16 {
	var s uint32
	for i := 0; i+1 < len(b); i += 2 {
		s += uint32(b[i])<<8 | uint32(b[i+1])
	}
	if len(b)%2 == 1 {
		s += uint32(b[len(b)-1]) << 8
	}
	for s>>16 != 0 {
		s = s&0xffff + s>>16
	}
	return ^uint16(s)
}

func (w *labWorld) waitHandshakes() error {
	for end := time.Now().Add(15 * time.Second); time.Now().Before(end); time.Sleep(200 * time.Millisecond) {
		done := true
		for _, d := range w.devs[1:] {
			out, err := d.IpcGet()
			if err != nil || !strings.Contains(out, "last_handshake_time_sec=") || strings.Contains(out, "last_handshake_time_sec=0\n") {
				done = false
			}
		}
		if done {
			return nil
		}
	}
	for i, d := range w.devs {
		out, err := d.IpcGet()
		var hs []string
		for _, l := range strings.Split(out, "\n") {
			if strings.HasPrefix(l, "last_handshake_time_sec=") || strings.HasPrefix(l, "listen_port=") || strings.HasPrefix(l, "rx_bytes=") || strings.HasPrefix(l, "tx_bytes=") {
				hs = append(hs, l)
			}
		}
		fmt.Printf("  设备 %d：%v %s\n", i, err, strings.Join(hs, " "))
	}
	return errors.New("15 秒内没握上手")
}

func (w *labWorld) runCase(l1 winipcfg.LUID, aDirect, bDirect bool) bool {
	name := map[bool]string{false: "经H", true: "直连"}
	c := "A发" + name[aDirect] + "·B回" + name[bDirect]
	if err := labDirect(l1, aDirect); err != nil {
		fmt.Printf("%s：直连路由 %v\n", c, err)
		return false
	}
	w.bViaDirect.Store(bDirect)
	w.mu.Lock()
	w.seen = map[string]int{}
	w.mu.Unlock()
	time.Sleep(300 * time.Millisecond)
	h0 := w.hFwd.Load()
	got := labPing(labB)
	hf := w.hFwd.Load() - h0
	w.udpBound() // 绑在隧道地址上、直连路由加删前就开着的套接字：照数它的包从哪张网卡到 B
	w.mu.Lock()
	var saw []string
	srcOK := len(w.seen) > 0
	for k, n := range w.seen {
		saw = append(saw, fmt.Sprintf("%s×%d", k, n))
		if strings.Contains(k, " UDP→") {
			continue
		}
		if !strings.HasSuffix(k, " "+labA.String()) {
			srcOK = false
		}
	}
	w.mu.Unlock()
	sort.Strings(saw)
	ok := got == 3 && srcOK
	mark := map[bool]string{true: "符合", false: "不符"}[ok]
	fmt.Printf("%-14s 回 %d/3  B 收到 [%s]  H 转了 %d 个  %s\n", c, got, strings.Join(saw, ","), hf, mark)
	return ok
}

// udpBound 从一直开着的、绑在 10.77.0.2 上的套接字往 B 的 9 口发 3 个 UDP 包（B 记从哪张网卡收到）。
func (w *labWorld) udpBound() {
	if w.bound == nil {
		c, err := net.ListenUDP("udp4", net.UDPAddrFromAddrPort(netip.AddrPortFrom(labA, 0)))
		if err != nil {
			fmt.Println("  开不了绑在隧道地址上的套接字：", err)
			return
		}
		w.bound = c
	}
	for i := 0; i < 3; i++ {
		w.bound.WriteToUDPAddrPort([]byte("z9d"), netip.AddrPortFrom(labB, 9))
	}
	time.Sleep(300 * time.Millisecond)
}

// labPing 用系统 ping 发 3 个，数回了几个（中文输出里每个回复带「TTL=」）。
func labPing(dst netip.Addr) int {
	out, _ := exec.Command("ping", "-n", "3", "-w", "1000", dst.String()).CombinedOutput()
	return strings.Count(string(out), "TTL=")
}
