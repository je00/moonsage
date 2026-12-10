//go:build lab

package main

// Z9d 的网卡、端口摸底：ifaces（地址标记）、ports（保留端口段）、stun（NAT 映射）、linklocal（查接口参数 Set 报错是哪一项）。

import (
	"crypto/rand"
	"encoding/binary"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"strconv"
	"strings"
	"syscall"
	"time"

	"golang.org/x/sys/windows"

	"moonsage/client/internal/winipcfg"
	"moonsage/client/internal/winnet"
)

// ifaces 打出每张网卡和地址的标记（候选地址怎么挑在 Windows 上照什么认）。
func ifaces() error {
	aas, err := winipcfg.GetAdaptersAddresses(windows.AF_UNSPEC, winipcfg.GAAFlagIncludeAllInterfaces)
	if err != nil {
		return err
	}
	goFlags := map[int]string{}
	if ifs, err := net.Interfaces(); err == nil {
		for _, i := range ifs {
			goFlags[i.Index] = i.Flags.String()
		}
	}
	for _, a := range aas {
		fmt.Printf("%s「%s」类型 %d 状态 %d 隧道类型 %d 网卡号 %d/%d Go 标记 [%s] 网关 %v metric %d/%d\n",
			a.FriendlyName(), a.Description(), a.IfType, a.OperStatus, a.TunnelType, a.IfIndex, a.IPv6IfIndex,
			goFlags[int(a.IfIndex)], a.FirstGatewayAddress != nil, a.Ipv4Metric, a.Ipv6Metric)
		for u := a.FirstUnicastAddress; u != nil; u = u.Next {
			fmt.Printf("    %s/%d 前缀来源 %d 后缀来源 %d DAD %d 首选寿命 %d 有效寿命 %d\n",
				u.Address.IP(), u.OnLinkPrefixLength, u.PrefixOrigin, u.SuffixOrigin, u.DadState, u.PreferredLifetime, u.ValidLifetime)
		}
	}
	return nil
}

// ports 逐个绑 UDP 端口，按结果分段打出（连着的同一种结果并成一段）。
func ports(lo, hi, local string) error {
	a, err := strconv.Atoi(lo)
	if err != nil {
		return err
	}
	b, err := strconv.Atoi(hi)
	if err != nil {
		return err
	}
	ip := netip.IPv4Unspecified()
	if local != "" {
		if ip, err = netip.ParseAddr(local); err != nil {
			return err
		}
	}
	start, last := a, ""
	flush := func(end int) {
		if last != "" {
			fmt.Printf("  %d–%d：%s\n", start, end, last)
		}
	}
	for p := a; p <= b; p++ {
		res := "能绑"
		c, err := net.ListenUDP("udp4", net.UDPAddrFromAddrPort(netip.AddrPortFrom(ip, uint16(p))))
		if err != nil {
			var errno syscall.Errno
			if errors.As(err, &errno) {
				res = fmt.Sprintf("错误码 %d（%v）", uint32(errno), errno)
			} else {
				res = err.Error()
			}
		} else {
			c.Close()
		}
		if res != last {
			flush(p - 1)
			start, last = p, res
		}
	}
	flush(b)
	return nil
}

// stun 从一个绑在本机地址、用 IP_UNICAST_IF 绑了那张网卡的套接字，问每台 STUN 一次（同一个套接字），打出各自看到的映射：
// 映射端口都一样是「不随目的变」的 NAT，打洞有戏；不一样是对称的。
func stun(local string, servers []string) error {
	ip, err := netip.ParseAddr(local)
	if err != nil {
		return err
	}
	idx := -1
	ifs, _ := net.Interfaces()
	for _, i := range ifs {
		as, _ := i.Addrs()
		for _, x := range as {
			if n, ok := x.(*net.IPNet); ok {
				if a, ok := netip.AddrFromSlice(n.IP); ok && a.Unmap() == ip {
					idx = i.Index
				}
			}
		}
	}
	if idx < 0 {
		return fmt.Errorf("本机网卡上没有 %s", ip)
	}
	c, err := net.ListenUDP("udp4", net.UDPAddrFromAddrPort(netip.AddrPortFrom(ip, 0)))
	if err != nil {
		return err
	}
	defer c.Close()
	rc, _ := c.SyscallConn()
	var serr error
	rc.Control(func(fd uintptr) {
		var be [4]byte
		binary.BigEndian.PutUint32(be[:], uint32(idx))
		serr = windows.SetsockoptInt(windows.Handle(fd), windows.IPPROTO_IP, 31, int(binary.LittleEndian.Uint32(be[:]))) // 网络字节序
	})
	if serr != nil {
		return fmt.Errorf("IP_UNICAST_IF：%w", serr)
	}
	fmt.Printf("本地 %s（网卡号 %d）\n", c.LocalAddr(), idx)
	for _, s := range servers {
		ap, err := netip.ParseAddrPort(s)
		if err != nil {
			return err
		}
		var id [12]byte
		rand.Read(id[:])
		req := make([]byte, 20)
		binary.BigEndian.PutUint16(req[0:], 0x0001)
		binary.BigEndian.PutUint32(req[4:], 0x2112A442)
		copy(req[8:], id[:])
		got := "3 秒没回"
		for try := 0; try < 3 && strings.HasSuffix(got, "没回"); try++ {
			c.WriteToUDPAddrPort(req, ap)
			c.SetReadDeadline(time.Now().Add(time.Second))
			buf := make([]byte, 1500)
			n, from, err := c.ReadFromUDPAddrPort(buf)
			for err == nil && (n < 20 || string(buf[8:20]) != string(id[:])) { // 上一台晚到的回包不算：按事务号对
				n, from, err = c.ReadFromUDPAddrPort(buf)
			}
			if err != nil {
				continue
			}
			got = fmt.Sprintf("从 %s 回：映射 %s", from, stunMapped(buf[:n]))
		}
		fmt.Printf("  %s %s\n", s, got)
	}
	return nil
}

func stunMapped(b []byte) string {
	if len(b) < 20 {
		return "太短"
	}
	for off := 20; off+4 <= len(b); {
		t := binary.BigEndian.Uint16(b[off:])
		l := int(binary.BigEndian.Uint16(b[off+2:]))
		v := b[off+4:]
		if len(v) < l {
			break
		}
		v = v[:l]
		if (t == 0x0020 || t == 0x0001) && l >= 8 && v[1] == 1 {
			port := binary.BigEndian.Uint16(v[2:])
			var a [4]byte
			copy(a[:], v[4:8])
			if t == 0x0020 {
				port ^= 0x2112
				binary.BigEndian.PutUint32(a[:], binary.BigEndian.Uint32(a[:])^0x2112A442)
			}
			return netip.AddrPortFrom(netip.AddrFrom4(a), port).String()
		}
		off += 4 + (l+3)&^3
	}
	return "没有映射地址"
}

// linklocal：读一张网卡的 IPv4 接口参数，只把 LinkLocalAddressBehavior 设成 v（0 永远关、1 延迟、2 永远开）再 Set，报结果、回读。
// timeout 不是空就同时把 LinkLocalAddressTimeout 设成它（Z9d：awg1 关链路本地地址时 Set 回「参数不对」，查是哪一项）。
func linklocal(iface, v, timeout string) error {
	l, err := winnet.LUIDOf(iface)
	if err != nil {
		return err
	}
	ipif, err := l.IPInterface(windows.AF_INET)
	if err != nil {
		return err
	}
	fmt.Printf("原来：LinkLocalAddressBehavior %d、Timeout %d、SitePrefixLength %d\n", ipif.LinkLocalAddressBehavior, ipif.LinkLocalAddressTimeout, ipif.SitePrefixLength)
	n, _ := strconv.Atoi(v)
	ipif.LinkLocalAddressBehavior = winipcfg.LinkLocalAddressBehavior(n)
	if timeout != "" {
		t, _ := strconv.Atoi(timeout)
		ipif.LinkLocalAddressTimeout = uint32(t)
	}
	err = ipif.Set()
	back, _ := l.IPInterface(windows.AF_INET)
	fmt.Printf("Set：%v；回读 LinkLocalAddressBehavior %d\n", err, back.LinkLocalAddressBehavior)
	return nil
}
