package punch

import (
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"math/rand/v2"
	"net"
	"net/netip"
	"syscall"
)

// 打洞套接字的本地端口固定在这一段（D16，主线 11-18）：不在 macOS 的临时端口段里，断网保护按这一段放行，
// 换套接字不碰 pf。
const (
	PortLo = 41000
	PortHi = 41999
)

// Listen 开一个绑在 local 上、本地端口在 PortLo–PortHi 里随机挑的 UDP 套接字，再绑到 local 所在的网卡（macOS 的 IP_BOUND_IF、
// Linux 的 SO_BINDTODEVICE、Windows 的 IP_UNICAST_IF：Clash 的 TUN 开着也不进 mihomo；网卡没了就开不了，不开直连）。
// 端口被占、被系统保留时换一个，最多试 64 个。
func Listen(local netip.Addr) (*net.UDPConn, error) {
	ifi, err := ifaceOf(local)
	if err != nil {
		return nil, err
	}
	network := "udp4"
	if local.Is6() {
		network = "udp6"
	}
	lc := net.ListenConfig{Control: func(_, _ string, c syscall.RawConn) error { return bindIface(c, local.Is6(), ifi) }}
	start := PortLo + rand.IntN(PortHi-PortLo+1)
	var last error
	for i := 0; i < 64; i++ {
		port := PortLo + (start-PortLo+i*17)%(PortHi-PortLo+1)
		pc, err := lc.ListenPacket(context.Background(), network, netip.AddrPortFrom(local, uint16(port)).String())
		if err == nil {
			return pc.(*net.UDPConn), nil
		}
		last = err
		if !portBusy(err, busyCodes) {
			break
		}
	}
	return nil, fmt.Errorf("开不了打洞套接字（%s，端口 %d–%d）：%w", local, PortLo, PortHi, last)
}

// portBusy：开不了是因为这个端口不能用（换一个再试），不是别的错。busyCodes 平台各一份：unix 上是「地址已占用」；
// Windows 上 syscall.EADDRINUSE 不是 WSA 的错误码，要认 WSAEADDRINUSE（10048），另外绑到系统保留的端口段
// （Hyper-V、WSL、netsh add excludedportrange 留的）回 WSAEACCES（10013），也换一个（Z9 方案 D11）。
func portBusy(err error, codes []syscall.Errno) bool {
	for _, c := range codes {
		if errors.Is(err, c) {
			return true
		}
	}
	return false
}

// ifaceOf 找 local 在哪张网卡上（macOS 绑网卡用；Linux 只核它在本机）。
func ifaceOf(local netip.Addr) (*net.Interface, error) {
	ifs, err := net.Interfaces()
	if err != nil {
		return nil, err
	}
	for i := range ifs {
		addrs, err := ifs[i].Addrs()
		if err != nil {
			continue
		}
		for _, x := range addrs {
			if n, ok := x.(*net.IPNet); ok {
				if a, ok := netip.AddrFromSlice(n.IP); ok && a.Unmap() == local {
					return &ifs[i], nil
				}
			}
		}
	}
	return nil, fmt.Errorf("本机网卡上没有 %s", local)
}

// unicastIfV4（Windows 的 IP_UNICAST_IF 用，放在这里好在 mac 上跑题）把网卡号排成网络字节序，再按本机字节序读成 int 交给 setsockopt（文档：IP_UNICAST_IF 要网络字节序）。
func unicastIfV4(idx int) int {
	var b [4]byte
	binary.BigEndian.PutUint32(b[:], uint32(idx))
	return int(binary.NativeEndian.Uint32(b[:]))
}
