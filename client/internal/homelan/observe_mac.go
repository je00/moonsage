package homelan

import (
	"bytes"
	"encoding/binary"
	"fmt"
	"net"
	"net/netip"
)

// macOS 的 NET_RT_DUMP 是一串 rt_msghdr（92 字节头）+ 按 rtm_addrs 位序排的 sockaddr。
// 只在 observe_darwin.go 取字节，这里的解析在三端都能测。
const (
	rtmVersion, rtmGet = 5, 0x4
	rtMsghdrLen        = 92
	afInet, afLink     = 2, 18

	rtaDst, rtaGateway, rtaNetmask = 0, 1, 2

	rtfUp                   = 0x1
	rtfReject, rtfBlackhole = 0x8, 0x1000
	rtfLLInfo               = 0x400
	rtfIfscope              = 0x1000000
	rtfCondemned, rtfDead   = 0x2000000, 0x20000000
	unusable                = rtfReject | rtfBlackhole | rtfCondemned | rtfDead
)

type ribEntry struct {
	index int
	flags uint32
	addrs [8][]byte // RTAX_*；没有的是 nil，长度 0 的 sockaddr 是空切片
}

// walkRIB 逐条读；一条的长度对不上就是整段读坏了，返回错误（上层当瞬时故障）。版本、类型不认得的跳过。
func walkRIB(b []byte, fn func(ribEntry)) error {
	for off := 0; off < len(b); {
		m := b[off:]
		if len(m) < 4 {
			return fmt.Errorf("路由表第 %d 字节起只剩 %d 字节", off, len(m))
		}
		n := int(binary.LittleEndian.Uint16(m))
		if n < 4 || n > len(m) {
			return fmt.Errorf("路由表第 %d 字节起的消息长度 %d 不对", off, n)
		}
		m, off = m[:n], off+n
		if m[2] != rtmVersion || m[3] != rtmGet {
			continue
		}
		if n < rtMsghdrLen {
			return fmt.Errorf("路由表里一条 RTM_GET 消息的头只有 %d 字节", n)
		}
		e := ribEntry{index: int(binary.LittleEndian.Uint16(m[4:])), flags: binary.LittleEndian.Uint32(m[8:])}
		mask, sa := binary.LittleEndian.Uint32(m[12:]), m[rtMsghdrLen:]
		for i := range e.addrs {
			if mask&(1<<i) == 0 {
				continue
			}
			if len(sa) == 0 {
				return fmt.Errorf("路由表里一条消息缺第 %d 个地址", i)
			}
			size := int(sa[0])
			padded := max(4, (size+3)&^3) // Darwin 按 4 字节对齐，空掩码也占 4 字节
			if padded > len(sa) {
				return fmt.Errorf("路由表里一条消息的第 %d 个地址超出消息", i)
			}
			e.addrs[i], sa = sa[:size], sa[padded:]
		}
		fn(e)
	}
	return nil
}

func inet4(sa []byte) (netip.Addr, bool) {
	if len(sa) < 8 || sa[1] != afInet {
		return netip.Addr{}, false
	}
	return netip.AddrFrom4([4]byte(sa[4:8])), true
}

// zeroMask：0.0.0.0/0 的掩码是长度 0 的 sockaddr（或地址部分全 0）；nil 是没给掩码（主机路由）。
func zeroMask(sa []byte) bool {
	if sa == nil {
		return false
	}
	for i := 4; i < len(sa); i++ {
		if sa[i] != 0 {
			return false
		}
	}
	return true
}

// defaultRoute 找没绑网卡（非 ifscope）的 0.0.0.0/0。Clash 的拆段路由目的也可能是 0，必须看掩码。
// 网关是 link# 时 gw 无效；没有这条时 index 是 0。
func defaultRoute(rib []byte) (index int, gw netip.Addr, err error) {
	err = walkRIB(rib, func(e ribEntry) {
		dst, ok := inet4(e.addrs[rtaDst])
		if index != 0 || !ok || !dst.IsUnspecified() || !zeroMask(e.addrs[rtaNetmask]) ||
			e.flags&rtfUp == 0 || e.flags&(rtfHost|rtfIfscope|unusable) != 0 {
			return
		}
		index = e.index
		if a, ok := inet4(e.addrs[rtaGateway]); ok && !a.IsUnspecified() && e.flags&rtfGateway != 0 {
			gw = a
		}
	})
	return index, gw, err
}

// arpMAC 在邻居表里找 ip 在网卡 index 上的 MAC；没有、没解析出来（sdl_alen 是 0）返回 nil。
func arpMAC(rib []byte, ip netip.Addr, index int) (mac []byte, err error) {
	err = walkRIB(rib, func(e ribEntry) {
		dst, ok := inet4(e.addrs[rtaDst])
		if mac != nil || !ok || dst != ip || e.index != index || e.flags&rtfLLInfo == 0 {
			return
		}
		// sockaddr_dl：[4]类型 [5]名字长 [6]地址长 [7]选择符长 [8:]名字+地址
		sdl := e.addrs[rtaGateway]
		if len(sdl) < 8 || sdl[1] != afLink || sdl[6] != 6 {
			return
		}
		if o := 8 + int(sdl[5]); o+6 <= len(sdl) && !bytes.Equal(sdl[o:o+6], scrubbedMAC) {
			mac = sdl[o : o+6]
		}
	})
	return mac, err
}

// scrubbedMAC 是内核不让这个进程看链路层地址时填的假 MAC（xnu dlil_ifaddr_bytes）：当没有，不能拿去比、拿去登记。
var scrubbedMAC = []byte{2, 0, 0, 0, 0, 0}

// observeRIB 从一份 IPv4 路由表（NET_RT_DUMP）里取默认网关和网关 MAC。网卡名、网卡上的地址由调用方给。
func observeRIB(rib []byte, iface func(index int) (string, []netip.Addr, error)) (Obs, error) {
	var o Obs
	index, gw, err := defaultRoute(rib)
	if err != nil || index == 0 {
		return o, err // 没有默认路由（没联网）时 err 是 nil
	}
	o.Gateway = gw
	name, addrs, err := iface(index)
	if err != nil {
		return o, fmt.Errorf("读不了默认路由那张网卡（%d）：%w", index, err)
	}
	o.Iface = name
	if !gw.IsValid() {
		return o, nil
	}
	o.Local = addrs
	mac, err := arpMAC(rib, gw, index)
	if err != nil {
		return o, err
	}
	if m, err := NormalizeMAC(net.HardwareAddr(mac).String()); err == nil {
		o.MAC = m
	}
	return o, nil
}

// 路由套接字消息（<net/route.h>）：头 4 字节是长度、版本、类型，路由消息的 rtm_flags 在第 8 字节起。
const (
	rtmAdd, rtmDelete, rtmChange      = 0x1, 0x2, 0x3
	rtmNewAddr, rtmDelAddr, rtmIfInfo = 0xc, 0xd, 0xe
	rtfGateway, rtfHost               = 0x2, 0x4
	rtfWasCloned                      = 0x20000
)

// routeChanged：路由套接字读到的这一段里有没有「网络变了」的消息：网卡地址增删、网卡状态，和带网关的网段路由
// （默认路由换了、Clash 加了它那几段）的增删改。主机路由（邻居表项、按需克隆出来的到某台机器的路由）不算：
// 平时一有新连接就有，算进去就成了一直在判（在家时每判一次都要连锚点）。
func routeChanged(b []byte) bool {
	for len(b) >= 4 {
		n := int(binary.LittleEndian.Uint16(b[0:2]))
		if n < 4 || n > len(b) {
			return false
		}
		switch b[3] {
		case rtmNewAddr, rtmDelAddr, rtmIfInfo:
			return true
		case rtmAdd, rtmDelete, rtmChange:
			if n >= 12 {
				flags := binary.LittleEndian.Uint32(b[8:12])
				if flags&rtfGateway != 0 && flags&(rtfHost|rtfWasCloned) == 0 {
					return true
				}
			}
		}
		b = b[n:]
	}
	return false
}
