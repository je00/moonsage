package winnet

import "net/netip"

// AddrPrefix 是 Windows 上给网卡配地址时用的前缀：内嵌驱动交来的是 /32（macOS 要这样），Windows 上配 /32 时，隧道里
// 回来的包在 TCP/IP 层被当成「不是发给本机的」丢掉（pktmon：无本地目标，ipstats 的 In Address Errors 涨；Z9a 在
// Windows 11 上测得改用 /24 后可达）。所以照 wireguard-windows 的做法，配成内网网段的长度：
// routes 里包含这个地址、最长的那条。没有包含它的就照原样。
func AddrPrefix(addr netip.Prefix, routes []netip.Prefix) netip.Prefix {
	best := -1
	for _, r := range routes {
		if r.Addr().Is4() == addr.Addr().Is4() && r.Masked().Contains(addr.Addr()) && r.Bits() > best {
			best = r.Bits()
		}
	}
	if best < 0 {
		return addr
	}
	return netip.PrefixFrom(addr.Addr(), best)
}

// HalfRoutes 把内网网段拆成两半挂到我们网卡上（Z9e 方案 E6 第 2 条，照 macOS）：别人整段占着（AmneziaWG 的 /24、metric 0）时，
// 不绑地址的包按最长前缀走我们。只拆 IPv4、掩干净；/32 的照原样。地址照旧配成整段的长度（AddrPrefix），G、S 两组照旧按整段。
func HalfRoutes(routes []netip.Prefix) []netip.Prefix {
	var out []netip.Prefix
	for _, r := range routes {
		if !r.Addr().Is4() {
			continue
		}
		r = r.Masked()
		if r.Bits() >= 32 {
			out = append(out, r)
			continue
		}
		lo := netip.PrefixFrom(r.Addr(), r.Bits()+1)
		b := r.Addr().As4()
		bit := r.Bits() // 下一半：第 bit 位（从 0 数、高位在前）置 1
		b[bit/8] |= 0x80 >> (bit % 8)
		out = append(out, lo, netip.PrefixFrom(netip.AddrFrom4(b), r.Bits()+1))
	}
	return out
}
