//go:build linux || darwin

package direct

import (
	"net"
	"net/netip"
)

// Local 读本机每张网卡上的地址和标记（交给 Pick 挑）：网卡的开关、回环、点对点从系统拿，
// IPv6 的临时、过期、查重标记由 v6Flags（平台各一份）补。
func Local() ([]AddrInfo, error) {
	ifs, err := net.Interfaces()
	if err != nil {
		return nil, err
	}
	flags, _ := v6Flags() // 读不到标记时宁可不要 IPv6 候选：见下
	var out []AddrInfo
	for _, ifc := range ifs {
		addrs, err := ifc.Addrs()
		if err != nil {
			continue
		}
		for _, x := range addrs {
			n, ok := x.(*net.IPNet)
			if !ok {
				continue
			}
			ip, ok := netip.AddrFromSlice(n.IP)
			if !ok {
				continue
			}
			ip = ip.Unmap()
			info := AddrInfo{Iface: ifc.Name, Addr: ip, Up: ifc.Flags&net.FlagUp != 0,
				Loopback: ifc.Flags&net.FlagLoopback != 0, PointToPoint: ifc.Flags&net.FlagPointToPoint != 0}
			if ip.Is6() {
				f, ok := flags[ip]
				if !ok {
					info.Tentative = true // 不知道是不是临时地址：不拿它当候选（D14）
				}
				info.Temporary, info.Deprecated = f.Temporary, f.Deprecated
				info.Tentative = info.Tentative || f.Tentative
			}
			out = append(out, info)
		}
	}
	return out, nil
}
