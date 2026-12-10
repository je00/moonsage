package direct

import (
	"net/netip"

	"golang.org/x/sys/windows"

	"moonsage/client/internal/winipcfg"
)

// Local 读本机每张网卡上的地址和标记（交给 Pick 挑）：Windows 上从 GetAdaptersAddresses 一次读全（网卡类型、状态、
// 每个地址的 DAD 状态、后缀来源、首选寿命），换法见 winAddrInfo（Z9 方案 D11）。
func Local() ([]AddrInfo, error) {
	aas, err := winipcfg.GetAdaptersAddresses(windows.AF_UNSPEC, winipcfg.GAAFlagSkipAnycast|winipcfg.GAAFlagSkipMulticast|winipcfg.GAAFlagSkipDNSServer)
	if err != nil {
		return nil, err
	}
	var out []AddrInfo
	for _, a := range aas {
		name := a.FriendlyName()
		for u := a.FirstUnicastAddress; u != nil; u = u.Next {
			ip, ok := netip.AddrFromSlice(u.Address.IP())
			if !ok {
				continue
			}
			out = append(out, winAddrInfo(WinAddr{Iface: name, IfType: uint32(a.IfType), OperStatus: uint32(a.OperStatus), Addr: ip,
				SuffixOrigin: uint32(u.SuffixOrigin), DadState: uint32(u.DadState), Preferred: u.PreferredLifetime}))
		}
	}
	return out, nil
}
