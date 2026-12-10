package direct

import "net/netip"

// WinAddr 是 Windows 上 GetAdaptersAddresses 给的一张网卡上的一个地址（cands_windows.go 读，winAddrInfo 换成 AddrInfo；
// 换法不分平台，在 mac 上跑题）。数值照 ipifcons.h、nldef.h、iptypes.h。
type WinAddr struct {
	Iface        string // 网卡的 FriendlyName（「以太网」「MoonSage」「vEthernet (WSL)」）
	IfType       uint32
	OperStatus   uint32
	Addr         netip.Addr
	SuffixOrigin uint32
	DadState     uint32
	Preferred    uint32 // 首选寿命（秒）：0 是过期
}

const (
	winIfOperUp       = 1
	winIfTypePPP      = 23
	winIfTypeLoopback = 24
	winIfTypeVirtual  = 53 // IF_TYPE_PROP_VIRTUAL：Wintun（mihomo 的 Meta、我们的两张、AmneziaWG 的）
	winIfTypeTunnel   = 131

	winSuffixRandom = 5

	winDadTentative  = 1
	winDadDuplicate  = 2
	winDadDeprecated = 3
	winDadPreferred  = 4
)

// winAddrInfo 把一个 Windows 地址换成 Pick 认的标记：
//   - 网卡开着：OperStatus 是 Up；
//   - 回环：类型 24；
//   - 点对点（隧道，Pick 不要）：类型 53（Wintun）、131（隧道）、23（PPP）。Go 的 net.Interfaces 只给 131、23 标点对点，
//     Wintun 那类认不出（mihomo 的 Meta 上的地址就成了第一候选），所以 Windows 上自己按类型标；
//   - IPv6 过期：DAD 状态是 Deprecated，或首选寿命是 0；
//   - IPv6 不能用：DAD 状态不是 Preferred、也不是 Deprecated（查重中、重了、无效）；
//   - IPv6 临时地址：后缀来源是 Random。Windows 默认把稳定地址的后缀也随机生成（RandomizeIdentifiers），但 Windows 11 上
//     这种随机后缀的链路本地地址报的是 Link（4，Z9d 11-19 上机看到），所以按 Random 一律算临时；认错了只是少一个候选（D14：
//     认不准就不要）。有全局 IPv6 的 Windows 上再核稳定地址报什么。
func winAddrInfo(a WinAddr) AddrInfo {
	ip := a.Addr.Unmap()
	info := AddrInfo{Iface: a.Iface, Addr: ip, Up: a.OperStatus == winIfOperUp, Loopback: a.IfType == winIfTypeLoopback,
		PointToPoint: a.IfType == winIfTypeVirtual || a.IfType == winIfTypeTunnel || a.IfType == winIfTypePPP}
	if ip.Is6() {
		info.Deprecated = a.DadState == winDadDeprecated || a.Preferred == 0
		info.Tentative = a.DadState != winDadPreferred && a.DadState != winDadDeprecated
		info.Temporary = a.SuffixOrigin == winSuffixRandom
	}
	return info
}
