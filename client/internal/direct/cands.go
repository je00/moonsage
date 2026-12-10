package direct

import (
	"net/netip"
	"slices"
	"strconv"
	"strings"

	"moonsage/client/internal/direct/punch"
)

// MaxCands 是每个地址族最多几个候选（D14）。
const MaxCands = 4

// AddrInfo 是一张网卡上的一个地址和标记。平台各读各的（Linux 读 /proc/net/if_inet6，macOS 读 ifconfig），挑选在 Pick 一处。
type AddrInfo struct {
	Iface        string
	Addr         netip.Addr
	Up           bool
	Loopback     bool
	PointToPoint bool // 隧道网卡（utun、awg、tun）都是点对点的
	Temporary    bool // IPv6 临时地址（隐私扩展）
	Deprecated   bool // IPv6 过期了，不该再拿来开新连接
	Tentative    bool // IPv6 还不能用：查重中、查重失败、macOS 的 detached
}

// Cands 是本机的候选地址（只有地址；Z13d 起由打洞套接字配上端口）。
type Cands struct{ V6, V4 []netip.Addr }

// Pick 挑本机的候选（D14）：
//   - IPv6 只要全局单播、不是 ULA、不是临时的、没过期、能用的。临时地址会换，macOS 默认又拿它往外发，
//     所以 Z13d 的套接字要绑在挑出来的这个地址上（D14）；
//   - IPv4 要私网地址（两台在一个局域网时直接走它），内网段（10.20.0.0/24）的不算；网卡上直接是公网地址的也要（Z13e）。
//     照「私网非网桥、公网非网桥、网桥」排（Z13e 审查低：打洞套接字绑在第一个上，有公网地址又有 docker0 的机器原来绑到 docker0、
//     Linux 上还 SO_BINDTODEVICE 绑死，IPv4 直连打不通）；公网映射由收发层从打洞套接字问 STUN 问来（D6）；
//   - 网卡要开着，不要回环、不要点对点（隧道）；照网卡给的顺序，docker、虚拟机的网桥排在后面，重的只算一次，每族最多 MaxCands 个。
func Pick(in []AddrInfo, s Self) Cands {
	var c Cands
	var tiers [3][]netip.Addr // IPv4：私网非网桥、公网非网桥、网桥
	seen := map[netip.Addr]bool{}
	ordered := make([]AddrInfo, 0, len(in))
	for _, bridge := range []bool{false, true} { // 网桥上的排在后面，别的照原来的顺序
		for _, x := range in {
			if bridgeIface(x.Iface) == bridge {
				ordered = append(ordered, x)
			}
		}
	}
	for _, x := range ordered {
		ip := x.Addr.Unmap().WithZone("")
		if !x.Up || x.Loopback || x.PointToPoint || seen[ip] {
			continue
		}
		switch {
		case ip.Is6():
			if ip.IsGlobalUnicast() && !ip.IsPrivate() && !x.Temporary && !x.Deprecated && !x.Tentative && len(c.V6) < MaxCands {
				c.V6 = append(c.V6, ip)
				seen[ip] = true
			}
		case ip.Is4():
			tier := 0
			switch {
			case ip.IsPrivate() && !s.Network.Contains(ip):
			case !ip.IsPrivate() && usableV4(ip, s):
				tier = 1
			default:
				continue
			}
			if bridgeIface(x.Iface) {
				tier = 2
			}
			tiers[tier] = append(tiers[tier], ip)
			seen[ip] = true
		}
	}
	for _, t := range tiers {
		for _, ip := range t {
			if len(c.V4) < MaxCands {
				c.V4 = append(c.V4, ip)
			}
		}
	}
	return c
}

// CleanPeerCands 筛对端报来的候选（D14）：认不出的、回环、链路本地、组播、未指定、广播、ULA、内网段、VPS 的、
// notThere 那几段都丢；每族最多 MaxCands 个。不整份拒：对端网卡上本来就有这些地址。端口：
//   - IPv6、私网 IPv4 要在打洞套接字那一段（41000–41999，D16）：那是对端套接字绑的，不经 NAT；
//   - 公网 IPv4（STUN 问到的映射，Z13e）什么端口都有，只挡低于 1024 的（53 在里面，方案 D6；Z13d 审查留下的那条）。
func CleanPeerCands(v6, v4 []string, s Self) ([]netip.AddrPort, []netip.AddrPort) {
	var o6, o4 []netip.AddrPort
	for _, x := range v6 {
		ap, err := netip.ParseAddrPort(x)
		ip := ap.Addr()
		if err == nil && portOK(ap) && ip.Is6() && !ip.Is4In6() && ip.Zone() == "" && ip.IsGlobalUnicast() && !ip.IsPrivate() &&
			!avoided(ip, s) && len(o6) < MaxCands {
			o6 = append(o6, ap)
		}
	}
	for _, x := range v4 {
		ap, err := netip.ParseAddrPort(x)
		ip := ap.Addr()
		ok := err == nil && ip.Is4() && usableV4(ip, s) && (portOK(ap) || (!ip.IsPrivate() && ap.Port() >= 1024))
		if ok && len(o4) < MaxCands && !slices.Contains(o4, ap) {
			o4 = append(o4, ap)
		}
	}
	return o6, o4
}

// SourceOK 是收发层核打洞包来源的筛子（Z13d 审查中 1，主线 11-18）：同筛对端候选的那几条（不是内网段、不是 VPS 的内外网地址、
// 不在 notThere 那几段、不是回环、链路本地、组播、ULA），端口不小于 1024（不限在打洞那一段：Z13e 的 NAT 映射端口什么都有）。
// 过不了的不回 pong、不认路、它来的 AWG 包也不收：伪造成 8.8.8.8:53 的 ping 一个都不回。
func SourceOK(s Self) func(netip.AddrPort) bool {
	return func(ap netip.AddrPort) bool {
		ip := ap.Addr().Unmap()
		if ap.Port() < 1024 || ip.Zone() != "" {
			return false
		}
		if ip.Is4() {
			return usableV4(ip, s)
		}
		return ip.IsGlobalUnicast() && !ip.IsPrivate() && !avoided(ip, s)
	}
}

func portOK(ap netip.AddrPort) bool { return ap.Port() >= punch.PortLo && ap.Port() <= punch.PortHi }

// notThere 是 IPv4 里不当候选、不当 STUN 的几段（审查低 8，和收发层筛 STUN 映射的同一份：punch.Reserved）。
var notThere = punch.Reserved

// usableV4：对端报来的 IPv4 候选能不能收：全局单播、不在 notThere 里、不在内网段、不是 VPS 的内外网地址。私网地址收（局域网直连）。
func usableV4(ip netip.Addr, s Self) bool {
	if !ip.IsGlobalUnicast() || s.Network.Contains(ip) || ip == s.VPS || avoided(ip, s) {
		return false
	}
	for _, p := range notThere {
		if p.Contains(ip) {
			return false
		}
	}
	return true
}

// publicV4：能当 STUN 的地址：usableV4 再去掉私网的。
func publicV4(ip netip.Addr, s Self) bool { return usableV4(ip, s) && !ip.IsPrivate() }

func avoided(ip netip.Addr, s Self) bool {
	for _, x := range s.Avoid {
		if x.Unmap() == ip {
			return true
		}
	}
	return false
}

// bridgeIface：docker、虚拟机这类网桥（Linux、macOS、Windows 的名字都在这一份里）（上面的私网地址对端多半够不着）：本机候选里排在后面（审查低 8）。
func bridgeIface(name string) bool {
	for _, p := range []string{"docker", "br-", "bridge", "virbr", "vmnet", "veth", "cni", "flannel", "lxc", "lxd", "podman", "vboxnet",
		// Windows（Z9d）：Hyper-V、WSL 的虚拟交换机，VMware、VirtualBox 的主机网卡。Hyper-V 主机上接了外部交换机时，
		// 真的局域网网卡也叫 vEthernet (…)：排在后面，照样是候选
		"vEthernet", "VMware Network Adapter", "VirtualBox Host-Only"} {
		if strings.HasPrefix(name, p) {
			return true
		}
	}
	return false
}

// parseIfInet6 读 Linux 的 /proc/net/if_inet6：地址（32 位十六进制）、网卡号、前缀长、范围、标记、网卡名。
// 标记：0x01 临时、0x08 查重失败、0x20 过期、0x40 查重中。只填地址、网卡名和这几个标记，别的由调用方从网卡补。
func parseIfInet6(text string) map[netip.Addr]AddrInfo {
	out := map[netip.Addr]AddrInfo{}
	for _, line := range strings.Split(text, "\n") {
		f := strings.Fields(line)
		if len(f) != 6 || len(f[0]) != 32 {
			continue
		}
		var b [16]byte
		ok := true
		for i := range b {
			v, err := strconv.ParseUint(f[0][2*i:2*i+2], 16, 8)
			if err != nil {
				ok = false
				break
			}
			b[i] = byte(v)
		}
		flags, err := strconv.ParseUint(f[4], 16, 32)
		if !ok || err != nil {
			continue
		}
		ip := netip.AddrFrom16(b)
		out[ip] = AddrInfo{Iface: f[5], Addr: ip, Temporary: flags&0x01 != 0, Deprecated: flags&0x20 != 0, Tentative: flags&(0x40|0x08) != 0}
	}
	return out
}

// parseIfconfig 读 macOS 的 ifconfig 输出里的 inet6 行：地址后面的字样里看 temporary、deprecated、tentative、detached、duplicated。
func parseIfconfig(text string) map[netip.Addr]AddrInfo {
	out := map[netip.Addr]AddrInfo{}
	iface := ""
	for _, line := range strings.Split(text, "\n") {
		if line == "" {
			continue
		}
		if line[0] != ' ' && line[0] != '\t' {
			if i := strings.IndexByte(line, ':'); i > 0 {
				iface = line[:i]
			}
			continue
		}
		f := strings.Fields(line)
		if len(f) < 2 || f[0] != "inet6" {
			continue
		}
		ip, err := netip.ParseAddr(f[1])
		if err != nil {
			continue
		}
		ip = ip.WithZone("")
		x := AddrInfo{Iface: iface, Addr: ip}
		for _, w := range f[2:] {
			switch w {
			case "temporary":
				x.Temporary = true
			case "deprecated":
				x.Deprecated = true
			case "tentative", "detached", "duplicated":
				x.Tentative = true
			}
		}
		out[ip] = x
	}
	return out
}
