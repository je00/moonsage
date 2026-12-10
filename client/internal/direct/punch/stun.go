package punch

// STUN（RFC 5389）最小的一块：只发 Binding 请求，只读回包里的映射地址（XOR-MAPPED-ADDRESS，没有就 MAPPED-ADDRESS）。
// 请求从打洞套接字发（方案 D6、D8）：问到的映射就是 AWG、打洞包出去时的那个。只发往名单口给的 STUN 地址（写死的 IPv4 字面量，
// 不查 DNS，I9），每个地址有上限（stunSpend）。

import (
	"crypto/rand"
	"encoding/binary"
	"net/netip"
)

const (
	stunMagic    = 0x2112A442
	stunBindReq  = 0x0001
	stunBindResp = 0x0101
	attrMapped   = 0x0001
	attrXor      = 0x0020
	stunHead     = 20
)

type stunID [12]byte

func newStunID() stunID {
	var t stunID
	if _, err := rand.Read(t[:]); err != nil {
		panic(err)
	}
	return t
}

// stunRequest 编一个不带属性的 Binding 请求（20 字节）。
func stunRequest(id stunID) []byte {
	b := make([]byte, stunHead)
	binary.BigEndian.PutUint16(b[0:], stunBindReq)
	binary.BigEndian.PutUint32(b[4:], stunMagic)
	copy(b[8:], id[:])
	return b
}

// looksSTUN：头两位是 0、带 magic cookie、长度对得上（AWG 的包、打洞包都不会这样：打洞包开头是 "MSD"）。
func looksSTUN(b []byte) bool {
	return len(b) >= stunHead && b[0]&0xC0 == 0 && binary.BigEndian.Uint32(b[4:]) == stunMagic &&
		stunHead+int(binary.BigEndian.Uint16(b[2:])) == len(b)
}

// parseStunResp 读一个 Binding 成功回包：事务号和映射地址（IPv4）。不是回包、读不出 IPv4 映射的 ok 是 false。
func parseStunResp(b []byte) (id stunID, mapped netip.AddrPort, ok bool) {
	if !looksSTUN(b) || binary.BigEndian.Uint16(b) != stunBindResp {
		return id, mapped, false
	}
	copy(id[:], b[8:20])
	var plain netip.AddrPort
	for i := stunHead; i+4 <= len(b); {
		at := binary.BigEndian.Uint16(b[i:])
		n := int(binary.BigEndian.Uint16(b[i+2:]))
		if i+4+n > len(b) {
			break
		}
		v := b[i+4 : i+4+n]
		switch at {
		case attrXor:
			if a, ok := stunAddr(v, true); ok {
				return id, a, true
			}
		case attrMapped:
			if a, ok := stunAddr(v, false); ok {
				plain = a
			}
		}
		i += 4 + (n+3)&^3
	}
	return id, plain, plain.IsValid()
}

// stunAddr 读一个地址属性（只认 IPv4：打洞套接字这一族是 IPv4，D6 的 STUN 也只有 IPv4）。
func stunAddr(v []byte, xor bool) (netip.AddrPort, bool) {
	if len(v) != 8 || v[1] != 1 {
		return netip.AddrPort{}, false
	}
	port := binary.BigEndian.Uint16(v[2:])
	ip := [4]byte(v[4:8])
	if xor {
		port ^= stunMagic >> 16
		var k [4]byte
		binary.BigEndian.PutUint32(k[:], stunMagic)
		for i := range ip {
			ip[i] ^= k[i]
		}
	}
	return netip.AddrPortFrom(netip.AddrFrom4(ip), port), port != 0
}

// stunResponse 编一个 Binding 回包（只给测试里的假 STUN 用）。
func stunResponse(id stunID, mapped netip.AddrPort) []byte {
	b := make([]byte, stunHead+12)
	binary.BigEndian.PutUint16(b[0:], stunBindResp)
	binary.BigEndian.PutUint16(b[2:], 12)
	binary.BigEndian.PutUint32(b[4:], stunMagic)
	copy(b[8:], id[:])
	binary.BigEndian.PutUint16(b[20:], attrXor)
	binary.BigEndian.PutUint16(b[22:], 8)
	b[25] = 1
	binary.BigEndian.PutUint16(b[26:], mapped.Port()^(stunMagic>>16))
	ip := mapped.Addr().As4()
	var k [4]byte
	binary.BigEndian.PutUint32(k[:], stunMagic)
	for i := range ip {
		b[28+i] = ip[i] ^ k[i]
	}
	return b
}

// Reserved 是 IPv4 里不当候选、不当 STUN、不当映射的几段（direct 的筛子也用它，审查低 8）：0/8、运营商级 NAT 段、
// 基准测试段（Clash 的 fake-ip 也用它）、240/4（保留，含广播）。回环、链路本地、组播由 IsGlobalUnicast 挡。
var Reserved = []netip.Prefix{
	netip.MustParsePrefix("0.0.0.0/8"),
	netip.MustParsePrefix("100.64.0.0/10"),
	netip.MustParsePrefix("198.18.0.0/15"),
	netip.MustParsePrefix("240.0.0.0/4"),
}

// mappedOK：STUN 看到的映射能不能当候选（Z13e 审查低）：公网 IPv4（全局单播、不是私网、不在 Reserved 里）、端口不小于 1024。
// 不过的不进本机报出去的候选，也不拿来判映射（对端那头本来也会筛掉，这头先核）。
func mappedOK(m netip.AddrPort) bool {
	ip := m.Addr()
	if !ip.Is4() || !ip.IsGlobalUnicast() || ip.IsPrivate() || m.Port() < 1024 {
		return false
	}
	for _, p := range Reserved {
		if p.Contains(ip) {
			return false
		}
	}
	return true
}

// 映射判成什么（D8）：几台 STUN（至少两个不同的 IP）看到的映射一样是 EIM；不一样、只问到一台、一台都没问到，都按「不是 EIM」。
// 只问到一台、看到的就是本机地址（网卡上就是公网地址，没有 NAT）也算 EIM。NATPending 是 STUN 还没问完。
const (
	NATPending = ""
	NATEIM     = "eim"
	NATOther   = "other"
)

// classify 照问到的映射判（answers：每台 STUN 的地址 → 它看到的映射）。
func classify(local netip.AddrPort, answers map[netip.AddrPort]netip.AddrPort) string {
	ips := map[netip.Addr]bool{}
	var first netip.AddrPort
	same := true
	for srv, m := range answers {
		ips[srv.Addr()] = true
		if !first.IsValid() {
			first = m
		} else if m != first {
			same = false
		}
	}
	switch {
	case len(answers) == 0 || !same:
		return NATOther
	case len(ips) >= 2 || first == local:
		return NATEIM
	}
	return NATOther
}
