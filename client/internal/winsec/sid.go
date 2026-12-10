package winsec

import (
	"crypto/sha1"
	"encoding/binary"
	"fmt"
	"strings"
	"unicode/utf16"
)

// ServiceName 是 moonsaged 在 SCM 里的服务名（D2）。
const ServiceName = "MoonSage"

// ServiceSID 是服务 SID（NT SERVICE\<name>）：S-1-5-80- 后面接服务名转大写、按 UTF-16LE 编码后的 SHA-1，
// 20 个字节按小端切成 5 个 32 位数。服务设成 SidType unrestricted 以后，moonsaged 和它起的 wstunnel 的令牌里都带它；
// WFP 的自放行（S1）按它核账户（W1）。装服务时 SCM 还没建它，装的那一步就要算出来，所以自己算，不问系统。
func ServiceSID(name string) string {
	u := utf16.Encode([]rune(strings.ToUpper(name)))
	b := make([]byte, 2*len(u))
	for i, c := range u {
		binary.LittleEndian.PutUint16(b[2*i:], c)
	}
	h := sha1.Sum(b)
	var p [5]uint32
	for i := range p {
		p[i] = binary.LittleEndian.Uint32(h[4*i:])
	}
	return fmt.Sprintf("S-1-5-80-%d-%d-%d-%d-%d", p[0], p[1], p[2], p[3], p[4])
}

// MatchSDDL 是 WFP 按账户核的那个条件（FWPM_CONDITION_ALE_USER_ID）要的安全描述符：只给这个 SID 匹配权
// （FWP_ACTRL_MATCH_FILTER = 1，同 wireguard-windows 的写法）。连接的令牌里有这个 SID 才算对得上。
func MatchSDDL(sid string) string { return "O:SYD:(A;;0x1;;;" + sid + ")" }
