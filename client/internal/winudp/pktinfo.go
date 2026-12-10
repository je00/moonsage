// Package winudp：Windows 上收 UDP 时取 IP_PKTINFO 的网卡号（经 WSARecvMsg 交回；Go 的 ReadMsgUDP 在 Windows 上就是 WSARecvMsg）。
// x/net/ipv4 的控制消息在 Windows 上没实现（errNotImplemented）。注意：Windows 上这个网卡号是目的地址所在的那张，不是包真正进来的
// 那张（Z9d 上机：弱主机收进来的、本机回环发来的都报地址所在那张），所以只能当「是不是发给隧道地址的」用，认不出入口（见
// daemon 的 coord_windows.go）。这个文件不分平台（mac 上跑题），开口、设选项在 pktinfo_windows.go。
package winudp

import "encoding/binary"

// Windows 的常量（ws2def.h、ws2ipdef.h）。
const (
	ipprotoIP = 0
	ipPktinfo = 19
)

// OOBSize 是收一个包时控制数据给多大：一个 WSACMSGHDR（16 字节）加 IN_PKTINFO（8 字节），留余量。
const OOBSize = 64

// IfIndex 从 WSARecvMsg 交回的控制数据里取 IN_PKTINFO 的网卡号；没有、读不懂是 0（调用方当认不出、丢包）。
//
// 布局（64 位 Windows，我们只出 amd64、arm64）：WSACMSGHDR 是 cmsg_len（SIZE_T，8 字节）、cmsg_level（4）、cmsg_type（4），
// 数据从 WSA_CMSGDATA_ALIGN(16) = 16 起；下一个头在 WSA_CMSGHDR_ALIGN(cmsg_len)（按 8 对齐）。IN_PKTINFO 是
// ipi_addr（4 字节）、ipi_ifindex（ULONG，4 字节）。
func IfIndex(oob []byte) int {
	for off := 0; off+16 <= len(oob); {
		l := binary.LittleEndian.Uint64(oob[off:])
		level := int32(binary.LittleEndian.Uint32(oob[off+8:]))
		typ := int32(binary.LittleEndian.Uint32(oob[off+12:]))
		if l < 16 || l > uint64(len(oob)-off) {
			return 0
		}
		if level == ipprotoIP && typ == ipPktinfo && l >= 16+8 {
			return int(binary.LittleEndian.Uint32(oob[off+16+4:]))
		}
		off += int((l + 7) &^ 7)
	}
	return 0
}
