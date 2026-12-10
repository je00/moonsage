package wst

import "encoding/binary"

// udpRowsHave 读 MIB_UDPTABLE_OWNER_PID：条数，接着每条 12 字节（地址、端口都是网络字节序，端口在低 16 位；进程号）。
func udpRowsHave(b []byte, pid uint32, port uint16) bool {
	if len(b) < 4 {
		return false
	}
	n := binary.LittleEndian.Uint32(b)
	for i := uint32(0); i < n && int(4+12*i+12) <= len(b); i++ {
		r := b[4+12*i:]
		addr := [4]byte(r[0:4])
		p := uint16(r[4])<<8 | uint16(r[5])
		if addr == [4]byte{127, 0, 0, 1} && p == port && binary.LittleEndian.Uint32(r[8:]) == pid {
			return true
		}
	}
	return false
}
