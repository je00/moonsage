package wst

import (
	"encoding/binary"
	"testing"
)

// Windows 的 UDP 表（GetExtendedUdpTable）按字节读对：地址、端口网络字节序，端口在低 16 位，进程号小端。
func TestUDPRowsHave(t *testing.T) {
	row := func(a [4]byte, port uint16, pid uint32) []byte {
		r := make([]byte, 12)
		copy(r, a[:])
		r[4], r[5] = byte(port>>8), byte(port)
		binary.LittleEndian.PutUint32(r[8:], pid)
		return r
	}
	b := binary.LittleEndian.AppendUint32(nil, 3)
	b = append(b, row([4]byte{0, 0, 0, 0}, 51821, 42)...)
	b = append(b, row([4]byte{127, 0, 0, 1}, 51900, 42)...)
	b = append(b, row([4]byte{127, 0, 0, 1}, 51821, 7)...)
	cases := []struct {
		pid  uint32
		port uint16
		want bool
	}{{42, 51821, false}, {42, 51900, true}, {7, 51821, true}, {7, 51900, false}, {8, 51821, false}}
	for _, c := range cases {
		if got := udpRowsHave(b, c.pid, c.port); got != c.want {
			t.Errorf("pid %d 端口 %d：%v，要 %v", c.pid, c.port, got, c.want)
		}
	}
	if udpRowsHave(b[:20], 7, 51821) { // 条数说 3、字节只够 1 条：不越界
		t.Error("截断的表读出了第 3 条")
	}
}
