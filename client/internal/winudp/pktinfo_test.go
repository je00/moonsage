package winudp

import (
	"encoding/binary"
	"testing"
)

// hdr 拼一个 64 位 Windows 的 WSACMSGHDR 加数据，补到 8 字节对齐。
func hdr(level, typ int32, data []byte) []byte {
	l := 16 + len(data)
	b := make([]byte, (l+7)&^7)
	binary.LittleEndian.PutUint64(b, uint64(l))
	binary.LittleEndian.PutUint32(b[8:], uint32(level))
	binary.LittleEndian.PutUint32(b[12:], uint32(typ))
	copy(b[16:], data)
	return b
}

func pktinfo(idx uint32) []byte {
	d := make([]byte, 8)
	copy(d, []byte{10, 77, 0, 2})
	binary.LittleEndian.PutUint32(d[4:], idx)
	return d
}

func TestIfIndex(t *testing.T) {
	cases := []struct {
		name string
		oob  []byte
		want int
	}{
		{"只有 IN_PKTINFO", hdr(0, 19, pktinfo(17)), 17},
		{"前面先有一个别的（IP_TOS，数据 4 字节）", append(hdr(0, 3, []byte{0, 0, 0, 0}), hdr(0, 19, pktinfo(23))...), 23},
		{"IPv6 的（level 41）不认", hdr(41, 19, pktinfo(5)), 0},
		{"没有控制数据", nil, 0},
		{"长度写得比给的长", func() []byte { b := hdr(0, 19, pktinfo(9)); binary.LittleEndian.PutUint64(b, 999); return b }(), 0},
		{"长度不到一个头", func() []byte { b := hdr(0, 19, pktinfo(9)); binary.LittleEndian.PutUint64(b, 8); return b }(), 0},
		{"数据截短了", hdr(0, 19, []byte{10, 77, 0, 2}), 0},
	}
	for _, c := range cases {
		if got := IfIndex(c.oob); got != c.want {
			t.Errorf("%s：得 %d，要 %d", c.name, got, c.want)
		}
	}
}
