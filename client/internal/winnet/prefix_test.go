package winnet

import (
	"net/netip"
	"testing"
)

func TestAddrPrefix(t *testing.T) {
	p := netip.MustParsePrefix
	cases := []struct {
		addr   string
		routes []string
		want   string
	}{
		{"10.99.0.2/32", []string{"10.99.0.0/24"}, "10.99.0.2/24"},
		{"10.99.0.2/32", []string{"10.0.0.0/8", "10.99.0.0/24"}, "10.99.0.2/24"}, // 取最长的
		{"10.99.0.2/32", []string{"10.20.0.0/24"}, "10.99.0.2/32"},               // 没有包含它的：照原样
		{"10.99.0.2/32", nil, "10.99.0.2/32"},
		{"10.99.0.2/32", []string{"fd00::/8"}, "10.99.0.2/32"},
	}
	for _, c := range cases {
		var rs []netip.Prefix
		for _, r := range c.routes {
			rs = append(rs, p(r))
		}
		if got := AddrPrefix(p(c.addr), rs); got != p(c.want) {
			t.Errorf("AddrPrefix(%s, %v)=%s，要 %s", c.addr, c.routes, got, c.want)
		}
	}
}
