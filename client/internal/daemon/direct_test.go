package daemon

import (
	"net/netip"
	"testing"

	"moonsage/client/internal/profile"
)

// TestDirectFacts：核名单要的本机事实从档案取；档案不全时不取名单（不猜）。
func TestDirectFacts(t *testing.T) {
	p := &profile.Profile{Report: "http://10.20.0.1:9081/client/v1/report"}
	p.AWG.Address = "10.20.0.105/32"
	p.AWG.AllowedIPs = []string{"10.20.0.0/24"}
	s, u, err := directFacts(p)
	if err != nil {
		t.Fatal(err)
	}
	if s.Address != netip.MustParseAddr("10.20.0.105") || s.Network != netip.MustParsePrefix("10.20.0.0/24") ||
		s.VPS != netip.MustParseAddr("10.20.0.1") || u != "http://10.20.0.1:9081/client/v1/direct" {
		t.Fatalf("取错了：%+v %q", s, u)
	}
	// VPS 的公网地址（审查低 8）：awg.endpoints 里写成 IP 的才算，名字不查 DNS
	p.AWG.Endpoints = []profile.Endpoint{{Host: "203.0.113.50", Port: 443}, {Host: "vps.example.com", Port: 443},
		{Host: "2001:db8:ff::1", Port: 443}, {Host: "203.0.113.50", Port: 8443}}
	if s, _, _ := directFacts(p); len(s.Avoid) != 2 || s.Avoid[0] != netip.MustParseAddr("203.0.113.50") ||
		s.Avoid[1] != netip.MustParseAddr("2001:db8:ff::1") {
		t.Fatalf("VPS 的公网地址取错了：%v", s.Avoid)
	}
	bad := []func(*profile.Profile){
		func(p *profile.Profile) { p.AWG.Address = "" },
		func(p *profile.Profile) { p.AWG.Address = "fd00::5/128" },
		func(p *profile.Profile) { p.AWG.AllowedIPs = []string{"10.30.0.0/24"} },
		func(p *profile.Profile) { p.Report = "http://www.example.com:9081/client/v1/report" }, // VPS 不在内网
		func(p *profile.Profile) { p.Report = "ftp://10.20.0.1/" },
	}
	for i, f := range bad {
		q := *p
		q.AWG.AllowedIPs = append([]string(nil), p.AWG.AllowedIPs...)
		f(&q)
		if _, _, err := directFacts(&q); err == nil {
			t.Errorf("%d：档案不对该不取", i)
		}
	}
	if _, _, err := directFacts(nil); err == nil {
		t.Error("没有档案该不取")
	}
}

// TestSetPausedNotifies（Z13c 审查低 7）：SetPaused 当场调 OnPaused（直连靠它马上撤），不等主循环走到下一步。
func TestSetPausedNotifies(t *testing.T) {
	l := &Loop{Clock: RealClock{}}
	var got []bool
	l.OnPaused = func(p bool) { got = append(got, p) }
	l.SetPaused(true)
	l.SetPaused(false)
	if len(got) != 2 || !got[0] || got[1] {
		t.Fatalf("调了 %v", got)
	}
}
