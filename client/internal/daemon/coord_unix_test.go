//go:build !windows

package daemon

import (
	"net"
	"net/netip"
	"testing"
	"time"
)

// TestListenCoordIface（Z13c 审查中 2）：协调口的套接字给出每个包从哪张网卡进来。回环上收发一个包，认出是回环网卡。
func TestListenCoordIface(t *testing.T) {
	c, err := listenCoord(netip.MustParseAddrPort("127.0.0.1:0"))
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	addr := c.(*udpConn).c.LocalAddr().(*net.UDPAddr).AddrPort()
	s, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	if _, err := s.WriteToUDPAddrPort([]byte("x"), addr); err != nil {
		t.Fatal(err)
	}
	c.(*udpConn).c.SetReadDeadline(time.Now().Add(2 * time.Second))
	buf := make([]byte, 16)
	n, from, iface, err := c.ReadFrom(buf)
	if err != nil || n != 1 || from.Addr() != netip.MustParseAddr("127.0.0.1") {
		t.Fatalf("收到 %d %v %v", n, from, err)
	}
	lo, _ := net.InterfaceByIndex(1)
	if iface == "" || (iface != "lo" && iface != "lo0" && (lo == nil || iface != lo.Name)) {
		t.Fatalf("入口网卡认成了 %q", iface)
	}
}
