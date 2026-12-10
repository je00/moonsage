package killswitch

import (
	"net"
	"testing"

	"golang.org/x/sys/unix"
)

// K5：DoH 的连接绑在物理网卡上（IP_BOUND_IF），躲开内核的虚拟网卡、DNS 劫持和 fake-ip。这里绑 lo0 连本机，核套接字真设上了。
func TestBoundDialer(t *testing.T) {
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer l.Close()
	c, err := boundDialer("lo0").Dial("tcp", l.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	lo, _ := net.InterfaceByName("lo0")
	rc, _ := c.(*net.TCPConn).SyscallConn()
	got := -1
	rc.Control(func(fd uintptr) { got, _ = unix.GetsockoptInt(int(fd), unix.IPPROTO_IP, unix.IP_BOUND_IF) })
	if got != lo.Index {
		t.Fatalf("IP_BOUND_IF 是 %d，要 %d", got, lo.Index)
	}
}
