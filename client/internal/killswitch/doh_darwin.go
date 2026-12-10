package killswitch

import (
	"net"
	"net/http"
	"syscall"
	"time"

	"golang.org/x/sys/unix"
)

// boundDialer 的连接绑在 iface 上（IP_BOUND_IF）：DoH 从物理网卡出去，不进内核的虚拟网卡。
func boundDialer(iface string) *net.Dialer {
	d := &net.Dialer{Timeout: 5 * time.Second}
	d.Control = func(network, address string, c syscall.RawConn) error {
		ifi, err := net.InterfaceByName(iface)
		if err != nil {
			return err
		}
		var serr error
		if err := c.Control(func(fd uintptr) {
			serr = unix.SetsockoptInt(int(fd), unix.IPPROTO_IP, unix.IP_BOUND_IF, ifi.Index)
		}); err != nil {
			return err
		}
		return serr
	}
	return d
}

// DoHClient 是绑在物理网卡 iface 上、走系统证书库的 HTTPS 客户端。
func DoHClient(iface string) *http.Client {
	tr := http.DefaultTransport.(*http.Transport).Clone()
	tr.Proxy = nil // 不走任何代理：要的就是从物理网卡直连
	tr.DialContext = boundDialer(iface).DialContext
	tr.DisableKeepAlives = true
	return &http.Client{Transport: tr, Timeout: 10 * time.Second}
}
