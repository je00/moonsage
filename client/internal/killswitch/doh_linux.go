package killswitch

import (
	"context"
	"net"
	"net/http"
	"syscall"
	"time"

	"golang.org/x/sys/unix"
)

// boundDialer 的连接绑在 iface 上（SO_BINDTODEVICE，Linux 版的 IP_BOUND_IF；审查二轮低 15）：DoH 从物理网卡出去，
// 不进 mihomo 的 TUN（不绑的话 DoH 走 TUN、解析结果是从代理那头看的）。要 root（moonsaged 是 root）。
func boundDialer(iface string) *net.Dialer {
	d := &net.Dialer{Timeout: 5 * time.Second}
	d.Control = func(network, address string, c syscall.RawConn) error {
		var serr error
		if err := c.Control(func(fd uintptr) {
			serr = unix.SetsockoptString(int(fd), unix.SOL_SOCKET, unix.SO_BINDTODEVICE, iface)
		}); err != nil {
			return err
		}
		return serr
	}
	return d
}

// DoHClient 是绑在物理网卡 iface 上、走系统证书库的 HTTPS 客户端。只拨 IPv4（DoH 的两个地址都是 IPv4）。
func DoHClient(iface string) *http.Client {
	tr := http.DefaultTransport.(*http.Transport).Clone()
	tr.Proxy = nil // 不走任何代理：要的就是从物理网卡直连
	tr.DialContext = func(ctx context.Context, network, addr string) (net.Conn, error) {
		return boundDialer(iface).DialContext(ctx, "tcp4", addr)
	}
	tr.DisableKeepAlives = true
	return &http.Client{Transport: tr, Timeout: 10 * time.Second}
}
