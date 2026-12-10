package killswitch

import (
	"context"
	"encoding/binary"
	"net"
	"net/http"
	"syscall"
	"time"

	"golang.org/x/sys/windows"
)

// ipUnicastIF 是 IP_UNICAST_IF（ws2ipdef.h）：IPv4 的值是网卡编号的网络字节序。
const ipUnicastIF = 31

// boundDialer 的连接绑在 iface 上（IP_UNICAST_IF，Windows 版的 IP_BOUND_IF，方案 D6）：DoH 从物理网卡出去，
// 不进 mihomo 的 Meta（auto-route 的 /0 会把没绑的连接带进去）。只拨 IPv4（DoH 的两个地址都是 IPv4）。
func boundDialer(iface string) *net.Dialer {
	d := &net.Dialer{Timeout: 5 * time.Second}
	d.Control = func(network, address string, c syscall.RawConn) error {
		ifi, err := net.InterfaceByName(iface)
		if err != nil {
			return err
		}
		var be [4]byte
		binary.BigEndian.PutUint32(be[:], uint32(ifi.Index))
		var serr error
		if err := c.Control(func(fd uintptr) {
			serr = windows.SetsockoptInt(windows.Handle(fd), windows.IPPROTO_IP, ipUnicastIF, int(binary.LittleEndian.Uint32(be[:])))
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
	tr.DialContext = func(ctx context.Context, network, addr string) (net.Conn, error) {
		return boundDialer(iface).DialContext(ctx, "tcp4", addr)
	}
	tr.DisableKeepAlives = true
	return &http.Client{Transport: tr, Timeout: 10 * time.Second}
}
