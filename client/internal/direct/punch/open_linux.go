package punch

import (
	"fmt"
	"net"
	"net/netip"
	"os"
	"strconv"
	"strings"
	"syscall"

	"golang.org/x/sys/unix"
)

var busyCodes = []syscall.Errno{syscall.EADDRINUSE}

// bindIface：Linux 上套接字绑到候选地址所在的网卡（SO_BINDTODEVICE，Z13d 审查低 7）：跑着 mihomo、Tailscale 这类接管路由的东西时，
// 打洞包、STUN、AWG 的包照样从这张网卡出去，不进它们的网卡（路由查找只在这张网卡的路由里找，策略路由照走）。
// 回环（只在离线题里）不绑。
func bindIface(c syscall.RawConn, _ bool, ifi *net.Interface) error {
	if ifi.Flags&net.FlagLoopback != 0 {
		return nil
	}
	var serr error
	err := c.Control(func(fd uintptr) {
		serr = unix.SetsockoptString(int(fd), unix.SOL_SOCKET, unix.SO_BINDTODEVICE, ifi.Name)
	})
	if err != nil {
		return err
	}
	return serr
}

// routeNote（Z13e 审查低，主线 11-19 接受这条限制）：打洞套接字绑在 local 所在的网卡上，那张网卡的 rp_filter 生效值（all 和它
// 自己的取大的）是 1（严格），去 to 的路由又不走它（mihomo、Tailscale 这类把对端那一段的路由抢到别的网卡上）：对端从这张网卡回来的包
// 按来源核路由对不上，内核在交给套接字之前就丢了，IPv4 直连多半不通（照旧经 VPS）。查得出来返回一句给日志的话，查不出返回空。
// 路由用一个不绑网卡的 UDP 套接字 connect 一下看系统挑的源地址（不发包）；策略路由、fwmark 下不一定准，所以说「多半」。
func routeNote(local, to netip.Addr) string {
	ifi, err := ifaceOf(local)
	if err != nil || ifi.Flags&net.FlagLoopback != 0 {
		return ""
	}
	if max(sysInt("all"), sysInt(ifi.Name)) != 1 {
		return ""
	}
	c, err := net.DialUDP("udp4", nil, net.UDPAddrFromAddrPort(netip.AddrPortFrom(to, 9)))
	if err != nil {
		return ""
	}
	src := c.LocalAddr().(*net.UDPAddr).AddrPort().Addr().Unmap()
	c.Close()
	if src == local {
		return ""
	}
	via := src.String()
	if o, err := ifaceOf(src); err == nil {
		via = o.Name + "（" + via + "）"
	}
	return fmt.Sprintf("IPv4 直连多半不通：打洞套接字绑在 %s（%s），它的 rp_filter 生效值是 1（严格），去对端 %s 的路由却走 %s，"+
		"对端从 %s 回来的包会被内核按来源核路由丢掉，照旧经 VPS（要直连得把 rp_filter 改成 2，或让对端那一段的路由走 %s）",
		ifi.Name, local, to, via, ifi.Name, ifi.Name)
}

func sysInt(iface string) int {
	b, err := os.ReadFile("/proc/sys/net/ipv4/conf/" + iface + "/rp_filter")
	if err != nil {
		return 0
	}
	n, _ := strconv.Atoi(strings.TrimSpace(string(b)))
	return n
}
