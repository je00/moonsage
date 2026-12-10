package homelan

import (
	"bufio"
	"bytes"
	"encoding/binary"
	"errors"
	"net/netip"
	"strings"

	"moonsage/client/internal/macnet"
)

// macOS 上读默认网关、网关 MAC、盯网络变化（电脑版 Z8）：`route -n get default`、`arp -n <网关>`、路由套接字。
// 解析放在这里（不挑平台，测试在哪都跑）；真去读、真去盯在 observe_darwin.go、watch_darwin.go。

// parseRouteGetDefault 从 `route -n get default` 里取 interface、gateway（macnet.ParseRouteGet）。网关不是 IPv4 地址
// （link#5 这类直连的默认路由）当没有网关。开着 Clash 的虚拟网卡（auto-route）时，它加的是几段拆开的路由，默认路由还是
// 物理网卡那条，这里读到的就是它。
func parseRouteGetDefault(out []byte) (iface string, gw netip.Addr) {
	r := macnet.ParseRouteGet(out)
	if a, err := netip.ParseAddr(r.Gateway); err == nil && a.Is4() {
		gw = a
	}
	return r.Iface, gw
}

// parseArpN 解析 `arp -n <ip>`：「? (192.168.0.1) at 0:11:22:33:44:5 on en0 ifscope [ethernet]」。地址、网卡都要对上；
// (incomplete)、no entry 当没有。MAC 过 NormalizeMAC（macOS 省掉每段开头的 0）。
func parseArpN(out []byte, ip netip.Addr, iface string) string {
	sc := bufio.NewScanner(bytes.NewReader(out))
	for sc.Scan() {
		f := strings.Fields(sc.Text())
		if len(f) < 6 || f[1] != "("+ip.String()+")" || f[2] != "at" || f[4] != "on" || f[5] != iface {
			continue
		}
		if mac, err := NormalizeMAC(f[3]); err == nil {
			return mac
		}
	}
	return ""
}

// observeWith 是 macOS 上的 Observe：命令、网卡上的地址由调用方给（测试换成假的）。不发包。
func observeWith(run func(name string, args ...string) ([]byte, error), addrs func(iface string) []netip.Addr) (Obs, error) {
	var o Obs
	out, err := run("route", "-n", "get", "default")
	if err != nil {
		if bytes.Contains(out, []byte("not in table")) {
			return o, nil // 没有默认路由（没联网）
		}
		return o, errors.New("读不了默认路由：" + strings.TrimSpace(string(out)) + " " + err.Error())
	}
	o.Iface, o.Gateway = parseRouteGetDefault(out)
	if !o.Gateway.IsValid() {
		return o, nil
	}
	o.Local = addrs(o.Iface)
	out, _ = run("arp", "-n", o.Gateway.String()) // 邻居表里没有时 arp 退出码不是 0，照样当没有 MAC
	o.MAC = parseArpN(out, o.Gateway, o.Iface)
	return o, nil
}

// 路由套接字消息（<net/route.h>）：头 4 字节是长度、版本、类型，路由消息的 rtm_flags 在第 8 字节起。
const (
	rtmAdd, rtmDelete, rtmChange      = 0x1, 0x2, 0x3
	rtmNewAddr, rtmDelAddr, rtmIfInfo = 0xc, 0xd, 0xe
	rtfGateway, rtfHost               = 0x2, 0x4
	rtfWasCloned                      = 0x20000
)

// routeChanged：路由套接字读到的这一段里有没有「网络变了」的消息：网卡地址增删、网卡状态，和带网关的网段路由
// （默认路由换了、Clash 加了它那几段）的增删改。主机路由（邻居表项、按需克隆出来的到某台机器的路由）不算：
// 平时一有新连接就有，算进去就成了一直在判（在家时每判一次都要连锚点）。
func routeChanged(b []byte) bool {
	for len(b) >= 4 {
		n := int(binary.LittleEndian.Uint16(b[0:2]))
		if n < 4 || n > len(b) {
			return false
		}
		switch b[3] {
		case rtmNewAddr, rtmDelAddr, rtmIfInfo:
			return true
		case rtmAdd, rtmDelete, rtmChange:
			if n >= 12 {
				flags := binary.LittleEndian.Uint32(b[8:12])
				if flags&rtfGateway != 0 && flags&(rtfHost|rtfWasCloned) == 0 {
					return true
				}
			}
		}
		b = b[n:]
	}
	return false
}
