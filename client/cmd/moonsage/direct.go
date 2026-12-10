package main

import (
	"fmt"
	"strings"
	"time"

	"moonsage/client/internal/ctl"
)

var directStateText = map[string]string{
	ctl.DirectWaiting: "等回音",
	ctl.DirectHeard:   "对方在",
	ctl.DirectSilent:  "没回音（多半没装新版或不在线）",
}

var directViaText = map[string]string{ctl.DirectViaIPv6: "IPv6", ctl.DirectViaLAN: "局域网", ctl.DirectViaIPv4: "公网 IPv4"}

// directLine 是 moonsage status 里打洞直连那几行；moonsaged 是旧版本、没有这一项时不显示。
// 每台写包走哪条路：直连（走哪一族、往返）、在打、在握手，或经 VPS（没打通的写连着几轮、下一轮什么时候）。
func directLine(d *ctl.DirectStatus, now time.Time) string {
	if d == nil {
		return ""
	}
	why := d.List
	if why == "" {
		why = "还没取过名单"
	}
	if !d.Coord {
		return "打洞直连：没开 · " + why + "\n"
	}
	if len(d.Peers) == 0 {
		return "打洞直连：名单是空的（面板上没有和本机双向、全部端口都放行的设备）\n"
	}
	var b strings.Builder
	left := ""
	if !d.LeaseEnd.IsZero() {
		left = fmt.Sprintf("，租期还剩 %d 分钟", max(int(d.LeaseEnd.Sub(now)/time.Minute), 0))
	}
	fmt.Fprintf(&b, "打洞直连：名单 %d 台%s；本机候选 IPv6 %d 个、IPv4 %d 个\n",
		len(d.Peers), left, d.LocalV6, d.LocalV4)
	switch {
	case d.Iface != "":
		fmt.Fprintf(&b, "  直连网卡 %s\n", d.Iface)
	case d.IfaceErr != "":
		fmt.Fprintf(&b, "  直连网卡建不了：%s\n", d.IfaceErr)
	}
	for _, p := range d.Peers {
		line := fmt.Sprintf("  %s（%s）：", p.Name, p.Address)
		switch p.Path {
		case ctl.DirectUp:
			line += "直连（" + directViaText[p.Via] + "）"
			if p.DirectRTTms > 0 {
				line += fmt.Sprintf("，往返 %d 毫秒", p.DirectRTTms)
			}
		case ctl.DirectShaking:
			line += "路通了（" + directViaText[p.Via] + "），在握手；包还经 VPS"
		case ctl.DirectTrying:
			line += "在打洞；包经 VPS"
		default:
			line += directStateText[p.State] + "；包经 VPS"
			if p.Fails > 0 {
				line += fmt.Sprintf("；连着 %d 轮没打通", p.Fails)
			}
			if !p.Retry.IsZero() && p.Retry.After(now) {
				line += fmt.Sprintf("，%d 分钟后再打", int(p.Retry.Sub(now).Round(time.Minute)/time.Minute))
			}
		}
		if p.State == ctl.DirectHeard && p.RTTms > 0 {
			line += fmt.Sprintf("（隧道里往返 %d 毫秒）", p.RTTms)
		}
		b.WriteString(line + "\n")
	}
	return b.String()
}
