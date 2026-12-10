package blackhole

import (
	"context"
	"syscall"
	"time"
)

// rtmgrpIPv4Route、rtmgrpIPv4Rule 是 netlink 的 IPv4 路由组、策略路由组（linux/rtnetlink.h 的 RTMGRP_IPV4_ROUTE、
// RTMGRP_IPV4_RULE；syscall 包没导出）。
const (
	rtmgrpIPv4Route = 0x40
	rtmgrpIPv4Rule  = 0x80
)

// Watch 订阅内核的路由和策略路由变化（netlink RTMGRP_IPV4_ROUTE、RTMGRP_IPV4_RULE），每有 IPv4 路由或规则被删就往 ch 里
// 放一个信号（不阻塞）。规则那一组给 TUN 旁路规则（internal/bypass，90）用：一个订阅两边用，不另起一份。
// 为什么要它：systemd-networkd 起来、重启时会清掉不是它配的路由（systemd 252 实测，不管 proto），黑洞路由也在里面；
// 光靠每分钟核一次，这一分钟里发往内网的包会走默认路由出去。一直跑到 ctx 取消；开不了 netlink 就返回错误（只剩每分钟核）。
func Watch(ctx context.Context, ch chan<- struct{}) error {
	fd, err := syscall.Socket(syscall.AF_NETLINK, syscall.SOCK_RAW|syscall.SOCK_CLOEXEC, syscall.NETLINK_ROUTE)
	if err != nil {
		return err
	}
	defer syscall.Close(fd)
	if err := syscall.Bind(fd, &syscall.SockaddrNetlink{Family: syscall.AF_NETLINK, Groups: rtmgrpIPv4Route | rtmgrpIPv4Rule}); err != nil {
		return err
	}
	tv := syscall.NsecToTimeval(int64(time.Second))
	syscall.SetsockoptTimeval(fd, syscall.SOL_SOCKET, syscall.SO_RCVTIMEO, &tv)
	buf := make([]byte, 1<<16)
	for ctx.Err() == nil {
		n, _, err := syscall.Recvfrom(fd, buf, 0)
		if err != nil {
			if err == syscall.EAGAIN || err == syscall.EINTR {
				continue
			}
			if err == syscall.ENOBUFS { // 一下子删太多、缓冲满了：当成删过
				signal(ch)
				continue
			}
			return err
		}
		msgs, err := syscall.ParseNetlinkMessage(buf[:n])
		if err != nil {
			continue
		}
		for _, m := range msgs {
			if m.Header.Type == syscall.RTM_DELROUTE || m.Header.Type == syscall.RTM_DELRULE {
				signal(ch)
				break
			}
		}
	}
	return nil
}

func signal(ch chan<- struct{}) {
	select {
	case ch <- struct{}{}:
	default:
	}
}
