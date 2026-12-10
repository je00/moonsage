package homelan

import (
	"context"
	"syscall"
	"time"
)

// 订阅的 netlink 组（linux/rtnetlink.h；syscall 包没导出）：IPv4 地址、IPv4 路由。
const (
	rtmgrpIPv4Ifaddr = 0x10
	rtmgrpIPv4Route  = 0x40
)

// Watch 盯网络变化（IPv4 地址、路由的增删：换网、DHCP 拿到地址、默认路由变了），变完 Settle 之后往 ch 里放一个信号
// （不阻塞）。和黑洞路由那个（blackhole.Watch，只看路由删除）是两个订阅，互不影响。一直跑到 ctx 取消；开不了 netlink
// 返回错误（只剩每分钟判一次）。
func Watch(ctx context.Context, ch chan<- struct{}) error {
	fd, err := syscall.Socket(syscall.AF_NETLINK, syscall.SOCK_RAW|syscall.SOCK_CLOEXEC, syscall.NETLINK_ROUTE)
	if err != nil {
		return err
	}
	defer syscall.Close(fd)
	if err := syscall.Bind(fd, &syscall.SockaddrNetlink{Family: syscall.AF_NETLINK, Groups: rtmgrpIPv4Ifaddr | rtmgrpIPv4Route}); err != nil {
		return err
	}
	tv := syscall.NsecToTimeval(int64(200 * time.Millisecond))
	syscall.SetsockoptTimeval(fd, syscall.SOL_SOCKET, syscall.SO_RCVTIMEO, &tv)
	buf := make([]byte, 1<<16)
	var due time.Time // 有变化没报：到这时报
	for ctx.Err() == nil {
		n, _, err := syscall.Recvfrom(fd, buf, 0)
		now := time.Now()
		switch {
		case err == nil:
			if changed(buf[:n]) {
				due = now.Add(Settle)
			}
		case err == syscall.ENOBUFS: // 一下子变太多、缓冲满了：当成变过
			due = now.Add(Settle)
		case err != syscall.EAGAIN && err != syscall.EINTR:
			return err
		}
		if !due.IsZero() && !now.Before(due) {
			due = time.Time{}
			select {
			case ch <- struct{}{}:
			default:
			}
		}
	}
	return nil
}

func changed(b []byte) bool {
	msgs, err := syscall.ParseNetlinkMessage(b)
	if err != nil {
		return false
	}
	for _, m := range msgs {
		switch m.Header.Type {
		case syscall.RTM_NEWADDR, syscall.RTM_DELADDR, syscall.RTM_NEWROUTE, syscall.RTM_DELROUTE:
			return true
		}
	}
	return false
}
