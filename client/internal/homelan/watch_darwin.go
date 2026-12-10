package homelan

import (
	"context"
	"syscall"
	"time"
)

// Watch 盯网络变化（路由套接字：网卡地址增删、网卡状态、带网关的网段路由增删改，见 routeChanged），变完 Settle 之后往 ch 里
// 放一个信号（不阻塞）。一直跑到 ctx 取消；开不了路由套接字返回错误（只剩每分钟判一次）。
func Watch(ctx context.Context, ch chan<- struct{}) error {
	fd, err := syscall.Socket(syscall.AF_ROUTE, syscall.SOCK_RAW, syscall.AF_UNSPEC)
	if err != nil {
		return err
	}
	defer syscall.Close(fd)
	tv := syscall.NsecToTimeval(int64(200 * time.Millisecond))
	syscall.SetsockoptTimeval(fd, syscall.SOL_SOCKET, syscall.SO_RCVTIMEO, &tv)
	buf := make([]byte, 1<<16)
	var due time.Time
	for ctx.Err() == nil {
		n, err := syscall.Read(fd, buf)
		now := time.Now()
		switch {
		case err == nil && n > 0:
			if routeChanged(buf[:n]) {
				due = now.Add(Settle)
			}
		case err == syscall.ENOBUFS:
			due = now.Add(Settle)
		case err != nil && err != syscall.EAGAIN && err != syscall.EINTR:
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
