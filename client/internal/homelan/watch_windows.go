package homelan

import (
	"context"
	"time"
)

// Watch 盯网络变化：每 2 秒读一次默认网关（Observe），变了、再等 Settle 不变，往 ch 里放一个信号（不阻塞）。
// 一直跑到 ctx 取消。Windows 有 NotifyRouteChange2 这类回调，但要从系统线程回调进 Go；这里轮询，慢一两秒不要紧
// （在家判断本来就要等 Settle）。
func Watch(ctx context.Context, ch chan<- struct{}) error {
	t := time.NewTicker(2 * time.Second)
	defer t.Stop()
	last := ""
	if o, err := Observe(); err == nil {
		last = o.key()
	}
	var due time.Time
	for {
		select {
		case <-ctx.Done():
			return nil
		case <-t.C:
		}
		now := time.Now()
		if o, err := Observe(); err == nil && o.key() != last {
			last = o.key()
			due = now.Add(Settle)
		}
		if !due.IsZero() && !now.Before(due) {
			due = time.Time{}
			select {
			case ch <- struct{}{}:
			default:
			}
		}
	}
}
