package killswitch

import (
	"context"
	"fmt"
	"sync"
	"time"
)

// limiter 给外部命令限时（审查待核4）。pfctl 卡在内核里时（2026-11-13 那次），到点发的 SIGKILL 它收不到，exec 的 Wait
// 永远不回；Keeper 拿着锁等它，0.5 秒那轮、改断网保护的那几问就全被拖住。所以：
//   - 到点（Timeout）先叫 ctx 停它，再等 Grace 还不回就不等了，回错；那条命令留给后台等它自己退；
//   - 同一样命令还有没退的，再叫直接回错，不再起新的去排队（卡着的 pfctl 越堆越多），等它退了自己恢复。
//
// 所以拿着锁等一样命令最多 Timeout+Grace，之后同样的命令立刻失败，这一轮办不成的记错、下一轮再试。
type limiter struct {
	Timeout, Grace time.Duration

	mu    sync.Mutex
	stuck map[string]int // 命令名 → 超时还没退的条数
}

func (l *limiter) run(name string, f func(ctx context.Context) ([]byte, error)) ([]byte, error) {
	l.mu.Lock()
	n := l.stuck[name]
	l.mu.Unlock()
	if n > 0 {
		return nil, fmt.Errorf("上一条 %s 还卡着没退（超过 %v），这回不叫，它退了自己恢复", name, l.Timeout)
	}
	ctx, cancel := context.WithTimeout(context.Background(), l.Timeout)
	defer cancel()
	type result struct {
		out []byte
		err error
	}
	ch := make(chan result, 1) // 带缓冲：不等了以后它回来也不会卡住那个 goroutine
	go func() {
		out, err := f(ctx)
		ch <- result{out, err}
	}()
	t := time.NewTimer(l.Timeout + l.Grace)
	defer t.Stop()
	select {
	case r := <-ch:
		return r.out, r.err
	case <-t.C:
	}
	l.mu.Lock()
	if l.stuck == nil {
		l.stuck = map[string]int{}
	}
	l.stuck[name]++
	l.mu.Unlock()
	go func() {
		<-ch
		l.mu.Lock()
		l.stuck[name]--
		l.mu.Unlock()
	}()
	return nil, fmt.Errorf("%s %v 没退（卡在内核里？），不等了", name, l.Timeout)
}

// busy 是还卡着没退的那几样命令（测试用）。
func (l *limiter) busy(name string) int {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.stuck[name]
}
