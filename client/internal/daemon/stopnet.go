package daemon

import (
	"context"
	"time"
)

// forgetWithin 是 moonsaged 正常退出时撤 WFP 转发层放行的那一下（stopNet，只 Windows 有）：最多等 d 就走（规划 79：撤的那一下
// 是同步的 WFP 调用，不认 ctx，原来 5 秒超时不起作用）。撤不成、没等到都只记一句：崩溃、被杀时本来就走不到这里，下次起来按新的
// LUID 换掉。
func forgetWithin(forget func(context.Context) error, d time.Duration, log func(string)) {
	ctx, cancel := context.WithTimeout(context.Background(), d)
	defer cancel()
	done := make(chan error, 1)
	go func() { done <- forget(ctx) }()
	select {
	case err := <-done:
		if err != nil {
			log("退出时撤转发那层的放行没撤成（下次起来会换掉）：" + err.Error())
		}
	case <-ctx.Done():
		log("退出时撤转发那层的放行 " + d.String() + " 没撤完，先退出（下次起来会换掉）")
	}
}
