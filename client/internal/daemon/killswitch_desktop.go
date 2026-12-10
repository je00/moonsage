//go:build darwin || windows || linux

package daemon

import (
	"context"
	"sync/atomic"
	"time"

	"moonsage/client/internal/killswitch"
)

// run 是断网保护的那个循环（macOS、Windows、Linux 电脑版共用）：每 0.5 秒一轮、每 5 秒核一次，内核在跑时每分钟用 DoH 解析一次例外的名字
// （连接绑在物理网卡上）。ctx 结束就回：正常退出不动规则（方案 N6、W5），moonsaged 不在的这段照样靠它。
func (h *ksHandle) run(ctx context.Context, sys killswitch.Sys, log func(string)) {
	t := time.NewTicker(500 * time.Millisecond)
	defer t.Stop()
	var resolving atomic.Bool
	lastDoH := ""
	for n := 1; ; n++ {
		select {
		case <-ctx.Done():
			return // 正常退出不动规则（方案 N6）：moonsaged 不在的这段照样靠它
		case <-t.C:
		}
		now := time.Now()
		h.k.Tick(now)
		if n%10 == 0 {
			h.k.Check(now)
		}
		if n%120 != 1 || resolving.Load() {
			continue
		}
		names := h.k.Lookups()
		urls := h.k.DoHURLs()
		if len(names) == 0 || len(urls) == 0 {
			continue
		}
		resolving.Store(true)
		go func() { // 后台解析：慢的时候也不拖 0.5 秒那一轮
			defer resolving.Store(false)
			phys := sys.Physical()
			if phys == "" {
				return
			}
			c := killswitch.DoHClient(phys)
			for _, name := range names {
				addrs, err := killswitch.Resolve(ctx, c, urls, name)
				if err != nil {
					if msg := "解析直连例外 " + name + " 失败，沿用上次的地址：" + err.Error(); msg != lastDoH {
						log(msg)
						lastDoH = msg
					}
					continue
				}
				h.k.Resolved(name, addrs, time.Now())
			}
		}()
	}
}
