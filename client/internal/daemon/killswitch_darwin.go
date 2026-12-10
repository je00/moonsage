package daemon

import (
	"context"
	"time"

	"moonsage/client/internal/killswitch"
)

// startKillswitch 是 moonsaged 起来的第二件事（第一件是黑洞，Z8b 方案 D9）：照断网保护自己的状态文件加载规则，
// 不读档案；之后每 0.5 秒一轮、每 5 秒核一次，内核在跑时每分钟用 DoH 解析一次例外的名字。只给电脑版（有 awg_conf）。
func startKillswitch(ctx context.Context, c Config, drv AWG, log func(string)) *ksHandle {
	if c.AWGConf == "" {
		return nil
	}
	sys := killswitch.NewSys()
	h := &ksHandle{}
	h.k = &killswitch.Keeper{Sys: sys, StatePath: c.KSStatePath(), AllowPath: c.KSAllowFile(), Names: c.KSCoreNames(),
		AWG: ksCIDRs(drv), Log: log, OnPins: h.onPins, Direct: true}
	h.k.Start(time.Now())
	go h.run(ctx, sys, log)
	return h
}
