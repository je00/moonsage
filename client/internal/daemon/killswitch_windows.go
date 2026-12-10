package daemon

import (
	"context"
	"time"

	"moonsage/client/internal/killswitch"
	"moonsage/client/internal/winpaths"
)

// startKillswitch 是 moonsaged 起来时的断网保护（Z9 方案 D6 的 K 组）：照自己的状态文件加 WFP 的静态规则，不读档案（W4）。
// 装上就在的 G、S 两组由驱动的 Guard 加（driver_windows.go）。K3 只放特权服务装内核的目录里名单上的程序（coreApps）。
func startKillswitch(ctx context.Context, c Config, drv AWG, log func(string)) *ksHandle {
	if c.AWGConf == "" {
		return nil
	}
	apps := coreApps(winpaths.Default().Cores(), c.KSCoreNames())
	sys := killswitch.NewWinSys(apps)
	h := &ksHandle{}
	h.k = &killswitch.Keeper{Sys: sys, StatePath: c.KSStatePath(), AllowPath: c.KSAllowFile(), Names: c.KSCoreNames(),
		CoreApps: apps, AWG: ksCIDRs(drv), Log: log, OnPins: h.onPins, Platform: killswitch.WindowsPlatform}
	h.k.Start(time.Now())
	go h.run(ctx, sys, log)
	return h
}
