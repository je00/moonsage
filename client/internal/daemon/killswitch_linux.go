package daemon

import (
	"context"
	"time"

	"moonsage/client/internal/desktop"
	"moonsage/client/internal/killswitch"
)

// startKillswitch：Linux 上只有电脑版（有 /etc/moonsage/desktop.json，102）有断网保护（nft）；服务器、NAS 没有这个文件，不要。
// 照断网保护自己的状态文件加载，不等档案（内网网段从缓存的档案读，读不了就不出那一条）。
func startKillswitch(ctx context.Context, c Config, _ AWG, log func(string)) *ksHandle {
	sys := killswitch.NewLinuxSys()
	k := linuxKeeper(c, desktop.Read(), sys, log)
	if k == nil {
		return nil
	}
	if cidrs, err := cachedCIDRs(c); err == nil {
		k.AWG = cidrs
	} else {
		log("断网保护：读不了缓存的档案（" + err.Error() + "），先不出「内网网段只许走隧道」那条（黑洞路由照样挡着）")
	}
	h := &ksHandle{k: k}
	k.OnPins = h.onPins
	k.Start(time.Now())
	go h.run(ctx, sys, log)
	return h
}
