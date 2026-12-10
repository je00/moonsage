package daemon

import (
	"errors"
	"fmt"
	"strings"
	"time"

	"moonsage/client/internal/blackhole"
	"moonsage/client/internal/desktop"
	"moonsage/client/internal/killswitch"
	"moonsage/client/internal/profile"
)

// Linux 电脑版的断网保护（102，方案 E1、E8）。有 /etc/moonsage/desktop.json 才有；服务器、NAS 没有这个文件，一点不变。
// 不分平台写在这里，好在 mac 上测；碰系统的在 killswitch_linux.go、killswitch 包的 sys_linux.go。

// linuxCoreNames 是 Linux 电脑版认内核的默认名单（方案 E6、E8：我们改名后的、上游 Verge 的，各带 alpha）。
// 共用的 defaultCoreNames（etc_unix.go）是 macOS 的，不动它。
var linuxCoreNames = []string{"moonsage-mihomo", "moonsage-mihomo-alpha", "verge-mihomo", "verge-mihomo-alpha"}

// linuxKeeper 照 desktop.json 摆一个 Keeper；没有这个文件是 nil。读不懂也照摆（名单照默认）、记一行：不挡 moonsaged 起来（A15）。
func linuxKeeper(c Config, d desktop.Info, sys killswitch.Sys, log func(string)) *killswitch.Keeper {
	if !d.Present {
		return nil
	}
	if log == nil {
		log = func(string) {}
	}
	if d.Problem != "" {
		log("desktop.json 读不懂（" + d.Problem + "），断网保护认内核的名单照默认；sudo moonsage doctor 看")
	}
	for _, x := range d.Dropped {
		log("desktop.json 的 core_cgroups 里这一项不是 system.slice/<名字>.service，丢掉：" + x)
	}
	names := linuxCoreNames
	if c.Killswitch != nil && len(c.Killswitch.CoreNames) > 0 {
		names = c.Killswitch.CoreNames
	}
	return &killswitch.Keeper{Sys: sys, StatePath: c.KSStatePath(), AllowPath: c.KSAllowFile(), Names: names,
		Cgroups: append([]string(nil), d.CoreCgroups...), Log: log, Direct: c.DirectOn(), Platform: killswitch.LinuxPlatform}
}

// cachedCIDRs 是开着时只许走隧道网卡的内网网段：同 guard，从缓存的档案读（AllowedIPs 里的私有网段，和黑洞同一份）。
func cachedCIDRs(c Config) ([]string, error) {
	p, err := profile.Load(c.ProfilePath())
	if err != nil {
		return nil, err
	}
	cidrs, _ := blackhole.CIDRs(p.AWG.AllowedIPs)
	return cidrs, nil
}

// BootConfig 是开机单元用的配置：读不懂 moonsaged.json 时不放弃，照默认（def）的位置看状态文件、
// 加表，回一句提醒（审查一轮低 9：原来读不懂就退出，moonsaged 也起不来，状态是开、外网却全放）。def 空用 Defaults。
func BootConfig(path string, def func() Config) (Config, string) {
	c, err := LoadConfig(path)
	if err == nil {
		return c, strings.Join(c.Warnings, "\n")
	}
	if def == nil {
		def = Defaults
	}
	d := def()
	// state_dir 宽松地取（同 --offline）：moonsaged 拒了配置（多了它不认的键）时，改过的 state_dir 照样认得
	d.StateDir, _ = desktop.StateDir(path, d.StateDir)
	return d, "配置读不懂（" + err.Error() + "），断网保护照 " + d.KSStatePath() + " 加"
}

// BootEnv 是 moonsaged -killswitch-boot 要的外部东西（题里换成假的）。
type BootEnv struct {
	Sys        killswitch.Sys
	Desktop    string        // desktop.json 的位置
	DesktopUID int           // desktop.json 的属主要是谁（root）
	Active     func() string // systemctl is-active moonsage.service
	Log        func(string)
	Now        time.Time
}

// KillswitchBoot 是开机单元 moonsage-killswitch-boot.service 跑的（方案 E8「开机」）：在 network-pre.target 之前，照状态文件
// 加第一档（外网全拦，手写例外、局域网、隧道网卡照放），等 moonsaged 起来换成完整的。
//   - moonsaged 在跑（active、activating、reloading）：什么都不做（手工 restart 这个单元时不拿第一档盖掉完整表，审查二轮中 3）；
//   - 没有 desktop.json、状态是关、在临时直连（没到点）：什么都不做；
//   - 第一档加不上试第二档；都加不上回错（单元失败、日志照实记）。
func KillswitchBoot(c Config, b BootEnv) error {
	log := b.Log
	if log == nil {
		log = func(string) {}
	}
	switch a := b.Active(); a {
	case "active", "activating", "reloading":
		log("moonsaged 在跑（" + a + "）：断网保护由它管，开机单元不动")
		return nil
	}
	if !desktop.ReadAs(b.Desktop, b.DesktopUID).Present {
		log("没有 " + b.Desktop + "：不是 Linux 电脑版，不加断网保护")
		return nil
	}
	if !killswitch.StateOn(c.KSStatePath()) {
		log("断网保护关着：开机不加表")
		return nil
	}
	if u := killswitch.PausedUntil(c.KSStatePath()); !u.IsZero() && b.Now.Before(u) && u.Sub(b.Now) <= killswitch.MaxPause {
		log("断网保护在临时直连（" + u.Local().Format("15:04") + " 恢复）：开机不加表")
		return nil
	}
	in := killswitch.Input{Direct: c.DirectOn()}
	if cidrs, err := cachedCIDRs(c); err != nil {
		log("读不了缓存的档案（" + err.Error() + "）：不出「内网网段只许走隧道」那条，黑洞路由照样挡着")
	} else {
		in.AWG = cidrs
	}
	allow, err := killswitch.ManualEntries(c.KSAllowFile(), c.KSStatePath())
	if err != nil {
		log("手写的直连例外表不合格，当空表：" + err.Error())
	}
	in.Allow = allow
	var errs []string
	for tier := 1; tier <= 2; tier++ {
		try := killswitch.LinuxPlatform.Tier(in, tier)
		if err := b.Sys.Load(try); err != nil {
			errs = append(errs, fmt.Sprintf("第 %d 档：%v", tier, err))
			continue
		}
		if tier == 1 {
			log("断网保护：开机加了只拦的那份（第 1 档：外网全拦，手写例外、局域网、隧道网卡照放），moonsaged 起来以后换成完整的")
		} else {
			log("断网保护：第 1 档加不上（" + errs[0] + "），加了第 2 档（例外也不放，内网的中转也拦）")
		}
		return nil
	}
	return errors.New("断网保护开着，可开机时只拦的那份也加不上（外网没挡着）：" + fmt.Sprint(errs))
}
