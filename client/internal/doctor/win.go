package doctor

import (
	"fmt"
	"net/netip"
	"os"
	"strings"

	"moonsage/client/internal/awgconf"
	"moonsage/client/internal/daemon"
	"moonsage/client/internal/wfp"
	"moonsage/client/internal/winpaths"
	"moonsage/client/internal/winsec"
)

// Windows（电脑版 Z9a）上和别的平台不一样的几节：服务、WFP 的 G、S 两组、两个目录的权限。
// 系统那边的事实由 Env.Win 取（cmd/moonsage 在 Windows 上接真的），这里只判、只写报告，在哪个平台都能测。

// WinFacts 是 Windows 上查到的事实。
type WinFacts struct {
	Elevated      bool   // 这次 doctor 是不是提权跑的
	Service       bool   // 服务 MoonSage 在不在
	Running       bool   // 在不在跑
	AutoStart     bool   // 是不是自动启动（D5：改成手动的话 G、S 两组开机不生效）
	SidUnrestrict bool   // 服务 SID 是 unrestricted（S1 靠它核账户）
	NoBFEDep      bool   // 服务不依赖 BFE（Z9b：开机时 BFE 没好，断网保护那组头一次加载会失败）
	FirewallBad   string // Defender 进站规则「MoonSage P2P」哪儿不对（Z9d：缺了、被改了）；空是对
	WFPPersistent int    // 我们 provider 下 persistent 的规则（G、S 两组）
	WFPStatic     int    // 静态的（Z9b 的 K 组）
	WFPErr        string // 读不了 WFP（BFE 没跑、没提权）
	DataDirBad    string // %ProgramData%\MoonSage 整棵树（含 etc、awg、state）不可信的原因；空是可信
	ServiceDirBad string // 程序目录不可信的原因
	// SubLayers 是 WFP 里全部子层（Z9e：看我们排第几）；nil 是没读（不判），读不了时 SubLayersErr 是原因。
	SubLayers    []wfp.SubLayer
	SubLayersErr string
}

func (e *Env) hostWin(r *report) {
	r.sec("本机")
	r.info("Windows，moonsage %s", e.Version)
}

// installWin 是 Windows 的「安装」一节。
func (e *Env) installWin(r *report, f WinFacts, cfg daemon.Config) {
	if !f.Elevated && !e.Paths.SkipRoot {
		r.hm("不是在管理员终端里跑的：配置、WFP 规则读不全，用「以管理员身份运行」的终端跑 moonsage doctor")
	}
	r.sec("安装")
	switch {
	case !f.Service:
		r.no("没有服务 %s（没装，或被删了）：重跑安装", winsec.ServiceName)
	case !f.Running:
		r.no("服务 %s 没在跑：sc start %s；起不来看「事件查看器 → Windows 日志 → 应用程序」里来源 MoonSage 的", winsec.ServiceName, winsec.ServiceName)
	default:
		r.ok("服务 %s 在跑", winsec.ServiceName)
	}
	if f.Service && !f.AutoStart {
		r.no("服务 %s 不是自动启动：开机不起，WFP 里「内网不外泄」那组开机也不生效（sc config %s start= auto）", winsec.ServiceName, winsec.ServiceName)
	}
	if f.Service && f.NoBFEDep {
		r.no("服务 %s 不依赖 BFE：开机时 BFE 还没好就起的话，断网保护那组头一次加不上（5 秒后再加）；重跑安装会改", winsec.ServiceName)
	}
	if f.Service && f.FirewallBad != "" {
		r.no("Defender 防火墙的进站规则「%s」不对：%s（打洞直连可能收不到对端先到的包，内网照用）；重跑安装会补", winpaths.FirewallRule, f.FirewallBad)
	}
	if f.Service && !f.SidUnrestrict {
		r.no("服务 %s 的 SID 类型不是 unrestricted：自放行认不出 moonsaged（sc sidtype %s unrestricted）", winsec.ServiceName, winsec.ServiceName)
	}
	for _, d := range []struct{ name, bad string }{{"数据目录", f.DataDirBad}, {"程序目录", f.ServiceDirBad}} {
		if d.bad != "" {
			r.no("%s的权限不对：%s（别人改得了以 SYSTEM 读、跑的东西）", d.name, d.bad)
		} else {
			r.ok("%s只有 SYSTEM、管理员改得了", d.name)
		}
	}
	r.sec("内网不外泄（WFP）")
	if f.WFPErr != "" {
		r.no("读不了 WFP 规则：%s", f.WFPErr)
		return
	}
	// 转发那层「转发到我们网卡」的放行是 moonsaged 起网卡以后按 LUID 加的、persistent，服务停了也留着：有没有它都对
	// 打洞直连那张（Z9d 的 awg1）在时，「我们的 Wintun」多一张，按 LUID 的放行再多一份
	want, withTunnel, withP2P := expectedBase(e.Paths.Sbin, cfg, 0), expectedBase(e.Paths.Sbin, cfg, 1), expectedBase(e.Paths.Sbin, cfg, 2)
	switch {
	case want < 0:
		r.hm("算不出应有几条（AWG 配置读不了）；现在 G、S 两组 %d 条", f.WFPPersistent)
	case f.WFPPersistent == want || f.WFPPersistent == withTunnel || f.WFPPersistent == withP2P:
		r.ok("G、S 两组 %d 条都在（发往内网的包只走虚拟网卡、转发不经别的网卡；moonsaged、wstunnel 自放行）", f.WFPPersistent)
	case want == withTunnel:
		r.no("G、S 两组应有 %d 条，现在 %d 条：重起服务会补；还不对就 moonsage uninstall 再装", want, f.WFPPersistent)
	default:
		r.no("G、S 两组应有 %d 条（网卡起过还多 %d 条转发放行），现在 %d 条：重起服务会补；还不对就 moonsage uninstall 再装",
			want, withTunnel-want, f.WFPPersistent)
	}
	if f.WFPStatic > 0 {
		r.info("另有断网保护的规则 %d 条", f.WFPStatic)
	}
	subLayerRank(r, f)
}

// subLayerRank：我们的子层权重不是 0xFFFF 就报（Z9e 方案 E6 第 5 条，审查 B1、第二轮中 3），不管上面现在有没有人：被排到
// 0xFFFE 以后，占着的那个走了我们也不升，下一个新建的子层会拿到空着的 0xFFFF、排到我们前面。列出比我们高的，给办法。
func subLayerRank(r *report, f WinFacts) {
	if f.SubLayersErr != "" {
		r.hm("读不了 WFP 的子层：%s（看不出我们排第几）", f.SubLayersErr)
		return
	}
	if f.SubLayers == nil {
		return
	}
	var ours *wfp.SubLayer
	for i := range f.SubLayers {
		if f.SubLayers[i].Ours {
			ours = &f.SubLayers[i]
		}
	}
	if ours == nil {
		r.no("WFP 里没有我们的子层（被 wfp-clear 撤了？）：重起 MoonSage 服务会建")
		return
	}
	if ours.Weight == 0xFFFF {
		r.ok("我们的子层排在最前（0xFFFF）")
		return
	}
	var above []string
	for _, s := range f.SubLayers {
		if !s.Ours && s.Weight > ours.Weight {
			above = append(above, fmt.Sprintf("%s（0x%04X）", nonEmptyName(s.Name), s.Weight))
		}
	}
	now := "现在没有排在前面的（占着的走了我们也不升回）"
	if len(above) > 0 {
		now = "现在排在前面的：" + strings.Join(above, "、")
	}
	r.no("我们的子层排在 0x%04X：以后新建的子层（AmneziaWG、Clash Verge 或 App 的内核开 TUN）会排在我们前面，"+
		"断网保护和内网不外泄对它们可能不管用；%s", ours.Weight, now)
	r.info("办法：托盘退出 MoonSage App，在 AmneziaWG 里断开、退出 Clash Verge；管理员终端里 sc stop MoonSage、moonsage wfp-clear、" +
		"sc start MoonSage（停服务到再起之间内网不外泄那层是空的）；再开 App。同一个节点的 AmneziaWG 不要再连")
}

func nonEmptyName(s string) string {
	if s == "" {
		return "（没名字）"
	}
	return s
}

// expectedBase 是 G、S 两组应有几条（同 daemon、setup 出的那份）；算不出是 -1。
func expectedBase(moonsaged string, cfg daemon.Config, tunnels int) int {
	var routes []netip.Prefix
	if cfg.AWGConf != "" {
		b, err := os.ReadFile(cfg.AWGConf)
		if err != nil {
			return -1
		}
		for _, a := range awgconf.AllowedIPsOf(b) {
			if p, err := netip.ParsePrefix(a); err == nil {
				routes = append(routes, p)
			}
		}
	}
	var luids []uint64
	for i := 0; i < tunnels; i++ { // 算条数只看几张，LUID 的值随便
		luids = append(luids, uint64(i+1))
	}
	fs, err := wfp.Base(wfp.Ours(moonsaged, cfg.Wstunnel, routes, luids...))
	if err != nil {
		return -1
	}
	return len(fs)
}
