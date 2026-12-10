package killswitch

import "strings"

// 兜底（Windows，Platform.BlockOnlyFallback；审查 B1、第二轮中 2）：完整那份出不来、加不上，而 WFP 里没有 K 组时（起来、开、
// 临时直连到点、被删了），不整份放弃，退成只拦的一份——宁可断网，不留空档（原来整份放弃，外网直连全通）。分两档：
//   - 第 1 档：不带 K3、K7——不放上网内核、直连例外，外网全断；回环、虚拟网卡、DHCP 和 NDP、局域网照放；
//   - 第 2 档：第 1 档也加不上（K2 的下一跳、到达网卡条件 WFP 不认这类）时，连 ALE 那几条 K2 也不带，只剩真机上加载成过的条件：
//     内网也断了，只有 moonsaged 自己（S1）连得出去。
// 错照档报（status、doctor 看得到；现状的 Fallback 是第几档）；5 秒那次再试完整的，停在第 2 档时先试第 1 档；换回完整的记一行日志。
// 已经有一份完整的加载着就留着它（加载失败留旧的）。macOS 不走这里：pfctl 失败多半是卡住，再试一份也是卡。

// tierInput 是第几档的那份输入。
func (k *Keeper) tierInput(in Input, tier int) Input {
	if k.Platform != nil && k.Platform.Tier != nil {
		return k.Platform.Tier(in, tier)
	}
	return tierInput(in, tier)
}

func tierInput(in Input, tier int) Input {
	in.CoreApps, in.Allow = nil, nil
	in.NoVirtual = tier >= 2
	return in
}

// tierMsg 是第几档的报错。
func (k *Keeper) tierMsg(tier int) string {
	if w := k.w(); w.Tier1 != "" {
		msg := w.Tier1 + k.fbErr
		if tier >= 2 {
			msg += w.Tier2
		}
		return msg
	}
	msg := "完整的 " + k.w().Engine + " 规则加不上，退成了只拦的一份（上网内核、直连例外都不放，外网全断；5 秒后再试完整的）：" + k.fbErr
	if tier >= 2 {
		msg += "；连隧道网卡的放行也加不上，内网也断了（只有 moonsaged 自己连得出去）"
	}
	return msg
}

// fallBack：完整的这份（in）加不上（err）。回 true 是报错由这里记过了（只记最后那句）；false 是不走兜底，由调用方记「加载失败」。
func (k *Keeper) fallBack(in Input, err error) bool {
	if k.Platform == nil || !k.Platform.BlockOnlyFallback {
		return false
	}
	k.fbErr = err.Error()
	from := 1
	if k.loaded != "" && !k.dirty {
		switch k.tier {
		case 0:
			return false // 完整的旧的那份加载着：留着它（加载失败留旧的），照样以全拦收尾
		case 1:
			k.setErr(errLoad, k.tierMsg(1)) // 已经在第 1 档：留着
			return true
		}
		// 停在第 2 档：先试第 1 档，加不上就留着第 2 档
	}
	errs := []string{err.Error()}
	for tier := from; tier <= 2; tier++ {
		if k.loaded != "" && !k.dirty && tier == k.tier {
			k.setErr(errLoad, k.tierMsg(tier)) // 已经在这一档：不重载
			return true
		}
		try := k.tierInput(in, tier)
		text := k.Sys.Render(try)
		if err2 := k.Sys.Load(try); err2 != nil {
			errs = append(errs, err2.Error())
			continue
		}
		first := k.loaded == "" || k.dirty
		was := k.tier
		k.loaded, k.loadedCore, k.dirty, k.tier = text, false, false, tier
		k.loadedDirect(try)
		k.setErr(errLoad, k.tierMsg(tier))
		k.setErr(errUnload, "")
		switch {
		case first:
			k.log("断网保护：只拦的那份（第 " + itoa(tier) + " 档）加上了，外网已断")
		case was != tier:
			k.log("断网保护：只拦的那份从第 " + itoa(was) + " 档换到第 " + itoa(tier) + " 档")
		}
		return true
	}
	k.setErr(errLoad, "加载 "+k.w().Engine+" 规则失败，退成只拦的也加不上（5 秒后再试）："+strings.Join(errs, "；"))
	return true
}
