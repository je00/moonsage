package killswitch

import (
	"fmt"
	"strings"
	"time"

	"moonsage/client/internal/ctl"
)

// ---------------------------------------------------------------- 控制口

var denied = map[string]string{"on": "on", "off": "off", "pause": "pause", "allow-add": "allow add", "allow-del": "allow del"}

// Handle 答控制口的 killswitch（方案第六节）：只看的谁都答；改的只认 root（N1）。
func (k *Keeper) Handle(req ctl.Request, now time.Time) ctl.Response {
	if req.KS == "" {
		return ctl.Response{Killswitch: k.Status(now)}
	}
	word, ok := denied[req.KS]
	if !ok {
		return ctl.Response{Err: "断网保护不认识 " + req.KS + "（只有 on、off、pause、allow-add、allow-del）"}
	}
	if !req.FromRoot() {
		if req.KS == "pause" {
			word = fmt.Sprintf("pause %d", req.Minutes)
		}
		return ctl.Response{Err: "改断网保护要管理员认证：" + k.w().Admin + "moonsage killswitch " + word}
	}
	msg, err := k.change(req, now)
	if err != "" {
		return ctl.Response{Err: err}
	}
	// 撤不掉、加载失败、存不进这些照实写在现状的 Error 里：命令行见了就退 1（审查中3）
	return ctl.Response{Killswitch: k.Status(now), Msg: msg}
}

func (k *Keeper) change(req ctl.Request, now time.Time) (msg, errMsg string) {
	k.lock()
	defer k.unlock()
	switch req.KS {
	case "on":
		if k.noProxy && !k.disk.Enabled {
			return "", "这台设备没配代理。断网保护只在开着代理时防漏，开了外网全断"
		}
		k.disk.Enabled, k.disk.PausedUntil = true, time.Time{}
		k.save()
		k.findCore(now) // 先认内核：不然内核明明在跑，这一下按不在加载、清状态表
		k.scanTunnels()
		k.log("断网保护开了（管理员）")
		msg = "断网保护开了：上网内核不在时外网断开，内网照通"
		if k.other != "" {
			msg += "；已有其他断网保护规则（" + k.other + "），卸掉以后这份才管事"
		}
	case "off":
		k.disk.Enabled, k.disk.PausedUntil = false, time.Time{}
		flushed := k.unload()
		k.releaseTokens()
		k.save()
		k.log("断网保护关了（管理员）：直连上网")
		msg = "断网保护关了，直连上网（" + k.w().Admin + "moonsage killswitch on 再开）"
		if !flushed {
			msg = "断网保护记成关了，可 " + k.w().Engine + " 里它的规则没撤掉"
		}
	case "pause":
		if req.Minutes < 1 || time.Duration(req.Minutes)*time.Minute > MaxPause {
			return "", fmt.Sprintf("临时直连的分钟数要在 1–%d 之间", int(MaxPause/time.Minute))
		}
		if !k.disk.Enabled {
			return "", "断网保护是关着的，不用临时直连"
		}
		// Round(0) 去掉单调钟读数：macOS 睡着时单调钟不走，带着它比，合上盖子一夜醒来还在直连（审查中2）。存盘读回的本来就没有
		k.disk.PausedUntil = now.Add(time.Duration(req.Minutes) * time.Minute).Round(0)
		k.save()
		k.log(fmt.Sprintf("临时直连 %d 分钟（管理员）", req.Minutes))
		msg = fmt.Sprintf("临时直连 %d 分钟，到点自动恢复", req.Minutes)
	case "allow-add", "allow-del":
		if req.Allow == nil {
			return "", "要给一条直连例外：域名 端口 tcp|udp"
		}
		if e := k.errs[errAllow]; e != "" { // 不合格的表当空表读的：照它重写会把原来那些丢掉
			return "", e + "；先修好或删掉它再改"
		}
		e := Entry{Domain: strings.ToLower(req.Allow.Domain), Port: req.Allow.Port, Proto: req.Allow.Proto}
		if err := check(e); err != nil {
			return "", err.Error()
		}
		var keep []Entry
		found := false
		for _, m := range k.manual {
			if m.Domain == e.Domain && m.Port == e.Port && m.Proto == e.Proto {
				found = true
				continue
			}
			keep = append(keep, m)
		}
		if req.KS == "allow-add" {
			if found {
				return "已经有这条直连例外 " + e.name(), ""
			}
			keep = append(k.manual, e)
			msg = "加了直连例外 " + e.name()
		} else {
			if !found {
				return "", "没有这条直连例外：" + e.name()
			}
			msg = "删了直连例外 " + e.name()
		}
		if err := writeAtomic(k.AllowPath, FormatAllow(keep), 0o644); err != nil {
			return "", "写不了直连例外表 " + k.AllowPath + "：" + err.Error()
		}
		k.readAllow(true)
		k.log(msg + "（管理员）")
	}
	k.apply(now, false)
	return msg, ""
}

// Status 是现状（控制口、moonsage status、doctor 用）：最近一轮办完时发的快照，不拿锁（审查待核4）。
// 别改它：几处共用同一份。
func (k *Keeper) Status(time.Time) *ctl.KillswitchStatus {
	if s := k.snap.Load(); s != nil {
		return s
	}
	return &ctl.KillswitchStatus{State: ctl.KSOff, Rules: ctl.KSRulesNone, Error: "断网保护还没起来"}
}

// build 照现在的样子拼一份现状（拿着锁调）。
func (k *Keeper) build() *ctl.KillswitchStatus {
	s := &ctl.KillswitchStatus{State: k.mode(), PausedUntil: k.disk.PausedUntil, Rules: ctl.KSRulesNone,
		CoreNames: append([]string(nil), k.Names...), PFEnabled: k.pfOn, Tunnels: append([]string{}, k.extra...),
		Physical: k.physical, AWGCIDRs: append([]string{}, k.AWG...), Exceptions: []ctl.KSException{},
		OtherAnchor: k.other, Checked: k.checked, Error: k.errText(), Fallback: k.tier}
	if k.noProxy {
		s.Gate = ctl.KSGateNoProxy
	}
	coreRules := k.loadedCore // pf：加载的那份是不是按内核在跑出的
	if k.Platform != nil && k.Platform.StaticCore {
		coreRules = k.core != nil && k.tier == 0 // 内核放行常驻：看此刻认没认出内核；兜底那几档里没有内核放行
	}
	switch {
	case k.loaded != "" && coreRules:
		s.Rules = ctl.KSRulesCore
	case k.loaded != "" || k.dirty: // 没撤掉的：pf 里多半还挡着（审查中1）
		s.Rules = ctl.KSRulesBlocked
	}
	if k.core != nil {
		s.Core = &ctl.KSCore{PID: k.core.PID, Name: k.core.Name(), Since: k.coreSince}
	}
	if eg := k.egress; eg != "" {
		tunnel := false
		for _, t := range append(strings.Fields(TunBase), k.extra...) {
			name, _, _ := strings.Cut(t, "#") // Windows 的一项是「名字#LUID」
			tunnel = tunnel || name == eg
		}
		s.Egress = &ctl.KSEgress{Iface: eg, Tunnel: tunnel}
	}
	for i, e := range k.entries() {
		a, from := e.addrs(k.disk.Cache)
		src := "auto"
		if i >= len(k.auto) {
			src = "manual"
		}
		x := ctl.KSException{Source: src, Domain: e.Domain, Port: e.Port, Proto: e.Proto, Addrs: a, From: from}
		if x.Addrs == nil {
			x.Addrs = []string{}
		}
		if from == "cache" {
			x.Resolved = k.disk.Cache[e.Domain].At
			if k.fresh[e.Domain] {
				x.From = "doh"
			}
		}
		s.Exceptions = append(s.Exceptions, x)
	}
	return s
}
