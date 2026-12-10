package doctor

import (
	"context"
	"strings"

	"moonsage/client/internal/bypass"
	"moonsage/client/internal/daemon"
	"moonsage/client/internal/profile"
)

// tunBypass 查 TUN 旁路（90，设计 8.1）：去 VPS 的包查 main 表的那几条规则在不在、前面有没有别的规则先接走、
// 去 VPS 的包实际走哪张网卡。
func (e *Env) tunBypass(ctx context.Context, r *report, cfg daemon.Config, p *profile.Profile) {
	r.sec("Clash 的 TUN 旁路（去 VPS 的包）")
	if !cfg.TunBypassOn() {
		r.info("配置里关了（tun_bypass: false）")
		return
	}
	vps, _ := bypass.Hosts(p.TunExcludeHosts())
	if len(vps) == 0 {
		r.info("档案里没有 VPS 的公网地址（没有 tun 段，或是旧服务端），不加旁路规则")
		return
	}
	g := &bypass.Guard{Run: bypass.Runner(e.Run)}
	rules, err := g.Rules(ctx)
	if err != nil {
		r.no("读不了策略路由（ip rule）：%v", err)
		return
	}
	have := map[string]bool{}
	cur, _ := g.Current(ctx)
	for _, c := range cur {
		have[c] = true
	}
	for _, v := range vps {
		if have[v] {
			r.ok("旁路规则在：去 %s 的包查 main 表（pref %d）", v, bypass.Pref)
		} else {
			r.no("旁路规则不在：去 %s 的包会进 Clash 的 TUN（装着 Clash 时）、由它代发", v)
		}
	}
	for _, a := range bypass.Ahead(rules) {
		r.no("规则 %s排在旁路前面：去 VPS 的包可能先被它接走（Clash 的 iproute2-rule-index 改小了？）", a)
	}
	if over := bypass.Overridden(rules); len(over) > 0 {
		var txt []string
		for _, o := range over {
			txt = append(txt, o.String())
		}
		r.info("越过了 %d 条（去 VPS 的包不按它们走）：%s", len(over), strings.Join(txt, "；"))
	}
	for _, v := range vps {
		dev, table, err := g.RouteGet(ctx, v)
		switch {
		case err != nil:
			r.no("查不了去 %s 走哪：%v", v, err)
		case table != "":
			r.no("去 %s 的包走 %s（table %s），进了别人的路由表", v, dev, table)
		default:
			r.ok("去 %s 的包走 %s，不进 TUN", v, dev)
		}
	}
}
