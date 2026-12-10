package doctor

import (
	"maps"
	"strings"

	"moonsage/client/internal/asadmin"
	"moonsage/client/internal/ctl"
	"moonsage/client/internal/daemon"
	"moonsage/client/internal/profile"
)

// homeCheck 是【在家直连】一节（设计 6.7，Z11b）：配置开没开、档案里登记了什么、moonsaged 现在判成在家还是在外、为什么。
// 网关 MAC 和家里地址不是秘密，照常写出来（排查「判不出在家」要看它们）。
func (e *Env) homeCheck(r *report, cfg daemon.Config, p *profile.Profile, st *ctl.Status) {
	r.sec("在家直连")
	switch {
	case !cfg.HomeOn():
		r.info("配置里关了（home_lan: false）：总走 AWG，不判在家")
		return
	case cfg.HostsFile == "":
		r.info("配置里 hosts_file 是空的：改不了名字解析，不判在家")
		return
	case p.Home == nil && p.HomeErr != "":
		r.hm("档案里的在家直连读不懂：%s（当不在家，照样走 AWG）", p.HomeErr)
	case p.Home == nil:
		r.info("档案里没有在家直连（面板「内网节点 → 在家直连」没登记家里网络）：总走 AWG")
	default:
		for _, n := range p.Home.Networks {
			mac := n.MAC()
			if mac == "" {
				mac = "还没登记"
			}
			r.info("家里网络「%s」：网段 %s，网关 %s，网关 MAC %s；锚点 %s（%s:%d）；在家时改 %d 个名字",
				n.Name, n.CIDR, n.Gateway, mac, n.Anchor.Host, n.Anchor.Address, n.Anchor.Port, len(n.Names))
		}
	}
	if st == nil {
		return // 连不上控制口，上面已经说了
	}
	h := st.Home
	if h == nil {
		r.hm("moonsaged 是旧版本，不判在家")
		return
	}
	switch h.State {
	case ctl.HomeIn:
		r.ok("在家：%s；%d 个名字走家里地址", h.Why, h.Names)
	case ctl.HomeAsk:
		r.hm("等你确认：%s。是家里的网络就 "+asadmin.Cmd("home yes")+"，不是就 "+asadmin.Cmd("home no"), h.Why)
	case ctl.HomePending:
		r.info("已报给面板、等确认：%s", h.Why)
	case ctl.HomeAway:
		if h.MAC != "" && h.MAC == h.Registered && !h.Confirming {
			r.hm("在外：%s（NAS 停了、锚点证书换了？）", h.Why)
		} else {
			r.info("在外：%s", h.Why)
		}
	default:
		if p.Home != nil {
			r.info("moonsaged：%s", h.Why)
		}
	}
	if h.Gateway != "" {
		mac := h.MAC
		if mac == "" {
			mac = "邻居表里还没有"
		}
		r.info("默认网关 %s（%s），MAC %s", h.Gateway, h.Iface, mac)
	}
}

// wantHosts 是 hosts 那一段该有的名字和给人看的「照什么比」：同 hostsfile.Keeper 的几层，低的先放、高的盖：
// 断网保护直连例外那层（开着、临时直连时才有，89）→ 档案的 hosts → 在家时家里那层（同名的换成家里地址）。
func wantHosts(p *profile.Profile, st *ctl.Status) (map[string]string, string) {
	want := ksPins(st)
	what := []string{"档案"}
	if len(want) > 0 {
		what = append(what, "断网保护直连例外那层")
	}
	if p.Hosts != nil && want == nil {
		want = map[string]string{}
	}
	maps.Copy(want, p.Hosts)
	if st != nil && st.Home != nil && st.Home.State == ctl.HomeIn && p.Home != nil {
		for _, n := range p.Home.Networks {
			if n.Name == st.Home.Network {
				if want == nil {
					want = map[string]string{}
				}
				maps.Copy(want, n.Names)
				what = append(what, "在家那层")
				break
			}
		}
	}
	if len(what) == 1 {
		return want, what[0]
	}
	return want, "档案加" + strings.Join(what[1:], "、")
}

// ksPins 是断网保护交给 hosts 的那层，照 killswitch.Keeper.sendPins 从 status 推：开着或临时直连时，每条例外（主机本身是 IP 的
// 不算）取第一个地址，同名的先到的算；关着、没有这一段是 nil。
func ksPins(st *ctl.Status) map[string]string {
	if st == nil || st.Killswitch == nil || st.Killswitch.State == ctl.KSOff || st.Killswitch.State == "" {
		return nil
	}
	pins := map[string]string{}
	for _, x := range st.Killswitch.Exceptions {
		d := strings.ToLower(x.Domain)
		if _, ok := pins[d]; ok || x.From == "ip" || len(x.Addrs) == 0 {
			continue
		}
		pins[d] = x.Addrs[0]
	}
	return pins
}
