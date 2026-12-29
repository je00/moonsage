package homelan

import (
	"context"
	"errors"
	"fmt"

	"moonsage/client/internal/ctl"
	"moonsage/client/internal/profile"
)

// verdict 是判一次的结果（还没过「连续两次」那一关）。
type verdict struct {
	state       string // ctl.HomeIn 等
	why         string
	net         *profile.HomeNetwork // 对上网关和网段的家里网络；没对上是 nil
	obs         Obs
	checkAnchor bool // 本机判据都查完了，还要核锚点
	retry       bool // 邻居表里还没有网关的 MAC：过几秒再看
	soft        bool // 只是这次没核成（读路由表报错、锚点超时或连不上），没看到离家的证据：在家时先不撤
}

// changedGateway 也看部分观测结果。比如邻居表读失败，已经读到的新网关 IP 仍然算数。
func (v verdict) changedGateway(prev *ctl.HomeStatus) bool {
	return v.obs.Gateway.IsValid() && v.obs.Gateway.String() != prev.Gateway ||
		v.obs.MAC != "" && v.obs.MAC != prev.MAC ||
		v.net != nil && v.net.MAC() != prev.MAC
}

// anchorMemo 是网关 MAC 没登记（或不同）时那次锚点核对的结果：到这个网络时只核一次，别在别人同网段的网络里
// 每分钟拨别人的 .101（还带着 SNI）。MAC 对上登记的才每分钟复核。
type anchorMemo struct {
	key string
	err error
}

// memoKey 是「哪个网络、哪个锚点」：网卡、网关、网关 MAC、家里网络、锚点有一样变了就再核。
func memoKey(o Obs, n *profile.HomeNetwork) string {
	return o.key() + "|" + n.Name + "|" + anchorName(n.Anchor)
}

func anchorWhy(err error) string {
	var ae *AnchorError
	if errors.As(err, &ae) {
		return ae.Why
	}
	return err.Error()
}

func anchorName(a profile.HomeAnchor) string {
	return fmt.Sprintf("%s（%s:%d）", a.Host, a.Address, a.Port)
}

// judge 先查本机判据。需要核锚点时留给 Step，换网后要先撤掉旧地址再连新锚点。
func (d *Detector) judge(local Local) verdict {
	if d.Off != "" {
		return verdict{state: ctl.HomeOff, why: d.Off}
	}
	h, herr := d.Home()
	if h == nil {
		if herr != "" {
			return verdict{state: ctl.HomeNone, why: "档案里的在家直连读不懂（" + herr + "），当不在家"}
		}
		if d.Fresh != nil && !d.Fresh() { // 89：刚起来按缓存判的，免得看日志的人以为面板没登记
			return verdict{state: ctl.HomeNone, why: "本机缓存的档案里没有在家直连（起来以后还没取到新档案；面板上登记了的话，取到就会判）"}
		}
		return verdict{state: ctl.HomeNone, why: "档案里没有在家直连（面板「在家直连」没登记家里网络）"}
	}
	o, err := d.Observe()
	if err != nil {
		return verdict{state: ctl.HomeAway, why: "读不了默认网关：" + err.Error(), obs: o, soft: true}
	}
	if !o.Gateway.IsValid() {
		return verdict{state: ctl.HomeAway, why: "没有默认路由（没联网？）", obs: o}
	}
	v := verdict{state: ctl.HomeAway, obs: o}
	var sameGW *profile.HomeNetwork
	for i := range h.Networks {
		n := &h.Networks[i]
		if n.GatewayAddr() != o.Gateway {
			continue
		}
		sameGW = n
		for _, a := range o.Local {
			if n.Prefix().Contains(a) {
				v.net = n
			}
		}
		if v.net != nil {
			break
		}
	}
	n := v.net
	switch {
	case n == nil && sameGW != nil:
		v.why = fmt.Sprintf("默认网关 %s 和家里的一样，但本机地址不在家里网段 %s 里", o.Gateway, sameGW.CIDR)
		return v
	case n == nil:
		v.why = fmt.Sprintf("默认网关 %s（%s）不是家里网络的网关", o.Gateway, o.Iface)
		return v
	case o.MAC == "":
		v.why, v.retry = fmt.Sprintf("邻居表里还没有网关 %s 的 MAC，过几秒再看", o.Gateway), true
		return v
	}
	if _, ok := local.NotHome[o.MAC]; ok {
		v.why = fmt.Sprintf("标过这个网络（网关 MAC %s）不是家里，不判在家（改主意用 moonsage home yes）", o.MAC)
		return v
	}
	v.checkAnchor = true
	return v
}

func (d *Detector) judgeAnchor(ctx context.Context, local Local, v verdict) verdict {
	n, o := v.net, v.obs
	reg := n.MAC()
	if reg == o.MAC {
		if err := d.Verify(ctx, n.Anchor, AnchorTimeout); err != nil {
			v.why = "网关 MAC 对上了，但锚点 " + anchorName(n.Anchor) + anchorWhy(err)
			var ae *AnchorError
			v.soft = !errors.As(err, &ae) || !ae.Cert
			return v
		}
		v.state = ctl.HomeIn
		v.why = fmt.Sprintf("网关 %s 的 MAC 对上登记的，锚点 %s 证书核过", o.Gateway, n.Anchor.Host)
		return v
	}
	key := memoKey(o, n)
	d.mu.Lock()
	memo := d.memo
	d.mu.Unlock()
	if memo.key != key {
		memo = anchorMemo{key: key, err: d.Verify(ctx, n.Anchor, AnchorTimeout)}
		d.mu.Lock()
		d.memo = memo
		d.mu.Unlock()
	}
	unreg := fmt.Sprintf("网关 MAC %s 还没登记", o.MAC)
	if reg != "" {
		unreg = fmt.Sprintf("网关 MAC %s 和登记的 %s 不同（换了路由器？）", o.MAC, reg)
	}
	if memo.err != nil {
		v.why = unreg + "，锚点 " + anchorName(n.Anchor) + "也没核过（" + anchorWhy(memo.err) + "；换了网络再核）"
		return v
	}
	if r, ok := local.Reported[o.MAC]; ok {
		v.state = ctl.HomePending
		v.why = fmt.Sprintf("%s；%s 已报给面板，等管理员在「在家直连」页确认，确认后档案刷新就用上", unreg, r.At.Local().Format("01-02 15:04"))
		return v
	}
	v.state = ctl.HomeAsk
	v.why = unreg + "，锚点 " + n.Anchor.Host + " 证书核过：等你确认这是不是家里的网络"
	return v
}
