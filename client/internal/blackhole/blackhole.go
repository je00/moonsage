// Package blackhole 是内网网段的黑洞路由（设计第九节「内网不外泄」、5.3）：
// 隧道断了、重拉网卡的空档里（awg-quick down 到 up 之间网卡不在），发往内网网段的包不能走默认路由从物理网卡出去
// （咖啡馆、酒店的局域网也常用 10.x）。做法是每个内网网段一条低优先级的黑洞路由：
//
//	blackhole 10.20.0.0/24 metric 32004
//
// AWG 网卡在时，它那条同网段、metric 0 的路由（Address 带出来的、awg-quick 加的）盖过黑洞；网卡一不在，黑洞接住。
// metric 32004 是 moonsaged 的记号：只认、只删带这个 metric 的黑洞路由。网段只收私有地址（10/8、172.16/12、192.168/16、
// 100.64/10），档案里给了别的（比如 0.0.0.0/0）一律不加——那会在隧道断时把整台机器的上网也掐掉。
package blackhole

import (
	"bytes"
	"context"
	"fmt"
	"net"
	"sort"
	"strings"

	"moonsage/client/internal/awgext"
)

// Metric 是 moonsaged 的黑洞路由的 metric（也是它的记号）。
const Metric = 32004

// Runner 跑一个命令（同 awgext.Runner），测试里换成假的。
type Runner func(ctx context.Context, name string, args ...string) ([]byte, error)

var private = mustNets("10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16", "100.64.0.0/10")

func mustNets(s ...string) []*net.IPNet {
	var out []*net.IPNet
	for _, x := range s {
		_, n, err := net.ParseCIDR(x)
		if err != nil {
			panic(err)
		}
		out = append(out, n)
	}
	return out
}

// CIDRs 从档案的 awg.allowed_ips 挑出能加黑洞的网段（规范成网络地址），返回挑剩下的。
func CIDRs(allowed []string) (ok, skipped []string) {
	seen := map[string]bool{}
	for _, a := range allowed {
		ip, n, err := net.ParseCIDR(strings.TrimSpace(a))
		if err != nil || ip.To4() == nil {
			skipped = append(skipped, a)
			continue
		}
		ones, _ := n.Mask.Size()
		in := false
		for _, p := range private {
			pOnes, _ := p.Mask.Size()
			if p.Contains(n.IP) && ones >= pOnes {
				in = true
			}
		}
		if !in {
			skipped = append(skipped, a)
			continue
		}
		s := n.String()
		if !seen[s] {
			seen[s] = true
			ok = append(ok, s)
		}
	}
	sort.Strings(ok)
	return ok, skipped
}

// Guard 加、删 moonsaged 的黑洞路由。
type Guard struct {
	IP  string // ip 命令（默认 ip）
	Run Runner
}

func (g *Guard) ip(ctx context.Context, args ...string) ([]byte, error) {
	name := g.IP
	if name == "" {
		name = "ip"
	}
	run := g.Run
	if run == nil {
		run = awgext.Exec
	}
	return run(ctx, name, args...)
}

// Current 是现在有的、带 moonsaged 记号的黑洞路由的网段。
func (g *Guard) Current(ctx context.Context) ([]string, error) {
	out, err := g.ip(ctx, "-4", "route", "show", "type", "blackhole")
	if err != nil {
		return nil, err
	}
	var cur []string
	for _, line := range bytes.Split(out, []byte("\n")) {
		f := strings.Fields(string(line))
		// blackhole 10.20.0.0/24 [proto x] metric 32004
		if len(f) < 2 || f[0] != "blackhole" {
			continue
		}
		for i := 2; i+1 < len(f); i++ {
			if f[i] == "metric" && f[i+1] == fmt.Sprint(Metric) {
				cur = append(cur, f[1])
			}
		}
	}
	sort.Strings(cur)
	return cur, nil
}

// Sync 让带记号的黑洞路由正好是 want：缺的加上，多的（档案改了网段）删掉。返回加了、删了哪些。
func (g *Guard) Sync(ctx context.Context, want []string) (added, removed []string, err error) {
	cur, err := g.Current(ctx)
	if err != nil {
		return nil, nil, err
	}
	have := map[string]bool{}
	for _, c := range cur {
		have[c] = true
	}
	wantSet := map[string]bool{}
	for _, w := range want {
		wantSet[w] = true
		if have[w] {
			continue
		}
		if _, err := g.ip(ctx, "-4", "route", "replace", "blackhole", w, "metric", fmt.Sprint(Metric)); err != nil {
			return added, removed, err
		}
		added = append(added, w)
	}
	for _, c := range cur {
		if wantSet[c] {
			continue
		}
		if _, err := g.ip(ctx, "-4", "route", "del", "blackhole", c, "metric", fmt.Sprint(Metric)); err != nil {
			return added, removed, err
		}
		removed = append(removed, c)
	}
	return added, removed, nil
}

// Clear 删掉所有带记号的黑洞路由（卸载时）。
func (g *Guard) Clear(ctx context.Context) ([]string, error) {
	_, removed, err := g.Sync(ctx, nil)
	return removed, err
}
