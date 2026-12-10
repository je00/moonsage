// Package bypass 是 Linux 上「去 VPS 的包不进 Clash 的 TUN」那几条策略路由（设计 8.1「TUN 旁路」，90）。
//
// Clash（mihomo）开着 TUN、auto-route 时，在 9000 起加一串规则，把没有更具体路由的包都交给 table 2022（TUN）：
// 去 VPS 的 AWG UDP、wstunnel 的 TCP、刷档案的 HTTPS 先进 mihomo，再由它代发（Lima 实测，方案 P1–P3）。
// Verge 对话框存过的 route-exclude 盖过订阅给的，VPS 换了地址订阅也改不动它。moonsaged 自己按档案给每个 VPS 地址加一条：
//
//	ip -4 rule add to <VPS>/32 lookup main pref 8990
//
// 排在 mihomo 的规则前面，去 VPS 的包查 main 表、走物理网卡的默认路由。机器上没有 Clash、也没有别的策略路由时，
// 这条规则不改变任何包的走法（本来就查 main）。记号是 pref 8990 加 from all to x 加 lookup main：只认、只删这样的规则，
// 别的一概不动（同黑洞路由只认 metric 32004）。
package bypass

import (
	"context"
	"fmt"
	"net"
	"sort"
	"strconv"
	"strings"

	"moonsage/client/internal/awgext"
)

// Pref 是旁路规则的优先级（也是记号）。mihomo 的 iproute2-rule-index 默认 9000，排在它前面，又不挤到 0（local）附近。
const Pref = 8990

// Runner 跑一个命令（同 awgext.Runner），测试里换成假的。
type Runner func(ctx context.Context, name string, args ...string) ([]byte, error)

// fakeNet 是 mihomo fake-ip 的默认段（198.18.0.0/15 里，Verge 默认 198.18.0.1/16）：解析出这里的地址不是真的 VPS。
var fakeNet = &net.IPNet{IP: net.IPv4(198, 18, 0, 0).To4(), Mask: net.CIDRMask(15, 32)}

// FakeIP：这是不是 fake-ip 段里的地址。
func FakeIP(ip net.IP) bool { return ip != nil && fakeNet.Contains(ip) }

// Hosts 从档案 tun 排除里的 /32（profile.TunExcludeHosts）挑出能加旁路的：公网单播 IPv4。私网、回环、链路本地、
// fake-ip 段、组播、IPv6、读不懂的挑出去（加了也没意义，或者会把本来走 TUN 的私网流量拉出来）。去重、排序。
func Hosts(addrs []string) (ok, skipped []string) {
	seen := map[string]bool{}
	for _, a := range addrs {
		ip := net.ParseIP(strings.TrimSpace(a))
		if ip == nil || ip.To4() == nil || !ip.IsGlobalUnicast() || ip.IsPrivate() || FakeIP(ip) || cgnat(ip) {
			skipped = append(skipped, a)
			continue
		}
		s := ip.To4().String()
		if !seen[s] {
			seen[s] = true
			ok = append(ok, s)
		}
	}
	sort.Strings(ok)
	return ok, skipped
}

func cgnat(ip net.IP) bool { // 100.64.0.0/10：运营商级 NAT 的段，IsPrivate 不算它
	v := ip.To4()
	return v != nil && v[0] == 100 && v[1]&0xc0 == 64
}

// RealAddr 挑 UDP 入口要拨的地址。host 是档案里的入口（名字或 IP 字面量），ips 是解析结果，vps 是档案里的 VPS 地址。
//   - IP 字面量的入口照用（测试台的假 VPS 可能就在 fake-ip 段里）；
//   - 解析结果里有不在 fake-ip 段的，用第一个；
//   - 全是假地址（名字被 Clash 的 fake-ip 接走了）：档案里正好一个 VPS 地址就用它；没有唯一的，照旧用解析到的第一个
//     （经 Clash 代发，以前就是这么通的，不因为这道保险变成连不上）。fake 报告是不是这种情况，换没换看返回的是不是还在假地址段。
func RealAddr(host string, ips []net.IP, vps []string) (ip net.IP, fake bool) {
	if lit := net.ParseIP(host); lit != nil {
		return lit, false
	}
	for _, x := range ips {
		if !FakeIP(x) {
			return x, false
		}
	}
	if len(ips) == 0 {
		return nil, false
	}
	if ok, _ := Hosts(vps); len(ok) == 1 {
		return net.ParseIP(ok[0]), true
	}
	return ips[0], true
}

// Rule 是 `ip -4 rule show` 的一行。
type Rule struct {
	Pref int
	Text string // 冒号后面那段，例「from all to 203.0.113.10 lookup main」
}

func (r Rule) String() string { return fmt.Sprintf("%d（%s）", r.Pref, r.Text) }

// ParseRules 读 `ip -4 rule show` 的输出。
func ParseRules(out string) ([]Rule, error) {
	var rules []Rule
	for _, line := range strings.Split(out, "\n") {
		line = strings.TrimSpace(line)
		if line == "" {
			continue
		}
		i := strings.Index(line, ":")
		if i < 0 {
			return nil, fmt.Errorf("读不懂 ip rule 的一行：%q", line)
		}
		n, err := strconv.Atoi(line[:i])
		if err != nil {
			return nil, fmt.Errorf("读不懂 ip rule 的一行：%q", line)
		}
		rules = append(rules, Rule{Pref: n, Text: strings.Join(strings.Fields(line[i+1:]), " ")})
	}
	return rules, nil
}

// ours：是不是旁路规则，是的话去哪个地址。前 6 个词要正好是 from all to <x> lookup main（新版 iproute2 可能在后面带 proto 之类，不管）。
func ours(r Rule) (string, bool) {
	f := strings.Fields(r.Text)
	if r.Pref != Pref || len(f) < 6 || f[0] != "from" || f[1] != "all" || f[2] != "to" || f[4] != "lookup" || f[5] != "main" {
		return "", false
	}
	if len(f) > 6 && f[6] != "proto" {
		return "", false
	}
	ip := net.ParseIP(strings.TrimSuffix(f[3], "/32"))
	if ip == nil || ip.To4() == nil {
		return "", false
	}
	return ip.To4().String(), true
}

// action 是规则做什么：「lookup X」「goto N」「nop」……（取最后出现的动作词和它的参数）。
func action(r Rule) string {
	f := strings.Fields(r.Text)
	for i := len(f) - 1; i >= 0; i-- {
		switch f[i] {
		case "lookup", "goto", "table":
			if i+1 < len(f) {
				return "lookup " + f[i+1]
			}
		case "nop", "unreachable", "blackhole", "prohibit":
			return f[i]
		}
	}
	return ""
}

// Ahead 是排在旁路前面、可能先把去 VPS 的包接走的规则：pref 比 8990 小，做的不是查 local、main，也不是 nop。
func Ahead(rules []Rule) []Rule {
	var out []Rule
	for _, r := range rules {
		if r.Pref >= Pref {
			continue
		}
		if a := action(r); a == "lookup local" || a == "lookup main" || a == "lookup 255" || a == "lookup 254" || a == "nop" {
			continue
		}
		out = append(out, r)
	}
	return out
}

// Overridden 是被旁路越过的规则：排在它后面、main（32766）前面，做的不是查 main、default，也不是 nop。
// 有 Clash 时就是 mihomo 那几条；没有 Clash 的机器上要是有别的（别的 VPN、按源地址分表的多出口），doctor 列出来。
func Overridden(rules []Rule) []Rule {
	var out []Rule
	for _, r := range rules {
		if r.Pref <= Pref || r.Pref >= 32766 {
			continue
		}
		if a := action(r); a == "lookup main" || a == "lookup 254" || a == "lookup default" || a == "lookup 253" || a == "nop" || a == "" {
			continue
		}
		out = append(out, r)
	}
	return out
}

// Guard 加、删旁路规则。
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

// Rules 是现在全部的 IPv4 策略路由。
func (g *Guard) Rules(ctx context.Context) ([]Rule, error) {
	out, err := g.ip(ctx, "-4", "rule", "show")
	if err != nil {
		return nil, err
	}
	return ParseRules(string(out))
}

// Current 是现在有的旁路规则去的地址（去重、排序）。
func (g *Guard) Current(ctx context.Context) ([]string, error) {
	rules, err := g.Rules(ctx)
	if err != nil {
		return nil, err
	}
	seen := map[string]bool{}
	var cur []string
	for _, r := range rules {
		if a, ok := ours(r); ok && !seen[a] {
			seen[a] = true
			cur = append(cur, a)
		}
	}
	sort.Strings(cur)
	return cur, nil
}

// Sync 让旁路规则正好是 want：缺的加上，多的（VPS 换了地址）删掉。返回加了、删了哪些。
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
		if _, err := g.ip(ctx, "-4", "rule", "add", "to", w+"/32", "lookup", "main", "pref", strconv.Itoa(Pref)); err != nil {
			return added, removed, err
		}
		added = append(added, w)
	}
	for _, c := range cur {
		if wantSet[c] {
			continue
		}
		if _, err := g.ip(ctx, "-4", "rule", "del", "to", c+"/32", "lookup", "main", "pref", strconv.Itoa(Pref)); err != nil {
			return added, removed, err
		}
		removed = append(removed, c)
	}
	return added, removed, nil
}

// Clear 删掉所有旁路规则（卸载、配置里关了时）。
func (g *Guard) Clear(ctx context.Context) ([]string, error) {
	_, removed, err := g.Sync(ctx, nil)
	return removed, err
}

// RouteGet 查去 ip 的包走哪：网卡，和查的是哪张表（main 表时是空串：输出里没有 table，或者是 table main）。
func (g *Guard) RouteGet(ctx context.Context, ip string) (dev, table string, err error) {
	out, err := g.ip(ctx, "-4", "route", "get", ip)
	if err != nil {
		return "", "", err
	}
	f := strings.Fields(string(out))
	for i := 0; i+1 < len(f); i++ {
		switch f[i] {
		case "dev":
			dev = f[i+1]
		case "table":
			if t := f[i+1]; t != "main" && t != "254" {
				table = t
			}
		}
	}
	return dev, table, nil
}
