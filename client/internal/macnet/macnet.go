// Package macnet 是 macOS 上给内嵌驱动建的 utun 配地址、加内网路由（设计 4.2、Z8），照 wg-quick 在 darwin 上的做法：
//
//	ifconfig utunN inet 10.20.0.111 10.20.0.111 netmask 255.255.255.255 mtu 1280 up
//	route -q -n add -inet 10.20.0.0/25 -interface utunN
//	route -q -n add -inet 10.20.0.128/25 -interface utunN
//
// 内网不外泄（设计第九节，Linux 上是黑洞路由加 metric）：macOS 的路由表同一个网段只能有一条，没有 metric，
// 所以把指向 utun 的路由拆成两半（更具体），另外常驻一条整段的黑洞（Guard）：utun 在时两半盖过黑洞；
// moonsaged 挂了、utun 没了，两半跟着没了，黑洞接住，发往内网的包不从物理网卡出去。
// 11-17 在 macOS 虚拟机里实测（Z8 TUN 实测 c5g）：Clash 的虚拟网卡开着时也一样，内核按路由发的包都挡住了；
// 挡不住的是 mihomo 自己绑在物理网卡上发起的直连（fake-ip 的名字），那归电脑版的内网保底规则（Z8d）。
//
// 只拼命令、解析输出，命令由 Runner 跑（测试里换成假的），所以哪个平台都能测；真跑只在 darwin 上。
// 碰的文件只有黑洞台账（Net.Ledger）：记自己加过哪些黑洞，卸载只撤记着的。
// 不改默认路由、不设 DNS：上网归 mihomo，moonsaged 只管内网网段。
package macnet

import (
	"bufio"
	"bytes"
	"context"
	"errors"
	"fmt"
	"net/netip"
	"os"
	"path/filepath"
	"sort"
	"strings"
)

// Runner 跑一个命令，返回标准输出（同 awgext.Runner）。
type Runner func(ctx context.Context, name string, args ...string) ([]byte, error)

// Net 管一张 utun 的地址和路由。
type Net struct {
	Run Runner
	// Ledger 是黑洞台账：Guard 记下自己加的那几段，Unguard 只撤记着的（审查低：同一段别人也加过黑洞时不误撤）。
	// 放在控制口那个目录（/var/run/moonsage）：重启就清，和黑洞路由一样长。空是不记；台账不在（旧版本装的、
	// 记不下来）时退回老判法：网关是 127.0.0.1 的黑洞就当自己的。
	Ledger string
}

// LedgerName 是黑洞台账在控制口目录里的文件名（moonsaged、卸载两头用同一个）。
const LedgerName = "blackholes"

// readLedger 读台账；ok 为 false 是没有台账（退回老判法）。
func (n *Net) readLedger() (map[netip.Prefix]bool, bool) {
	if n.Ledger == "" {
		return nil, false
	}
	b, err := os.ReadFile(n.Ledger)
	if err != nil {
		return nil, false
	}
	m := map[netip.Prefix]bool{}
	for _, l := range strings.Fields(string(b)) {
		if p, err := netip.ParsePrefix(l); err == nil {
			m[p.Masked()] = true
		}
	}
	return m, true
}

// writeLedger 写台账，空了就删掉（卸载后控制口目录才删得掉）。写不进不算 Guard 失败：没有台账时卸载退回老判法。
func (n *Net) writeLedger(m map[netip.Prefix]bool) {
	if n.Ledger == "" {
		return
	}
	if len(m) == 0 {
		os.Remove(n.Ledger)
		return
	}
	var lines []string
	for p := range m {
		lines = append(lines, p.String())
	}
	sort.Strings(lines)
	os.MkdirAll(filepath.Dir(n.Ledger), 0o755) // 黑洞是 moonsaged 起来第一件事，那时控制口目录可能还没建
	os.WriteFile(n.Ledger, []byte(strings.Join(lines, "\n")+"\n"), 0o644)
}

// Configure 给 iface 配本机地址（点对点，掩码 /32）、MTU，并把 routes 里的网段指到它。
// 已有同一网段的路由（上次没撤干净、网卡换了号）时改成指向这张网卡。
func (n *Net) Configure(ctx context.Context, iface string, addr netip.Prefix, mtu int, routes []netip.Prefix) error {
	if !addr.Addr().Is4() {
		return fmt.Errorf("本机地址 %s 不是 IPv4", addr)
	}
	ip := addr.Addr().String()
	args := []string{iface, "inet", ip, ip, "netmask", "255.255.255.255"}
	if mtu > 0 {
		args = append(args, "mtu", fmt.Sprint(mtu))
	}
	args = append(args, "up")
	if _, err := n.Run(ctx, "ifconfig", args...); err != nil {
		return err
	}
	for _, r := range routes {
		for _, h := range halves(r) {
			if err := n.route(ctx, h, iface); err != nil {
				return err
			}
		}
	}
	return nil
}

// halves 把网段拆成两半（/24 → 两条 /25）；/32 拆不了，原样。
func halves(r netip.Prefix) []netip.Prefix {
	r = r.Masked()
	if r.Bits() >= 32 || !r.Addr().Is4() {
		return []netip.Prefix{r}
	}
	lo := netip.PrefixFrom(r.Addr(), r.Bits()+1)
	a := r.Addr().As4()
	v := uint32(a[0])<<24 | uint32(a[1])<<16 | uint32(a[2])<<8 | uint32(a[3])
	v |= 1 << (31 - r.Bits())
	hi := netip.PrefixFrom(netip.AddrFrom4([4]byte{byte(v >> 24), byte(v >> 16), byte(v >> 8), byte(v)}), r.Bits()+1)
	return []netip.Prefix{lo, hi}
}

// Guard 给每个内网网段常驻一条整段的黑洞路由（见包说明）。moonsaged 退出时不撤（它不在的那几秒正要靠它）；卸载时 Unguard。
// 先看这一段现在是谁的（Z8b 方案 D12）：没有就加；已经是黑洞（自己的）不动；是别人的路由（比如 AmneziaWG App 指向它的 utun）
// 不改、回 *Taken：那条的主人可能还在用，悄悄盖掉会断掉别人的东西；moonsaged 在的时候它的两条 /25 照样更具体。
func (n *Net) Guard(ctx context.Context, routes []netip.Prefix) error {
	var taken []error
	led, _ := n.readLedger()
	if led == nil {
		led = map[netip.Prefix]bool{}
	}
	added := false
	defer func() {
		if added {
			n.writeLedger(led)
		}
	}()
	for _, r := range routes {
		r = r.Masked()
		// /32 不加：拆不成两半，黑洞和 utun 上那条一样具体，盖不过它（同一网段只能挂一条），这种网段就没有防外泄。
		// 面板发的 AllowedIPs 是整个内网网段（/24），不会是 /32；有意这样，不是漏了（审查低 6）
		if r.Bits() >= 32 || !r.Addr().Is4() {
			continue
		}
		cur, exact, err := n.Lookup(ctx, r)
		switch {
		case err == nil && exact && cur.Blackhole():
			continue
		case err == nil && exact:
			taken = append(taken, &Taken{Prefix: r, Iface: cur.Iface, Gateway: cur.Gateway})
			continue
		}
		if out, err := n.Run(ctx, "route", "-q", "-n", "add", "-inet", r.String(), "127.0.0.1", "-blackhole"); err != nil {
			if strings.Contains(string(out)+err.Error(), "File exists") {
				// 这一段已经有路由，route get 却没给出整段（被更具体的那两半挡着之类）：不算起不来，也不改它
				continue
			}
			return fmt.Errorf("加黑洞路由 %s：%w", r, err)
		}
		led[r], added = true, true
	}
	return errors.Join(taken...)
}

// Unguard 撤掉黑洞路由（卸载时）：网关是 127.0.0.1 的黑洞、台账里记着（没有台账时不看这条）才删，别的不碰（失败里给
// *Taken）；本来就没有的算撤掉了。返回撤掉了的、没撤的（带原因）。
func (n *Net) Unguard(ctx context.Context, routes []netip.Prefix) (done []netip.Prefix, failed map[netip.Prefix]error) {
	led, haveLedger := n.readLedger() // 先读一次：撤到一半台账空了被删，后面的不能当成「没有台账」
	defer func() {
		if haveLedger {
			n.writeLedger(led)
		}
	}()
	fail := func(r netip.Prefix, err error) {
		if failed == nil {
			failed = map[netip.Prefix]error{}
		}
		failed[r] = err
	}
	for _, r := range routes {
		r = r.Masked()
		if r.Bits() >= 32 || !r.Addr().Is4() {
			continue
		}
		cur, exact, err := n.Lookup(ctx, r)
		switch {
		case err != nil:
			fail(r, err)
			continue
		case !exact:
			done = append(done, r)
			continue
		case !cur.Blackhole() || cur.Gateway != "127.0.0.1", haveLedger && !led[r]:
			fail(r, &Taken{Prefix: r, Iface: cur.Iface, Gateway: cur.Gateway})
			continue
		}
		out, err := n.Run(ctx, "route", "-q", "-n", "delete", "-inet", r.String(), "127.0.0.1")
		if err != nil && !strings.Contains(string(out)+err.Error(), "not in table") {
			fail(r, err)
			continue
		}
		delete(led, r)
		done = append(done, r)
	}
	return done, failed
}

// Lookup 查 r 这一整段现在的路由：`route -n get -net` 有这一段就给这一段（exact），没有时给更粗的（默认路由），所以要核网段和掩码。
func (n *Net) Lookup(ctx context.Context, r netip.Prefix) (Route, bool, error) {
	out, err := n.Run(ctx, "route", "-n", "get", "-net", r.String())
	if err != nil {
		if strings.Contains(string(out)+err.Error(), "not in table") {
			return Route{}, false, nil
		}
		return Route{}, false, err
	}
	g := ParseRouteGet(out)
	m, err := netip.ParseAddr(g.Mask)
	if err != nil || !m.Is4() || g.Dest != r.Addr().String() { // 掩码不是 IPv4 的（审查低 7）：As4 会 panic
		return g, false, nil
	}
	bits := 0
	for _, x := range m.As4() {
		for ; x&0x80 != 0; x <<= 1 {
			bits++
		}
	}
	return g, bits == r.Bits(), nil
}

func (n *Net) route(ctx context.Context, dst netip.Prefix, iface string) error {
	if !dst.Addr().Is4() {
		return fmt.Errorf("网段 %s 不是 IPv4", dst)
	}
	_, err := n.Run(ctx, "route", "-q", "-n", "add", "-inet", dst.String(), "-interface", iface)
	if err == nil {
		return nil
	}
	// 「File exists」：同一网段已有路由，改成指向这张网卡
	if _, cerr := n.Run(ctx, "route", "-q", "-n", "change", "-inet", dst.String(), "-interface", iface); cerr != nil {
		return fmt.Errorf("加路由 %s → %s：%v；改也不行：%w", dst, iface, err, cerr)
	}
	return nil
}

// Remove 撤掉指向 iface 的这些路由（两半；网卡没了时系统自己会撤，这里给正常退出时用；撤不掉不算错）。黑洞不撤。
func (n *Net) Remove(ctx context.Context, iface string, routes []netip.Prefix) {
	for _, r := range routes {
		for _, h := range halves(r) {
			n.Run(ctx, "route", "-q", "-n", "delete", "-inet", h.String(), "-interface", iface)
		}
	}
}

// Route 是 `route -n get <目的>` 的结果。
type Route struct {
	Iface   string // interface:
	Gateway string // gateway:；直连的网段没有
	Dest    string // destination:（命中的那条路由的网段地址；主机路由是那个地址）
	Mask    string // mask:（主机路由没有）
	Flags   string // flags:，<UP,GATEWAY,…,BLACKHOLE> 这样
}

// Blackhole：命中的是黑洞路由。
func (r Route) Blackhole() bool { return strings.Contains(r.Flags, "BLACKHOLE") }

// Guarded 查 r 这一整段的黑洞路由在不在。
func (n *Net) Guarded(ctx context.Context, r netip.Prefix) (bool, error) {
	cur, exact, err := n.Lookup(ctx, r.Masked())
	return err == nil && exact && cur.Blackhole(), err
}

// Get 查发往 dst 的包走哪张网卡、哪个网关。
func (n *Net) Get(ctx context.Context, dst string) (Route, error) {
	out, err := n.Run(ctx, "route", "-n", "get", dst)
	if err != nil {
		return Route{}, err
	}
	return ParseRouteGet(out), nil
}

// ParseRouteGet 解析 `route -n get` 的输出（interface、gateway、destination、mask、flags 几行）。
func ParseRouteGet(out []byte) Route {
	var r Route
	sc := bufio.NewScanner(bytes.NewReader(out))
	for sc.Scan() {
		k, v, ok := strings.Cut(strings.TrimSpace(sc.Text()), ":")
		if !ok {
			continue
		}
		switch v = strings.TrimSpace(v); strings.TrimSpace(k) {
		case "interface":
			r.Iface = v
		case "gateway":
			r.Gateway = v
		case "destination":
			r.Dest = v
		case "mask":
			r.Mask = v
		case "flags":
			r.Flags = v
		}
	}
	return r
}

// Taken：内网那一整段已经有一条别人的路由（不是黑洞），Guard 不改它，Unguard 不撤它（Z8b 方案 D12）。
type Taken struct {
	Prefix  netip.Prefix
	Iface   string
	Gateway string
}

func (t *Taken) Error() string {
	via := t.Iface
	if t.Gateway != "" {
		via += "（网关 " + t.Gateway + "）"
	}
	return "内网 " + t.Prefix.String() + " 被 " + via + " 上的路由占着：moonsaged 停了时发往内网的包走它，不是黑洞"
}
