package killswitch

import (
	"bufio"
	"bytes"
	"fmt"
	"net/netip"
	"net/url"
	"regexp"
	"strconv"
	"strings"

	"moonsage/client/internal/profile"
)

// Entry 是一条直连例外：任何进程都能直连它，上网内核不在也放行。
type Entry struct {
	Domain string // 域名或 IPv4
	Port   int
	Proto  string   // tcp、udp
	Seeds  []string // 初始地址：还没解析过时用（手写行里的第三列；自动的取档案 tun 排除里的 /32）
}

var domainRE = regexp.MustCompile(`^[A-Za-z0-9]([A-Za-z0-9.-]*[A-Za-z0-9])?$`)

func (e Entry) name() string {
	if e.Proto == "tcp" {
		return e.Domain + ":" + strconv.Itoa(e.Port)
	}
	return e.Domain + ":" + strconv.Itoa(e.Port) + "/" + e.Proto
}

// ParseAllow 解析手写表，兼容旧版外部断网保护脚本的 allow.conf：每行「域名 端口[/udp] [初始 IPv4]」，端口不写协议是 TCP；
// 注释、空行跳过；坏行跳过、照原样放进 bad（不影响别的行）。
func ParseAllow(b []byte) (entries []Entry, bad []string) {
	sc := bufio.NewScanner(bytes.NewReader(b))
	for sc.Scan() {
		f := strings.Fields(sc.Text())
		if len(f) == 0 || strings.HasPrefix(f[0], "#") {
			continue
		}
		e, ok := parseFields(f)
		if !ok {
			bad = append(bad, strings.TrimSpace(sc.Text()))
			continue
		}
		entries = append(entries, e)
	}
	return entries, bad
}

func parseFields(f []string) (Entry, bool) {
	if len(f) < 2 {
		return Entry{}, false
	}
	port, proto, _ := strings.Cut(f[1], "/")
	if proto == "" {
		proto = "tcp"
	}
	e := Entry{Domain: f[0], Proto: proto}
	n, err := strconv.Atoi(port)
	if err != nil || len(port) > 5 || n < 1 || n > 65535 || !domainRE.MatchString(e.Domain) || (proto != "tcp" && proto != "udp") {
		return Entry{}, false
	}
	e.Port = n
	if len(f) > 2 {
		if !GlobalIPv4(f[2]) {
			return Entry{}, false
		}
		e.Seeds = []string{f[2]}
	}
	return e, true
}

// FormatAllow 写回手写表（allow-add、allow-del 之后），ParseAllow 读回来一样。
func FormatAllow(es []Entry) []byte {
	var b bytes.Buffer
	b.WriteString("# 断网保护的直连例外（moonsage killswitch allow add|del 改；格式兼容旧版 allow.conf）\n")
	b.WriteString("# 每行：<域名> <端口>[/udp] [<初始 IPv4，没解析过时用>]；任何进程都能直连，上网内核不在也放行\n")
	for _, e := range es {
		port := strconv.Itoa(e.Port)
		if e.Proto == "udp" {
			port += "/udp"
		}
		line := e.Domain + " " + port
		if len(e.Seeds) > 0 {
			line += " " + e.Seeds[0]
		}
		b.WriteString(line + "\n")
	}
	return b.Bytes()
}

// GlobalIPv4：公网可路由的 IPv4（不收私有、回环、CGNAT、Clash 的 fake-ip、组播）。
func GlobalIPv4(s string) bool {
	a, err := netip.ParseAddr(s)
	if err != nil || !a.Is4() || a.String() != s {
		return false
	}
	o := a.As4()
	switch {
	case o[0] == 0 || o[0] == 10 || o[0] == 127 || o[0] >= 224:
		return false
	case o[0] == 169 && o[1] == 254, o[0] == 172 && o[1] >= 16 && o[1] <= 31, o[0] == 192 && o[1] == 168:
		return false
	case o[0] == 100 && o[1] >= 64 && o[1] <= 127, o[0] == 198 && (o[1] == 18 || o[1] == 19):
		return false
	}
	return true
}

// AutoEntries 是来自档案的直连例外（方案 D4）：每个 UDP 入口；TCP 线路（wstunnel）；刷档案的地址（默认 443）。
// 同一个（主机、口、协议）只留一条。名字的初始地址是档案 tun 排除里的 /32（VPS 的公网地址）。
func AutoEntries(p *profile.Profile) []Entry {
	if p == nil {
		return nil
	}
	seeds := p.TunExcludeHosts()
	var out []Entry
	seen := map[string]bool{}
	add := func(host string, port int, proto string) {
		e := Entry{Domain: strings.ToLower(host), Port: port, Proto: proto}
		if host == "" || port < 1 || port > 65535 || seen[e.name()] {
			return
		}
		seen[e.name()] = true
		if _, err := netip.ParseAddr(e.Domain); err != nil && len(seeds) > 0 {
			e.Seeds = append([]string(nil), seeds...)
		}
		out = append(out, e)
	}
	for _, ep := range p.AWG.Endpoints {
		add(ep.Host, ep.Port, "udp")
	}
	for _, s := range []string{tcpURL(p), p.ProfileURL} {
		if u, err := url.Parse(s); err == nil && u.Hostname() != "" {
			port := 443
			if n, err := strconv.Atoi(u.Port()); err == nil {
				port = n
			}
			add(u.Hostname(), port, "tcp")
		}
	}
	return out
}

func tcpURL(p *profile.Profile) string {
	if p.TCP == nil {
		return ""
	}
	return p.TCP.URL
}

// addrs 是这条例外现在的地址和它从哪来（ctl.KSException.From）：主机本身是 IP 用它；有存下的解析结果（按名字）用它；
// 没有用初始地址；都没有是空。存下的、初始的进规则前都再过一遍 GlobalIPv4（审查低）：状态文件、档案里混进内网、
// 回环地址，也不会给 root 放出一条直连。
func (e Entry) addrs(cache map[string]Cached) ([]string, string) {
	if a, err := netip.ParseAddr(e.Domain); err == nil && a.Is4() {
		return []string{e.Domain}, "ip"
	}
	if a := globalOnly(cache[e.Domain].Addrs); len(a) > 0 {
		return a, "cache"
	}
	return globalOnly(e.Seeds), "seed"
}

// globalOnly 只留公网 IPv4（新的一份）；一个不剩是 nil。
func globalOnly(in []string) []string {
	var out []string
	for _, a := range in {
		if GlobalIPv4(a) {
			out = append(out, a)
		}
	}
	return out
}

// check 核控制口送来的一条（allow-add、allow-del）。
func check(a Entry) error {
	if _, ok := parseFields([]string{a.Domain, strconv.Itoa(a.Port) + "/" + a.Proto}); !ok {
		return fmt.Errorf("直连例外要写成「域名 端口 tcp|udp」，端口 1–65535：%s %d %s", a.Domain, a.Port, a.Proto)
	}
	return nil
}
