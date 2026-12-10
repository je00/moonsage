// Package awgconf 读、核、合面板下载的 AWG 配置（awg-quick 的 .conf），给 moonsage import 用（设计 4.3）：
// 旧的 Linux 节点是主入口、备用 1 各一张网卡（sk-awg-main、sk-awg-backup1），两份配置除 Endpoint 外一样；
// 合成一张网卡：照抄主入口那份，只把 Endpoint 换成 moonsaged 的本地中转口（设计 4.5）。
//
// 规矩同面板的 Linux 节点脚本（web/dashboard/script_templates/server-kit-awg-linux.sh 的 validate_profile）：
// 只认面板会写的那些键，PreUp、PostUp 这类可执行钩子一律拒绝。网段不写死 10.20：和客户端档案核对（同一个节点、同一个网段）。
// 私钥、预共享密钥只在这份配置里，任何报错都不带它们的值。
package awgconf

import (
	"bytes"
	"errors"
	"fmt"
	"net"
	"regexp"
	"sort"
	"strings"
)

var (
	interfaceKeys = []string{"PrivateKey", "Address", "MTU", "Jc", "Jmin", "Jmax", "S1", "S2", "S3", "S4", "H1", "H2", "H3", "H4", "I1"}
	peerKeys      = []string{"PublicKey", "PresharedKey", "Endpoint", "AllowedIPs", "PersistentKeepalive"}
	hookKeys      = map[string]bool{"preup": true, "postup": true, "predown": true, "postdown": true}
	keyRE         = regexp.MustCompile(`^[A-Za-z0-9+/]{43}=$`)
	endpointRE    = regexp.MustCompile(`^(\[[0-9A-Fa-f:.]+\]|[A-Za-z0-9.-]+):([0-9]{1,5})$`)
	secretKeys    = map[string]bool{"PrivateKey": true, "PresharedKey": true}
)

func canonical(sect, k string) (string, bool) {
	list := interfaceKeys
	if sect == "Peer" {
		list = peerKeys
	}
	for _, c := range list {
		if strings.EqualFold(c, k) {
			return c, true
		}
	}
	return "", false
}

type line struct {
	start, end int // 整行（不含换行）在原文里的字节位置
	sect, key  string
	val        string
	valStart   int // 值在原文里的位置
	valEnd     int
}

// Conf 是一份解析过的配置，原文照存。
type Conf struct {
	Raw   []byte
	lines []line
	vals  map[string]string // "Interface.Address" → 值
}

// Parse 读一份配置并核对：恰好一个 [Interface]、一个 [Peer]，只有面板会写的键，没有重复，钥匙形状对。
func Parse(b []byte) (*Conf, error) {
	c := &Conf{Raw: append([]byte(nil), b...), vals: map[string]string{}}
	sect := ""
	seen := map[string]int{}
	pos := 0
	n := 0
	for pos < len(b) {
		n++
		nl := bytes.IndexByte(b[pos:], '\n')
		end, next := len(b), len(b)
		if nl >= 0 {
			end, next = pos+nl, pos+nl+1
		}
		raw := string(b[pos:end])
		text := raw
		if i := strings.IndexByte(text, '#'); i >= 0 {
			text = text[:i]
		}
		t := strings.TrimSpace(text)
		switch {
		case t == "":
		case strings.HasPrefix(t, "["):
			name := strings.TrimSpace(strings.Trim(t, "[]"))
			if t != "["+strings.Trim(t, "[]")+"]" || (name != "Interface" && name != "Peer") {
				return nil, fmt.Errorf("第 %d 行：只认 [Interface] 和 [Peer]", n)
			}
			seen[name]++
			if seen[name] > 1 {
				return nil, fmt.Errorf("有不止一个 [%s]（网卡上只能有 VPS 这一个 peer）", name)
			}
			if name == "Peer" && seen["Interface"] == 0 {
				return nil, errors.New("[Peer] 在 [Interface] 前面")
			}
			sect = name
		default:
			eq := strings.IndexByte(text, '=')
			if eq < 0 || sect == "" {
				return nil, fmt.Errorf("第 %d 行看不懂", n)
			}
			k := strings.TrimSpace(text[:eq])
			if hookKeys[strings.ToLower(k)] {
				return nil, fmt.Errorf("配置里不能有可执行钩子 %s", k)
			}
			ck, ok := canonical(sect, k)
			if !ok {
				return nil, fmt.Errorf("[%s] 里有不认识的 %s（请重新从面板下载）", sect, k)
			}
			full := sect + "." + ck
			if _, dup := c.vals[full]; dup {
				return nil, fmt.Errorf("%s 写了两遍", ck)
			}
			v := strings.TrimSpace(text[eq+1:])
			vs := pos + eq + 1 + strings.Index(text[eq+1:], v)
			c.vals[full] = v
			c.lines = append(c.lines, line{start: pos, end: end, sect: sect, key: ck, val: v, valStart: vs, valEnd: vs + len(v)})
		}
		pos = next
	}
	if seen["Interface"] != 1 || seen["Peer"] != 1 {
		return nil, errors.New("要恰好一个 [Interface] 和一个 [Peer]")
	}
	for _, k := range []string{"Interface.PrivateKey", "Peer.PublicKey", "Peer.PresharedKey"} {
		if !keyRE.MatchString(c.vals[k]) {
			return nil, fmt.Errorf("%s 缺了或形状不对", strings.SplitN(k, ".", 2)[1])
		}
	}
	if _, err := c.addr(); err != nil {
		return nil, err
	}
	if !endpointRE.MatchString(c.vals["Peer.Endpoint"]) {
		return nil, errors.New("Endpoint 缺了或形状不对")
	}
	if len(c.AllowedIPs()) == 0 {
		return nil, errors.New("AllowedIPs 缺了")
	}
	return c, nil
}

// Get 取一个键的值（"Interface.Address"、"Peer.Endpoint"）。
func (c *Conf) Get(k string) string { return c.vals[k] }

func (c *Conf) addr() (*net.IPNet, error) {
	ip, n, err := net.ParseCIDR(c.vals["Interface.Address"])
	if err != nil || ip.To4() == nil {
		return nil, errors.New("Address 缺了或不是 IPv4 地址/前缀")
	}
	n.IP = ip
	return n, nil
}

// AddressIP 是本机的内网地址。
func (c *Conf) AddressIP() net.IP {
	a, _ := c.addr()
	if a == nil {
		return nil
	}
	return a.IP
}

// AllowedIPs 是 AllowedIPs 里的网段（规范写法、排好序）。
func (c *Conf) AllowedIPs() []string { return cidrs(c.vals["Peer.AllowedIPs"]) }

func cidrs(v string) []string {
	var out []string
	for _, p := range strings.Split(v, ",") {
		if _, n, err := net.ParseCIDR(strings.TrimSpace(p)); err == nil {
			out = append(out, n.String())
		}
	}
	sort.Strings(out)
	return out
}

// AllowedIPsOf 只读 [Peer] 里的 AllowedIPs，别的一概不核（Z8b 方案 D9）：moonsaged 起来第一件事照它加黑洞，
// 钥匙坏了、对端写错了，黑洞也照样要加。
func AllowedIPsOf(b []byte) []string {
	sect := ""
	for _, raw := range strings.Split(string(b), "\n") {
		t := raw
		if i := strings.IndexByte(t, '#'); i >= 0 {
			t = t[:i]
		}
		t = strings.TrimSpace(t)
		if strings.HasPrefix(t, "[") {
			sect = strings.TrimSpace(strings.Trim(t, "[]"))
			continue
		}
		if k, v, ok := strings.Cut(t, "="); ok && sect == "Peer" && strings.EqualFold(strings.TrimSpace(k), "AllowedIPs") {
			return cidrs(v)
		}
	}
	return nil
}

// Same 核对两份是同一个节点的主、备配置：除 Endpoint 外，键一样、值一样。不一样时只说是哪个键，不说值。
func Same(a, b *Conf) error {
	keys := map[string]bool{}
	for k := range a.vals {
		keys[k] = true
	}
	for k := range b.vals {
		keys[k] = true
	}
	var diff []string
	for k := range keys {
		if k == "Peer.Endpoint" {
			continue
		}
		if a.vals[k] != b.vals[k] {
			diff = append(diff, strings.SplitN(k, ".", 2)[1])
		}
	}
	sort.Strings(diff)
	if len(diff) > 0 {
		return fmt.Errorf("主、备两份配置不是同一个节点的：%s 不一样", strings.Join(diff, "、"))
	}
	return nil
}

// WithEndpoint 是照抄原文、只把 Endpoint 的值换成 ep 的新配置，前面加几行注释。原文里的换行写法（\n、\r\n）照旧。
func (c *Conf) WithEndpoint(ep string, header []string) []byte {
	var out bytes.Buffer
	for _, h := range header {
		out.WriteString("# " + h + "\n")
	}
	pos := 0
	for _, l := range c.lines {
		if l.key == "Endpoint" {
			out.Write(c.Raw[pos:l.valStart])
			out.WriteString(ep)
			pos = l.valEnd
		}
	}
	out.Write(c.Raw[pos:])
	return out.Bytes()
}

// Secrets 是这份配置里的秘密（私钥、预共享密钥），给诊断报告最后再抹一遍用。
func (c *Conf) Secrets() []string {
	var out []string
	for _, l := range c.lines {
		if secretKeys[l.key] && l.val != "" {
			out = append(out, l.val)
		}
	}
	return out
}

// Endpoint 是配置里写的对端地址。
func (c *Conf) Endpoint() string { return c.vals["Peer.Endpoint"] }

// LocalRelay 是 moonsaged 的本地中转口（设计 4.5，守护进程配置 relay_listen 的默认值）：import 合成的、登记拼出的配置，
// Endpoint 都写它，线路由 moonsaged 换。
const LocalRelay = "127.0.0.1:51900"

// Panel 是面板浏览器生成器（web/static/awg.js 的 renderConfig）写的那份配置的内容。
type Panel struct {
	PrivateKey                     string
	Address                        string // 带前缀，前缀是网段的（面板写 <地址>/<网段前缀>）
	MTU                            int
	Jc, Jmin, Jmax, S1, S2, S3, S4 int
	H1, H2, H3, H4, I1             string
	PublicKey, PresharedKey        string
	Endpoint                       string
	AllowedIPs                     string
}

// Render 照面板的写法一字不差地写出来（Z8e：登记时由档案和本机钥匙拼配置）。写完照样过 Parse 那一关，
// 所以登记拼出的和 import 由面板两份合成的，只差 Endpoint（都换成 LocalRelay）和开头的注释。
// 值由调用方核过（档案里的混淆参数见 profile.Obfuscation）；这里不转义，带换行的值 Parse 会拒。
func Render(p Panel) []byte {
	return []byte(fmt.Sprintf("[Interface]\nPrivateKey = %s\nAddress = %s\nMTU = %d\nJc = %d\nJmin = %d\nJmax = %d\n"+
		"S1 = %d\nS2 = %d\nS3 = %d\nS4 = %d\nH1 = %s\nH2 = %s\nH3 = %s\nH4 = %s\nI1 = %s\n\n"+
		"[Peer]\nPublicKey = %s\nPresharedKey = %s\nEndpoint = %s\nAllowedIPs = %s\nPersistentKeepalive = 25\n",
		p.PrivateKey, p.Address, p.MTU, p.Jc, p.Jmin, p.Jmax, p.S1, p.S2, p.S3, p.S4, p.H1, p.H2, p.H3, p.H4, p.I1,
		p.PublicKey, p.PresharedKey, p.Endpoint, p.AllowedIPs))
}
