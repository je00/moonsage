package profile

import (
	"encoding/json"
	"errors"
	"fmt"
	"net/netip"
	"net/url"
	"regexp"
	"strings"
	"unicode"
	"unicode/utf8"
)

// Home 是档案的 home 段（设计 7.1、6.7，服务端 lib/server_kit_home_lan.py 生成）：在家时改解析的名字、怎么判在家。
// 面板没登记家里网络时档案里没有这一段：客户端当不在家。
type Home struct {
	Networks []HomeNetwork `json:"networks"`
	// Register 是第一次在家时报网关 MAC 的地址（7.6），照原样用。
	Register string `json:"register"`
}

// HomeNetwork 是一个家里网络。
type HomeNetwork struct {
	Name    string `json:"name"`    // 面板上登记的名称，报网关时原样带回
	CIDR    string `json:"cidr"`    // 家里网段
	Gateway string `json:"gateway"` // 家里网关
	// GatewayMAC 是网关的 MAC（两位小写十六进制、冒号分隔）；nil 是还没登记。
	GatewayMAC *string    `json:"gateway_mac"`
	Anchor     HomeAnchor `json:"anchor"`
	// Names 是在家时改解析的名字 → 家里地址（只有精确名字）。
	Names map[string]string `json:"names"`

	prefix netip.Prefix
	gw     netip.Addr
}

// HomeAnchor 是锚点：连 Address:Port，SNI 用 Host，证书要对得上 Host。
type HomeAnchor struct {
	Host    string `json:"host"`
	Address string `json:"address"`
	Port    int    `json:"port"`
}

// Prefix、GatewayAddr 是解析好的网段、网关。
func (n *HomeNetwork) Prefix() netip.Prefix    { return n.prefix }
func (n *HomeNetwork) GatewayAddr() netip.Addr { return n.gw }

// MAC 是登记的网关 MAC，没登记是空。
func (n *HomeNetwork) MAC() string {
	if n.GatewayMAC == nil {
		return ""
	}
	return *n.GatewayMAC
}

const (
	maxHomeNetworks = 8
	maxHomeNames    = 512
)

var (
	macRE   = regexp.MustCompile(`^[0-9a-f]{2}(:[0-9a-f]{2}){5}$`)
	labelRE = regexp.MustCompile(`^[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?$`)
)

// exactName：精确的小写域名（服务端已经规整过：小写、不带末尾的点、没有通配）。
func exactName(n string) bool {
	if n == "" || len(n) > 253 {
		return false
	}
	for _, l := range strings.Split(n, ".") {
		if !labelRE.MatchString(l) {
			return false
		}
	}
	return true
}

// parseHome 读 home 段。读不懂只说明原因、当没有这一段（照样走 AWG），不让整份档案作废：服务端以后改一个字段，
// 刷新档案不能因此一直失败。
func parseHome(raw json.RawMessage) (*Home, error) {
	if len(raw) == 0 || string(raw) == "null" {
		return nil, nil
	}
	h := &Home{}
	if err := json.Unmarshal(raw, h); err != nil {
		return nil, fmt.Errorf("不是档案该有的样子：%v", err)
	}
	if len(h.Networks) == 0 || len(h.Networks) > maxHomeNetworks {
		return nil, errors.New("家里网络的个数不对")
	}
	if u, err := url.Parse(h.Register); err != nil || (u.Scheme != "http" && u.Scheme != "https") || u.Host == "" || u.User != nil {
		return nil, errors.New("报网关的地址（register）无效")
	}
	for i := range h.Networks {
		if err := checkNetwork(&h.Networks[i]); err != nil {
			return nil, fmt.Errorf("家里网络「%s」：%v", h.Networks[i].Name, err)
		}
	}
	return h, nil
}

func checkNetwork(n *HomeNetwork) error {
	if c := utf8.RuneCountInString(n.Name); c < 1 || c > 32 || strings.IndexFunc(n.Name, func(r rune) bool { return !unicode.IsPrint(r) }) >= 0 {
		return errors.New("名称不对")
	}
	pfx, err := netip.ParsePrefix(n.CIDR)
	if err != nil || !pfx.Addr().Is4() || pfx.Masked() != pfx {
		return errors.New("网段不对")
	}
	gw, err := netip.ParseAddr(n.Gateway)
	if err != nil || !gw.Is4() || !pfx.Contains(gw) {
		return errors.New("网关不在网段里")
	}
	if n.GatewayMAC != nil && !macRE.MatchString(*n.GatewayMAC) {
		return errors.New("网关 MAC 的写法不对")
	}
	if len(n.Names) == 0 || len(n.Names) > maxHomeNames {
		return errors.New("名字的个数不对")
	}
	for name, addr := range n.Names {
		a, err := netip.ParseAddr(addr)
		if !exactName(name) || err != nil || !a.Is4() || !pfx.Contains(a) {
			return fmt.Errorf("名字 %s 或它的家里地址不对", name)
		}
	}
	a := n.Anchor
	if n.Names[a.Host] == "" || n.Names[a.Host] != a.Address || a.Port < 1 || a.Port > 65535 {
		return errors.New("锚点不对（名字要在「在家时改解析的名字」里、地址就是它的家里地址）")
	}
	n.prefix, n.gw = pfx, gw
	return nil
}
