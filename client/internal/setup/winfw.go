package setup

import (
	"bytes"
	"encoding/json"
	"fmt"
	"strings"

	"moonsage/client/internal/winpaths"
)

// FwRule 是读回来的一条 Defender 防火墙规则（按名字 winpaths.FirewallRule 读，PowerShell 的 Get-NetFirewallRule 和它的
// 程序、端口两个筛选；枚举值照英文名，不本地化）。
type FwRule struct {
	Enabled   string // True
	Direction string // Inbound
	Action    string // Allow
	Profile   string // Any
	Program   string
	Protocol  string // UDP
	LocalPort string // 41000-41999
}

// FwRuleProblem 判读回来的「MoonSage P2P」对不对（Z9d，主线 11-19：升级时核、doctor 报）：正好一条，开着、进站、放行、
// 所有配置文件，程序是 exe（不分大小写），UDP，本地端口正好是打洞那一段。对是空，不然是原因。不分平台，在 mac 上跑题。
func FwRuleProblem(rs []FwRule, exe string) string {
	switch len(rs) {
	case 0:
		return "没有这条规则"
	case 1:
	default:
		return fmt.Sprintf("同名的有 %d 条", len(rs))
	}
	r := rs[0]
	want := []struct{ what, got, want string }{
		{"开没开", r.Enabled, "True"},
		{"方向", r.Direction, "Inbound"},
		{"动作", r.Action, "Allow"},
		{"配置文件", r.Profile, "Any"},
		{"协议", r.Protocol, "UDP"},
		{"本地端口", r.LocalPort, fmt.Sprintf("%d-%d", punchPortLo, punchPortHi)},
	}
	for _, w := range want {
		if w.got != w.want {
			return fmt.Sprintf("%s是 %q，要 %q", w.what, w.got, w.want)
		}
	}
	if !strings.EqualFold(r.Program, exe) {
		return fmt.Sprintf("程序是 %q，要 %q", r.Program, exe)
	}
	return ""
}

// fixFirewall（升级、refresh 时）：核 Defender 进站规则「MoonSage P2P」，缺了、不对就删了重加。改不成只警告：不挡升级，
// doctor 会报（同 fixDeps）。
func fixFirewall(e *Env, ws WinSys) {
	rs, err := ws.FirewallRules()
	if err != nil {
		e.say("  ! 读不了 Defender 防火墙的进站规则「%s」（%v）：没核", winpaths.FirewallRule, err)
		return
	}
	bad := FwRuleProblem(rs, e.Paths.Sbin)
	if bad == "" {
		return
	}
	if err := ws.SetFirewallRule(e.Paths.Sbin); err != nil {
		e.say("  ! Defender 防火墙的进站规则「%s」不对（%s），补不上（%v）：打洞直连可能收不到对端先到的包，内网照用", winpaths.FirewallRule, bad, err)
		return
	}
	e.say("Defender 防火墙的进站规则「%s」原来%s，补好了", winpaths.FirewallRule, bad)
}

// parseFwRules 解 FirewallRules 那段 PowerShell 的输出：数组（[] 是没有）；万一是一个对象（老版本把一条的数组拆开）也认。
func parseFwRules(out []byte) ([]FwRule, error) {
	out = bytes.TrimSpace(bytes.TrimPrefix(out, []byte("\xef\xbb\xbf")))
	if len(out) == 0 {
		return nil, nil
	}
	if out[0] == '{' {
		var r FwRule
		if err := json.Unmarshal(out, &r); err != nil {
			return nil, fmt.Errorf("读不懂规则：%w", err)
		}
		return []FwRule{r}, nil
	}
	var rs []FwRule
	if err := json.Unmarshal(out, &rs); err != nil {
		return nil, fmt.Errorf("读不懂规则：%w", err)
	}
	return rs, nil
}
