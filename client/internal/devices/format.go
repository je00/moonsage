package devices

import (
	"fmt"
	"sort"
	"strings"
	"time"

	"moonsage/client/internal/asadmin"
)

// Line 是本机到 VPS 那一段（第 1 段）。
type Line struct {
	Node string `json:"node"`
	Down bool   `json:"down"`          // 断了：moonsaged 说断了，或设备视图连不上、探测口也 ping 不通
	Why  string `json:"why,omitempty"` // 断了、或取不到设备视图的说明
	// Reason 是断了的码（App 用，Z8f）：daemon（moonsaged 说断了）、unreachable（设备视图连不上、探测口也不回）、
	// link_down（手动断开，不是线路断了）
	Reason string         `json:"reason,omitempty"`
	Path   string         `json:"path"`      // udp、tcp
	Entry  string         `json:"udp_entry"` // 当前的 UDP 入口（main、backup1……）
	RTT    *time.Duration `json:"rtt_ns"`    // ping 探测口的往返；没 ping 通、没权限时没有
	Fails  string         `json:"rtt_fail,omitempty"`
}

// Report 是一次 moonsage devices 的全部结果。
type Report struct {
	Line     Line                 `json:"line"`
	View     *View                `json:"view"`  // 设备视图；断了时是上次取到的（Stale）
	Stale    bool                 `json:"stale"` // View 是本机缓存里的旧的
	Entries  []*Entry             `json:"-"`
	Plans    map[string]Plan      `json:"-"`
	Measured map[string]*Measured `json:"measured"`    // kind:name → 实测
	Conns    map[string][]Conn    `json:"connections"` // 对方地址 → 正在连
	ConnErr  string               `json:"connections_err,omitempty"`
	Pins     Pins                 `json:"pinned"`
	// ProbeLimited：moonsaged 限频，这一轮该探的没探（控制口 devices，Z8f）
	ProbeLimited bool `json:"probe_limited,omitempty"`
	// ProbeCut：期限到了还没探完，这一轮测的都不算（照记着的上次给）
	ProbeCut bool `json:"probe_cut,omitempty"`
	// ConnSkipped：连接表里读不懂、跳过的行数（macOS netstat 偶有；表照用）
	ConnSkipped int `json:"connections_skipped,omitempty"`
}

// State 是一台设备的状态（6.6「每台设备一个状态」）：bad 端口不通、ok 可用、off 离线、quiet（VLESS）没流量、
// unknown 看不出、unseen 暂时看不到（本机到 VPS 断了）。
func (r *Report) State(e *Entry) string {
	if r.Line.Down || r.Stale {
		return "unseen"
	}
	if len(r.Measured[e.ID()].Failed()) > 0 {
		return "bad"
	}
	switch e.Online.State {
	case "recent", "hub", "traffic":
		return "ok"
	case "idle", "never":
		return "off"
	case "quiet":
		return "quiet"
	}
	return "unknown"
}

var stateText = map[string]string{"bad": "端口不通", "ok": "可用", "off": "离线", "quiet": "没流量",
	"unknown": "看不出", "unseen": "暂时看不到"}

// Sort 照 6.6 排：端口不通 → 正在连 → 置顶 → 在线 → 其余，同一档按名字。「最近 7 天连过」要留历史，没做；
// 在线的排在离线的前面（主线 11-18 定）：图上每边只放 8 张卡，不然照名字排时离线的会把在线的挤进「+N 台」。
func (r *Report) Sort() {
	rank := func(e *Entry) int {
		switch {
		case r.State(e) == "bad":
			return 0
		case len(r.Conns[e.Address]) > 0 && e.Address != "":
			return 1
		case r.Pins[e.Name]:
			return 2
		case e.Online.State == "recent" || e.Online.State == "hub" || e.Online.State == "traffic":
			return 3
		}
		return 4
	}
	sort.SliceStable(r.Entries, func(i, j int) bool {
		a, b := r.Entries[i], r.Entries[j]
		if ra, rb := rank(a), rank(b); ra != rb {
			return ra < rb
		}
		if la, lb := strings.ToLower(a.Name), strings.ToLower(b.Name); la != lb {
			return la < lb
		}
		return a.Kind < b.Kind
	})
}

func ms(d time.Duration) string {
	if d < time.Millisecond {
		return "不到 1 毫秒"
	}
	return fmt.Sprintf("%d 毫秒", d.Round(time.Millisecond)/time.Millisecond)
}

func since(sec int64) string {
	switch d := time.Duration(sec) * time.Second; {
	case d < time.Minute:
		return fmt.Sprintf("%d 秒前", sec)
	case d < time.Hour:
		return fmt.Sprintf("%d 分钟前", d/time.Minute)
	case d < 48*time.Hour:
		return fmt.Sprintf("%d 小时前", d/time.Hour)
	default:
		return fmt.Sprintf("%d 天前", d/(24*time.Hour))
	}
}

// OnlineText 是「在线」一栏（第 2 段）。
func (r *Report) OnlineText(e *Entry) string {
	if r.Line.Down || r.Stale {
		return "暂时看不到"
	}
	hs := ""
	if h := e.Online.LastHandshake; h != nil && r.View != nil {
		hs = "握手 " + since(max(0, r.View.Now-*h))
	}
	switch e.Online.State {
	case "hub":
		return "中心"
	case "recent":
		return "在线 · " + hs
	case "idle":
		return "离线 · 上次" + hs
	case "never":
		return "离线 · 从没连上过"
	case "traffic":
		return "VLESS · 有流量"
	case "quiet":
		return "VLESS · 没流量"
	}
	if e.Kind == "vless" {
		return "VLESS · 看不出"
	}
	return "看不出"
}

var failText = map[string]string{"refused": "拒绝", "timeout": "没应答", "unreachable": "不可达", "error": "不通"}

// PortText 是「端口实测」一栏（第 3 段）。
func (r *Report) PortText(e *Entry) string {
	if r.Line.Down || r.Stale {
		return "—"
	}
	plan, m := r.Plans[e.ID()], r.Measured[e.ID()]
	if m == nil {
		return plan.Why
	}
	var parts []string
	for _, p := range m.Ports {
		if p.OK {
			parts = append(parts, fmt.Sprintf("%d 通 %s", p.Port, ms(p.RTT)))
		} else {
			parts = append(parts, fmt.Sprintf("%d %s", p.Port, failText[p.Fail]))
		}
	}
	if m.Ping != nil {
		switch {
		case m.Ping.OK:
			parts = append(parts, "ping 通 "+ms(m.Ping.RTT))
		case m.Ping.Fail == "no_permission":
			parts = append(parts, "ping "+asadmin.Need()+"，没探")
		default:
			parts = append(parts, "ping 没回")
		}
		if !plan.Ranges && len(plan.Ports) == 0 {
			parts[len(parts)-1] += "（全范围授权，只 ping）"
		}
	}
	s := strings.Join(parts, "；")
	if plan.Skipped > 0 {
		s += fmt.Sprintf("；另 %d 个端口没探（每台最多 %d 个）", plan.Skipped, MaxPorts)
	}
	if plan.Ranges {
		s += "；端口段不逐个探"
	}
	if plan.UDP {
		s += "；UDP 不探"
	}
	return s
}

func scopes(g *Grant) string {
	var t []string
	for _, s := range g.Scopes {
		t = append(t, s.Text)
	}
	return strings.Join(t, "、")
}

// GrantText 是「授权」一栏（面板配置的，措辞照面板）。
func GrantText(e *Entry) string {
	var t []string
	if e.Out != nil {
		t = append(t, "我→它 "+scopes(e.Out))
	}
	if e.In != nil {
		t = append(t, "它→我 "+scopes(e.In))
	}
	return strings.Join(t, "；")
}

// ConnText 是「正在连」。
func (r *Report) ConnText(e *Entry) string {
	var t []string
	for _, c := range r.Conns[e.Address] {
		if e.Address == "" {
			break
		}
		if c.Inbound {
			t = append(t, fmt.Sprintf("它→本机 :%d", c.Port))
		} else {
			t = append(t, fmt.Sprintf("本机→它 :%d", c.Port))
		}
	}
	return strings.Join(dedupe(t), "、")
}

func dedupe(s []string) []string {
	seen := map[string]bool{}
	var out []string
	for _, x := range s {
		if !seen[x] {
			seen[x] = true
			out = append(out, x)
		}
	}
	return out
}

var entryName = map[string]string{"main": "主入口", "backup1": "备用 1", "backup2": "备用 2"}

// LineText 是第 1 段：本机 → VPS 走哪条线路、延迟。
func (r *Report) LineText() string {
	if r.Line.Reason == "link_down" {
		return "手动断开了"
	}
	if r.Line.Down {
		return "断了"
	}
	s := "UDP " + entryName[r.Line.Entry]
	if entryName[r.Line.Entry] == "" {
		s = strings.TrimSpace("UDP " + r.Line.Entry)
	}
	if r.Line.Path == "tcp" {
		s = "TCP 备用线路"
	}
	switch {
	case r.Line.RTT != nil:
		s += " · " + ms(*r.Line.RTT)
	case r.Line.Fails != "":
		s += " · 延迟没测到（" + r.Line.Fails + "）"
	}
	return s
}

// Banner 是列表顶上那几行；本机到 VPS 断了只在这里说一次。
func (r *Report) Banner() string {
	var b strings.Builder
	if r.Line.Reason == "link_down" { // 不是线路断了：不说「不是这些设备的问题」，也不列旧的
		b.WriteString("内网手动断开了：连上以后再看设备（" + asadmin.Cmd("link up") + "）。\n")
		return b.String()
	}
	if r.Line.Down {
		fmt.Fprintf(&b, "本机到 VPS 断了，不是这些设备的问题（%s）。\n", r.Line.Why)
		if r.View == nil {
			b.WriteString("还没取到过设备列表，等线路通了再看。\n")
		} else {
			b.WriteString("下面是上次取到的设备，现在都暂时看不到。\n")
		}
		return b.String()
	}
	fmt.Fprintf(&b, "本机 %s → VPS：%s\n", r.Line.Node, r.LineText())
	if r.View == nil {
		return b.String()
	}
	if !r.View.OnlineAvailable {
		b.WriteString("VPS 暂时读不到在线状态：在线一栏看不出，端口也就不探。\n")
	}
	if r.ConnErr != "" {
		b.WriteString(r.ConnErr + "。\n")
	}
	if r.ConnSkipped > 0 { // 只记个数，不带原文（独立审查低 4）
		fmt.Fprintf(&b, "连接表里有 %d 行读不懂，跳过了：正在连可能不全。\n", r.ConnSkipped)
	}
	return b.String()
}

// List 是 moonsage devices 的那一屏：一行一台。
func (r *Report) List() string {
	var b strings.Builder
	b.WriteString(r.Banner())
	if r.View == nil {
		return b.String()
	}
	out, in := len(r.View.Outbound), len(r.View.Inbound)
	fmt.Fprintf(&b, "设备 %d 台：我可访问 %d · 可访问我 %d\n", len(r.Entries), out, in)
	if len(r.Entries) == 0 {
		b.WriteString("面板上没有和本机有关的授权。\n")
		return b.String()
	}
	rows := [][]string{{"状态", "设备", "方向", "在线", "端口实测", "正在连", "授权"}}
	for _, e := range r.Entries {
		name := e.Name
		if r.Pins[e.Name] {
			name += " ★"
		}
		rows = append(rows, []string{stateText[r.State(e)], name, e.Direction(), r.OnlineText(e), r.PortText(e),
			r.ConnText(e), GrantText(e)})
	}
	b.WriteString("\n")
	b.WriteString(table(rows))
	return b.String()
}

// table 按显示宽度对齐（中文占两格），最后一栏不补空格。
func table(rows [][]string) string {
	widths := make([]int, len(rows[0]))
	for _, row := range rows {
		for i, c := range row {
			widths[i] = max(widths[i], width(c))
		}
	}
	var b strings.Builder
	for _, row := range rows {
		var line strings.Builder
		for i, c := range row {
			line.WriteString(c)
			if i < len(row)-1 {
				line.WriteString(strings.Repeat(" ", widths[i]-width(c)+2))
			}
		}
		b.WriteString(strings.TrimRight(line.String(), " ") + "\n")
	}
	return b.String()
}

func width(s string) int {
	n := 0
	for _, r := range s {
		switch {
		case r >= 0x1100 && r <= 0x115F, r >= 0x2E80 && r <= 0xA4CF, r >= 0xAC00 && r <= 0xD7A3,
			r >= 0xF900 && r <= 0xFAFF, r >= 0xFE30 && r <= 0xFE4F, r >= 0xFF00 && r <= 0xFF60, r >= 0xFFE0 && r <= 0xFFE6:
			n += 2
		default:
			n++
		}
	}
	return n
}

// Detail 是 moonsage devices <名称>：三段路径加一句结论，下面是面板配置的授权和正在连。
func (r *Report) Detail(e *Entry) string {
	var b strings.Builder
	head := e.Name + "（" + map[string]string{"awg": "AWG", "vless": "VLESS", "vps": "VPS 本机"}[e.Kind]
	if e.Address != "" {
		head += " · " + e.Address
	}
	if len(e.Domains) > 0 {
		head += " · " + strings.Join(e.Domains, "、")
	}
	head += "） " + e.Direction()
	if r.Pins[e.Name] {
		head += " ★"
	}
	fmt.Fprintln(&b, head)
	b.WriteString("\n")
	fmt.Fprintf(&b, "1. 本机 → VPS：%s\n", r.LineText())
	fmt.Fprintf(&b, "2. VPS → 对方：%s\n", r.segment2(e))
	fmt.Fprintf(&b, "3. 对方的端口：%s\n", r.segment3(e))
	fmt.Fprintf(&b, "\n结论：%s\n\n", r.Conclusion(e))
	b.WriteString("授权（面板配置）：\n")
	if e.Out != nil {
		fmt.Fprintf(&b, "  我可访问它：%s\n", scopes(e.Out))
	} else {
		b.WriteString("  我可访问它：没有授权\n")
	}
	if e.In != nil {
		fmt.Fprintf(&b, "  它可访问我：%s\n", scopes(e.In))
	} else {
		b.WriteString("  它可访问我：没有授权\n")
	}
	switch {
	case r.ConnErr != "":
		fmt.Fprintf(&b, "正在连：%s\n", r.ConnErr)
	case r.ConnText(e) != "":
		fmt.Fprintf(&b, "正在连：%s\n", r.ConnText(e))
	default:
		b.WriteString("正在连：没有\n")
	}
	return b.String()
}

func (r *Report) segment2(e *Entry) string {
	if r.Line.Down || r.Stale {
		return "暂时看不到"
	}
	switch e.Kind {
	case "vps":
		return "对方就是 VPS，这一段不用看"
	case "vless":
		if t, ok := map[string]string{"traffic": "有", "quiet": "没有"}[e.Online.State]; ok {
			return "VLESS 只看得出有没有流量：" + t
		}
		return "VLESS 只看得出有没有流量：现在看不出"
	}
	switch t := r.OnlineText(e); e.Online.State {
	case "recent":
		return "在线，" + strings.TrimPrefix(t, "在线 · ")
	case "idle":
		return "离线，" + strings.TrimPrefix(t, "离线 · ")
	case "never":
		return "离线，从没连上过 VPS"
	}
	return "VPS 暂时读不到它在不在线"
}

func (r *Report) segment3(e *Entry) string {
	if r.Line.Down || r.Stale {
		return "暂时看不到"
	}
	return r.PortText(e)
}

// Verdict 是断在哪（6.6「选中一台」那句结论）：Segment 是第几段（0 是没断），Code 是哪一种，Ports 是没应答的端口。
// 判断只在这里做一次：命令行照 Code 出中文（Conclusion），App 照 Code 出中、英文（Z8f）。
type Verdict struct {
	Segment int    `json:"segment"`
	Code    string `json:"code"`
	Ports   []int  `json:"ports,omitempty"`   // 没通的端口
	Refused []int  `json:"refused,omitempty"` // 其中拒绝连接的（对方在，端口上没有服务在听）
	Silent  []int  `json:"silent,omitempty"`  // 其中没有应答的（超时、不可达：多半是对方防火墙没放行）
}

// Conclude 判这台断在哪。
func (r *Report) Conclude(e *Entry) Verdict {
	if r.Line.Down || r.Stale {
		return Verdict{Segment: 1, Code: "line_down"}
	}
	if e.Kind == "vless" {
		return Verdict{Code: "vless"}
	}
	switch e.Online.State {
	case "idle":
		return Verdict{Segment: 2, Code: "offline"}
	case "never":
		return Verdict{Segment: 2, Code: "never"}
	case "unknown":
		return Verdict{Segment: 2, Code: "online_unknown"}
	}
	if e.Out == nil {
		return Verdict{Code: "inbound_only"}
	}
	m := r.Measured[e.ID()]
	// 拒绝连接和没有应答是两回事（主线 11-18 看截图）：各有一句，两种都有时一句里分开说
	if bad := m.Failed(); len(bad) > 0 {
		v := Verdict{Segment: 3}
		for _, p := range bad {
			v.Ports = append(v.Ports, p.Port)
			if p.Fail == "refused" {
				v.Refused = append(v.Refused, p.Port)
			} else {
				v.Silent = append(v.Silent, p.Port)
			}
		}
		switch {
		case len(v.Silent) == 0:
			v.Code = "ports_refused"
		case len(v.Refused) == 0:
			v.Code = "ports_silent"
		default:
			v.Code = "ports_mixed"
		}
		return v
	}
	plan := r.Plans[e.ID()]
	switch {
	case m != nil && m.Ping != nil && !m.Ping.OK && m.Ping.Fail == "no_reply":
		return Verdict{Code: "ping_no_reply"}
	case m != nil && len(m.Ports) > 0 && (plan.Ranges || plan.UDP || plan.Skipped > 0):
		return Verdict{Code: "ok_partial"}
	case m != nil:
		return Verdict{Code: "ok"}
	case plan.Probes(): // 有要探的，这一轮没探（页签只探选中的、正在连的、置顶的）
		return Verdict{Code: "not_probed"}
	}
	return Verdict{Code: "no_probe"}
}

// Conclusion 一句话说断在哪（6.6）。
func (r *Report) Conclusion(e *Entry) string {
	v := r.Conclude(e)
	list := func(ps []int) string {
		t := make([]string, len(ps))
		for i, p := range ps {
			t[i] = fmt.Sprint(p)
		}
		return strings.Join(t, "、")
	}
	switch v.Code {
	case "line_down":
		return "断在第 1 段：本机到 VPS 断了，不是这台设备的问题。等本机线路通了再看。"
	case "vless":
		return "它是 VLESS 设备，只能访问本机，看不出在不在线，只知道最近有没有流量。"
	case "offline":
		return "断在第 2 段：对方离线（" + strings.TrimPrefix(r.OnlineText(e), "离线 · ") + "）。合盖、关机都会这样，不算故障。"
	case "never":
		return "断在第 2 段：对方从没连上过 VPS。设备是不是还没装好、没开机？"
	case "online_unknown":
		return "第 2 段看不出：VPS 暂时读不到在线状态，端口也就没探。"
	case "inbound_only":
		return "前两段通。它可以访问本机；本机没有访问它的授权，不探端口。"
	case "ports_refused":
		return fmt.Sprintf("断在第 3 段：%s 拒绝连接：对方在，端口上没有服务在听。", list(v.Refused))
	case "ports_silent":
		return fmt.Sprintf("断在第 3 段：%s 没有应答：多半是对方防火墙没放行。", list(v.Silent))
	case "ports_mixed":
		return fmt.Sprintf("断在第 3 段：%s 拒绝连接（对方在，端口上没有服务在听）；%s 没有应答（多半是对方防火墙没放行）。",
			list(v.Refused), list(v.Silent))
	case "ping_no_reply":
		return "前两段通；ping 没回。很多系统默认不回 ping，不能据此说不通。"
	case "ok_partial":
		return "三段都通（探过的端口都通；端口段、UDP、多出来的端口没逐个探）。"
	case "ok":
		return "三段都通。"
	case "not_probed":
		return "前两段通；端口这一轮没探。"
	}
	return "前两段通；" + r.Plans[e.ID()].Why + "。"
}

// JSONDevice 是 --json 里的一台。
type JSONDevice struct {
	Name        string    `json:"name"`
	Kind        string    `json:"kind"`
	Address     string    `json:"address"`
	Direction   string    `json:"direction"` // mutual、outbound、inbound
	State       string    `json:"state"`     // 同 Report.State
	Pinned      bool      `json:"pinned"`
	Online      Online    `json:"online"`
	Domains     []string  `json:"domains"`
	Outbound    []Scope   `json:"outbound,omitempty"` // 我可访问它的范围
	Inbound     []Scope   `json:"inbound,omitempty"`  // 它可访问我的范围
	Plan        *Plan     `json:"plan,omitempty"`
	Measured    *Measured `json:"measured,omitempty"`
	Connections []Conn    `json:"connections,omitempty"`
	Conclusion  Verdict   `json:"conclusion"` // 断在哪（Z8f）
}

// JSON 是 moonsage devices --json；only 不空时只给叫这个名字的。
func (r *Report) JSON(only string) any {
	list := []JSONDevice{}
	for _, e := range r.Entries {
		if only != "" && !strings.EqualFold(e.Name, only) {
			continue
		}
		d := JSONDevice{Name: e.Name, Kind: e.Kind, Address: e.Address, State: r.State(e), Pinned: r.Pins[e.Name],
			Online: e.Online, Domains: e.Domains, Measured: r.Measured[e.ID()], Conclusion: r.Conclude(e)}
		switch {
		case e.Out != nil && e.In != nil:
			d.Direction = "mutual"
		case e.Out != nil:
			d.Direction = "outbound"
		default:
			d.Direction = "inbound"
		}
		if e.Out != nil {
			d.Outbound = e.Out.Scopes
		}
		if e.In != nil {
			d.Inbound = e.In.Scopes
		}
		if p, ok := r.Plans[e.ID()]; ok {
			d.Plan = &p
		}
		if e.Address != "" {
			d.Connections = r.Conns[e.Address]
		}
		list = append(list, d)
	}
	res := map[string]any{"line": r.Line, "stale": r.Stale, "devices": list}
	if r.View != nil {
		res["node"], res["vps_now"], res["online_available"] = r.View.Node, r.View.Now, r.View.OnlineAvailable
	}
	if r.ConnErr != "" {
		res["connections_err"] = r.ConnErr
	}
	if r.ProbeLimited {
		res["probe_limited"] = true
	}
	if r.ProbeCut {
		res["probe_cut"] = true
	}
	if r.ConnSkipped > 0 {
		res["connections_skipped"] = r.ConnSkipped
	}
	return res
}
