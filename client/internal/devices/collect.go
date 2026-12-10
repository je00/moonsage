package devices

import (
	"context"
	"errors"
	"fmt"
	"net"
	"reflect"
	"strings"
	"sync"
	"time"

	"moonsage/client/internal/asadmin"
	"moonsage/client/internal/ctl"
)

// ProfileFacts 是档案里用得到的两样。
type ProfileFacts struct {
	Report   string   // 上报地址（设备视图同一个口）
	Networks []string // awg.allowed_ips：内网网段，只探落在这里面的地址
}

// Env 是 moonsage devices 要碰的外部东西（测试换成假的）。
type Env struct {
	Status  func() (*ctl.Status, error)                                 // moonsaged 的现状（控制口）
	Profile func() (ProfileFacts, error)                                // 本机的档案
	Fetch   func(ctx context.Context, url string) (*View, error)        // 取设备视图
	Ping    func(ctx context.Context, ip net.IP) (time.Duration, error) // ping 一次（经隧道；最多等到 ctx 的期限）
	// LineRTT 是第 1 段的延迟由调用的人给（moonsaged：探测口最近一次的往返，Z8f）；nil 或给不出时现 ping 探测口
	LineRTT func() (time.Duration, bool)
	Dial    func(ctx context.Context, addr string) error // 连一下 TCP 端口
	// Conns 读本机连接表（看 ctx 的期限）。读到了、只是有几行读不懂时，错误是 *SkippedLines（照用表，只记个数）
	Conns     func(ctx context.Context) (map[string][]Conn, error)
	CachePath string       // 上次取到的设备视图
	PinsPath  string       // 置顶
	Warn      func(string) // 不挡命令的问题记一行（nil 就不记）
}

// Probe 说这一轮探谁（设计 6.6「探测守规矩」；App 的「设备」页签用，Z8f）。
type Probe string

const (
	ProbeAll  Probe = "all"  // 有计划的都探（命令行一跑就探；页签的「重测」）
	ProbeNone Probe = "none" // 不探，只刷授权和在线（页签开着时定时刷）
	ProbeOpen Probe = "open" // 打开页签：正在连的、置顶的，加上选中的那台（Options.Name）
	ProbeOne  Probe = "one"  // 「重测这台」：只探 Options.Name
)

// ParseProbe 认控制口给的探法；空的算 none（只看不探）。
func ParseProbe(s string) (Probe, bool) {
	switch p := Probe(s); p {
	case ProbeAll, ProbeNone, ProbeOpen, ProbeOne:
		return p, true
	case "":
		return ProbeNone, true
	}
	return "", false
}

// Options 是 Collect 的选项。零值是命令行的做法：全部定计划、全部探、不记上次的。
type Options struct {
	// Only 不空时只看叫这个名字的（moonsage devices <名称>）：只给它定计划、只探它
	Only  string
	Probe Probe  // 空的算 ProbeAll
	Name  string // ProbeOpen 时选中的、ProbeOne 时要探的那台（按名字，不分大小写）
	// Memory 是 moonsaged 记着的上次实测：这一轮没探的照它给（计划没变、还在线、没过期），探了的记进去
	Memory *Memory
	// Allow 在真要探之前问一次（moonsaged 限频）：false 就这一轮不探、标 ProbeLimited；nil 是不限
	Allow func() bool
}

// Collect 取一次：第 1 段（线路、延迟）、设备视图、正在连，再按计划实测。only 不空时只探叫这个名字的（选中一台看路径）。
func Collect(ctx context.Context, env Env, only string) (*Report, error) {
	return CollectWith(ctx, env, Options{Only: only})
}

// CollectWith 同 Collect，探谁由 o 定（Z8f：moonsaged 的控制口 devices）。
func CollectWith(ctx context.Context, env Env, o Options) (*Report, error) {
	only := o.Only
	st, err := env.Status()
	if err != nil {
		return nil, err
	}
	pins, err := LoadPins(env.PinsPath)
	if err != nil { // 置顶只管排序和 ★：文件坏了当作没置顶，命令照跑
		if env.Warn != nil {
			env.Warn(err.Error() + "，当作没置顶")
		}
		pins = Pins{}
	}
	r := &Report{Line: Line{Node: st.Node, Path: st.Path, Entry: st.UDPEntry}, Pins: pins,
		Plans: map[string]Plan{}, Measured: map[string]*Measured{}}
	// 记着的上次实测只在拿到新视图、那台的计划变了或离线了时才作废（Memory.merge）；断线、取不到视图、VPS 回错时
	// 这一轮不记新的，也不清旧的：撞一次限流就把上次的全清了不对（Z8f 独立审查低 3）
	target := net.ParseIP(st.Target)
	switch {
	case st.LinkDown: // 手动断开不是线路断了：不问 VPS、不列旧的（Z8f）
		r.Line.Down, r.Line.Why, r.Line.Reason = true, "内网手动断开了（moonsage link down）", "link_down"
		return r, nil
	case st.Down:
		r.Line.Down, r.Line.Why, r.Line.Reason = true, "moonsaged 说隧道断了", "daemon"
		return r.stale(env), nil
	}
	fresh := false // 第 1 段是这一轮现 ping 的
	if target != nil && env.LineRTT != nil {
		if d, ok := env.LineRTT(); ok {
			r.Line.RTT = &d
		}
	}
	if target != nil && r.Line.RTT == nil {
		r.pingLine(ctx, env, target)
		fresh = true
	}
	prof, err := env.Profile()
	if err != nil {
		return nil, err
	}
	if prof.Report == "" {
		return nil, errors.New("档案里没有上报口（服务端是 Z6 之前的版本），看不了设备")
	}
	u, err := PeersURL(prof.Report)
	if err != nil {
		return nil, err
	}
	// 连接表先读：下面探端口自己也会连，不能把它算成「正在连」
	conns, connErr := env.Conns(ctx)
	v, err := env.Fetch(ctx, u)
	var he *HTTPError
	if err != nil && !errors.As(err, &he) && !fresh && target != nil { // 第 1 段是别人给的旧往返：现 ping 一次再下结论
		r.Line.RTT = nil
		r.pingLine(ctx, env, target)
	}
	switch {
	case errors.As(err, &he):
		return nil, fmt.Errorf("读不到设备：%w", err)
	case err != nil && r.Line.RTT == nil && r.Line.Fails == "探测口 ping 没回":
		// 设备视图连不上、探测口也不回：本机到 VPS 不通（moonsaged 还没判出来）
		r.Line.Down, r.Line.Why, r.Line.Reason = true, "VPS 的设备接口连不上，探测口也 ping 不通", "unreachable"
		return r.stale(env), nil
	case err != nil:
		return nil, fmt.Errorf("连不上 VPS 的设备接口（%v）：本机到 VPS 的线路看着是通的，多半是 VPS 上的上报口没在跑", err)
	}
	if env.CachePath != "" {
		SaveCache(env.CachePath, v) // 记不下只是断线时少一份旧列表，不碍事
	}
	r.View, r.Conns = v, conns
	var sk *SkippedLines
	switch {
	case errors.As(connErr, &sk):
		r.ConnSkipped = sk.N
	case connErr != nil:
		r.ConnErr = connErr.Error()
	}
	r.Entries = Merge(v)
	var nets []*net.IPNet
	for _, c := range prof.Networks {
		if _, n, err := net.ParseCIDR(c); err == nil {
			nets = append(nets, n)
		}
	}
	for _, e := range r.Entries {
		if only == "" || strings.EqualFold(e.Name, only) {
			r.Plans[e.ID()] = MakePlan(e, nets)
		}
	}
	probe := map[string]Plan{}
	for _, e := range r.Entries {
		if p, ok := r.Plans[e.ID()]; ok && p.Probes() && r.chosen(e, o) {
			probe[e.ID()] = p
		}
	}
	if len(probe) > 0 && o.Allow != nil && !o.Allow() {
		probe, r.ProbeLimited = nil, true
	}
	r.Measured = Prober{Dial: env.Dial, Ping: env.Ping}.Run(ctx, r.Entries, probe)
	// 期限到了还没探完：没应答的多半是被期限掐掉的，不是设备的事。这一轮测的都不算、不记，照记着的上次给（Z8f 独立审查中 2）
	if len(probe) > 0 && ctx.Err() != nil {
		r.Measured, r.ProbeCut = map[string]*Measured{}, true
	}
	// 有探了没应答的：先确认第 1 段此刻还通，再把它们算成端口不通。探测口这一轮回过 ping 才核（有的探测口本来就不回）。
	if r.Line.RTT != nil && target != nil && silent(r.Measured) {
		if _, err := env.Ping(ctx, target); err != nil && !errors.Is(err, ErrNoPermission) {
			r.Line.Down, r.Line.Why, r.Line.Reason = true, "探设备时探测口也不回了", "unreachable"
			r.Line.RTT, r.Measured = nil, map[string]*Measured{}
			r.Sort()
			return r, nil
		}
	}
	if o.Memory != nil {
		o.Memory.merge(r)
	}
	r.Sort()
	return r, nil
}

func (r *Report) pingLine(ctx context.Context, env Env, target net.IP) {
	if rtt, err := env.Ping(ctx, target); err == nil {
		r.Line.RTT = &rtt
	} else if errors.Is(err, ErrNoPermission) {
		r.Line.Fails = "ping " + asadmin.Need()
	} else {
		r.Line.Fails = "探测口 ping 没回"
	}
}

// silent：有端口超时、不可达，或 ping 没回（拒绝连接是有回应的，不算）。
func silent(m map[string]*Measured) bool {
	for _, x := range m {
		for _, p := range x.Ports {
			if p.Fail == "timeout" || p.Fail == "unreachable" {
				return true
			}
		}
		if x.Ping != nil && x.Ping.Fail == "no_reply" {
			return true
		}
	}
	return false
}

// chosen：这一轮探不探这台（o.Probe）。
func (r *Report) chosen(e *Entry, o Options) bool {
	named := o.Name != "" && strings.EqualFold(e.Name, o.Name)
	switch o.Probe {
	case ProbeNone:
		return false
	case ProbeOne:
		return named
	case ProbeOpen:
		return named || r.Pins[e.Name] || (e.Address != "" && len(r.Conns[e.Address]) > 0)
	}
	return true
}

// MemoryTTL 是上次测的结果留多久（Z8f，主线 11-18 认可）：过了就当没测过。
const MemoryTTL = 10 * time.Minute

// Memory 是 moonsaged 记着的每台最近一次实测（只在内存里，不落盘）。这一轮没探的那台，计划没变、
// 没过期就照它给，状态、排序、结论照旧由 Report 判；计划变了、离线了（计划不探了）就作废。
type Memory struct {
	mu  sync.Mutex
	m   map[string]memo
	Now func() time.Time // 测试换掉；nil 用 time.Now
}

type memo struct {
	plan Plan
	m    *Measured
}

func (mem *Memory) now() time.Time {
	if mem.Now != nil {
		return mem.Now()
	}
	return time.Now()
}

func (mem *Memory) merge(r *Report) {
	mem.mu.Lock()
	defer mem.mu.Unlock()
	if mem.m == nil {
		mem.m = map[string]memo{}
	}
	now := mem.now()
	seen := map[string]bool{}
	for _, e := range r.Entries {
		id := e.ID()
		seen[id] = true
		plan, ok := r.Plans[id]
		switch {
		case !ok || !plan.Probes():
			delete(mem.m, id)
		case r.Measured[id] != nil:
			mem.m[id] = memo{plan, r.Measured[id]}
		default:
			old, ok := mem.m[id]
			if ok && reflect.DeepEqual(old.plan, plan) && now.Sub(old.m.At) < MemoryTTL {
				r.Measured[id] = old.m
			} else {
				delete(mem.m, id)
			}
		}
	}
	for id := range mem.m { // 设备视图里没有了（面板撤了授权）
		if !seen[id] {
			delete(mem.m, id)
		}
	}
}

// stale：本机到 VPS 断了，拿上次取到的列出设备（都写「暂时看不到」）。
func (r *Report) stale(env Env) *Report {
	if env.CachePath != "" {
		if v := LoadCache(env.CachePath); v != nil {
			r.View, r.Stale, r.Entries = v, true, Merge(v)
			r.Sort()
		}
	}
	return r
}
