package daemon

import (
	"context"
	"fmt"
	"runtime"
	"strings"
	"sync"
	"time"

	"moonsage/client/internal/blackhole"
	"moonsage/client/internal/bypass"
	"moonsage/client/internal/hooks"
	"moonsage/client/internal/hostsfile"
	"moonsage/client/internal/machine"
	"moonsage/client/internal/profile"
)

// system 是 moonsaged 替这台机器兜的底（Z4，设计第九节）：内网网段的黑洞路由、TUN 旁路规则（90）、hosts 里自己那一段、钩子。
// 都跟着档案走：起来时按缓存的档案摆好，档案换了再摆一遍；黑洞路由、旁路规则每分钟核一次，被删了马上补（有人 ip route flush、
// ip rule flush 过，networkd 清外来的路由和规则，也补回来）。
type system struct {
	log    func(string)
	guard  *blackhole.Guard // 不加黑洞路由时是 nil
	bypass *bypass.Guard    // 不加 TUN 旁路时是 nil（bypassFor）
	Hosts  *hostsfile.Keeper
	Hooks  *hooks.Runner

	mu       sync.Mutex
	cidrs    []string
	vps      []string // 旁路规则要去的地址：档案 tun 排除里的 VPS 公网地址
	warned   string   // 上次记过的黑洞路由问题（同一个问题不刷屏）
	bpWarned string   // 上次记过的旁路规则问题
	skipped  string
}

// bypassFor：这台机器加不加 TUN 旁路规则。只在 Linux 上、配置没关时加。
func bypassFor(c Config, goos string) *bypass.Guard {
	if !c.TunBypassOn() || goos != "linux" {
		return nil
	}
	return &bypass.Guard{}
}

// clearBypassIfOff：配置里关了旁路（tun_bypass: false）的 Linux 机器上，起来时撤掉以前加的（从开改成关）。开着的、不是 Linux 的不动。
func clearBypassIfOff(ctx context.Context, c Config, goos string, g *bypass.Guard, log func(string)) error {
	if c.TunBypassOn() || goos != "linux" {
		return nil
	}
	removed, err := g.Clear(ctx)
	if err != nil {
		log("配置里关了 TUN 旁路，撤以前加的旁路规则失败：" + err.Error())
		return err
	}
	if len(removed) > 0 {
		log("配置里关了 TUN 旁路，撤了以前加的旁路规则：" + strings.Join(removed, "、"))
	}
	return nil
}

func newSystem(c Config, node string, iface func() string, log func(string)) *system {
	s := &system{log: log, Hosts: &hostsfile.Keeper{Path: c.HostsFile, Log: log, Changed: hostsChanged(log)}}
	if c.BlackholeOn() && runtime.GOOS == "linux" {
		s.guard = &blackhole.Guard{}
	}
	s.bypass = bypassFor(c, runtime.GOOS)
	s.Hooks = &hooks.Runner{Dir: c.HooksDir, Log: log, Iface: iface, Base: map[string]string{"MOONSAGE_NODE": node}}
	return s
}

// apply 按档案摆黑洞路由和 hosts 那一段。
func (s *system) apply(ctx context.Context, p *profile.Profile) {
	cidrs, skipped := blackhole.CIDRs(p.AWG.AllowedIPs)
	vps, _ := bypass.Hosts(p.TunExcludeHosts())
	s.mu.Lock()
	s.cidrs = cidrs
	s.vps = vps
	sk := strings.Join(skipped, "、")
	newSkip := sk != "" && sk != s.skipped
	s.skipped = sk
	s.mu.Unlock()
	if newSkip && s.guard != nil {
		s.log("档案里这几个网段不是私有地址，不加黑洞路由：" + sk)
	}
	s.syncRoutes(ctx)
	// 档案里没有 hosts（旧服务端）：不碰 hosts 文件；有、但是空表：清掉这一层（服务端撤映射就靠它）
	if p.Hosts != nil {
		s.Hosts.Set(hostsfile.LayerProfile, p.Hosts)
	}
}

// setHome 交 hosts 那一段的在家一层（Z11b，设计 6.7）：在家时是档案 home 段那个网络的名字 → 家里地址，同名盖过档案的
// hosts；出门交 nil。合成、整段重写都在 Keeper 里，谁都不往文件里追加行。
func (s *system) setHome(names map[string]string) error {
	return s.Hosts.Set(hostsfile.LayerHome, names)
}

// syncRoutes 摆黑洞路由和 TUN 旁路规则；黑洞路由加不上返回错（NAS 上 awg 换了网络空间时，加不上就先不接回别的容器）。
// 旁路规则加不上只记一行，不返回错：它只关系到去 VPS 的包走不走 Clash，不该挡住 NAS 那条接回。
func (s *system) syncRoutes(ctx context.Context) error {
	s.syncBypass(ctx)
	if s.guard == nil {
		return nil
	}
	s.mu.Lock()
	want := append([]string(nil), s.cidrs...)
	s.mu.Unlock()
	added, removed, err := s.guard.Sync(ctx, want)
	if err != nil {
		msg := "加黑洞路由失败（隧道断时发往内网的包可能从默认路由出去）：" + err.Error()
		s.mu.Lock()
		dup := msg == s.warned
		s.warned = msg
		s.mu.Unlock()
		if !dup {
			s.log(msg)
		}
		return err
	}
	s.mu.Lock()
	s.warned = ""
	s.mu.Unlock()
	if len(added) > 0 {
		s.log(fmt.Sprintf("加了黑洞路由 %s（metric %d：网卡在时被它盖过，网卡不在时发往内网的包丢掉，不走默认路由）", strings.Join(added, "、"), blackhole.Metric))
	}
	if len(removed) > 0 {
		s.log("撤了档案里已经没有的网段的黑洞路由：" + strings.Join(removed, "、"))
	}
	return nil
}

// syncBypass 摆 TUN 旁路规则（90）：档案 tun 排除里的 VPS 地址各一条，VPS 换了地址加新的、删旧的。
func (s *system) syncBypass(ctx context.Context) {
	if s.bypass == nil {
		return
	}
	s.mu.Lock()
	want := append([]string(nil), s.vps...)
	s.mu.Unlock()
	added, removed, err := s.bypass.Sync(ctx, want)
	if err != nil {
		msg := "加 TUN 旁路规则失败（装着 Clash 时去 VPS 的包会进它的 TUN、由它代发）：" + err.Error()
		s.mu.Lock()
		dup := msg == s.bpWarned
		s.bpWarned = msg
		s.mu.Unlock()
		if !dup {
			s.log(msg)
		}
		return
	}
	s.mu.Lock()
	s.bpWarned = ""
	s.mu.Unlock()
	if len(added) > 0 {
		s.log(fmt.Sprintf("加了 TUN 旁路规则：去 %s 的包查 main 表（pref %d），不进 Clash 的 TUN", strings.Join(added, "、"), bypass.Pref))
	}
	if len(removed) > 0 {
		s.log("撤了档案里已经没有的 VPS 地址的旁路规则：" + strings.Join(removed, "、"))
	}
}

// keep 守着黑洞路由和旁路规则，直到 ctx 取消：有路由、规则被删（systemd-networkd 起来、重启时会清掉不是它配的）马上核一次，
// 平时每分钟核一次。
func (s *system) keep(ctx context.Context) {
	if s.guard == nil && s.bypass == nil {
		return
	}
	deleted := make(chan struct{}, 1)
	go func() {
		if err := blackhole.Watch(ctx, deleted); err != nil && ctx.Err() == nil {
			s.log("盯不了路由、规则变化（" + err.Error() + "），黑洞路由、旁路规则只每分钟核一次")
		}
	}()
	t := time.NewTicker(time.Minute)
	defer t.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-t.C:
			s.syncRoutes(ctx)
		case <-deleted:
			// 一次清理会连着删好多条：等一下再核，核一次就够
			select {
			case <-time.After(50 * time.Millisecond):
			case <-ctx.Done():
				return
			}
			select {
			case <-deleted:
			default:
			}
			s.syncRoutes(ctx)
		}
	}
}

// hookEvent 是要跑的一个钩子事件。
type hookEvent struct {
	Name string
	Vars map[string]string
}

// hookEvents 从状态机一步前后的状态、这一步做了的动作里认出钩子事件（不改状态机：只看它的结果）。
func hookEvents(prev, cur machine.State, acts []machine.Action, now time.Time) []hookEvent {
	path := func(s machine.State) string {
		if s.Path == machine.PathTCP {
			return "tcp"
		}
		return "udp"
	}
	var out []hookEvent
	for _, a := range acts {
		if a.Kind == machine.ActPull || a.Kind == machine.ActRestart {
			out = append(out, hookEvent{hooks.Restart, map[string]string{"MOONSAGE_ACTION": a.Kind.String(), "MOONSAGE_PATH": path(cur)}})
		}
	}
	if !prev.Down && cur.Down {
		out = append(out, hookEvent{hooks.Down, map[string]string{"MOONSAGE_PATH": path(cur)}})
	}
	if prev.Down && !cur.Down {
		secs := int(now.Sub(prev.DownAt) / time.Second)
		out = append(out, hookEvent{hooks.Recovered, map[string]string{"MOONSAGE_PATH": path(cur), "MOONSAGE_DOWN_SECONDS": fmt.Sprint(secs)}})
	}
	if !cur.LastSwitch.IsZero() && !cur.LastSwitch.Equal(prev.LastSwitch) {
		out = append(out, hookEvent{hooks.PathChange, map[string]string{"MOONSAGE_PATH": path(cur), "MOONSAGE_WHY": cur.LastSwitchWhy}})
	}
	if prev.Startup && !cur.Startup && !cur.Down {
		out = append(out, hookEvent{hooks.Up, map[string]string{"MOONSAGE_PATH": path(cur)}})
	}
	return out
}

// TickEvery 是 on-tick 的间隔。
const TickEvery = time.Minute

// tickEvent：通着的时候发 on-tick（刚起来还没通过一次、断着、手动断开着都不发）。
func tickEvent(st machine.State, paused bool) (hookEvent, bool) {
	if paused || st.Startup || st.Down {
		return hookEvent{}, false
	}
	p := "udp"
	if st.Path == machine.PathTCP {
		p = "tcp"
	}
	return hookEvent{hooks.Tick, map[string]string{"MOONSAGE_PATH": p}}, true
}

// tick 每 TickEvery 看一次现状，通着就排一次 on-tick，直到 ctx 取消。上一次还排着没跑时不叠（hooks.Runner 同名只排一个）。
// state 给出现状和是不是手动断开着。
func (s *system) tick(ctx context.Context, state func() (machine.State, bool)) {
	if s.Hooks == nil || s.Hooks.Dir == "" {
		return
	}
	t := time.NewTicker(TickEvery)
	defer t.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-t.C:
			if e, ok := tickEvent(state()); ok {
				s.Hooks.Fire(e.Name, e.Vars)
			}
		}
	}
}

// watch 接到主循环上：每一步之后认事件、排钩子。
func (s *system) watch(prev, cur machine.State, acts []machine.Action, now time.Time) {
	if s.Hooks == nil || s.Hooks.Dir == "" {
		return
	}
	for _, e := range hookEvents(prev, cur, acts, now) {
		s.Hooks.Fire(e.Name, e.Vars)
	}
}

// Guard 只按缓存的档案摆黑洞路由（和 TUN 旁路规则）就返回（moonsaged -guard：moonsage-guard.service 开机时、网络起来之前跑，
// 网卡和 moonsaged 都还没起的这段里发往内网的包也不外泄）。
func Guard(ctx context.Context, c Config, out func(string)) error {
	p, err := profile.Load(c.ProfilePath())
	if err != nil && !c.BlackholeOn() {
		out("配置里关了黑洞路由")
		return nil
	}
	if err != nil {
		return fmt.Errorf("读不了档案 %s：%w", c.ProfilePath(), err)
	}
	if g := bypassFor(c, runtime.GOOS); g != nil {
		// 开机时 Clash 多半还没起，先摆上：它一起来，去 VPS 的包就不进它的 TUN。加不上不挡黑洞路由
		vps, _ := bypass.Hosts(p.TunExcludeHosts())
		if _, _, err := g.Sync(ctx, vps); err != nil {
			out("TUN 旁路规则加不上（moonsaged 起来后再补）：" + err.Error())
		} else if len(vps) > 0 {
			out(fmt.Sprintf("TUN 旁路规则：去 %s 的包查 main 表（pref %d）", strings.Join(vps, "、"), bypass.Pref))
		}
	}
	if !c.BlackholeOn() {
		out("配置里关了黑洞路由")
		return nil
	}
	cidrs, skipped := blackhole.CIDRs(p.AWG.AllowedIPs)
	if len(skipped) > 0 {
		out("这几个网段不是私有地址，不加黑洞路由：" + strings.Join(skipped, "、"))
	}
	added, removed, err := (&blackhole.Guard{}).Sync(ctx, cidrs)
	if err != nil {
		return err
	}
	out(fmt.Sprintf("黑洞路由：%s（metric %d；新加 %d 条，撤掉 %d 条）", strings.Join(cidrs, "、"), blackhole.Metric, len(added), len(removed)))
	return nil
}
