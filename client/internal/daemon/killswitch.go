package daemon

import (
	"fmt"
	"net/netip"
	"runtime"
	"strings"
	"sync"
	"time"

	"moonsage/client/internal/blackhole"
	"moonsage/client/internal/ctl"
	"moonsage/client/internal/hostsfile"
	"moonsage/client/internal/killswitch"
	"moonsage/client/internal/profile"
	"moonsage/client/internal/winpaths"
)

// ksHandle 是 moonsaged 手里的断网保护（Z8b，设计 6.4）；nil 是这台没有（Linux、NAS，或者不是电脑版）。
// 规则、状态机在 internal/killswitch；这里只接线：控制口、status、档案换了、hosts 那层。
type ksHandle struct {
	k *killswitch.Keeper

	mu    sync.Mutex
	hosts *hostsfile.Keeper
	pins  map[string]string
	set   bool
}

// ksWait 是改断网保护的那几问最多等多久（控制口 10 秒就断）。
var ksWait = 7 * time.Second

func (h *ksHandle) handle(req ctl.Request) ctl.Response {
	if h == nil {
		if runtime.GOOS == "darwin" {
			return ctl.Response{Err: "这台的 moonsaged.json 没配 awg_conf（不是电脑版的装法），没有断网保护"}
		}
		if runtime.GOOS == "windows" {
			return ctl.Response{Err: "这台的 moonsaged.json 没配 awg_conf，没有断网保护"}
		}
		// 没有 desktop.json 的 Linux（NAS、服务器）：没装电脑版（106 起照实说，Windows、Linux 电脑版也有断网保护了）
		return ctl.Response{Err: "这台没装电脑版，没有断网保护"}
	}
	if req.KS == "" {
		return h.k.Handle(req, time.Now()) // 只看：读快照，不等锁
	}
	// 改的那几问要拿锁、起 pfctl。pfctl 卡着、很慢时（审查待核4）到点先回「还在加载」，这一下照样在后台办完
	ch := make(chan ctl.Response, 1)
	go func() { ch <- h.k.Handle(req, time.Now()) }()
	t := time.NewTimer(ksWait)
	defer t.Stop()
	select {
	case r := <-ch:
		return r
	case <-t.C:
		engine := "pf %d 秒没答完（pfctl 卡着或很慢）"
		if runtime.GOOS == "windows" {
			engine = "WFP %d 秒没答完（BFE 卡着或很慢）"
		}
		if runtime.GOOS == "linux" {
			engine = "nft %d 秒没答完（nft 卡着或很慢）"
		}
		return ctl.Response{Err: fmt.Sprintf("断网保护还在加载："+engine+"。这一下已经交给 moonsaged，"+
			"办完照常生效；过一会儿 moonsage killswitch 看结果", int(ksWait/time.Second))}
	}
}

func (h *ksHandle) status() *ctl.KillswitchStatus {
	if h == nil {
		return nil
	}
	return h.k.Status(time.Now())
}

// setProfile：档案换了，换掉来自档案的直连例外。
func (h *ksHandle) setProfile(p *profile.Profile) {
	if h != nil {
		h.k.SetProfile(killswitch.AutoEntries(p), p.DoH, p.ClashSubscription != "")
	}
}

// onPins 收断网保护那层 hosts（例外的名字 → 地址）。起来时断网保护比 hosts 那一段先摆好（它在读档案之前），
// 先记着，attachHosts 时再交出去。
func (h *ksHandle) onPins(m map[string]string) {
	h.mu.Lock()
	h.pins, h.set = m, true
	hk := h.hosts
	h.mu.Unlock()
	if hk != nil {
		hk.Set(hostsfile.LayerKillswitch, m)
	}
}

func (h *ksHandle) attachHosts(hk *hostsfile.Keeper) {
	if h == nil {
		return
	}
	h.mu.Lock()
	h.hosts = hk
	m, set := h.pins, h.set
	h.mu.Unlock()
	if set && hk != nil {
		hk.Set(hostsfile.LayerKillswitch, m)
	}
}

// ksCIDRs：开着时只许走隧道网卡的内网网段：awg_conf 的 AllowedIPs，只收私有网段（blackhole.CIDRs，同 Linux 的黑洞）。
// 这条排在所有例外和局域网放行之前：AllowedIPs 写宽了（0.0.0.0/0 这类）要是照收，物理网卡上就全断了，连 AWG 自己的入口也断。
func ksCIDRs(drv AWG) []string {
	r, ok := drv.(interface {
		Routes() ([]netip.Prefix, error)
	})
	if !ok {
		return nil
	}
	ps, err := r.Routes()
	if err != nil {
		return nil
	}
	var all []string
	for _, p := range ps {
		if p.Addr().Is4() && p.Bits() < 32 {
			all = append(all, p.Masked().String())
		}
	}
	ok4, _ := blackhole.CIDRs(all)
	return ok4
}

// allowDirect 是交给打洞直连的 AllowOut（Z13d，D16）：它要发往的地址进 pf 的 <direct>、<direct_wan> 两张表（Z13e 起两张）。
// 没有断网保护时是 nil。
func (h *ksHandle) allowDirect() func(lan, wan []netip.Addr, applied func()) {
	if h == nil {
		return nil
	}
	return directWorker(h.k.SetDirect)
}

// directWorker：pfctl 可能卡几秒，交给一个 goroutine 按先后去换，直连那头不等；清空（直连退出时）也交给它，等它办完再回，最多 3 秒
// （复审低 5：原来清空在调用方当场办，那个 goroutine 手里还在办的旧一份会在清空之后才写进去，盖掉清空）。换好了（set 回 true）
// 调 applied：直连那头等 STUN 的地址换进表才开一轮（Z13e 审查低）；被后交的顶掉、没换成的不调。
func directWorker(set func(lan, wan []string) bool) func(lan, wan []netip.Addr, applied func()) {
	type tables struct {
		lan, wan []string
		applied  func()
	}
	w := latestWorker(func(v tables) {
		if set(v.lan, v.wan) && v.applied != nil {
			v.applied()
		}
	}, func(v tables) bool { return len(v.lan) == 0 && len(v.wan) == 0 }, 3*time.Second)
	str := func(as []netip.Addr) []string {
		ss := make([]string, 0, len(as))
		for _, a := range as {
			ss = append(ss, a.String())
		}
		return ss
	}
	return func(lan, wan []netip.Addr, applied func()) { w(tables{str(lan), str(wan), applied}) }
}

// latestWorker 由一个 goroutine 按先后办 apply：排着没办的只留最新的一份（被新的顶掉的就不办了）；交来空的那份（清空）时等它办完
// 再回，最多 wait。正在办的那一份办完以后才办下一份，所以后交的总是最后生效。
func latestWorker[T any](apply func(T), clear func(T) bool, wait time.Duration) func(T) {
	type job struct {
		v    T
		done chan struct{}
	}
	ch := make(chan job, 1)
	go func() {
		for j := range ch {
			apply(j.v)
			if j.done != nil {
				close(j.done)
			}
		}
	}()
	return func(v T) {
		j := job{v: v}
		if clear(v) {
			j.done = make(chan struct{})
		}
		for {
			select {
			case ch <- j:
				if j.done != nil {
					select {
					case <-j.done:
					case <-time.After(wait):
					}
				}
				return
			default:
				select { // 前一份还没开始办：作废，换成这一份（它要是在等，放它走：后面这份盖得住它）
				case old := <-ch:
					if old.done != nil {
						close(old.done)
					}
				default:
				}
			}
		}
	}
}

// coreApps 是 K3 放行的内核程序：名单上每个名字在内核目录里的完整路径。名字里带路径分隔符、「..」的不收
// （只许是这个目录里的文件：配置写歪了也放不到别处的程序）。Windows 用；不分平台，好在 mac 上测。
func coreApps(dir string, names []string) []string {
	var out []string
	for _, n := range names {
		if n == "" || strings.ContainsAny(n, `\/:`) || strings.Contains(n, "..") {
			continue
		}
		out = append(out, winpaths.Join(dir, n))
	}
	return out
}
