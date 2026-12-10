package killswitch

import (
	"fmt"
	"path/filepath"
	"reflect"
	"regexp"
	"slices"
	"sort"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"moonsage/client/internal/ctl"
)

// MaxPause 是临时直连最长多久；到点时刻比现在加它还远（时钟往回跳过）就当到了。
const MaxPause = 120 * time.Minute

var utunRE = regexp.MustCompile(`^utun[0-9]+$`)

// Keeper 是断网保护的状态机（方案第二、三节）。moonsaged 每 0.5 秒调 Tick、每 5 秒调 Check，控制口的问答交给 Handle。
// 碰系统的都经 Sys；自己不起 goroutine，时间都由调用方给，测试里用假的。
// 拿锁的那几样（Start、Tick、Check、SetAuto、Resolved、改的那几问）放锁前把现状发一份快照；Status、只看的那一问只读快照，
// 不拿锁：pfctl 卡着、拿着锁的那一轮在等它时，status 照样马上答（审查待核4）。
type Keeper struct {
	Sys       Sys
	StatePath string   // killswitch.json
	AllowPath string   // 手写例外表
	Names     []string // 认上网内核的名单（moonsaged.json 的 killswitch.core_names）
	AWG       []string // 开着时只许走隧道网卡的内网网段（awg_conf 的 AllowedIPs，和黑洞同一份）
	Log       func(string)
	// OnPins 在 hosts 那层（例外的名字 → 地址）变了时调；关着时给 nil（撤掉那一层）。
	OnPins func(map[string]string)
	// Direct：规则里带打洞直连那两行（Z13d，D16）；地址由 SetDirect 交来，只换表。
	Direct bool
	// Platform：macOS 以外的平台不一样的几处（Windows）；nil 是 macOS。
	Platform *Platform
	// CoreApps：Windows 的 K3 放行的内核程序（Input.CoreApps）。
	CoreApps []string
	// Cgroups：Linux 认内核的 cgroup 名单（desktop.json 的 core_cgroups，Platform.Cgroups 时用）。
	Cgroups []string

	mu         sync.Mutex
	disk       Disk
	auto       []Entry
	doh        []string
	noProxy    bool
	manual     []Entry
	core       *Proc
	coreSince  time.Time
	cores      []CoreCG // Linux：这一轮认出内核的 cgroup（Platform.Cgroups）
	self       *Cgroup  // Linux：moonsaged 自己的 cgroup
	extra      []string
	loaded     string // pf 里现在是哪份（Load 成了的那份的 Render）；空是没加载
	loadedCore bool   // 加载成了的那份是按内核在跑出的（Input.Core）
	tier       int    // 加载着的是兜底的第几档（0 完整的；1、2 见 keeper_fallback.go）
	fbErr      string // 退到兜底那次完整的为什么加不上（报错按档拼）
	tried      string // 上次试着加载的那份（失败了也记，0.5 秒那轮不重试，5 秒那次再试）
	dirty      bool   // 要撤空 anchor 却没撤成（或核对时发现还有自己的规则）：status 照实写、5 秒那次再撤（审查中1）
	watch      bool   // 关着时也要每 5 秒核 anchor：这次起来以后开过（又关了），或撤规则失败过。从没开过的不碰 pf（主线 11-18）
	statesDue  bool   // 该清状态表、上次没清成：5 秒那次再清
	allowSig   string // 手写表上次读时的样子（改时间、大小、权限、属主）：变了才重读
	pfOn       bool
	checked    time.Time
	errs       [nErr]string
	other      string
	egress     string // 外网出口、物理网卡：Check 里取一次存着，Status 只读存下的（不在锁里起子进程，方案状态表 32）
	physical   string
	pins       map[string]string
	pinsSent   bool
	fresh      map[string]bool // 这次起来以后 DoH 解析成过的名字（现状里写 doh，不是存下的 cache）

	direct      [2][]string // 打洞直连交来的地址：<direct>、<direct_wan> 两张表里各要哪些（directTables 的先后）
	directSet   [2]string   // pf 里两张表现在是哪些（directKnown 时才算数）
	directKnown bool        // 知道表里是什么：规则加载成了（表照定义是空的）、换成了；换不成时不知道，下一轮一定再换
	directErr   string

	snap atomic.Pointer[ctl.KillswitchStatus]
}

// 出错的几样分开记：哪样好了只清哪样（加载成了不该把「存不了盘」「手写表不合格」也抹掉），现状里拼成一句。
const (
	errUnload  = iota // 撤不掉自己的规则
	errLoad           // 加载规则失败
	errPF             // 开不了 pf
	errStates         // 清不了状态表
	errAllow          // 手写表不合格、读不了
	errSave           // 存不了状态文件
	errRelease        // 还不掉 pf 令牌
	nErr
)

func (k *Keeper) setErr(i int, msg string) {
	if msg != "" && msg != k.errs[i] {
		k.log(msg)
	}
	k.errs[i] = msg
}

func (k *Keeper) errText() string {
	var out []string
	for _, e := range k.errs {
		if e != "" {
			out = append(out, e)
		}
	}
	return strings.Join(out, "；")
}

func (k *Keeper) lock() { k.mu.Lock() }

// w 是这个平台的说法。
func (k *Keeper) w() Words {
	if k.Platform != nil {
		return k.Platform.Words
	}
	return DarwinWords
}

// unlock 先发快照、再放锁：Status 读到的总是哪一轮办完的样子。
func (k *Keeper) unlock() {
	k.snap.Store(k.build())
	k.mu.Unlock()
}

func (k *Keeper) log(s string) {
	if k.Log != nil {
		k.Log(s)
	}
}

// Start 是 moonsaged 起来时的第二件事（第一件是黑洞，方案 D9）：读状态文件、手写表，认内核、看隧道网卡，照状态加载。
func (k *Keeper) Start(now time.Time) {
	k.lock()
	defer k.unlock()
	d, corrupt := loadDisk(k.StatePath)
	if corrupt {
		k.log("断网保护的状态文件 " + k.StatePath + " 读不懂：当开着（宁可断网，不外泄）；要关就 " + k.w().Admin + "moonsage killswitch off")
	}
	k.disk = d
	k.readAllow(true)
	k.readPF()
	k.refreshNet()
	k.findCore(now)
	k.scanTunnels()
	k.expirePause(now)
	if k.mode() != ctl.KSOn {
		k.unload() // 关着、临时直连：上次留下的（状态文件被删过这类）也撤掉；撤不掉照实报
	}
	k.apply(now, true)
	// 上次被 kill -9 留在 pf 里的 <direct> 表（旧地址）起来时先清空，再由直连照名单填回（Z13d 审查低 4）。
	// 加载规则时照定义也是空的，这里不靠那个：规则文本没变时 pfctl 留不留旧表说不准
	k.directKnown = false
	k.syncDirect()
}

// Tick 是每 0.5 秒的一轮：内核在不在、隧道网卡变没变、临时直连到点没有，有变就重载。
func (k *Keeper) Tick(now time.Time) {
	k.lock()
	defer k.unlock()
	k.expirePause(now)
	if k.mode() == ctl.KSOff {
		return // 关着：不扫进程表（一次几百 KB），开的时候再认
	}
	k.findCore(now)
	k.scanTunnels()
	k.apply(now, false)
}

// Check 是每 5 秒的一次核对：pf 有没有被关、main 里的 com.apple 锚点在不在、自己的规则有没有被清；
// 手写表改没改；上次加载失败、清状态表失败的再试一次。关着、临时直连时核 anchor 是空的（审查中1）。
func (k *Keeper) Check(now time.Time) {
	k.lock()
	defer k.unlock()
	k.checked = now
	if k.readAllow(false) {
		k.tried = ""
	}
	if k.mode() != ctl.KSOff {
		k.refreshNet() // 关着（默认）时不起 route、netstat 这些子进程，只有下面核 anchor 的那一个 pfctl
	}
	if k.mode() != ctl.KSOn {
		k.recheckEmpty()
		k.apply(now, false)
		return
	}
	k.ensurePF()
	if k.loaded != "" {
		if ok, err := k.Sys.Present(); err == nil && !ok {
			k.log("断网保护的规则被清了，重新加载")
			k.loaded = ""
		}
	}
	if k.statesDue {
		if k.core == nil {
			k.flushStates()
		} else { // 内核又在了：那些连接本来就该通
			k.statesDue = false
			k.setErr(errStates, "")
		}
	}
	if k.errs[errLoad] != "" || k.loaded == "" {
		k.tried = ""
	}
	k.apply(now, false)
}

// recheckEmpty：关着、临时直连时 anchor 该是空的。上次没撤成的再撤；撤成了的也核一次 pf 里真没有自己的规则了
// （一个 pfctl -s rules），还有就再撤。不然「关了」却还挡着，status 又说没规则，这台就一直上不了网。
func (k *Keeper) recheckEmpty() {
	if k.mode() == ctl.KSOff && len(k.disk.Tokens) > 0 { // 关掉时没还掉的令牌（pfctl 卡着时同名命令都会失败）
		k.releaseTokens()
		k.save()
	}
	if !k.dirty && k.loaded == "" {
		if k.mode() == ctl.KSOff && !k.watch {
			return // 从没开过（默认）：起来时撤过一次就够，不每 5 秒起 pfctl
		}
		if ok, err := k.Sys.Present(); err != nil || !ok {
			return
		}
		k.log("断网保护" + map[bool]string{true: "关着", false: "在临时直连"}[k.mode() == ctl.KSOff] + "，" + k.w().Where + " 里却还有它的规则：再撤一次")
		k.dirty = true
	}
	k.unload()
}

// releaseTokens 还自己 pfctl -E 拿的令牌；还不掉的留在状态文件里，5 秒那次再还（不然令牌丢了，pf 一直开着，
// 卸载时也还不了）。「token invalid」是 pf 那边早作废了（重启过、被 pfctl -d 过），当还过了（同 Teardown）。
func (k *Keeper) releaseTokens() {
	var keep []string
	var last error
	for _, t := range k.disk.Tokens {
		if err := k.Sys.ReleasePF(t); err != nil && !strings.Contains(err.Error(), "token invalid") {
			keep, last = append(keep, t), err
		}
	}
	k.disk.Tokens = keep
	if last != nil {
		k.setErr(errRelease, "还 pf 令牌失败（5 秒后再还；pf 会一直开着）："+last.Error())
	} else {
		k.setErr(errRelease, "")
	}
	k.readPF() // 还了令牌，pf 可能跟着关了：status 照实写
}

// readPF 读 pf 开没开；读不出来留着原来的，不写成「没开」。
func (k *Keeper) readPF() {
	if on, err := k.Sys.PFEnabled(); err == nil {
		k.pfOn = on
	}
}

// unload 撤空自己的 anchor。撤不掉照实报（审查中1）：loaded 不清、记 dirty，status 照写规则还在，5 秒那次核对再撤。
func (k *Keeper) unload() bool {
	k.tried = ""
	if err := k.Sys.Flush(); err != nil {
		k.dirty, k.watch = true, true
		k.setErr(errUnload, "撤断网保护的规则失败，外网可能还断着（5 秒后再撤；急用："+k.w().FlushHelp+"）："+err.Error())
		return false
	}
	k.loaded, k.dirty, k.tier = "", false, 0
	k.setErr(errUnload, "")
	return true
}

// flushStates 清 pf 的状态表；没清成记下，5 秒那次再清。
func (k *Keeper) flushStates() {
	if err := k.Sys.FlushStates(); err != nil {
		k.statesDue = true
		k.setErr(errStates, "清 pf 状态表失败（内核在时开的直连可能还通着，5 秒后再清）："+err.Error())
		return
	}
	k.statesDue = false
	k.setErr(errStates, "")
}

// ensurePF：pf 没开就开（记下自己拿的令牌）、main 里没了 com.apple 锚点就重载 pf.conf。规则进了 anchor 不等于管事：
// 起来、开、临时直连到点那一刻都要先核这个，不能等 5 秒后的那次核对。
func (k *Keeper) ensurePF() {
	if on, err := k.Sys.PFEnabled(); err == nil && !on {
		if tok, err := k.Sys.EnablePF(); err == nil {
			// pf 是关着的：以前拿的令牌已经不作数（重启过、被 pfctl -d 过），只留这一个（z8-mac 实测 11-18）
			k.disk.Tokens = []string{tok}
			k.save()
			k.log("pf 没开，已打开")
		} else {
			k.setErr(errPF, k.w().EngineDown+err.Error())
		}
	}
	k.readPF()
	if k.pfOn {
		k.setErr(errPF, "")
	}
	if ok, err := k.Sys.AnchorPoint(); err == nil && !ok {
		if err := k.Sys.ReloadMain(); err == nil {
			k.log("main 规则里没了 com.apple 锚点，重载了 /etc/pf.conf")
		}
	}
}

// refreshNet 取一次外网出口、物理网卡、旧版外部断网保护是否还加载着（都要起子进程）。
func (k *Keeper) refreshNet() {
	k.other = k.Sys.Other()
	k.egress = k.Sys.Egress()
	k.physical = k.Sys.Physical()
}

// SetAuto 换掉来自档案的那些例外（档案换了）。
func (k *Keeper) SetAuto(es []Entry) {
	k.lock()
	defer k.unlock()
	k.auto = es
	k.apply(time.Time{}, false)
}

// SetProfile 同一轮应用档案给的例外、DoH 和新开启的条件。
func (k *Keeper) SetProfile(es []Entry, doh []string, hasProxy bool) {
	k.lock()
	defer k.unlock()
	k.auto, k.doh, k.noProxy = es, slices.Clone(doh), !hasProxy
	k.apply(time.Time{}, false)
}

func (k *Keeper) DoHURLs() []string {
	k.mu.Lock()
	defer k.mu.Unlock()
	return slices.Clone(k.doh)
}

// Resolved 收一个名字的 DoH 结果（moonsaged 每分钟在内核在跑时解析一次）：存盘、进 pf 表和 hosts 那层。
func (k *Keeper) Resolved(name string, addrs []string, now time.Time) {
	k.lock()
	defer k.unlock()
	old := k.disk.Cache[name]
	if k.disk.Cache == nil {
		k.disk.Cache = map[string]Cached{}
	}
	k.disk.Cache[name] = Cached{Addrs: addrs, At: now}
	if k.fresh == nil {
		k.fresh = map[string]bool{}
	}
	k.fresh[name] = true
	k.save()
	if !reflect.DeepEqual(old.Addrs, addrs) {
		k.log(fmt.Sprintf("直连例外 %s 解析到 %s（原来 %s）", name, strings.Join(addrs, " "), orNone(strings.Join(old.Addrs, " "))))
	}
	k.apply(now, false)
}

// Lookups 是现在要 DoH 解析的名字：开着、内核在跑时（root 直连只在这时放行）才有。
func (k *Keeper) Lookups() []string {
	k.mu.Lock()
	defer k.mu.Unlock()
	if k.mode() == ctl.KSOff || k.core == nil {
		return nil
	}
	seen := map[string]bool{}
	var out []string
	for _, e := range k.entries() {
		if _, from := e.addrs(nil); from != "ip" && !seen[e.Domain] {
			seen[e.Domain] = true
			out = append(out, e.Domain)
		}
	}
	sort.Strings(out)
	return out
}

// ---------------------------------------------------------------- 内部

func (k *Keeper) mode() string {
	switch {
	case !k.disk.Enabled:
		return ctl.KSOff
	case !k.disk.PausedUntil.IsZero():
		return ctl.KSPaused
	}
	return ctl.KSOn
}

func (k *Keeper) entries() []Entry { return append(append([]Entry(nil), k.auto...), k.manual...) }

// save 存状态文件。存不进照实报（审查中3）：现状里带上，改的那几问回去命令行就退 1；下次存成了才清。
func (k *Keeper) save() error {
	err := saveDisk(k.StatePath, k.disk)
	if err != nil {
		k.setErr(errSave, "存断网保护的状态失败（这回改的照样生效，可重启 moonsaged 以后回到上次存下的样子）："+err.Error())
	} else {
		k.setErr(errSave, "")
	}
	return err
}

// expirePause：临时直连到点（或到点时刻离谱）就恢复。
func (k *Keeper) expirePause(now time.Time) {
	u := k.disk.PausedUntil
	if u.IsZero() {
		return
	}
	if !now.Before(u) || u.Sub(now) > MaxPause {
		k.disk.PausedUntil = time.Time{}
		k.save()
		k.log("临时直连到点，断网保护恢复")
	}
}

// findCore 认上网内核：认出来的那个每轮核还在、起始时刻没变、两个 uid 还是 0；没认出来的扫一遍进程表（方案 D1）。
func (k *Keeper) findCore(now time.Time) {
	if k.Platform != nil && k.Platform.Cgroups {
		k.findCgroupCore(now)
		return
	}
	if k.core != nil {
		if p, ok := k.Sys.Proc(k.core.PID); ok && p.Start.Equal(k.core.Start) && p.Ruid == 0 && p.Euid == 0 {
			return
		}
		k.log(fmt.Sprintf("上网内核 %s（进程 %d）没了", k.core.Name(), k.core.PID))
		k.core = nil
	}
	if c := pickCore(k.Sys.Procs(k.Names), k.Names); c != nil {
		k.core, k.coreSince = c, now
		k.log(fmt.Sprintf("认出上网内核 %s（进程 %d）", c.Name(), c.PID))
	}
}

// findCgroupCore 是 Linux 认内核（102，方案 E8「认内核」）：每轮把名单里的 cgroup 认一遍（在不在、id、里面有没有核过的内核），
// 和自己的 cgroup 一起记下，进这一轮的规则输入（Render、Load 看的是同一份）。现状里的内核是认出来的第一个。
func (k *Keeper) findCgroupCore(now time.Time) {
	cs, ok := k.Sys.(CgroupSys)
	if !ok {
		return
	}
	k.cores, k.self = cs.CoreCgroups(k.Cgroups, k.Names), cs.Self()
	var first *Proc
	if len(k.cores) > 0 {
		p := k.cores[0].Proc
		first = &p
	}
	if k.core != nil && (first == nil || first.PID != k.core.PID || !first.Start.Equal(k.core.Start)) {
		k.log(fmt.Sprintf("上网内核 %s（进程 %d）没了", k.core.Name(), k.core.PID))
		k.core = nil
	}
	if k.core == nil && first != nil {
		k.core, k.coreSince = first, now
		k.log(fmt.Sprintf("认出上网内核 %s（进程 %d，%s）", first.Name(), first.PID, k.cores[0].Cgroup.Path))
	}
}

// Name 是进程的名字：真路径的最后一段，读不到用 p_comm。
func (p Proc) Name() string {
	if p.Path != "" {
		return procBase(p.Path)
	}
	return p.Comm
}

// procBase 是路径的最后一段。Windows 的路径（盘符开头）按反斜杠拆：mac 上跑 Windows 那份的题时 filepath 不认反斜杠。
func procBase(path string) string {
	if isAbsWindows(path) {
		return path[strings.LastIndexByte(path, '\\')+1:]
	}
	return filepath.Base(path)
}

// pickCore 从候选里挑出上网内核：real uid、euid 都是 0（普通用户跑的 setuid 程序 real uid 不是 0，挡住拿名字冒充），
// p_comm 是名单里某个名字的前缀（p_comm 只有 16 个字），真路径的最后一段在名单里。
func pickCore(procs []Proc, names []string) *Proc {
	for _, p := range procs {
		if p.Ruid != 0 || p.Euid != 0 || p.Path == "" {
			continue
		}
		base := procBase(p.Path)
		for _, n := range names {
			if base == n && p.Comm != "" && strings.HasPrefix(n, p.Comm) {
				c := p
				return &c
			}
		}
	}
	return nil
}

// scanTunnels：此刻存在、utun0–15 以外的 utunN（照网卡顺序）。
func (k *Keeper) scanTunnels() {
	all, err := k.Sys.Tunnels()
	if err != nil {
		return
	}
	base := map[string]bool{}
	for _, t := range strings.Fields(TunBase) {
		base[t] = true
	}
	var extra []string
	for _, t := range all {
		if k.Platform != nil && k.Platform.RawTunnels || utunRE.MatchString(t) && !base[t] {
			extra = append(extra, t)
		}
	}
	if !reflect.DeepEqual(extra, k.extra) && (len(extra) > 0 || len(k.extra) > 0) {
		what := "utun0–15 以外放行的隧道"
		if k.Platform != nil && k.Platform.RawTunnels {
			what = "放行的虚拟网卡"
		}
		k.log(fmt.Sprintf("%s：%s（原来 %s）", what, orNone(strings.Join(extra, " ")), orNone(strings.Join(k.extra, " "))))
	}
	k.extra = extra
}

// input 是现在该加载的规则的输入。
func (k *Keeper) input() Input {
	in := Input{Core: k.core != nil, Extra: k.extra, AWG: k.AWG, Direct: k.Direct, CoreApps: k.CoreApps, DoH: k.doh}
	for i, e := range k.entries() {
		a, _ := e.addrs(k.disk.Cache)
		in.Allow = append(in.Allow, Allow{Port: e.Port, Proto: e.Proto, Addrs: a, Manual: i >= len(k.auto)})
	}
	if k.Platform != nil && k.Platform.Cgroups {
		in.Core = len(k.cores) > 0
		for _, c := range k.cores {
			in.Cgroups = append(in.Cgroups, c.Cgroup)
		}
		in.Self = k.self
		in.DirectAddrs = [2][]string{append([]string(nil), k.direct[0]...), append([]string(nil), k.direct[1]...)}
	}
	return in
}

// loadedDirect：规则刚加载成了，两张打洞表里现在是什么。pf 照定义是空的；nft 的事务里带着交来的元素（Platform.Cgroups）。
func (k *Keeper) loadedDirect(in Input) {
	k.directSet, k.directKnown = [2]string{}, true
	if k.Platform != nil && k.Platform.Cgroups {
		k.directSet = [2]string{strings.Join(in.DirectAddrs[0], " "), strings.Join(in.DirectAddrs[1], " ")}
	}
}

// apply 让 pf 和 hosts 那层照现在该有的样子：关着、临时直连时撤空；开着时加载这份规则（内核没了的那一刻清状态表）。
func (k *Keeper) apply(now time.Time, starting bool) {
	if k.mode() != ctl.KSOn {
		if k.loaded != "" && !k.dirty {
			k.unload() // 撤不掉的留给 5 秒那次（不每 0.5 秒拿着锁起 pfctl）
		}
		k.setErr(errLoad, "")
		k.setErr(errPF, "")
		k.statesDue = false
		k.setErr(errStates, "")
	} else {
		k.setErr(errRelease, "") // 开着本来就该拿着令牌：没还掉的留到下次关时再还
		k.watch = true           // 开过：之后关了也要核 anchor 撤干净没有
		in := k.input()
		text := k.Sys.Render(in) // 比的是出好的规则，不是输入：Windows 上内核在不在规则不变，不白白重载（重载会让已有的连接重新授权）
		// dirty：关、临时直连时没撤成，pf 里是哪份说不准（规则没撤掉、表可能撤了）：整份重载一次
		if text != k.tried && (k.dirty || text != k.loaded) {
			k.tried = text
			first := k.loaded == "" || k.dirty
			if first {
				k.ensurePF() // 头一次加载（起来、开、临时直连到点、被清了）：先确保 pf 开着
			}
			wasCore := k.loaded != "" && k.loadedCore
			if err := k.Sys.Load(in); err != nil {
				// 兜底时由 fallBack 算出最后那句、只记一次（审查第三轮低 4：原来先记「加载失败」再记档位那句，两句来回换，
				// 停在兜底档时每 5 秒写两行日志）
				if !k.fallBack(in, err) {
					k.setErr(errLoad, "加载 "+k.w().Engine+" 规则失败（5 秒后再试）："+err.Error())
				}
			} else {
				if k.tier > 0 {
					k.log("断网保护：完整的规则加上了，从只拦的那份换回（上网内核、直连例外照放）")
				}
				k.loaded, k.loadedCore, k.dirty, k.tier = text, in.Core, false, 0
				k.loadedDirect(in) // 重载以后两张表照定义是空的（nft：事务里带着元素）
				k.setErr(errLoad, "")
				k.setErr(errUnload, "")
				if k.core == nil && (wasCore || starting || first) {
					// root 进程在内核活着时开的连接，不清就借着旧状态继续直连。只有这一条带状态，所以全清
					k.flushStates()
				}
				if first || wasCore != (k.core != nil) {
					if k.core != nil {
						k.log("断网保护：上网内核在跑，外网只能经内核")
					} else {
						k.log("断网保护：上网内核不在，外网已断（局域网、直连例外照通）")
					}
				}
			}
		}
	}
	k.syncDirect()
	k.sendPins()
}

// directTables 是打洞直连的两张表（Z13e 起两张）：对端套接字绑的地址、公网 IPv4（NAT 映射和 STUN）。
var directTables = [2]string{DirectTable, DirectWANTable}

// SetDirect 收打洞直连要发往的地址，开着时只换表，不重载规则（D16）。lan 进 <direct>（对端的 IPv6、私网 IPv4 候选，
// 目的端口只放打洞那一段）；wan 进 <direct_wan>（对端 NAT 的公网映射、STUN，目的端口不小于 1024，Z13e）。
// 返回交来的这两份此刻生效了没有（换好了，或断网保护没开、规则没加载、规则里没有直连那几行，不拦）：直连那头等它才问 STUN（审查低）。
func (k *Keeper) SetDirect(lan, wan []string) bool {
	k.lock()
	defer k.unlock()
	k.direct = [2][]string{append([]string(nil), lan...), append([]string(nil), wan...)}
	k.syncDirect()
	if !k.Direct || k.mode() != ctl.KSOn || k.loaded == "" {
		return true
	}
	if k.dirty || !k.directKnown || k.tier > 0 {
		return false // 兜底档里没有打洞那几行（只有 Linux 两样都有）：交来的地址进了表也出不去
	}
	for i := range directTables {
		if strings.Join(k.direct[i], " ") != k.directSet[i] {
			return false
		}
	}
	return true
}

// syncDirect：规则加载着、带直连那几行时，让两张表跟上；换不成记一行，下一轮再换。
func (k *Keeper) syncDirect() {
	if !k.Direct || k.mode() != ctl.KSOn || k.loaded == "" || k.dirty {
		return
	}
	for i, name := range directTables {
		want := strings.Join(k.direct[i], " ")
		if k.directKnown && want == k.directSet[i] {
			continue
		}
		if err := k.Sys.SetTable(name, k.direct[i]); err != nil {
			if msg := "断网保护换不了打洞直连那张表（下一轮再换）：" + err.Error(); msg != k.directErr {
				k.log(msg)
				k.directErr = msg
			}
			k.directKnown = false
			return
		}
		k.directSet[i] = want
	}
	k.directKnown, k.directErr = true, ""
}

// sendPins：开着（含临时直连）时，例外的名字 → 第一个地址交给 hosts 那层；关着给 nil。
func (k *Keeper) sendPins() {
	var pins map[string]string
	if k.mode() != ctl.KSOff {
		pins = map[string]string{}
		for _, e := range k.entries() {
			if a, from := e.addrs(k.disk.Cache); from != "ip" && len(a) > 0 {
				if _, ok := pins[e.Domain]; !ok {
					pins[e.Domain] = a[0]
				}
			}
		}
	}
	if k.pinsSent && reflect.DeepEqual(pins, k.pins) {
		return
	}
	k.pins, k.pinsSent = pins, true
	if k.OnPins != nil {
		k.OnPins(pins)
	}
}

func orNone(s string) string {
	if s == "" {
		return "无"
	}
	return s
}
