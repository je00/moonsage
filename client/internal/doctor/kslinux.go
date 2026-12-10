package doctor

import (
	"context"
	"fmt"
	"path/filepath"
	"regexp"
	"strings"
	"time"

	"moonsage/client/internal/ctl"
	"moonsage/client/internal/desktop"
)

// Linux 电脑版的断网保护一节（102，方案 E8）。有 desktop.json 才有；服务器、NAS 不出这一节。不分平台写，好在 mac 上测。

// linuxKSFacts 是这一节要的、doctor 自己取的事实（控制口的现状以外）。
type linuxKSFacts struct {
	Desktop    desktop.Info
	AdminGroup string   // 控制口给哪个管理员组读（没有时只给 root）
	Clearers   []string // 尽力看出来的、会清掉我们表的单元
	Skipped    []string // 没读的 nft 文件（不是 root 的普通文件、太大、读了 64 个就停）
}

// svcUnit 是一个 systemd 服务：开没开机自启、在不在跑、ExecStart*、ExecReload 的 argv。
type svcUnit struct {
	Name            string
	Enabled, Active bool
	Exec            [][]string
}

var execBlock = regexp.MustCompile(`argv\[\]=([^;]*)`)

// parseExecProp 把 systemctl show 的 ExecStart 那种值（「{ path=… ; argv[]=… ; … }」，一行一个）拆成 argv。
func parseExecProp(s string) [][]string {
	var out [][]string
	for _, m := range execBlock.FindAllStringSubmatch(s, -1) {
		if f := strings.Fields(m[1]); len(f) > 0 {
			out = append(out, f)
		}
	}
	return out
}

// parseShowBlocks 拆 systemctl show 多个单元的输出：单元之间空一行，Id= 在每段的最后（Lima 上看到的，Exec* 在它前面）。
func parseShowBlocks(out string) map[string][][]string {
	res := map[string][][]string{}
	for _, block := range strings.Split(out, "\n\n") {
		id := ""
		var ex [][]string
		for _, l := range strings.Split(block, "\n") {
			if v, ok := strings.CutPrefix(l, "Id="); ok {
				id = strings.TrimSpace(v)
				continue
			}
			ex = append(ex, parseExecProp(l)...)
		}
		if id != "" {
			res[id] = ex
		}
	}
	return res
}

// nftMaxFiles 是一次 doctor 最多读几个 nft 文件（算上 include 和通配展开的）。
const nftMaxFiles = 64

// nftClearers 尽力看谁会清掉我们的表（审查二轮中 5）：只看 enabled 或 active 的单元（不然 deb 依赖带来的 nftables 自带的
// /etc/nftables.conf 每台都会报）；nftables.service enabled 了也报。ExecStart*、ExecReload 直接写着 nft flush ruleset 的；
// nft -f <文件>，文件里（跟着 include 走）有 flush ruleset 的。交给脚本去跑、脚本里再拼命令的看不见。
// read 读一个 nft 文件（真的是 readNFTFile：不跟链接、不挂在 FIFO 上、只读 root 的普通文件、最多 1 MiB，审查一轮中 1）；
// 读不了的记进 skipped，doctor 照实报「跳过」。
func nftClearers(units []svcUnit, read func(string) ([]byte, error)) (clearers, skipped []string) {
	sc := &nftScan{read: read, res: map[string]int{}}
	for _, u := range units {
		if !u.Enabled && !u.Active {
			continue
		}
		why := ""
		for _, argv := range u.Exec {
			if filepath.Base(argv[0]) != "nft" {
				continue
			}
			if flushes(strings.Join(argv[1:], " ")) {
				why = "ExecStart 直接 nft flush ruleset"
				break
			}
			for i := 1; i+1 < len(argv); i++ {
				if argv[i] == "-f" || argv[i] == "--file" {
					if sc.file(argv[i+1], 0) {
						why = "nft -f " + argv[i+1] + " 里（或 include 进来的文件里）有 flush ruleset"
					}
				}
			}
			if why != "" {
				break
			}
		}
		if why == "" && u.Name == "nftables.service" && u.Enabled {
			why = "nftables.service 开了机自启：开机以后谁 systemctl restart nftables，它的 /etc/nftables.conf 多半先 flush ruleset"
		}
		if why != "" {
			clearers = append(clearers, u.Name+"："+why)
		}
	}
	return clearers, sc.skipped
}

type nftScan struct {
	read func(string) ([]byte, error)
	// res 是每个文件看过的结果：几个单元读同一份时只读一次、每个单元都照结果报（审查复看新低 2）；正在走的记占位，防 include 绕圈
	res     map[string]int
	n       int
	full    bool
	skipped []string
}

var includeRE = regexp.MustCompile(`^\s*include\s+"([^"]+)"`)

// flushes：一段 nft 文本里有没有会清掉我们那张表的语句：flush ruleset、flush ruleset inet（带分号、多个空格都认；
// flush ruleset ip 这类别的族清不到 inet 的表）。
func flushes(text string) bool {
	for _, line := range strings.Split(text, "\n") {
		if i := strings.IndexByte(line, '#'); i >= 0 {
			line = line[:i]
		}
		for _, st := range strings.Split(line, ";") {
			switch strings.Join(strings.Fields(st), " ") {
			case "flush ruleset", "flush ruleset inet":
				return true
			}
		}
	}
	return false
}

// res 的几种值。
const (
	nftVisiting = iota + 1
	nftFlushes
	nftClean
)

// includePath 照 nft 1.0.9 拼 include 的路径（Lima 上核过）：绝对路径照用；「./」「../」开头的相对 nft 的工作目录
// （systemd 单元默认是 /）；别的相对路径在 include 搜索路径里找（默认 /etc），不是相对当前文件。
// ExecStart 里带 -I、--includepath 加的搜索路径不看（尽力看的一处漏）。
func includePath(inc string) string {
	switch {
	case filepath.IsAbs(inc):
		return inc
	case strings.HasPrefix(inc, "./") || strings.HasPrefix(inc, "../"):
		return filepath.Join("/", inc)
	}
	return filepath.Join("/etc", inc)
}

// flushesIn 读一个文件（不管看没看过），看它自己和它 include 进来的有没有 flush ruleset。读不了的记进 skipped。
func (sc *nftScan) flushesIn(f string, depth int) bool {
	b, err := sc.read(f)
	if err != nil {
		sc.skipped = append(sc.skipped, f+"（"+err.Error()+"）")
		return false
	}
	if flushes(string(b)) {
		return true
	}
	for _, line := range strings.Split(string(b), "\n") {
		if m := includeRE.FindStringSubmatch(line); m != nil && sc.file(includePath(m[1]), depth+1) {
			return true
		}
	}
	return false
}

func (sc *nftScan) file(path string, depth int) bool {
	if depth > 8 {
		return false
	}
	files := []string{path}
	if strings.ContainsAny(path, "*?[") {
		files, _ = filepath.Glob(path)
	}
	for _, f := range files {
		switch sc.res[f] {
		case nftFlushes:
			return true
		case nftVisiting, nftClean: // 正在走（绕圈）、看过没有
			continue
		}
		if sc.n >= nftMaxFiles {
			if !sc.full {
				sc.full = true
				sc.skipped = append(sc.skipped, fmt.Sprintf("读了 %d 个 nft 文件就停了，后面的没看", nftMaxFiles))
			}
			return false
		}
		sc.n++
		sc.res[f] = nftVisiting
		if sc.flushesIn(f, depth) {
			sc.res[f] = nftFlushes
			return true
		}
		sc.res[f] = nftClean
	}
	return false
}

// linuxFacts 取这一节的事实。没有 desktop.json 就什么都不取（服务器、NAS 不多跑命令）。
func (e *Env) linuxFacts(ctx context.Context) linuxKSFacts {
	d := desktop.ReadAs(filepath.Join(e.Paths.Etc, "desktop.json"), 0)
	if !d.Present {
		return linuxKSFacts{}
	}
	f := linuxKSFacts{Desktop: d}
	f.AdminGroup, _ = ctl.LinuxAdminGroup()
	units := map[string]*svcUnit{}
	var names []string
	add := func(out string, enabled bool) {
		for _, l := range strings.Split(out, "\n") {
			x := strings.Fields(l)
			// 没实例化的模板（getty@.service）不跑，systemctl show 带上它整条都失败（Lima 上撞到）
			if len(x) == 0 || !strings.HasSuffix(x[0], ".service") || strings.HasSuffix(x[0], "@.service") {
				continue
			}
			u := units[x[0]]
			if u == nil {
				u = &svcUnit{Name: x[0]}
				units[x[0]] = u
				names = append(names, x[0])
			}
			if enabled {
				u.Enabled = true
			} else {
				u.Active = true
			}
		}
	}
	en, _ := e.run(ctx, "systemctl", "list-unit-files", "--type=service", "--state=enabled", "--no-legend", "--plain")
	add(en, true)
	act, _ := e.run(ctx, "systemctl", "list-units", "--type=service", "--state=active", "--no-legend", "--plain")
	add(act, false)
	if len(names) > 0 {
		args := append([]string{"show", "-p", "Id", "-p", "ExecStartPre", "-p", "ExecStart", "-p", "ExecStartPost", "-p", "ExecReload"}, names...)
		out, _ := e.run(ctx, "systemctl", args...)
		for id, ex := range parseShowBlocks(out) {
			if u := units[id]; u != nil {
				u.Exec = ex
			}
		}
	}
	var list []svcUnit
	for _, n := range names {
		list = append(list, *units[n])
	}
	f.Clearers, f.Skipped = nftClearers(list, readNFTFile(0))
	return f
}

// killswitchLinux：断网保护（Linux 电脑版）开没开、规则在不在、内核在不在、外网出口对不对；desktop.json、sudo 组；谁会清表（尽力看）。
func (e *Env) killswitchLinux(r *report, st *ctl.Status, now time.Time, f linuxKSFacts) {
	if !f.Desktop.Present {
		return
	}
	const flush = "sudo moonsage killswitch off --offline"
	r.sec("断网保护")
	if f.Desktop.Problem != "" {
		r.hm("/etc/moonsage/desktop.json 读不懂（%s）：断网保护认内核的名单照默认；重跑 App 的设置（moonsage desktop-setup）会重写它", f.Desktop.Problem)
	}
	for _, x := range f.Desktop.Dropped {
		r.hm("desktop.json 的 core_cgroups 里 %q 不是 system.slice/<名字>.service，丢掉了", x)
	}
	if f.AdminGroup == "" {
		r.hm("这台没有 sudo 或 wheel 组：控制口只给 root。要用 App，请建 wheel 组、把自己加进去，然后注销重登并重启 moonsaged")
	} else {
		r.info("控制口给 %s 组读", f.AdminGroup)
	}
	for _, c := range f.Clearers {
		r.hm("这个单元会清掉断网保护的表（尽力看，没报不等于没有；清了以后最多 5 秒没有表、全放，moonsaged 停着时一直没有）：%s", c)
	}
	for _, x := range f.Skipped {
		r.hm("看谁会清表时跳过了：%s", x)
	}
	if st == nil {
		r.info("问不了 moonsaged，没查断网保护的现状")
		return
	}
	k := st.Killswitch
	switch {
	case k == nil:
		r.no("有 desktop.json，可 moonsaged 没起断网保护（moonsaged 是旧版？sudo moonsage status 看版本）")
		return
	case k.State != ctl.KSOn && (k.Rules == ctl.KSRulesBlocked || k.Rules == ctl.KSRulesCore):
		why := k.Error
		if why == "" {
			why = "外网可能还断着"
		}
		r.no("断网保护%s，可 nft 里它的表没撤掉：%s（急用：%s）", map[bool]string{true: "关着", false: "在临时直连"}[k.State == ctl.KSOff], why, flush)
		return
	case k.State != ctl.KSOn && k.Error != "":
		r.no("断网保护%s，出错：%s", map[bool]string{true: "关着", false: "在临时直连"}[k.State == ctl.KSOff], k.Error)
		return
	case k.State == ctl.KSOff:
		r.info("关着：上网内核不在时也能直连（sudo moonsage killswitch on 打开）")
		return
	case k.State == ctl.KSPaused:
		r.hm("临时直连中，%s自动恢复（%s）", ago(now, k.PausedUntil), k.PausedUntil.Local().Format("15:04"))
		return
	}
	if k.Error != "" {
		r.no("%s", k.Error)
	}
	switch k.Rules {
	case ctl.KSRulesNone:
		r.no("开着，可 nft 里没有断网保护的表")
	case ctl.KSRulesCore:
		r.ok("上网内核 %s（进程 %d）在跑：外网只能经内核", coreName(k), corePID(k))
		if k.Egress != nil && !k.Egress.Tunnel {
			r.no("外网出口是 %s，不是隧道网卡：内核的虚拟网卡没接管路由，上网会被拦（看 App 的虚拟网卡开没开）", k.Egress.Iface)
		}
	default:
		switch {
		case k.Fallback >= 2:
			r.no("规则退成了只拦的一份（第 %d 档）：外网全断，上网内核、直连例外都不放，内网的中转也拦了，内网也断了", k.Fallback)
		case k.Fallback == 1:
			r.no("规则退成了只拦的一份（第 1 档）：外网全断，上网内核不放；直连例外照放，内网的中转照通")
		case k.Core != nil:
			r.no("上网内核 %s（进程 %d）在跑，可规则里还没放行它（加载没跟上，5 秒后再加）：外网暂时全断", coreName(k), corePID(k))
		default:
			r.hm("上网内核没在跑：外网已断，局域网、直连例外照通（名单 %s）", strings.Join(k.CoreNames, "、"))
		}
	}
	for _, x := range k.Exceptions {
		if len(x.Addrs) == 0 {
			r.hm("直连例外 %s:%d/%s 还没有地址：这条暂时不通（上网内核在跑时每分钟解析一次）", x.Domain, x.Port, x.Proto)
		}
	}
}
