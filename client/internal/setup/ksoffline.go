package setup

import (
	"context"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"time"

	desk "moonsage/client/internal/desktop"
	"moonsage/client/internal/killswitch"
)

// Linux 电脑版的断网保护在装、卸里的那几样（102，方案 E4、E8）。

// BootUnit 是开机先加断网保护只拦的那份的单元（只在桌面装，desktop-setup 装、只 enable 不起）。共用的 moonsage-guard 一字不改：
// guard 排在 systemd-networkd 之后，networkd 又排在 network-pre.target 之后，guard 再排到 network-pre 之前就成环（审查阻断 2）。
const BootUnit = "moonsage-killswitch-boot.service"

// ServiceUnit 是 App 的特权服务（上游 clash-verge-service 改名，方案 E5）。
const ServiceUnit = "moonsage-service.service"

// BootUnitText 是开机单元的全文（方案 E8「开机」，审查二轮低 6）。排在 nftables.service 之后（它开着时第三行是 flush ruleset），
// 在 network-pre.target 之前（NetworkManager、networkd 都排在它后面，X11）。
func BootUnitText(p Paths) string {
	return `[Unit]
Description=MoonSage 断网保护（开机先加只拦的那份，moonsaged 起来以后换成完整的）
DefaultDependencies=no
Before=network-pre.target
Wants=network-pre.target
After=local-fs.target nftables.service

[Service]
Type=oneshot
RemainAfterExit=yes
ExecStart=` + p.Sbin + ` -killswitch-boot

[Install]
WantedBy=multi-user.target
`
}

// DesktopJSON 是 Linux 电脑版的标记文件（desktop.Path，挪到 Paths 下好测）。
func (p Paths) DesktopJSON() string { return filepath.Join(p.Etc, "desktop.json") }

// KillswitchState 是断网保护的状态文件（moonsaged 的状态目录里，同 daemon.Config.KSStatePath 的默认）。
func (p Paths) KillswitchState() string { return filepath.Join(p.State, "killswitch.json") }

// unitWait 是停、起 moonsage.service 最多等多久：比 systemd 默认的 TimeoutStopSec（90 秒）加上杀进程还长。
const unitWait = 150 * time.Second

// ErrUsage 是用法错（命令那头退 2）。--offline 的 2 只给它（旧版不认 --offline 就是靠「打用法、退 2」被 prerm 认出来的）。
var ErrUsage = errors.New("用法错")

// KillswitchOffline 是 sudo moonsage killswitch off --offline（方案 E8「关法」）：moonsaged 不在或不灵时关断网保护，不靠守护进程、
// 关了就持久。给 92b 的 prerm 的接口：nil 是关了或本来就关（退 0）；别的错一律退 1（不是 root、停不下 moonsaged、写不了状态、
// 删不了表）。
//
//  0. 状态文件说关（不在、或读得懂是关），并且没有表：什么都不做；
//  1. 记下 moonsage.service 在不在跑，停它；停不下拒绝、什么都不改（keeper 只在起来时读一次状态文件，之后把内存里的「开着」写回去：
//     它还在跑时改文件会被盖回）；
//  2. 状态文件写成关（原子写）；
//  3. 删表（output、forward 两条链一起）；
//  4. 开机单元不 disable（状态是关时它本来就不加表；disable 了，以后再开时开机那段缝就悄悄回来了）；
//  5. 停之前在跑的再起回来（内网接回来；状态已经是关，它不会再加表）。不管第 2、3 步成没成都起回来；起不来照实说，关照样算生效。
func KillswitchOffline(ctx context.Context, e *Env) error {
	if err := e.needRoot(); err != nil {
		return err
	}
	state, warn := e.Paths.killswitchStateFromConfig()
	if warn != "" {
		e.say("! %s", warn)
	}
	has, err := killswitch.NFTTablePresent(ctx, killswitch.Run(e.run))
	if err != nil {
		return fmt.Errorf("%v：什么都没改", err)
	}
	if !killswitch.StateOn(state) && !has {
		e.say("断网保护本来就关着，没有它的表：什么都不用做")
		return nil
	}
	// 只有 is-active 明确说不在跑（inactive、failed、unknown）才当没在跑；空、超时、报错一律当在跑、先停（审查一轮中 2：
	// 原来看不出时当成没在跑，不停它就写关、删表，它内存里还是开，5 秒后把表补回、再把「开」存回去）
	act, _ := e.systemctl(ctx, "is-active", UnitMain)
	was := !stopped(act)
	startBack := func() {
		if !was {
			return
		}
		if _, err := e.runFor(ctx, unitWait, "systemctl", "start", UnitMain); err != nil {
			e.say("! moonsaged 起不来（%v）：断网保护已经关了，内网要等它起来（sudo systemctl start %s；sudo moonsage doctor 看）", err, UnitMain)
			return
		}
		e.say("moonsaged 起回来了")
	}
	if was {
		// 停要等它退干净：卡住的 moonsaged 要等 systemd 的 TimeoutStopSec（默认 90 秒）到点杀掉，15 秒的默认等不够——
		// 等不到就回「停不下」，systemd 那边却接着把它停掉，内网就一直断着。所以等够，等不到也照样把它起回来
		e.say("停 moonsaged（它在跑时改状态文件会被它盖回去）")
		if _, err := e.runFor(ctx, unitWait, "systemctl", "stop", UnitMain); err != nil {
			startBack()
			return fmt.Errorf("停不下 moonsaged（%v）：什么都没改，断网保护照旧开着", err)
		}
		if now, _ := e.systemctl(ctx, "is-active", UnitMain); !stopped(now) {
			startBack()
			return fmt.Errorf("停了 moonsaged，可看不出它停了（%s）：什么都没改，断网保护照旧开着", orUnknown(now))
		}
	}
	// 进程表里核一遍：不归 moonsage.service 管的 moonsaged（手工 sudo moonsaged 排查的）还活着时，它会把表补回、把「开」存回去
	if pids := liveDaemons(e.ProcRoot); len(pids) > 0 {
		startBack()
		return fmt.Errorf("还有 moonsaged 在跑（进程 %v，不归 %s 管）：什么都没改，断网保护照旧开着；先停掉它再来", pids, UnitMain)
	}
	if err := killswitch.WriteOff(state); err != nil {
		startBack()
		return fmt.Errorf("写不了断网保护的状态文件 %s（%v）：没删表，断网保护照旧开着", state, err)
	}
	if problems := killswitch.TeardownNFT(ctx, killswitch.Run(e.run)); len(problems) > 0 {
		startBack()
		return fmt.Errorf("状态文件写成了关，可%s（moonsaged 起来时会再撤一次）", strings.Join(problems, "；"))
	}
	e.say("断网保护关了：状态写成关、表撤了（开机单元留着，状态是关时它不加表；再开：sudo moonsage killswitch on）")
	startBack()
	return nil
}

// stopped：systemctl is-active 明确说没在跑。activating（moonsaged 崩了、在等 2 秒后重启那一下）、reloading 都算在跑：
// systemctl stop 会把这次重启取消掉，不算在跑的话就不会再起它，内网一直断（复看低 5）。
func stopped(state string) bool {
	switch strings.TrimSpace(firstLine(state)) {
	case "inactive", "failed", "unknown":
		return true
	}
	return false
}

func firstLine(s string) string {
	if i := strings.IndexByte(s, '\n'); i >= 0 {
		return s[:i]
	}
	return s
}

func orUnknown(s string) string {
	if strings.TrimSpace(s) == "" {
		return "systemctl 没答"
	}
	return strings.TrimSpace(s)
}

// liveDaemons 是进程表里程序名是 moonsaged 的进程（/proc/<pid>/exe 去掉结尾的「 (deleted)」以后最后一段；升级换过的也认）。
// procRoot 空是 /proc；没有 /proc（macOS）就是没有。
func liveDaemons(procRoot string) []int {
	if procRoot == "" {
		procRoot = "/proc"
	}
	ents, err := os.ReadDir(procRoot)
	if err != nil {
		return nil
	}
	var out []int
	for _, d := range ents {
		pid, err := strconv.Atoi(d.Name())
		if err != nil {
			continue
		}
		exe, err := os.Readlink(filepath.Join(procRoot, d.Name(), "exe"))
		if err != nil {
			continue
		}
		if filepath.Base(strings.TrimSuffix(exe, " (deleted)")) == "moonsaged" {
			out = append(out, pid)
		}
	}
	return out
}

// killswitchStateFromConfig 是断网保护的状态文件：moonsaged.json 里改过 state_dir 就跟着它（同开机单元，desktop.StateDir 同一份取法），
// 不然是默认位置。配置读不懂时照默认位置，回一句提醒（审查一轮低 4、复看新低 1）。
func (p Paths) killswitchStateFromConfig() (string, string) {
	dir, warn := desk.StateDir(p.Config(), p.State)
	return filepath.Join(dir, "killswitch.json"), warn
}

// desktopInstalled：这台装过 Linux 电脑版的断网保护（有 desktop.json、断网保护的状态，或清单里记着开机单元）。
// 服务器、NAS 上都没有：卸载时不多跑一条 nft、systemctl。
func desktopInstalled(p Paths, m *Manifest) bool {
	st, _ := p.killswitchStateFromConfig()
	if exists(p.DesktopJSON()) || exists(p.KillswitchState()) || exists(st) || exists(p.Unit(BootUnit)) {
		return true
	}
	for _, w := range m.Written {
		if w == p.Unit(BootUnit) || w == p.DesktopJSON() {
			return true
		}
	}
	return false
}

// teardownDesktop 是卸载的第一步（方案 E4 的 uninstall，审查一轮阻断 3、复看中 1）：照 --offline 的做法先撤断网保护的表
// （moonsaged 停着时没人补回；停之前在跑的照样起回来，接下来由卸载停它）；撤不掉就停下，什么都不删。撤掉了再先 disable 开机单元
// （不然 wants 链接留着），删单元、desktop.json 由清单那一步删。
func teardownDesktop(ctx context.Context, e *Env, m *Manifest) error {
	if !desktopInstalled(e.Paths, m) {
		return nil
	}
	if err := KillswitchOffline(ctx, e); err != nil {
		return fmt.Errorf("撤断网保护的表失败，什么都没删（修好以后再卸；急用：sudo moonsage killswitch off --offline）：%w", err)
	}
	if exists(e.Paths.Unit(BootUnit)) {
		if _, err := e.systemctl(ctx, "disable", BootUnit); err != nil {
			e.say("  ! disable %s 没成（%v），接着删单元文件", BootUnit, err)
		}
	}
	return nil
}
