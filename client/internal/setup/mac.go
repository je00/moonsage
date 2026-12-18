package setup

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"moonsage/client/internal/asadmin"
	"net/netip"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"time"

	"moonsage/client/internal/awgconf"
	"moonsage/client/internal/hostsfile"
	"moonsage/client/internal/killswitch"
	"moonsage/client/internal/macnet"
	"moonsage/client/internal/profile"
)

// 电脑版（macOS，Z8）的装、卸：没有 awg、awg-quick，moonsaged 用内嵌驱动自己建 utun（daemon 配置的 awg_conf）；
// 开机自启是 launchd（LaunchdPlist）。合成配置、核档案、清单这些和 Linux 一样（import.go、layout.go）。
// 这里的函数不挑平台，测试里命令换成假的；真跑只在 macOS 上（cmd/moonsage 按平台挑）。

// MacIface 让系统为内嵌驱动选择一个空闲的 utun 编号。
const MacIface = "utun"

// macDaemonConfig 是 macOS 上写进 moonsaged.json 的：位置和 Linux 的默认不同，全写明。
func macDaemonConfig(p Paths, testCA string) ([]byte, error) {
	cfg := map[string]any{"interface": MacIface, "awg_conf": p.Conf(), "state_dir": p.State, "socket": p.Socket(),
		"wstunnel": p.Wstunnel(), "hosts_file": p.Hosts, "hooks_dir": p.HooksDir(),
		"killswitch": map[string]any{"allow_file": p.KillswitchAllow()}}
	if testCA != "" {
		abs, err := filepath.Abs(testCA)
		if err != nil {
			return nil, err
		}
		cfg["test_ca_file"] = abs
	}
	b, err := json.MarshalIndent(cfg, "", "  ")
	return append(b, '\n'), err
}

// macPlannedWrites 是 macOS 上 import 要写的文件。
func macPlannedWrites(p Paths) []string {
	return []string{p.Conf(), p.Config(), p.Profile(), p.Plist()}
}

// CheckFreeMac 同 CheckFree：装过了不重装；要写的位置上已经有别的东西不覆盖。
func CheckFreeMac(p Paths) error { return checkFreeDesktop(p, macPlannedWrites(p)) }

// AddressOn 从 ifconfig 的输出里找哪张网卡上配着 ip（找 AmneziaWG App 等别的程序开着的同一个节点的隧道）。
func AddressOn(ifconfig []byte, ip string, exclude ...string) []string {
	var out []string
	cur := ""
	sc := bufio.NewScanner(bytes.NewReader(ifconfig))
	for sc.Scan() {
		line := sc.Text()
		if line != "" && line[0] != '\t' && line[0] != ' ' {
			cur, _, _ = strings.Cut(line, ":")
			continue
		}
		f := strings.Fields(line)
		if len(f) >= 2 && f[0] == "inet" && f[1] == ip && !slices.Contains(exclude, cur) {
			out = append(out, cur)
		}
	}
	return out
}

// MacImport 是 macOS 上的 moonsage import：合成配置（Endpoint 换成本地中转口）、写守护进程配置和 launchd 配置、
// launchctl bootstrap，等 moonsaged 连上；没连上退回原样。AmneziaWG App 的隧道（同一个节点、同一把钥匙）开着时不装。
func MacImport(ctx context.Context, e *Env, o ImportOpts) error {
	return desktopImport(ctx, e, o, enrollMac{})
}

// desktop 是电脑版两个平台（macOS、Windows）import 不一样的那几步（多于登记的）。
type desktop interface {
	enrollPlatform
	// busy 是本机还有哪几张网卡配着这个内网地址（AmneziaWG App 等别的程序开着的同一个节点的隧道）。
	busy(ctx context.Context, e *Env, ip string) []string
	// service 是给人看的「装成了什么」（launchd 标签、Windows 服务名）。
	service() string
	// hooks：要不要建钩子目录（Windows 上不跑钩子）。
	hooks() bool
	// cmd 是提示里让人跑的 moonsage 子命令（macOS 带 sudo；Windows 要在管理员终端里跑）。
	cmd(sub string) string
}

func (enrollMac) busy(ctx context.Context, e *Env, ip string) []string {
	out, err := e.run(ctx, "ifconfig")
	if err != nil {
		return nil
	}
	return AddressOn(out, ip)
}
func (enrollMac) service() string       { return "launchd " + LaunchdLabel }
func (enrollMac) hooks() bool           { return true }
func (enrollMac) cmd(sub string) string { return asadmin.On("darwin", sub) }

// desktopImport 是电脑版的 import：两个平台只差 desktop 那几步。
func desktopImport(ctx context.Context, e *Env, o ImportOpts, pf desktop) error {
	p := e.Paths
	if err := e.needRoot(); err != nil {
		return err
	}
	if err := pf.checkFree(ctx, e); err != nil {
		return err
	}
	pr, note, err := findPair(p, o.From, o.SearchDirs)
	if err != nil {
		return err
	}
	if note != "" {
		e.say("%s", note)
	}
	e.say("合成：%s + %s", pr.main, pr.backup)
	var confs [2]*awgconf.Conf
	for i, f := range []string{pr.main, pr.backup} {
		b, err := os.ReadFile(f)
		if err != nil {
			return err
		}
		if confs[i], err = awgconf.Parse(b); err != nil {
			return fmt.Errorf("%s：%w", filepath.Base(f), err)
		}
	}
	mc := confs[0]
	if err := awgconf.Same(mc, confs[1]); err != nil {
		return err
	}
	client := o.HTTP
	if client == nil {
		if client, err = httpClient(o.TestCAFile); err != nil {
			return err
		}
	}
	prof, err := loadProfile(ctx, o.ProfileFile, o.ProfileURL, client, confs[0].Get("Peer.PresharedKey"))
	if err != nil {
		return err
	}
	if err := CheckMatch(mc, prof); err != nil {
		return err
	}
	// 同一个节点的隧道已经开着（AmneziaWG App）：两边用同一把钥匙，VPS 会在两个来源之间来回跳，都不通
	if on := pf.busy(ctx, e, mc.AddressIP().String()); len(on) > 0 {
		return fmt.Errorf("这个节点的内网地址 %s 已经在网卡 %s 上（多半是 AmneziaWG App 的隧道开着）：先在 AmneziaWG App 里断开，再装",
			mc.AddressIP(), strings.Join(on, "、"))
	}
	cfgBytes, err := pf.config(p, o.TestCAFile)
	if err != nil {
		return err
	}
	if pendingEnroll(p) {
		if err := dropPending(ctx, e, pf); err != nil {
			return fmt.Errorf("作废待登记失败：%w", err)
		}
	}

	// 先记清单再动手（同 Linux）
	m := &Manifest{Schema: 1, At: time.Now(), Node: prof.Node, Source: []string{pr.main, pr.backup}, Iface: pf.iface(),
		Version: o.Version, Written: pf.planned(p), Routes: mc.AllowedIPs()}
	for _, s := range m.Source {
		if fs, err := fileState(s); err == nil {
			m.OldFiles = append(m.OldFiles, *fs)
		}
	}
	if fs, err := fileState(p.Hosts); err == nil {
		m.Hosts = fs
	}
	for _, b := range []string{p.Bin, p.Sbin, p.Lib} {
		if exists(b) {
			m.Binaries = append(m.Binaries, b)
		}
	}
	if err := saveManifest(p.Manifest(), m); err != nil {
		return fmt.Errorf("写不了清单：%w", err)
	}
	fail := func(err error) error {
		e.say("装到一半出错（%v），退回原样", err)
		if uerr := uninstallFor(ctx, e, m, pf); uerr != nil {
			e.say("退回时也出错：%v", uerr)
		}
		return err
	}
	header := []string{
		"moonsage import 由 " + filepath.Base(pr.main) + "、" + filepath.Base(pr.backup) + " 合成，除 Endpoint 外照抄主入口那份（设计 4.3）。",
		"moonsaged 自己读这份配置、建 " + pf.iface() + "（内嵌 amneziawg-go）；Endpoint 是它的本地中转口，线路由它换（设计 4.5）。",
		"卸载：" + pf.cmd("uninstall") + "（删掉这个文件，面板下载的两份不动）。",
	}
	// /etc/moonsage 先按 0755 建：AWG 配置的目录（awg/）是 0700，MkdirAll 会把上一级也建成 0700
	if err := os.MkdirAll(p.Etc, 0o755); err != nil {
		return fail(err)
	}
	if err := m.writeFile(p.Conf(), mc.WithEndpoint(awgconf.LocalRelay, header), 0o600); err != nil {
		return fail(err)
	}
	if err := m.writeFile(p.Config(), cfgBytes, 0o600); err != nil {
		return fail(err)
	}
	if err := copyTestCA(m, p, pf, o.TestCAFile); err != nil {
		return fail(err)
	}
	if err := m.writeFile(p.Profile(), prof.Raw(), 0o600); err != nil {
		return fail(err)
	}
	if pf.hooks() && !exists(p.HooksDir()) {
		if err := os.MkdirAll(p.HooksDir(), 0o755); err != nil {
			return fail(err)
		}
	}
	if err := pf.start(ctx, e, m); err != nil { // macOS：写 launchd 配置、bootstrap；Windows：注册服务、WFP 底座、起服务
		return fail(err)
	}
	wait := o.Wait
	if wait <= 0 {
		wait = 60 * time.Second
	}
	e.say("已装好（%s，开机自启），等 moonsaged 连上（最多 %d 秒）……", pf.service(), int(wait/time.Second))
	ok, status := e.Connected(ctx, wait)
	if ok {
		e.say("连上了：%s", status)
		e.say("看现状 moonsage status；诊断 %s；退回原样 %s", pf.cmd("doctor"), pf.cmd("uninstall"))
		return nil
	}
	e.say("%d 秒内没连上：%s", int(wait/time.Second), status)
	if e.Logs != nil {
		e.say("moonsaged 最近的日志：")
		for _, l := range e.Logs() {
			e.say("  %s", l)
		}
	}
	if o.Keep {
		e.say("照 --keep 留着不退回；排查完 %s 退回原样", pf.cmd("uninstall"))
		return errors.New("没连上")
	}
	return fail(errors.New("没连上"))
}

// MacUninstall 是 macOS 上的 moonsage uninstall。
func MacUninstall(ctx context.Context, e *Env, o UninstallOpts) error {
	if err := e.needRoot(); err != nil {
		return err
	}
	m, err := loadManifest(e.Paths.Manifest())
	if err != nil {
		if !errors.Is(err, os.ErrNotExist) || !o.Force {
			if errors.Is(err, os.ErrNotExist) {
				return fmt.Errorf("没装过（没有 %s）；清单丢了要硬清加 --force", e.Paths.Manifest())
			}
			return err
		}
		p := e.Paths
		m = &Manifest{Schema: 1, Iface: MacIface, Written: macPlannedWrites(p), Binaries: []string{p.Bin, p.Sbin, p.Lib}}
		e.say("没有清单：照默认位置清")
	}
	return macUninstall(ctx, e, m, true)
}

func macUninstall(ctx context.Context, e *Env, m *Manifest, removeBinaries bool) error {
	p := e.Paths
	var problems []string
	note := func(format string, a ...any) {
		s := fmt.Sprintf(format, a...)
		problems = append(problems, s)
		e.say("  ✗ %s", s)
	}
	// 停掉服务：moonsaged 一退出，内嵌驱动建的 utun 和指向它的路由就没了；它常驻的黑洞（内网不外泄）要这里撤
	e.say("停 moonsaged（launchd %s）", LaunchdLabel)
	if err := bootout(ctx, e); err != nil {
		// 它还在跑就删东西：黑洞、断网保护的规则撤了它又加回来，状态目录删了它又写（审查待核5）
		return fmt.Errorf("%w：什么都没删。等它退了再卸一次（"+asadmin.On("darwin", "uninstall")+"）；还不退看 sudo launchctl print system/%s、pgrep -lx moonsaged",
			err, LaunchdLabel)
	}
	// 撤黑洞（审查低 5）：网段先从 AWG 配置读，读不到用清单里记的，再不行用档案的；照实说撤没撤成
	if routes, from := macRoutes(m, p); len(routes) == 0 && exists(p.EnrollState()) {
		e.say("待登记、还没取到档案：没加过黑洞路由")
	} else if len(routes) == 0 {
		e.say("  ! 不知道内网是哪些网段（AWG 配置、清单、档案都读不到），没撤黑洞路由：重启后它自己没了，" +
			"或者在 netstat -rn 里找指向 127.0.0.1、标着 B 的那条，sudo route -n delete -net <网段> 127.0.0.1")
	} else {
		done, failed := (&macnet.Net{Run: macnet.Runner(e.run), Ledger: filepath.Join(p.Run, macnet.LedgerName)}).Unguard(ctx, routes)
		if len(done) > 0 {
			e.say("撤了内网网段的黑洞路由 %v（网段从%s读的）", done, from)
		}
		for r, err := range failed {
			var tk *macnet.Taken
			if errors.As(err, &tk) { // Z8b 方案 D12：不是自己的黑洞，照留
				note("没撤 %s：这一段是别人的路由（%s 上），不是 moonsaged 加的黑洞，照留", r, tk.Iface)
				continue
			}
			note("撤不掉黑洞路由 %s：%v（发往这一段的包会一直被丢，直到重启）", r, err)
		}
	}
	// 断网保护（Z8b）：撤自己 anchor 里的规则和表、还自己拿的 pf 令牌（令牌记在状态目录里，要在删它之前），删手写例外表
	for _, pr := range killswitch.Teardown(ctx, killswitch.Run(e.run), filepath.Join(p.State, "killswitch.json")) {
		note("%s", pr)
	}
	if err := os.Remove(p.KillswitchAllow()); err != nil && !errors.Is(err, os.ErrNotExist) {
		note("删不掉 %s：%v", p.KillswitchAllow(), err)
	}
	for _, h := range hostsFiles(p) {
		if ch, err := hostsfile.Apply(h, nil); err != nil {
			note("拿掉 %s 里 moonsage 那一段失败：%v", h, err)
		} else if ch {
			e.say("拿掉了 %s 里 moonsage 那一段", h)
		}
	}
	for _, w := range m.Written {
		if err := os.Remove(w); err != nil && !errors.Is(err, os.ErrNotExist) {
			note("删不掉 %s：%v", w, err)
		}
	}
	// 控制口所在的目录是 moonsaged 起来时建的，它退出时只删套接字（被杀掉时套接字也留着）
	os.Remove(p.Socket())
	removeIfEmpty(p.Run)
	removeIfEmpty(p.AWGDir)
	removeIfEmpty(p.HooksDir())
	removeIfEmpty(p.Etc)
	if err := os.RemoveAll(p.State); err != nil {
		note("删不掉 %s：%v", p.State, err)
	}
	if removeBinaries {
		for _, b := range m.Binaries {
			if b == p.Bin {
				// /usr/local/bin may be managed by Homebrew. Only remove our link.
				if target, err := os.Readlink(b); err == nil && target == filepath.Join(p.Lib, "moonsage") {
					if err := os.Remove(b); err != nil && !os.IsNotExist(err) {
						note("删不掉 %s：%v", b, err)
					}
				}
				continue
			}
			if err := os.RemoveAll(b); err != nil {
				note("删不掉 %s：%v", b, err)
			}
		}
	}
	if exists(p.HooksDir()) {
		e.say("%s 里还有钩子，没删", p.HooksDir())
	}
	e.say("核对：")
	for _, f := range m.OldFiles {
		now, err := fileState(f.Path)
		switch {
		case err != nil:
			e.say("  ! %s 不在了（装完以后被挪走或删了）", f.Path)
		case now.SHA256 != f.SHA256:
			note("%s 和装之前不一样（sha256 变了）", f.Path)
		default:
			e.say("  ✓ %s 和装之前一字不差（sha256 %s…）", f.Path, f.SHA256[:12])
		}
	}
	if m.Hosts != nil {
		if now, err := fileState(m.Hosts.Path); err == nil && now.SHA256 == m.Hosts.SHA256 {
			e.say("  ✓ %s 和装之前一字不差", m.Hosts.Path)
		} else if err == nil {
			e.say("  ! %s 和装之前不一样：moonsage 那一段已拿掉，剩下的是装之后别的程序改的", m.Hosts.Path)
		}
	}
	if out, err := e.run(ctx, "launchctl", "print", "system/"+LaunchdLabel); err == nil && len(out) > 0 {
		note("launchd 里还有 %s", LaunchdLabel)
	}
	if len(problems) > 0 {
		return fmt.Errorf("卸载完了，但有 %d 处不对（见上面 ✗）", len(problems))
	}
	e.say("卸载完了，退回到装之前的样子")
	return nil
}

// macRoutes 是卸载时要撤黑洞的内网网段，和从哪儿读的：AWG 配置 → 清单 → 档案。
func macRoutes(m *Manifest, p Paths) ([]netip.Prefix, string) {
	parse := func(ss []string) []netip.Prefix {
		var out []netip.Prefix
		for _, a := range ss {
			if r, err := netip.ParsePrefix(a); err == nil {
				out = append(out, r)
			}
		}
		return out
	}
	if b, err := os.ReadFile(p.Conf()); err == nil {
		if c, err := awgconf.Parse(b); err == nil {
			if r := parse(c.AllowedIPs()); len(r) > 0 {
				return r, " AWG 配置"
			}
		}
	}
	if r := parse(m.Routes); len(r) > 0 {
		return r, "安装清单"
	}
	if pr, err := profile.Load(p.Profile()); err == nil {
		if r := parse(pr.AWG.AllowedIPs); len(r) > 0 {
			return r, "档案"
		}
	}
	return nil, ""
}

// 切换中只向当前的 launchd 手动加载，健康后才放回开机扫描目录。
const macTrial = "/private/var/db/io.github.je00.moonsaged.trial.plist"

func launchdPID(ctx context.Context, e *Env) int {
	out, err := e.run(ctx, "launchctl", "print", "system/"+LaunchdLabel)
	if err != nil {
		return 0
	}
	// The job can be respawned from launchd's cached settings after the
	// on-disk plist was replaced. Check the loaded job, not just its PID.
	p := e.Paths
	fields := map[string]string{}
	for _, line := range strings.Split(string(out), "\n") {
		key, value, ok := strings.Cut(strings.TrimSpace(line), " = ")
		if ok {
			fields[key] = value
		}
	}
	props := strings.Split(fields["properties"], " | ")
	if fields["state"] != "running" || fields["path"] != p.Plist() && fields["path"] != macTrial ||
		fields["program"] != p.Sbin || fields["minimum runtime"] != "2" || fields["exit timeout"] != "5" ||
		!strings.HasPrefix(fields["spawn type"], "interactive (") ||
		fields["stdout path"] != "/dev/null" || fields["stderr path"] != filepath.Join(p.State, "stderr.log") ||
		!slices.Contains(props, "runatload") || !slices.Contains(props, "keepalive") {
		return 0
	}
	pid, _ := strconv.Atoi(fields["pid"])
	return pid
}

func macCurrent(ctx context.Context, e *Env) (bool, bool) {
	p := e.Paths
	want := []byte(LaunchdPlist(p))
	if old, fi, err := readRegular(p.Plist(), int64(len(want))+1); err == nil && fi.Mode().Perm() == 0o644 && (p.SkipRoot || fileUID(fi) == 0) && bytes.Equal(old, want) {
		return matchLaunch(p, p.Plist(), launchdPID(ctx, e))
	}
	return false, false
}

// MacRefresh 只在 launchd 已加载目标 plist 时用 kickstart。旧版没有启动记录时重新载入一次。
func MacRefresh(ctx context.Context, e *Env) error {
	if err := e.needRoot(); err != nil {
		return err
	}
	p := e.Paths
	m, err := loadManifest(p.Manifest())
	if err != nil {
		return fmt.Errorf("没装过（%v）：用 moonsage import", err)
	}
	want := []byte(LaunchdPlist(p))
	if unitOK, imageOK := macCurrent(ctx, e); unitOK {
		if imageOK {
			e.say("运行中的 moonsaged、配置和启动项都没变，跳过重启")
			return nil
		}
		return macKickstart(ctx, e)
	}
	if err := m.writeFile(p.Plist(), want, 0o644); err != nil {
		return err
	}
	if err := saveManifest(p.Manifest(), m); err != nil {
		return err
	}
	if err := bootout(ctx, e); err != nil {
		return fmt.Errorf("%w：新的 launchd 配置写好了、没载入（两个一起跑会抢同一张网卡）。等它退了 sudo launchctl bootstrap system %s",
			err, p.Plist())
	}
	if err := bootstrap(ctx, e); err != nil {
		return err
	}
	e.say("换了二进制、更新了 launchd 配置，重新载入了 moonsaged（launchd %s）", LaunchdLabel)
	return nil
}

func macKickstart(ctx context.Context, e *Env) error {
	if _, err := e.run(ctx, "launchctl", "kickstart", "-k", "system/"+LaunchdLabel); err != nil {
		return fmt.Errorf("launchctl kickstart：%w", err)
	}
	e.say("程序或配置变了，重启了 moonsaged（launchd %s）", LaunchdLabel)
	return nil
}

// launchdPoll 是等 launchd、进程退干净时多久看一次（测试里改小）。
var launchdPoll = 200 * time.Millisecond

// bootout 停掉 moonsaged，等它真退干净才返回，最多各 15 秒，等不到回错（审查待核5：不能当它退了接着办）：
//   - launchctl bootout 返回时服务可能还在退（moonsaged 退出前要停 wstunnel、撤 hosts 里家里那层）。11-17 虚拟机里
//     走 TCP 时碰到过，紧接着核对说「launchd 里还有」；紧接着 bootstrap 会报「5: Input/output error」。
//   - launchd 里没了，进程也可能还没退完：新的起来会抢同一个 utun、同一个中转口。
func bootout(ctx context.Context, e *Env) error {
	e.run(ctx, "launchctl", "bootout", "system/"+LaunchdLabel)
	for i := 0; ; i++ {
		if out, err := e.run(ctx, "launchctl", "print", "system/"+LaunchdLabel); err != nil || len(out) == 0 {
			break
		}
		if i == 74 {
			return fmt.Errorf("moonsaged 停了 15 秒，launchd 里还有它（%s）", LaunchdLabel)
		}
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-time.After(launchdPoll):
		}
	}
	for i := 0; ; i++ {
		if out, err := e.run(ctx, "pgrep", "-x", "moonsaged"); err != nil || len(bytes.TrimSpace(out)) == 0 {
			return nil
		}
		if i == 74 {
			return errors.New("moonsaged 停了 15 秒还没退")
		}
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-time.After(launchdPoll):
		}
	}
}

// bootstrap 载入 launchd 配置；碰上还没退完的旧服务报错时隔一会儿再试，共 5 次。
func bootstrap(ctx context.Context, e *Env) error {
	return bootstrapFrom(ctx, e, e.Paths.Plist())
}

func bootstrapFrom(ctx context.Context, e *Env, plist string) error {
	var err error
	for i := 0; i < 5; i++ {
		if _, err = e.run(ctx, "launchctl", "bootstrap", "system", plist); err == nil {
			return nil
		}
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-time.After(5 * launchdPoll):
		}
	}
	return fmt.Errorf("launchctl bootstrap：%w（服务没载上：sudo launchctl bootstrap system %s 再试，还不行看 "+asadmin.On("darwin", "doctor")+"）",
		err, plist)
}
