package setup

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"moonsage/client/internal/asadmin"
	"net"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strings"
	"time"

	"moonsage/client/internal/awgconf"
	"moonsage/client/internal/profile"
)

// ImportOpts 是 moonsage import 的参数。
type ImportOpts struct {
	From        string // 两份配置在哪：目录，或 <前缀>（<前缀>-main.conf）；空就自动找
	ProfileFile string // 客户端档案文件（本机的 JSON）；和 ProfileURL 二选一
	// ProfileURL 是订阅链接或档案链接（带令牌）。只从终端提示或标准输入来，从不放在命令行上：
	// 命令行会进 shell 历史和 /proc/*/cmdline，本机别的用户都读得到。
	ProfileURL string
	TestCAFile string   // 只给测试机用（同 moonsaged.json 的 test_ca_file）
	SearchDirs []string // 自动找时看哪些目录（安装包目录、当前目录、下载目录）
	Keep       bool     // 没连上也不退回（排查用）
	NoDirect   bool     // 不起打洞直连：moonsaged.json 写 "direct": false（90，ThinkPad 那样装着 Clash 的机器）
	Wait       time.Duration
	Version    string
	HTTP       *http.Client // 取档案用；空就按 TestCAFile 造一个
}

// pair 是一对主、备配置。
type pair struct {
	main, backup string
	installed    bool // 是面板 Linux 节点脚本装好的 sk-awg-*（不是下载目录里的）
}

func exists(p string) bool {
	_, err := os.Stat(p)
	return err == nil
}

// findPair 找主、备两份配置：先看给的；没给就先看装好的 sk-awg-main、sk-awg-backup1，再在下载目录里找最新的一对。
func findPair(p Paths, from string, dirs []string) (pair, string, error) {
	if from != "" {
		if fi, err := os.Stat(from); err == nil && fi.IsDir() {
			dirs = []string{from}
		} else {
			prefix := strings.TrimSuffix(from, "-main.conf")
			pr := pair{main: prefix + "-main.conf", backup: prefix + "-backup1.conf"}
			if !exists(pr.main) || !exists(pr.backup) {
				return pr, "", fmt.Errorf("没有 %s 和 %s", pr.main, pr.backup)
			}
			return pr, "", nil
		}
	} else {
		inst := pair{main: filepath.Join(p.AWGDir, OldIface("main")+".conf"), backup: filepath.Join(p.AWGDir, OldIface("backup1")+".conf"), installed: true}
		if exists(inst.main) && exists(inst.backup) {
			return inst, "", nil
		}
	}
	type cand struct {
		pair
		mod time.Time
	}
	var cands []cand
	seen := map[string]bool{}
	for _, d := range dirs {
		if d == "" || seen[d] {
			continue
		}
		seen[d] = true
		ms, _ := filepath.Glob(filepath.Join(d, "*-main.conf"))
		for _, m := range ms {
			b := strings.TrimSuffix(m, "-main.conf") + "-backup1.conf"
			fi, err := os.Stat(m)
			if err != nil || !exists(b) {
				continue
			}
			cands = append(cands, cand{pair{main: m, backup: b}, fi.ModTime()})
		}
	}
	if len(cands) == 0 {
		return pair{}, "", errors.New("没找到旧配置：面板 Linux 节点脚本装的 sk-awg-main.conf、sk-awg-backup1.conf 不在，" +
			"下载目录里也没有成对的 *-main.conf、*-backup1.conf。把面板下载的两份放到安装包旁边，或用 --from 指出来")
	}
	sort.Slice(cands, func(i, j int) bool { return cands[i].mod.After(cands[j].mod) })
	note := ""
	if len(cands) > 1 {
		note = fmt.Sprintf("找到 %d 对配置，用最近下载的 %s", len(cands), filepath.Base(cands[0].main))
	}
	return cands[0].pair, note, nil
}

// HasPair：找得到可以合成的旧配置（装脚本的 --or-enroll 用：找不到就当新设备登记，Z8e）。
func HasPair(p Paths, from string, dirs []string) bool {
	_, _, err := findPair(p, from, dirs)
	return err == nil
}

// CanTakeOverPending：装成了待登记、又找得到面板下载的那两份配置——安装脚本见到已有清单时，这种才接着 import（接管待登记），
// 别的照旧 refresh（Z9c C11）。找配置的规则只在 findPair 一处。
func CanTakeOverPending(p Paths, from string, dirs []string) bool {
	return pendingEnroll(p) && HasPair(p, from, dirs)
}

var clashRE = regexp.MustCompile(`/clash-([A-Za-z0-9][A-Za-z0-9_.-]{0,63})\.yaml$`)

// ProfileURL：订阅链接（…/<令牌>/clash-<节点>.yaml）换成同一令牌下的档案链接（…/<令牌>/moonsage-<节点>.json，设计 7.1）；
// 本来就是档案链接的原样返回。
func ProfileURL(s string) string {
	u, err := url.Parse(s)
	if err != nil {
		return s
	}
	if m := clashRE.FindStringSubmatch(u.Path); m != nil {
		u.Path = strings.TrimSuffix(u.Path, m[0]) + "/moonsage-" + m[1] + ".json"
		u.RawPath = ""
		return u.String()
	}
	return s
}

// loadProfile 取档案：给了文件就读文件，给了链接就从前门取。报错里不带链接（里面有令牌），只带主机名。
func loadProfile(ctx context.Context, file, link string, client *http.Client, psk string) (*profile.Profile, error) {
	if file != "" {
		if strings.Contains(file, "://") {
			return nil, errors.New("订阅链接别放在命令行上（会进 shell 历史和 /proc/*/cmdline，本机别的用户都读得到）：去掉 --profile，装的时候会在终端里问")
		}
		b, err := profile.ReadFile(file)
		if err != nil {
			return nil, fmt.Errorf("档案文件读不了：%w", err)
		}
		return profile.ParseFile(b, psk)
	}
	if link == "" {
		return nil, errors.New("要这个节点的档案或订阅链接：在终端里跑会问；不在终端里跑时从标准输入给一行，也可用 --profile 导入档案文件")
	}
	if !strings.HasPrefix(link, "https://") {
		return nil, errors.New("订阅链接要以 https:// 开头（面板节点卡片上的那个）")
	}
	u := ProfileURL(link)
	ctx, cancel := context.WithTimeout(ctx, 30*time.Second)
	defer cancel()
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, u, nil)
	if err != nil {
		return nil, errors.New("档案链接无效")
	}
	req.Header.Set("User-Agent", "moonsage")
	resp, err := client.Do(req)
	if err != nil {
		var ue *url.Error
		if errors.As(err, &ue) {
			err = ue.Err
		}
		return nil, fmt.Errorf("从 %s 取档案失败：%v", profile.HostOf(u), err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("从 %s 取档案：前门回 %d（链接不对、令牌换过，或这个节点还没发档案）", profile.HostOf(u), resp.StatusCode)
	}
	b, err := profile.ReadBody(resp.Body)
	if err != nil {
		return nil, err
	}
	if err := profile.Verify(b, resp.Header.Get(profile.MACHeader), psk); err != nil {
		return nil, err
	}
	return profile.Parse(b)
}

// CheckMatch 核对配置和档案是同一个节点：VPS 公钥、本机地址、网段。不一样只说哪一样，不说值。
func CheckMatch(c *awgconf.Conf, p *profile.Profile) error {
	if c.Get("Peer.PublicKey") != p.AWG.ServerPublicKey {
		return errors.New("配置和档案不是同一台 VPS 的（VPS 公钥不一样）")
	}
	addr := p.AWG.Address
	if i := strings.IndexByte(addr, '/'); i >= 0 {
		addr = addr[:i]
	}
	if ip := net.ParseIP(addr); ip == nil || !ip.Equal(c.AddressIP()) {
		return fmt.Errorf("配置和档案不是同一个节点的（配置里本机地址 %s，档案里节点 %s 是 %s）", c.AddressIP(), p.Node, addr)
	}
	var want []string
	for _, a := range p.AWG.AllowedIPs {
		if _, n, err := net.ParseCIDR(a); err == nil {
			want = append(want, n.String())
		}
	}
	sort.Strings(want)
	if strings.Join(want, ",") != strings.Join(c.AllowedIPs(), ",") {
		return fmt.Errorf("配置的 AllowedIPs（%s）和档案的内网网段（%s）不一样", strings.Join(c.AllowedIPs(), ","), strings.Join(want, ","))
	}
	return nil
}

// daemonConfig 是写进 moonsaged.json 的几项（和守护进程默认值不同的才写）。
func daemonConfig(p Paths, testCA string) ([]byte, error) {
	cfg := map[string]any{"interface": Iface}
	if exists(p.Wstunnel()) {
		cfg["wstunnel"] = p.Wstunnel()
	}
	def := DefaultPaths()
	if p.State != def.State {
		cfg["state_dir"] = p.State
	}
	if p.Socket() != def.Socket() {
		cfg["socket"] = p.Socket()
	}
	if p.Hosts != def.Hosts {
		cfg["hosts_file"] = p.Hosts
	}
	if p.HooksDir() != def.HooksDir() {
		cfg["hooks_dir"] = p.HooksDir()
	}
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

// CheckFree 核这台机器能不能装：装过了（有清单）不重装；moonsage 要写的位置上已经有东西、又不在它的清单里
// （手工配过的，比如 Z3 阶段照 README 跑的），不覆盖——卸载时会被删，那就丢了。
func CheckFree(p Paths) error {
	if pendingEnroll(p) {
		return nil // 待登记、还没取到档案：import 先作废登记再装（第一节 9，Z8e）
	}
	if m, err := loadManifest(p.Manifest()); err == nil {
		return fmt.Errorf("已经装过了（%s，节点 %s）；要重来先 moonsage uninstall", m.At.Local().Format("2006-01-02 15:04"), m.Node)
	}
	var taken []string
	for _, f := range []string{p.Config(), p.Unit(UnitMain), p.Unit(UnitGuard), p.Conf()} {
		if exists(f) {
			taken = append(taken, f)
		}
	}
	if ents, err := os.ReadDir(p.State); err == nil && len(ents) > 0 {
		taken = append(taken, p.State)
	}
	if len(taken) > 0 {
		return fmt.Errorf("这些已经有了，又没有 moonsage 的安装清单（不是 moonsage import 装的，可能是手工配过的）：%s。"+
			"不覆盖：卸载时它们会被删掉。确认没用了就挪走或删掉，再装", strings.Join(taken, "、"))
	}
	return nil
}

// plannedWrites 是 import 要写的文件（第一次存清单时就记下，中途被杀卸载也删得到）。
func plannedWrites(p Paths) []string {
	return append(linuxConfigWrites(p), p.Unit(UnitMain), p.Unit(UnitGuard))
}

func linuxConfigWrites(p Paths) []string { return []string{p.Conf(), p.Config(), p.Profile()} }

// Import 是 moonsage import。
func Import(ctx context.Context, e *Env, o ImportOpts) error {
	p := e.Paths
	if err := e.needRoot(); err != nil {
		return err
	}
	if err := CheckFree(p); err != nil {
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
	mb, err := os.ReadFile(pr.main)
	if err != nil {
		return err
	}
	bb, err := os.ReadFile(pr.backup)
	if err != nil {
		return err
	}
	mc, err := awgconf.Parse(mb)
	if err != nil {
		return fmt.Errorf("%s：%w", filepath.Base(pr.main), err)
	}
	bc, err := awgconf.Parse(bb)
	if err != nil {
		return fmt.Errorf("%s：%w", filepath.Base(pr.backup), err)
	}
	if err := awgconf.Same(mc, bc); err != nil {
		return err
	}
	client := o.HTTP
	if client == nil {
		client, err = httpClient(o.TestCAFile)
		if err != nil {
			return err
		}
	}
	prof, err := loadProfile(ctx, o.ProfileFile, o.ProfileURL, client, mc.Get("Peer.PresharedKey"))
	if err != nil {
		return err
	}
	if err := CheckMatch(mc, prof); err != nil {
		return err
	}
	cfgBytes, err := daemonConfig(p, o.TestCAFile)
	if err == nil && o.NoDirect {
		cfgBytes, err = withDirectOff(cfgBytes)
	}
	if err != nil {
		return err
	}
	if pendingEnroll(p) {
		if err := dropPending(ctx, e, enrollLinux{}); err != nil {
			return fmt.Errorf("作废待登记失败：%w", err)
		}
	}

	// 先记下装之前是什么样、要写哪些文件，再动手：中途被杀，卸载也知道要删什么（合成的配置里有私钥）
	m := &Manifest{Schema: 1, At: time.Now(), Node: prof.Node, Source: []string{pr.main, pr.backup}, Iface: Iface, Version: o.Version,
		Written: plannedWrites(p)}
	for _, op := range OldProfiles {
		m.OldUnits = append(m.OldUnits, e.unitState(ctx, OldUnit(op)))
		if fs, err := fileState(filepath.Join(p.AWGDir, OldIface(op)+".conf")); err == nil {
			m.OldFiles = append(m.OldFiles, *fs)
		}
	}
	if !pr.installed {
		for _, s := range m.Source {
			if fs, err := fileState(s); err == nil {
				m.OldFiles = append(m.OldFiles, *fs)
			}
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
		if uerr := uninstall(ctx, e, m, false); uerr != nil {
			e.say("退回时也出错：%v", uerr)
		}
		return err
	}

	header := []string{
		"moonsage import 由 " + filepath.Base(pr.main) + "、" + filepath.Base(pr.backup) + " 合成，除 Endpoint 外照抄主入口那份（设计 4.3）。",
		"Endpoint 是 moonsaged 的本地中转口：线路由 moonsaged 换，主、备入口和 TCP 备用线路的地址在客户端档案里（设计 4.5）。",
		"卸载：" + asadmin.Cmd("uninstall") + "（删掉这个文件，旧的两张网卡照原样恢复）。",
	}
	if err := m.writeFile(p.Conf(), mc.WithEndpoint(awgconf.LocalRelay, header), 0o600); err != nil {
		return fail(err)
	}
	if err := m.writeFile(p.Config(), cfgBytes, 0o600); err != nil {
		return fail(err)
	}
	if err := m.writeFile(p.Profile(), prof.Raw(), 0o600); err != nil {
		return fail(err)
	}
	for name, text := range Units(p) {
		if err := m.writeFile(p.Unit(name), []byte(text), 0o644); err != nil {
			return fail(err)
		}
	}
	if !exists(p.HooksDir()) { // 0700：只有 root 的 moonsaged 读它，钩子可能带秘密（107；已经装着的由 desktop-setup 收紧）
		if err := os.MkdirAll(p.HooksDir(), 0o700); err != nil {
			return fail(err)
		}
	}
	if err := saveManifest(p.Manifest(), m); err != nil {
		return fail(err)
	}
	if _, err := e.systemctl(ctx, "daemon-reload"); err != nil {
		return fail(fmt.Errorf("systemctl daemon-reload：%w", err))
	}
	// 旧的网卡先停（同一把钥匙、同一个地址不能两张网卡一起开），文件不动
	for _, u := range m.OldUnits {
		if u.Enabled == "enabled" || u.Active {
			e.say("停用 %s（配置文件不动，卸载时照原样恢复）", u.Unit)
			if _, err := e.systemctl(ctx, "disable", "--now", u.Unit); err != nil {
				return fail(fmt.Errorf("停 %s：%w", u.Unit, err))
			}
		}
	}
	if _, err := e.systemctl(ctx, "enable", "--now", UnitGuard, UnitMain); err != nil {
		return fail(fmt.Errorf("起 %s：%w", UnitMain, err))
	}
	wait := o.Wait
	if wait <= 0 {
		wait = 60 * time.Second
	}
	e.say("已装好并设成开机自启，等 moonsaged 连上（最多 %d 秒）……", int(wait/time.Second))
	ok, status := e.Connected(ctx, wait)
	if ok {
		e.say("连上了：%s", status)
		e.say("看现状 " + asadmin.Cmd("status") + "；诊断 " + asadmin.Cmd("doctor") + "；退回原样 " + asadmin.Cmd("uninstall"))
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
		e.say("照 --keep 留着不退回；排查完 " + asadmin.Cmd("uninstall") + " 退回原样")
		return errors.New("没连上")
	}
	return fail(errors.New("没连上"))
}
