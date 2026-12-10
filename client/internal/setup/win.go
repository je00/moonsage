package setup

import (
	"bufio"
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"net/netip"
	"os"
	"path/filepath"
	"runtime"
	"slices"
	"strconv"
	"strings"
	"time"

	"moonsage/client/internal/asadmin"
	"moonsage/client/internal/awgconf"
	"moonsage/client/internal/enroll"
	"moonsage/client/internal/wfp"
	"moonsage/client/internal/winnet"
	"moonsage/client/internal/winpaths"
	"moonsage/client/internal/winsec"
	"moonsage/client/windows"
)

// 电脑版 Windows（Z9a，方案 D1、D2、D7）的装、卸。流程和 macOS 一样（desktopImport、doEnroll），只是：
//   - 服务由 SCM 管（自动启动、LocalSystem、服务 SID unrestricted、挂了拉起）；
//   - 内网不外泄、自放行靠 WFP 的 G、S 两组（persistent），不靠黑洞路由；
//   - 程序目录、数据目录装的时候设受保护的 DACL（winsec）。
// 碰系统的几样（服务、WFP、ACL）都在 WinSys 后面：测试里换成假的，真的在 win_windows.go。这里的函数不挑平台。

// WinIface 是 awg0 那张 Wintun 的名字（App 的保底层只认 15 个以内的字母数字，D4）。
const WinIface = "MoonSage"

// punchPortLo、punchPortHi 是打洞套接字的本地端口段（同 punch.PortLo、PortHi，D16；setup 不 import punch：
// 打洞包只由直连发，方案第八节的结构测试。两边一样由 TestFirewallPorts 核）。Defender 进站规则照它放。
const (
	punchPortLo = 41000
	punchPortHi = 41999
)

// WinP2PIface 是直连网卡 awg1 那张 Wintun 的名字（D4，daemon 的 awg1Iface 同一个）。
const WinP2PIface = "MoonSageP2P"

// WinSys 是 Windows 上装、卸要动的系统部件。
type WinSys interface {
	// SecureTree 给 install 用（审查 B1、复审 L1）：先不跟链接地核 root 整棵树（装之前就有的每一项都得是装好的样子：
	// 属主可信、谁的写权限都没有（继承来的也算）、不是链接、文件只有一个名字，winsec.CheckInstalled），不过就拒、什么都不改；root 不在就带安全描述符一次建成；在就从上往下用不跟链接的
	// 句柄换上受保护的 DACL（目录 dirSDDL，文件 fileSDDL）。
	SecureTree(root, dirSDDL, fileSDDL string) error
	// MkdirSecure 建目录时就带上安全描述符；已经在的要是装好的、可信的，不然拒。
	MkdirSecure(path, sddl string) error
	// CheckDir 核装好的一整棵树可不可信（每一项只有 SYSTEM、管理员改得了，不是链接，winsec.CheckInstalled）；
	// 空是可信，不然是原因。
	CheckDir(path string) string
	// ServiceState：服务在不在、在不在跑。
	ServiceState() (exists, running bool, err error)
	// CreateService 注册服务（D2）：自动启动、LocalSystem、依赖 ServiceDeps、SidType unrestricted、恢复动作，
	// 注册事件日志来源。exe 是 moonsaged.exe，config 是它的 -config。
	CreateService(exe, config string) error
	// FixServiceDeps：已装的服务依赖不是 ServiceDeps 就改过来（Z9a 装的只依赖 Nsi、TcpIp）；服务不在、本来就对回 false。
	FixServiceDeps() (changed bool, err error)
	StartService() error
	// StopService 停服务，等 SCM 报停、进程没了，最多 wait；等不到回错（D7 第 1 步）。
	StopService(wait time.Duration) error
	DeleteService() error
	// ReplaceBase 把 WFP 的 G、S 两组整份换成 fs（一个事务）。
	ReplaceBase(fs []wfp.Filter) error
	// ClearWFP 撤我们 provider 下的全部规则、子层、provider（D7 第 2 步）。
	ClearWFP() error
	// WFPCount 是我们 provider 下 persistent、静态的规则各几条。
	WFPCount() (persistent, static int, err error)
	// FlushDNS 刷 DNS 缓存（撤了 hosts 那一段以后）。
	FlushDNS()
	// RemoveTunnelDevice 删我们一张 Wintun（固定 GUID，id 是 winpaths.TunnelInstanceID 或 P2PInstanceID）留下的设备节点：
	// 服务停了以后它不在场、但还在（主线 11-19：卸载时删，只删我们这两个）。本来就没有回 false、nil；删了还在回错。
	RemoveTunnelDevice(id string) (bool, error)
	// ForgetP2PIface 删直连网卡（固定 GUID）在 TCP/IP 参数里的注册表键：moonsaged 建它之前写了 IPAutoconfigurationEnabled = 0。
	// 本来就没有不算错。
	ForgetP2PIface() error
	// SetFirewallRule 加（已经有就换掉）Defender 防火墙的进站规则 winpaths.FirewallRule：程序 exe、UDP、本地端口
	// 41000–41999、所有配置文件（Z9d，D11：对端的包先到、对称 NAT 时是不请自来的进站）。
	SetFirewallRule(exe string) error
	// RemoveFirewallRule 删那条规则：本来就没有回 false、nil；删了还在回错。
	RemoveFirewallRule() (bool, error)
	// FirewallRules 读回名字是 winpaths.FirewallRule 的规则（升级时核、doctor 报，FwRuleProblem 判）。
	FirewallRules() ([]FwRule, error)
}

// WindowsPaths 是 Windows 上装到哪（D1）：程序在 %ProgramFiles%\MoonSage\service，配置、状态在 %ProgramData%\MoonSage 下。
func WindowsPaths(l winpaths.Layout) Paths {
	return Paths{AWGDir: l.AWGDir(), Etc: l.Etc(), State: l.State(), Hosts: l.Hosts(),
		Bin: l.Moonsage(), Sbin: l.Moonsaged(), Lib: l.Service(), Win: true}
}

// Data 是 Windows 的数据目录（etc、state 的上一级，设 winsec.DataDirSDDL 的那个）。
func (p Paths) Data() string { return filepath.Dir(p.Etc) }

// Replies 是回话文件的目录（Z9c C5：UAC 起的 moonsage.exe 把印的话写在这里给 App 读）。
func (p Paths) Replies() string { return filepath.Join(p.Data(), "replies") }

// WinPkgFiles 是 Windows 命令行包里要放进程序目录的文件（client/windows/package.sh 打的）：wintun.dll 照官方原样带；
// vcruntime140.dll 是 wstunnel 官方包动态链接的 VC++ 运行库，干净的 Windows 没有，原样放在 wstunnel.exe 旁边、只给它用
// （主线 11-19 定 A：从 VS 2022 生成工具自带的那份取，钉版本和 sha256，卸载一起删）。
var WinPkgFiles = []string{"moonsaged.exe", "moonsage.exe", "wstunnel.exe", "wintun.dll", "vcruntime140.dll"}

func (e *Env) win() (WinSys, error) {
	if e.Win != nil {
		return e.Win, nil
	}
	return realWinSys()
}

// winDaemonConfig 是 Windows 上写进 moonsaged.json 的：位置全写明；不跑钩子（hooks_dir 空）。
func winDaemonConfig(p Paths, testCA string) ([]byte, error) {
	cfg := map[string]any{"interface": WinIface, "awg_conf": p.Conf(), "state_dir": p.State, "socket": p.Socket(),
		"wstunnel": p.Wstunnel(), "hosts_file": p.Hosts, "hooks_dir": "",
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

func winPlannedWrites(p Paths) []string {
	return []string{p.Conf(), p.Config(), p.Profile(), p.TestCA()}
}

// enrollWin 是 Windows 那几步（desktop）。
type enrollWin struct{}

// checkFree 另外要 moonsage install 先跑过：程序目录、数据目录都在、设了受保护的 DACL。不然配置、档案会写进
// ProgramData 默认那种 Users 能建文件的目录里（D1）。
func (enrollWin) checkFree(_ context.Context, e *Env) error {
	if err := checkFreeDesktop(e.Paths, winPlannedWrites(e.Paths)); err != nil {
		return err
	}
	ws, err := e.win()
	if err != nil {
		return err
	}
	// 整棵树都核：数据目录下的 etc、awg、state 和里面的每一项（审查 B1：import 也要核这三个目录）
	for _, d := range []string{e.Paths.Lib, e.Paths.Data()} {
		if why := ws.CheckDir(d); why != "" {
			return fmt.Errorf("%s 不可信（%s）：先跑安装包里的 moonsage-install.ps1（moonsage install 放程序、设权限）", d, why)
		}
	}
	if pendingEnroll(e.Paths) {
		return nil
	}
	if ok, _, err := ws.ServiceState(); err == nil && ok {
		return fmt.Errorf("服务 %s 已经在了，又没有 moonsage 的安装清单：先 moonsage uninstall --force（管理员终端里）", winsec.ServiceName)
	}
	return nil
}
func (enrollWin) iface() string            { return WinIface }
func (enrollWin) planned(p Paths) []string { return winPlannedWrites(p) }
func (enrollWin) service() string          { return "Windows 服务 " + winsec.ServiceName }
func (enrollWin) hooks() bool              { return false }
func (enrollWin) cmd(sub string) string    { return asadmin.On("windows", sub) }

// config：测试机的前门 CA（--test-ca-file）配置里写拷进来的那份 etc\test-ca.pem（复审 L6：moonsaged 只认 etc 这一层的，
// 装的人给的原路径多半在别人改得了的地方）。这里先核读得了，真拷在记了清单以后（copyTestCA）。
func (enrollWin) config(p Paths, testCA string) ([]byte, error) {
	if testCA != "" {
		if _, err := os.ReadFile(testCA); err != nil {
			return nil, fmt.Errorf("读不了测试 CA %s：%w", testCA, err)
		}
		testCA = p.TestCA()
	}
	return winDaemonConfig(p, testCA)
}

// TestCA 是 Windows 上拷进来的测试 CA（只给测试机用）。
func (p Paths) TestCA() string { return filepath.Join(p.Etc, "test-ca.pem") }

func (enrollWin) testCA(p Paths) string { return p.TestCA() }

// caCopier：测试 CA 要拷进数据目录的平台（Windows）。
type caCopier interface{ testCA(p Paths) string }

// copyTestCA 把测试 CA 拷进数据目录（只 Windows；别的平台配置直接指原路径）。要在记了清单、作废了待登记以后拷：
// 清单里记着它（卸载、退回时删），待登记那份清单也记着它，先拷的话作废待登记会把它删掉。
func copyTestCA(m *Manifest, p Paths, pf enrollPlatform, src string) error {
	c, ok := pf.(caCopier)
	if !ok || src == "" {
		return nil
	}
	b, err := os.ReadFile(src)
	if err != nil {
		return fmt.Errorf("读不了测试 CA %s：%w", src, err)
	}
	return m.writeFile(c.testCA(p), b, 0o644)
}

// busy：哪几张网卡配着这个地址。和 moonsaged 建设备之前查的是同一个判法（winnet.InterfacesWith，Z9e 第二轮低 9）。
func (enrollWin) busy(_ context.Context, _ *Env, ip string) []string {
	a, err := netip.ParseAddr(ip)
	if err != nil {
		return nil
	}
	return winnet.InterfacesWith(a, WinIface)
}

// start：注册服务（已注册就不动）、按 awg_conf 的网段换 WFP 的 G、S 两组（登记模式还没有 awg_conf：只有 S 组），起服务。
func (enrollWin) start(_ context.Context, e *Env, m *Manifest) error {
	if err := saveManifest(e.Paths.Manifest(), m); err != nil {
		return err
	}
	ws, err := e.win()
	if err != nil {
		return err
	}
	// 先注册服务、再加 WFP（provider 关联服务名，别赌 BFE 认不认还不存在的服务）、最后起服务
	if ok, _, err := ws.ServiceState(); err != nil {
		return err
	} else if !ok {
		if err := ws.CreateService(e.Paths.Sbin, e.Paths.Config()); err != nil {
			return fmt.Errorf("注册服务：%w", err)
		}
	} else {
		fixDeps(e, ws)
	}
	if err := applyBase(e, ws, m); err != nil {
		return err
	}
	// Defender 进站规则（D11）：加不上只警告，不挡装：S1 在接收层的硬放行也放直连的包，缺的只是两样都做的那一份
	if err := ws.SetFirewallRule(e.Paths.Sbin); err != nil {
		e.say("  ! 加不上 Defender 防火墙的进站规则「%s」（%v）：打洞直连可能收不到对端先到的包，内网照用", winpaths.FirewallRule, err)
	}
	if err := ws.StartService(); err != nil {
		return fmt.Errorf("起服务：%w", err)
	}
	return nil
}

// ServiceDeps 是服务 MoonSage 依赖的服务（D2）：Nsi、TcpIp，加上 BFE（Z9b，主线 11-19）：断网保护的 K 组在 moonsaged 起来时
// 开 WFP 会话加，开机时 BFE 没好的话头一次加载失败、要等 5 秒那次核对再加。依赖了 BFE，SCM 等它起来才起 moonsaged。
var ServiceDeps = []string{"Nsi", "TcpIp", "BFE"}

// fixDeps 让已装的服务依赖 ServiceDeps（升级时跟着改）。改不成只警告：不挡升级，doctor 会报。
func fixDeps(e *Env, ws WinSys) {
	if changed, err := ws.FixServiceDeps(); err != nil {
		e.say("  ! 改服务 %s 的依赖（%s）没改成：%v", winsec.ServiceName, strings.Join(ServiceDeps, "、"), err)
	} else if changed {
		e.say("服务 %s 的依赖改成了 %s", winsec.ServiceName, strings.Join(ServiceDeps, "、"))
	}
}

// applyBase 照内网网段出 G、S 两组交给 WFP（装服务、moonsaged 起来时用同一份：wfp.Ours）。网段先读 awg_conf，读不到
// 用安装清单里记的；都没有时，WFP 里已经有我们的规则就不动（审查低：awg_conf 缺了、坏了时整份替换会把 G1 删掉，
// moonsaged 又起不来，就没人加回来），一条都没有（新装、待登记）才只加 S 组。装的时候还没有网卡：转发那层的放行
// 由 moonsaged 起网卡以后按 LUID 加。
func applyBase(e *Env, ws WinSys, m *Manifest) error {
	p := e.Paths
	routes := parseRoutes(nil)
	if b, err := os.ReadFile(p.Conf()); err == nil {
		routes = parseRoutes(awgconf.AllowedIPsOf(b))
	}
	if len(routes) == 0 && m != nil {
		routes = parseRoutes(m.Routes)
	}
	if len(routes) == 0 {
		if pn, _, err := ws.WFPCount(); err == nil && pn > 0 {
			e.say("读不到内网网段（AWG 配置、安装清单都没有），WFP 里现有的 %d 条规则不动", pn)
			return nil
		}
	}
	fs, err := wfp.Base(wfp.Ours(p.Sbin, p.Wstunnel(), routes))
	if err != nil {
		return err
	}
	if err := ws.ReplaceBase(fs); err != nil {
		return fmt.Errorf("加 WFP 规则：%w", err)
	}
	return nil
}

func parseRoutes(ss []string) []netip.Prefix {
	var out []netip.Prefix
	for _, a := range ss {
		if r, err := netip.ParsePrefix(a); err == nil {
			out = append(out, r)
		}
	}
	return out
}

// checkFreeDesktop 是电脑版装之前的核对：装过了不重装；要写的位置上已经有别的东西不覆盖。要写的文件由调用方给。
func checkFreeDesktop(p Paths, planned []string) error {
	if pendingEnroll(p) {
		return nil
	}
	if m, err := loadManifest(p.Manifest()); err == nil {
		return fmt.Errorf("已经装过了（%s，节点 %s）；要重来先 moonsage uninstall", m.At.Local().Format("2006-01-02 15:04"), m.Node)
	}
	var taken []string
	for _, f := range planned {
		if f != p.Profile() && exists(f) {
			taken = append(taken, f)
		}
	}
	if ents, err := os.ReadDir(p.State); err == nil && len(ents) > 0 {
		taken = append(taken, p.State)
	}
	if len(taken) > 0 {
		return fmt.Errorf("这些已经有了，又没有 moonsage 的安装清单：%s。不覆盖：卸载时它们会被删掉。确认没用了就挪走或删掉，再装",
			strings.Join(taken, "、"))
	}
	return nil
}

// WinImport 是 Windows 上的 moonsage import（同 macOS：合成配置、写配置、注册并起服务，等连上；没连上退回原样）。
func WinImport(ctx context.Context, e *Env, o ImportOpts) error {
	return desktopImport(ctx, e, o, enrollWin{})
}

// WinEnroll 是 Windows 上的 moonsage enroll。
func WinEnroll(ctx context.Context, e *Env, o EnrollOpts) (*enroll.State, error) {
	return doEnroll(ctx, e, o, enrollWin{})
}

// CheckFreeWin 是 import 前的核对（cmd/moonsage 用）。
func CheckFreeWin(p Paths) error { return checkFreeDesktop(p, winPlannedWrites(p)) }

// WinInstallOpts 是 moonsage install 的参数（Windows 命令行包的第一步，D1：拷文件、建目录、设 DACL）。
type WinInstallOpts struct {
	PkgDir string // 包解开的目录：里面有 WinPkgFiles、SHA256SUMS
}

var installedDLLHashes = windows.DLLHashes

// WinInstall 把包里的程序放进程序目录：
//   - 先核 SHA256SUMS，wintun.dll、vcruntime140.dll 另外核编进 moonsage.exe 的哈希（审查低：SHA256SUMS 和程序在同一个包里）；
//   - 数据目录、程序目录：先核整棵树，别人抢先建的、带显式写权限的、链接就拒，再换上受保护的 DACL；etc、awg、state 建的时候
//     就带上安全描述符（审查 B1）；
//   - 程序先全部拷成程序目录里的临时文件、逐个核过，再停服务、改名换上，最后把服务起回来（升级；审查低：原来停了服务才拷，
//     拷一半失败就停着、新旧混着）。
//
// 服务的注册、WFP 规则在 import、enroll 里（和 macOS 的 launchd 配置一样，跟着配置走）。
func WinInstall(_ context.Context, e *Env, o WinInstallOpts) error {
	p := e.Paths
	if err := e.needRoot(); err != nil {
		return err
	}
	sums, err := pkgSums(o.PkgDir)
	if err != nil {
		return err
	}
	pins, err := installedDLLHashes(runtime.GOARCH)
	if err != nil {
		return err
	}
	for f, want := range pins {
		if !slices.Contains(want, sums[f]) {
			return fmt.Errorf("包里的 %s 的 sha256 %s 不在内嵌清单里", f, sums[f])
		}
	}
	ws, err := e.win()
	if err != nil {
		return err
	}
	if err := ws.SecureTree(p.Data(), winsec.DataDirSDDL, winsec.DataFileSDDL); err != nil {
		return err
	}
	if err := os.MkdirAll(filepath.Dir(p.Lib), 0o755); err != nil { // %ProgramFiles%\MoonSage：Program Files 只有管理员写得了
		return err
	}
	if err := ws.SecureTree(p.Lib, winsec.ServiceDirSDDL, winsec.ServiceFileSDDL); err != nil {
		return err
	}
	for _, d := range []string{p.Etc, p.AWGDir, p.State} {
		if err := ws.MkdirSecure(d, winsec.DataDirSDDL); err != nil {
			return err
		}
	}
	removeStale(p.Lib) // 上次升级挪开、当时删不掉的旧程序
	// 先全部拷好、核过（服务照常跑着）
	staged := map[string]string{}
	cleanup := func() {
		for _, t := range staged {
			os.Remove(t)
		}
	}
	for _, f := range WinPkgFiles {
		t, err := stageChecked(filepath.Join(o.PkgDir, f), p.Lib, f, sums[f])
		if err != nil {
			cleanup()
			return err
		}
		staged[f] = t
	}
	_, running, err := ws.ServiceState()
	if err != nil {
		cleanup()
		return err
	}
	if running {
		e.say("服务 %s 在跑：先停，换完程序再起", winsec.ServiceName)
		if err := ws.StopService(15 * time.Second); err != nil {
			cleanup()
			return fmt.Errorf("%w：程序没换（在跑的程序换不掉）", err)
		}
	}
	swapErr := swapIn(p.Lib, staged)
	cleanup()
	if exists, _, err := ws.ServiceState(); err == nil && exists {
		fixDeps(e, ws)
		fixFirewall(e, ws) // 升级不补的话，Z9d 以前装的、被人删了改了的就一直缺（主线 11-19）
	}
	if running { // 换没换成都把服务起回来（换不成时起的是原样的旧程序）
		if err := ws.StartService(); err != nil {
			e.say("  ✗ 起服务：%v", err)
			if swapErr == nil {
				swapErr = fmt.Errorf("换完程序起服务：%w", err)
			}
		} else {
			e.say("服务 %s 重新起来了", winsec.ServiceName)
		}
	}
	if swapErr != nil {
		return swapErr
	}
	e.say("程序放进了 %s（核过 SHA256SUMS 和钉住的 DLL 哈希）", p.Lib)
	return nil
}

// renameFile 是换程序时的改名（题里换成会在中途失败的）。
var renameFile = os.Rename

// swapIn 把核过的临时文件换进程序目录（复审 L3）：每个文件先把旧的改名挪开（跑着的程序改得了名、盖不掉），再把新的改进来；
// 有一个失败，就把已经换了的全部改回去（新的挪回临时名，旧的挪回原名），程序目录照旧是一整套旧版本，不会新旧混着。
// 全换成了才删挪开的旧文件；删不掉的（比如正在跑的 moonsage.exe 自己）留着，下次装时清（stalePrefix）。
func swapIn(dir string, staged map[string]string) error {
	type done struct{ name, old string } // old 是挪开的旧文件，原来没有是空
	var ok []done
	rollback := func() {
		for i := len(ok) - 1; i >= 0; i-- {
			d := ok[i]
			dst := filepath.Join(dir, d.name)
			renameFile(dst, staged[d.name])
			if d.old != "" {
				renameFile(d.old, dst)
			}
		}
	}
	for _, f := range WinPkgFiles {
		dst := filepath.Join(dir, f)
		old := ""
		if exists(dst) {
			old = filepath.Join(dir, stalePrefix+f+"."+strconv.FormatInt(time.Now().UnixNano(), 36))
			if err := renameFile(dst, old); err != nil {
				rollback()
				return fmt.Errorf("换 %s 时挪不开旧的（%v）：都改回去了，程序还是原来那一套", f, err)
			}
		}
		if err := renameFile(staged[f], dst); err != nil {
			if old != "" {
				renameFile(old, dst)
			}
			rollback()
			return fmt.Errorf("换 %s 没换成（%v）：都改回去了，程序还是原来那一套", f, err)
		}
		ok = append(ok, done{f, old})
	}
	for _, d := range ok {
		if d.old != "" {
			os.Remove(d.old)
		}
	}
	return nil
}

// stalePrefix 是升级时挪开的旧程序的名字前缀；删不掉留下的，下次 install 先清掉。
const stalePrefix = ".old-"

func removeStale(dir string) {
	ents, _ := os.ReadDir(dir)
	for _, e := range ents {
		if strings.HasPrefix(e.Name(), stalePrefix) {
			os.Remove(filepath.Join(dir, e.Name()))
		}
	}
}

// pkgSums 读包里的 SHA256SUMS（「十六进制  文件名」一行一个），要有 WinPkgFiles 的每一个。
func pkgSums(dir string) (map[string]string, error) {
	b, err := os.ReadFile(filepath.Join(dir, "SHA256SUMS"))
	if err != nil {
		return nil, fmt.Errorf("包里没有 SHA256SUMS：%w", err)
	}
	sums := map[string]string{}
	sc := bufio.NewScanner(bytes.NewReader(b))
	for sc.Scan() {
		f := strings.Fields(sc.Text())
		if len(f) == 2 && len(f[0]) == 64 {
			sums[strings.TrimPrefix(f[1], "*")] = strings.ToLower(f[0])
		}
	}
	for _, f := range WinPkgFiles {
		if sums[f] == "" {
			return nil, fmt.Errorf("SHA256SUMS 里没有 %s", f)
		}
	}
	return sums, nil
}

// stageChecked 把 src 拷成 dir 里的临时文件（继承程序目录的权限），sha256 对上才回它的路径；对不上删掉、回错。
func stageChecked(src, dir, name, sum string) (string, error) {
	in, err := os.Open(src)
	if err != nil {
		return "", err
	}
	defer in.Close()
	tmp, err := os.CreateTemp(dir, "."+name+".*.tmp")
	if err != nil {
		return "", err
	}
	h := sha256.New()
	_, err = io.Copy(io.MultiWriter(tmp, h), in)
	if cerr := tmp.Close(); err == nil {
		err = cerr
	}
	if err == nil && hex.EncodeToString(h.Sum(nil)) != sum {
		err = fmt.Errorf("%s 的 sha256 和 SHA256SUMS 对不上", name)
	}
	if err != nil {
		os.Remove(tmp.Name())
		return "", err
	}
	return tmp.Name(), nil
}

// WinRefresh 是 Windows 上的 moonsage refresh：重起服务（程序由 moonsage install 换好）。
func WinRefresh(_ context.Context, e *Env) error {
	if err := e.needRoot(); err != nil {
		return err
	}
	m, err := loadManifest(e.Paths.Manifest())
	if err != nil {
		return fmt.Errorf("没装过（%v）：用 moonsage import 或 moonsage enroll", err)
	}
	ws, err := e.win()
	if err != nil {
		return err
	}
	if err := applyBase(e, ws, m); err != nil {
		return err
	}
	fixDeps(e, ws)
	fixFirewall(e, ws)
	if _, running, err := ws.ServiceState(); err == nil && running {
		if err := ws.StopService(15 * time.Second); err != nil {
			return err
		}
	}
	if err := ws.StartService(); err != nil {
		return err
	}
	e.say("重起了 moonsaged（服务 %s）", winsec.ServiceName)
	return nil
}

// WFPClear 是 moonsage wfp-clear（D7 的手工办法：netsh 删不了 WFP 规则）。只认管理员。
func WFPClear(e *Env) error {
	if err := e.needRoot(); err != nil {
		return err
	}
	ws, err := e.win()
	if err != nil {
		return err
	}
	if _, running, err := ws.ServiceState(); err == nil && running {
		return fmt.Errorf("服务 %s 在跑，撤了它会加回来：先 sc stop %s", winsec.ServiceName, winsec.ServiceName)
	}
	return ws.ClearWFP()
}
