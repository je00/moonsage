package setup

import (
	"bufio"
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"os/exec"
	"os/user"
	"path/filepath"
	"strconv"
	"strings"
	"time"

	"moonsage/client/internal/awgext"
	desk "moonsage/client/internal/desktop"
	"moonsage/client/internal/enroll"
)

// moonsage desktop-setup（102，方案 E3）：Linux 电脑版 App 向导那一次 pkexec 跑的，装特权服务、装或升级 moonsaged、新设备登记、
// 写 desktop.json 和开机单元。给 92b 的接口，写死：
//   - 参数只有 --front、--name（新设备登记用）和 --check（只核、不改、不要 root）；不收任何路径。
//   - 固定路径从打包布局表选取（DesktopLayout）；都要 root 所有、组和别人不可写，SHA256SUMS 对得上，不然退 1、什么都不动。
//   - 退出码：0 都好了；1 某一步失败（第一行说是哪步）；2 用法错、不是 root、认不出桌面用户；3 第 2–6 步都做完了，只差批准
//     （新设备）。--check：0 不用做、4 要做、1 核不了、2 用法错。不用 126、127（pkexec 自己的）。
//   - 每步先比对，没变就跳过：重跑不停内核、不重启 moonsaged。

// EtcOpenMode 是 desktop-setup 给 /etc/moonsage 设的权限（107：只给进、不给列）；EtcClosedMode 是卸载改回的（同 writeAtomic 建的）。
const (
	EtcOpenMode   os.FileMode = 0o711
	EtcClosedMode os.FileMode = 0o700
)

// DesktopLayout 是一种安装包的固定布局。
type DesktopLayout struct {
	Pkg            string // Linux 安装包解开的样子：moonsage-install.sh、moonsaged、moonsage、wstunnel、SHA256SUMS、VERSION、ARCH
	ServiceInstall string // 特权服务的安装器
	ServiceBin     string // 特权服务程序（和装好的那份比）
	CoreBin        string // 上网内核（和装好的那份比）
	ServiceState   string // 特权服务装好以后的目录（bin/、cores/）
	DesktopJSON    string
	RootUID        int    // 固定路径的属主要是谁（root；题里是跑测试的用户）
	ChainTop       string // 逐级核目录核到哪一级为止；空是 /（只有题里设成挪去的根）
}

// DefaultDesktopLayout 是真机上的位置（Tauri 的 deb 把 resources 放 /usr/lib/<产品名>/resources/、externalBin 放 /usr/bin/）。
var desktopLayouts = []DesktopLayout{{Pkg: "/usr/lib/MoonSage/resources/moonsage", ServiceInstall: "/usr/bin/moonsage-service-install",
	ServiceBin: "/usr/bin/moonsage-service", CoreBin: "/usr/bin/moonsage-mihomo", ServiceState: "/var/lib/moonsage-service",
	DesktopJSON: desk.Path}}

func DefaultDesktopLayout() DesktopLayout { return desktopLayouts[0] }

func FindDesktopLayout() (DesktopLayout, error) { return findDesktopLayout(desktopLayouts) }

func findDesktopLayout(layouts []DesktopLayout) (DesktopLayout, error) {
	var tried []string
	for _, layout := range layouts {
		if info, err := os.Stat(layout.Pkg); err == nil && info.IsDir() {
			return layout, nil
		}
		tried = append(tried, layout.Pkg)
	}
	return DesktopLayout{}, fmt.Errorf("找不到 MoonSage 安装包，已查过：%s", strings.Join(tried, "、"))
}

// Under 把每个路径挪到 root 下（测试用）。
func (l DesktopLayout) Under(root string) DesktopLayout {
	j := func(s string) string { return filepath.Join(root, s) }
	return DesktopLayout{Pkg: j(l.Pkg), ServiceInstall: j(l.ServiceInstall), ServiceBin: j(l.ServiceBin), CoreBin: j(l.CoreBin),
		ServiceState: j(l.ServiceState), DesktopJSON: j(l.DesktopJSON), RootUID: l.RootUID, ChainTop: root}
}

// pkgFiles 是包里一定要有、SHA256SUMS 里一定要列着的（多列的也照核：安装脚本 sha256sum -c 整份核）。
var pkgFiles = []string{"moonsage-install.sh", "moonsaged", "moonsage", "wstunnel", "VERSION", "ARCH"}

// DesktopOpts 是 desktop-setup 的参数。
type DesktopOpts struct {
	Front, Name, Panel string
	Offline            bool
	Getenv             func(string) string                                            // 空用 os.Getenv（PKEXEC_UID、SUDO_UID）
	Enroll             func(context.Context, *Env, EnrollOpts) (*enroll.State, error) // 空用 LinuxEnroll
}

// stepErr 是某一步失败：哪一步、为什么。
type stepErr struct {
	step string
	err  error
}

func (s *stepErr) Error() string { return "第 " + s.step + " 失败：" + s.err.Error() }

func step(name string, err error) error { return &stepErr{step: name, err: err} }

// DesktopSetup 跑一遍，返回退出码。输出中文，一行一件事，打在 e.Out（App 照抄给用户看）；失败时第一行说是哪步。
// 不打订阅链接、钥匙、登记码（登记码 App 从控制口取）。
func DesktopSetup(ctx context.Context, e *Env, l DesktopLayout, o DesktopOpts) int {
	var buf bytes.Buffer
	out := e.Out
	e2 := *e
	e2.Out = &buf
	code, err := desktopSetup(ctx, &e2, l, o)
	if err != nil {
		fmt.Fprintln(out, "moonsage desktop-setup："+err.Error())
	}
	io.Copy(out, &buf)
	return code
}

func desktopSetup(ctx context.Context, e *Env, l DesktopLayout, o DesktopOpts) (int, error) {
	getenv := o.Getenv
	if getenv == nil {
		getenv = os.Getenv
	}
	if err := e.needRoot(); err != nil {
		return 2, err
	}
	uid, gid, err := desktopUser(getenv)
	if err != nil {
		return 2, err
	}
	p := e.Paths
	_, merr := loadManifest(p.Manifest())
	fresh := errors.Is(merr, os.ErrNotExist)
	if merr != nil && !fresh {
		return 1, step("1 步（核清单）", merr)
	}
	if o.Offline && o.Front != "" {
		return 2, errors.New("--offline 和 --front 二选一")
	}
	if fresh && !o.Offline && o.Front == "" {
		return 2, errors.New("这台还没装过 moonsaged：新设备登记要 --front <配对地址> 或 --offline")
	}
	for _, c := range []struct {
		v     string
		check func(string) error
	}{{o.Front, enroll.CheckFront}, {o.Name, enroll.CheckName}, {o.Panel, enroll.CheckPanel}} {
		if c.v != "" {
			if err := c.check(c.v); err != nil {
				return 2, err
			}
		}
	}

	// 1. 核固定路径；先把这次要写的记进清单（中途失败 moonsage uninstall 也撤得掉）
	version, err := checkLayout(l)
	if err != nil {
		return 1, step("1 步（核安装包）", err)
	}
	e.say("桌面用户 uid %d、组 %d；安装包 %s", uid, gid, version)
	if !fresh {
		if err := noteWritten(p, l); err != nil {
			return 1, step("1 步（记清单）", err)
		}
	}

	// 2. desktop.json：先写它、再动 moonsaged（moonsaged 只重启一次）。它所在的 /etc/moonsage 设成 0711（107：原来 0700，
	// App 不提权跑的 --check 进不去）；设之前逐项核目录里现有的，带秘密的别人读得了、有没列过的就拒，什么都不改
	etcDir := filepath.Dir(l.DesktopJSON)
	tighten, err := checkEtc(etcDir, l.RootUID)
	if err != nil {
		return 1, step("2 步（核 "+etcDir+" 里的东西）", err)
	}
	for _, d := range tighten { // 钩子目录 0755 这种（ThinkPad 上就是）：钩子可能带秘密，0711 以后别人进得去，先收紧
		was, err := tightenDir(d, l.RootUID)
		if err != nil {
			return 1, step("2 步（"+d+" 收紧成 0700）", err)
		}
		e.say("%s 收紧成了 0700（原来 %v：钩子可能带秘密，%s 改成 0711 以后别人进得去）", d, was, etcDir)
	}
	want := []string{desk.Defaults[0]}
	if unitLoaded(ctx, e, "clash-verge-service.service") {
		want = append(want, desk.Defaults[1])
	}
	_, hadDesktop := os.Lstat(l.DesktopJSON)
	changed, err := writeIfChanged(l.DesktopJSON, desk.Marshal(want), 0o644)
	if err != nil {
		return 1, step("2 步（写 desktop.json）", err)
	}
	// 新设备这一次新写的 desktop.json：第 3 步失败时还没有清单记它（登记失败时 doEnroll 用自己那份清单退回），删掉，
	// 不然留个没人认的标记，以后在这台装 moonsaged 会直接按电脑版起来（审查一轮低 7）
	dropNew := func() {
		if fresh && hadDesktop != nil {
			if err := os.Remove(l.DesktopJSON); err == nil {
				e.say("删了这次新写的 %s（这一步没装成）", l.DesktopJSON)
			}
			if err := closeEtc(etcDir); err != nil {
				e.say("%s 改不回 0700：%v", etcDir, err)
			}
		}
	}
	if changed {
		e.say("写了 %s：断网保护认内核的 cgroup %s", l.DesktopJSON, strings.Join(want, "、"))
	}
	if opened, err := openEtc(etcDir, l.RootUID); err != nil {
		dropNew()
		return 1, step("2 步（"+etcDir+" 设成 0711）", err)
	} else if opened {
		e.say("%s 设成了 0711（只给进、不给列）：App 不提权也读得到 desktop.json", etcDir)
	}

	// 3. moonsaged
	pending := false
	switch {
	case fresh:
		e.say("这台还没装过 moonsaged：放程序（安装脚本 --no-setup），再当新设备登记")
		if out, err := e.runFor(ctx, 20*time.Minute, "sh", filepath.Join(l.Pkg, "moonsage-install.sh"), "--no-setup"); err != nil {
			dropNew()
			return 1, step("3 步（装 moonsaged）", fmt.Errorf("%v %s", err, lastLine(out)))
		}
		enr := o.Enroll
		if enr == nil {
			enr = LinuxEnroll
		}
		name := o.Name
		if name == "" {
			h, _ := os.Hostname()
			name = enroll.DefaultName(h)
		}
		if _, err := enr(ctx, e, EnrollOpts{Front: o.Front, Name: name, Panel: o.Panel, Offline: o.Offline, Version: version}); err != nil {
			dropNew()
			return 1, step("3 步（新设备登记）", err)
		}
		pending = true
		e.say("新设备登记发出了：在已连内网的设备上批准（App 从控制口看）")
		if err := noteWritten(p, l); err != nil {
			return 1, step("3 步（记清单）", err)
		}
	default:
		inst := installedVersion(ctx, e, p)
		if replaceDaemon(version, inst) {
			e.say("moonsaged %s 换成包里的 %s（再跑安装脚本，重启一次）", orNone(inst), version)
			if out, err := e.runFor(ctx, 20*time.Minute, "sh", filepath.Join(l.Pkg, "moonsage-install.sh")); err != nil {
				return 1, step("3 步（升级 moonsaged）", fmt.Errorf("%v %s", err, lastLine(out)))
			}
		} else {
			e.say("moonsaged %s 和包里的 %s 一样或更新：不动程序", orNone(inst), version)
			if changed {
				if _, err := e.systemctl(ctx, "restart", UnitMain); err != nil {
					return 1, step("3 步（重启 moonsaged，读新的 desktop.json）", err)
				}
				e.say("重启了 moonsaged（读新的 desktop.json：断网保护、控制口给 sudo 组）")
			}
		}
	}

	// 4. 开机单元：只 enable 不起（现在起会拿第一档盖掉 moonsaged 的完整表，审查二轮中 3）
	wrote, err := writeIfChanged(p.Unit(BootUnit), []byte(BootUnitText(p)), 0o644)
	if err == nil && wrote {
		_, err = e.systemctl(ctx, "daemon-reload")
	}
	if err == nil && unitFileState(ctx, e, BootUnit) != "enabled" {
		_, err = e.systemctl(ctx, "enable", BootUnit)
		if err == nil {
			e.say("开机单元 %s 装好、enable 了（下次开机起，不现在起）", BootUnit)
		}
	}
	if err != nil {
		return 1, step("4 步（开机单元 "+BootUnit+"）", err)
	}

	// 5. 特权服务：比对，没变就跳过（上游安装器一进来就停服务，每跑一次 TUN 就断一下）
	if same, why := serviceUpToDate(ctx, e, l, gid); same {
		e.say("特权服务没变：不重装")
		// 108：没变也要在跑。服务被停掉时 App 弹「需要更新系统服务」→「修复服务」走的就是这里，不起回来等于点了没用
		if err := ensureServiceRunning(ctx, e); err != nil {
			return 1, step("5 步（起特权服务 "+ServiceUnit+"）", err)
		}
	} else {
		e.say("装特权服务（%s）", why)
		envv := []string{"PATH=/usr/sbin:/usr/bin:/sbin:/bin", "CLASH_VERGE_SERVICE_GID=" + strconv.Itoa(gid)}
		out, err := e.runEnv(ctx, envv, l.ServiceInstall, "--install-service", "--install-core", l.CoreBin)
		if err != nil {
			return 1, step("5 步（装特权服务）", fmt.Errorf("%v %s", err, lastLine(out)))
		}
	}

	// 6. 清单里记着的都在；/etc/moonsage 还是 0711（升级再跑的安装脚本不该改它）。etc_opened 没了（旧版 moonsage 存过清单，
	// 它不认这个键）就补记，不为它退 1：卸载照 Written 里的 desktop.json 也会改回 0700
	if m, err := loadManifest(p.Manifest()); err == nil {
		for _, w := range []string{l.DesktopJSON, p.Unit(BootUnit)} {
			if !contains(m.Written, w) || !exists(w) {
				return 1, step("6 步（核清单）", fmt.Errorf("%s 没记进清单或不在", w))
			}
		}
		if !m.EtcOpened {
			if err := noteWritten(p, l); err != nil {
				return 1, step("6 步（补记清单）", err)
			}
		}
	}
	if mode, err := etcMode(etcDir); err != nil || mode != EtcOpenMode {
		return 1, step("6 步（核 "+etcDir+"）", fmt.Errorf("不是 0711（%v %v）", mode, err))
	}
	if pending || Pending(p) { // 登记还没批准时重跑：照样「只差批准」
		e.say("都装好了，只差批准")
		return 3, nil
	}
	e.say("都装好了")
	return 0, nil
}

func contains(ss []string, s string) bool {
	for _, x := range ss {
		if x == s {
			return true
		}
	}
	return false
}

// desktopUser 认桌面用户：PKEXEC_UID（App 经 pkexec 起）优先，再 SUDO_UID（终端里 sudo）；都没有、不是数、是 0 都不猜（审查二轮低 8）。
// pkexec 下 HOME、工作目录都是 /root、没有 SUDO_USER（P11）：不找任何用户目录。回 uid 和它的主组。
func desktopUser(getenv func(string) string) (int, int, error) {
	s := getenv("PKEXEC_UID")
	if s == "" {
		s = getenv("SUDO_UID")
	}
	uid, err := strconv.Atoi(s)
	if s == "" || err != nil || uid <= 0 {
		return 0, 0, errors.New("认不出桌面用户（要经 pkexec 起，或在终端里 sudo；PKEXEC_UID、SUDO_UID 都没有或是 0）")
	}
	u, err := user.LookupId(strconv.Itoa(uid))
	if err != nil {
		return 0, 0, fmt.Errorf("认不出桌面用户 uid %d：%v", uid, err)
	}
	gid, err := strconv.Atoi(u.Gid)
	if err != nil {
		return 0, 0, fmt.Errorf("uid %d 的主组读不懂：%v", uid, err)
	}
	return uid, gid, nil
}

// checkLayout 核固定路径：属主是 root、组和别人不可写（文件和它所在的目录）；包里该有的都在、SHA256SUMS 整份对得上。回包的版本。
func checkLayout(l DesktopLayout) (string, error) {
	paths := []string{l.ServiceInstall, l.ServiceBin, l.CoreBin, filepath.Join(l.Pkg, "SHA256SUMS")}
	for _, f := range pkgFiles {
		paths = append(paths, filepath.Join(l.Pkg, f))
	}
	dirs := map[string]bool{}
	for _, f := range paths {
		if err := rootOnly(f, l.RootUID, false); err != nil {
			return "", err
		}
		dirs[filepath.Dir(f)] = true
	}
	// 每个文件所在的目录往上逐级核到 / 都要 root 所有、组和别人不可写（同上游安装器的 require_root_owned_chain，审查一轮低 3）。
	// 题里核到挪去的根（ChainTop）为止：再往上是跑测试的机器自己的目录
	top := l.ChainTop
	if top == "" {
		top = "/"
	}
	checked := map[string]bool{}
	for d := range dirs {
		for dir := d; ; dir = filepath.Dir(dir) {
			if !checked[dir] {
				checked[dir] = true
				if err := rootOnly(dir, l.RootUID, true); err != nil {
					return "", err
				}
			}
			if dir == top || dir == filepath.Dir(dir) {
				break
			}
		}
	}
	sums, err := os.ReadFile(filepath.Join(l.Pkg, "SHA256SUMS"))
	if err != nil {
		return "", err
	}
	listed := map[string]bool{}
	sc := bufio.NewScanner(bytes.NewReader(sums))
	for sc.Scan() {
		f := strings.Fields(sc.Text())
		if len(f) != 2 {
			continue
		}
		name := strings.TrimPrefix(f[1], "*")
		if strings.ContainsAny(name, "/\\") || name == ".." {
			return "", fmt.Errorf("SHA256SUMS 里有带路径的项：%s", name)
		}
		listed[name] = true
		got, err := fileSum(filepath.Join(l.Pkg, name))
		if err != nil {
			return "", fmt.Errorf("SHA256SUMS 列着的 %s 读不了：%v", name, err)
		}
		if got != f[0] {
			return "", fmt.Errorf("安装包里的 %s 和 SHA256SUMS 对不上（坏了或被换了）", name)
		}
	}
	for _, f := range pkgFiles {
		if !listed[f] {
			return "", fmt.Errorf("SHA256SUMS 里没列 %s", f)
		}
	}
	v, err := os.ReadFile(filepath.Join(l.Pkg, "VERSION"))
	if err != nil {
		return "", err
	}
	return strings.TrimSpace(string(v)), nil
}

// rootOnly：属主是 uid、组和别人不可写；不跟链接（Lstat）；文件要是普通文件，目录要是目录。
func rootOnly(path string, uid int, dir bool) error {
	fi, err := os.Lstat(path)
	switch {
	case err != nil:
		return err
	case dir && !fi.IsDir(), !dir && !fi.Mode().IsRegular():
		return fmt.Errorf("%s 不是普通的%s", path, map[bool]string{true: "目录", false: "文件"}[dir])
	case fileUID(fi) != uid:
		return fmt.Errorf("%s 的属主是 uid %d，不是 root", path, fileUID(fi))
	case fi.Mode().Perm()&0o022 != 0:
		return fmt.Errorf("%s 组或别人能写（%v）", path, fi.Mode().Perm())
	}
	return nil
}

func fileSum(path string) (string, error) {
	f, err := os.Open(path)
	if err != nil {
		return "", err
	}
	defer f.Close()
	h := sha256.New()
	if _, err := io.Copy(h, f); err != nil {
		return "", err
	}
	return hex.EncodeToString(h.Sum(nil)), nil
}

// noteWritten 把 desktop.json、开机单元记进清单的 Written，/etc/moonsage 要改成 0711 也记上（EtcOpened，107）：
// 同 8.1「先记清单再动手」。
func noteWritten(p Paths, l DesktopLayout) error {
	m, err := loadManifest(p.Manifest())
	if err != nil {
		return err
	}
	n, opened := len(m.Written), m.EtcOpened
	for _, w := range []string{l.DesktopJSON, p.Unit(BootUnit)} {
		if !contains(m.Written, w) {
			m.Written = append(m.Written, w)
		}
	}
	m.EtcOpened = true
	if len(m.Written) == n && opened {
		return nil
	}
	return saveManifest(p.Manifest(), m)
}

// writeIfChanged 内容不一样才写（原子写）；回写没写。
func writeIfChanged(path string, b []byte, mode os.FileMode) (bool, error) {
	if old, fi, err := readRegular(path, int64(len(b))+1); err == nil && bytes.Equal(old, b) && fi.Mode().Perm() == mode {
		return false, nil
	}
	return true, writeAtomic(path, b, mode) // 不是普通文件（链接、FIFO）也照写：改名换掉它，不往里写
}

func showProp(ctx context.Context, e *Env, prop, unit string) string {
	out, _ := e.run(ctx, "systemctl", "show", "-p", prop, "--value", unit)
	return strings.TrimSpace(string(out))
}

func unitLoaded(ctx context.Context, e *Env, unit string) bool {
	return showProp(ctx, e, "LoadState", unit) == "loaded"
}

func unitFileState(ctx context.Context, e *Env, unit string) string {
	return showProp(ctx, e, "UnitFileState", unit)
}

// installedVersion 是装着的 moonsaged 的版本（没装是空）。
func installedVersion(ctx context.Context, e *Env, p Paths) string {
	if !exists(p.Sbin) {
		return ""
	}
	out, err := e.run(ctx, p.Sbin, "-version")
	if err != nil {
		return ""
	}
	return strings.TrimSpace(string(out))
}

// replaceDaemon：要不要把装着的 moonsaged（inst）换成包里的（pkg）。主线 11-20 定：
//   - 读不出装着的版本：当旧的，换；
//   - 整串一样：不动；
//   - 「-」前面的数字比装着的小：不降级；
//   - 数字比装着的大，或者数字一样、整串不同（换了提交的新构建，比如 ThinkPad 的 0.6.0-61e2735 对包里的 0.6.0-xxxx）：换。
//   - 包里的版本读不懂：不动（宁可不换，也不拿认不出的东西盖掉装着的）。
func replaceDaemon(pkg, inst string) bool {
	if inst == "" {
		return true
	}
	if pkg == inst {
		return false
	}
	num := func(s string) []int {
		s, _, _ = strings.Cut(s, "-")
		var out []int
		for _, x := range strings.Split(s, ".") {
			n, err := strconv.Atoi(x)
			if err != nil {
				return nil
			}
			out = append(out, n)
		}
		return out
	}
	x, y := num(pkg), num(inst)
	if x == nil {
		return false
	}
	if y == nil {
		return true
	}
	for i := 0; i < len(x) || i < len(y); i++ {
		var p, q int
		if i < len(x) {
			p = x[i]
		}
		if i < len(y) {
			q = y[i]
		}
		if p != q {
			return p > q
		}
	}
	return true // 数字一样、整串不同：换成包里的
}

func orNone(s string) string {
	if s == "" {
		return "（没装）"
	}
	return s
}

// serviceUpToDate：特权服务装好的那份和包里的一样——服务程序、内核的 sha256，单元里的 ExecStart=、Group= 两行（92a 只比这两行：
// 单元模板在 App 仓库，渲染不出一字不差的全文；复看低 3）。回一样不一样、不一样的话是哪样。
func serviceUpToDate(ctx context.Context, e *Env, l DesktopLayout, gid int) (bool, string) {
	for _, pair := range [][3]string{
		{filepath.Join(l.ServiceState, "bin", "moonsage-service"), l.ServiceBin, "服务程序"},
		{filepath.Join(l.ServiceState, "cores", filepath.Base(l.CoreBin)), l.CoreBin, "内核"},
	} {
		a, err1 := fileSum(pair[0])
		b, err2 := fileSum(pair[1])
		if err1 != nil || err2 != nil || a != b {
			return false, pair[2] + "没装或和包里的不一样"
		}
	}
	unit, err := os.ReadFile(e.Paths.Unit(ServiceUnit))
	if err != nil {
		return false, "单元没装"
	}
	execLine, group := "", ""
	for _, line := range strings.Split(string(unit), "\n") {
		line = strings.TrimSpace(line)
		if v, ok := strings.CutPrefix(line, "ExecStart="); ok {
			execLine = strings.TrimSpace(v)
		}
		if v, ok := strings.CutPrefix(line, "Group="); ok {
			group = strings.TrimSpace(v)
		}
	}
	if execLine != filepath.Join(l.ServiceState, "bin", "moonsage-service") {
		return false, "单元的 ExecStart 不对"
	}
	if group != strconv.Itoa(gid) {
		if g, err := user.LookupGroupId(strconv.Itoa(gid)); err != nil || group != g.Name {
			return false, "单元的 Group 不是桌面用户的主组"
		}
	}
	if !unitLoaded(ctx, e, ServiceUnit) {
		return false, "单元没加载"
	}
	return true, ""
}

// ensureServiceRunning（108）：特权服务没重装时，单元 disabled 的 enable（不带 --now，同开机单元；masked 这类是人有意为之，不碰），
// is-active 明确说没在跑（同 stopped：inactive、failed、unknown）就起它；failed 先 reset-failed（Restart=always 撞了起动限次时
// 直接 start 会被拒）。用 start 不用 restart：判完到调用之间它自己起来了，start 是空操作，restart 会断一下 TUN。在跑时什么都不调。
func ensureServiceRunning(ctx context.Context, e *Env) error {
	if unitFileState(ctx, e, ServiceUnit) == "disabled" {
		if out, err := e.systemctl(ctx, "enable", ServiceUnit); err != nil {
			return fmt.Errorf("enable：%v %s", err, lastLine([]byte(out)))
		}
		e.say("特权服务的单元原来是 disabled：enable 了（开机自己起）")
	}
	act, _ := e.systemctl(ctx, "is-active", ServiceUnit) // 没在跑时退非 0，看输出不看 err
	state := strings.TrimSpace(firstLine(act))
	if !stopped(act) {
		return nil
	}
	if state == "failed" {
		e.systemctl(ctx, "reset-failed", ServiceUnit) // 失败也照样试 start，起不来由 start 报
	}
	if out, err := e.systemctl(ctx, "start", ServiceUnit); err != nil {
		return fmt.Errorf("它停着（%s），start 失败：%v %s", state, err, lastLine([]byte(out)))
	}
	e.say("特权服务停着（%s）：起回来了", state)
	return nil
}

func lastLine(b []byte) string {
	s := strings.TrimSpace(string(b))
	if i := strings.LastIndexByte(s, '\n'); i >= 0 {
		s = s[i+1:]
	}
	return s
}

// runFor 跑一条最多等 d 的命令（安装脚本装 AmneziaWG 要跑 apt，15 秒不够）。
func (e *Env) runFor(ctx context.Context, d time.Duration, name string, args ...string) ([]byte, error) {
	if e.Run != nil {
		return e.Run(ctx, name, args...)
	}
	return awgext.Within(d)(ctx, name, args...)
}

// runEnv 用给定的整份环境跑一条命令（env -i 以后只剩这几个），最多 5 分钟。子进程的退出码不原样交出去：失败一律回错。
func (e *Env) runEnv(ctx context.Context, env []string, name string, args ...string) ([]byte, error) {
	ctx, cancel := context.WithTimeout(ctx, 5*time.Minute)
	defer cancel()
	c := exec.CommandContext(ctx, name, args...)
	c.Env = env
	c.Dir = "/"
	return c.CombinedOutput()
}

// DesktopCheck 是 desktop-setup --check：只核、不改、不要 root。只读普通用户读得到的；一行一个「键=值」，键名写死；
// 要告诉用户的另起一行、以「! 」打头。退出码 0 不用做、4 要做、1 核不了（包里的东西读不了）。
func DesktopCheck(ctx context.Context, e *Env, l DesktopLayout) int {
	p := e.Paths
	v, err := os.ReadFile(filepath.Join(l.Pkg, "VERSION"))
	if err != nil {
		fmt.Fprintln(e.Out, "! 读不了安装包里的 VERSION："+err.Error())
		return 1
	}
	pkg := strings.TrimSpace(string(v))
	inst := installedVersion(ctx, e, p)
	d := desk.ReadAs(l.DesktopJSON, l.RootUID)
	// 确定不在才是 no；进不了目录、打不开（107：/etc/moonsage 还是 0700）报 unknown，不进 todo，App 照「不用做」、把「!」那行给人看
	perr := probeDesktop(l.DesktopJSON)
	dState := "no"
	switch {
	case perr != nil && !errors.Is(perr, fs.ErrNotExist):
		dState = "unknown"
	case d.Present && d.Problem != "":
		dState = "bad"
	case d.Present:
		dState = "yes"
	}
	boot := unitLoaded(ctx, e, BootUnit) && unitFileState(ctx, e, BootUnit) == "enabled"
	svc := unitLoaded(ctx, e, ServiceUnit)
	verge := unitLoaded(ctx, e, "clash-verge-service.service")
	want := []string{desk.Defaults[0]}
	if verge {
		want = append(want, desk.Defaults[1])
	}
	var todo, notes []string
	if replaceDaemon(pkg, inst) {
		todo = append(todo, "moonsaged")
	}
	if dState != "unknown" && (dState != "yes" || strings.Join(d.CoreCgroups, ",") != strings.Join(want, ",")) {
		todo = append(todo, "desktop")
	}
	if !boot {
		todo = append(todo, "boot_unit")
	}
	if !svc {
		todo = append(todo, "service")
	}
	if dState == "unknown" {
		notes = append(notes, "读不到 "+l.DesktopJSON+"："+errText(perr)+"（它所在的目录普通用户进不去：在终端里 sudo moonsage desktop-setup 重跑一次设置）")
	}
	if dState == "bad" {
		notes = append(notes, l.DesktopJSON+" 读不懂（"+d.Problem+"）：重跑一遍设置会重写它")
	}
	yn := func(b bool) string { return map[bool]string{true: "yes", false: "no"}[b] }
	inst2 := inst
	if inst2 == "" {
		inst2 = "none"
	}
	fmt.Fprintf(e.Out, "moonsaged=%s\npackage=%s\ndesktop=%s\nboot_unit=%s\nservice=%s\nverge_service=%s\ntodo=%s\n",
		inst2, pkg, dState, yn(boot), yn(svc), yn(verge), strings.Join(todo, ","))
	for _, n := range notes {
		fmt.Fprintln(e.Out, "! "+n)
	}
	if len(todo) > 0 {
		return 4
	}
	return 0
}

// errText 是错误里给人看的那段（PathError 只要原因，路径前面已经说了）。
func errText(err error) string {
	var pe *fs.PathError
	if errors.As(err, &pe) {
		return pe.Err.Error()
	}
	return err.Error()
}
