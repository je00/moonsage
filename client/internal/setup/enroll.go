package setup

import (
	"bufio"
	"bytes"
	"context"
	"crypto/rand"
	"errors"
	"fmt"
	"io"
	"moonsage/client/internal/asadmin"
	"os"
	"path/filepath"
	"strings"
	"time"

	"moonsage/client/internal/enroll"
)

// 新设备登记（设计 7.4，Z8e）：sudo moonsage enroll 生成钥匙、把 moonsaged 装成「待登记」的服务；
// 等批准、问前门、拼配置由 moonsaged 的登记模式做（internal/enroll）。装法和 import 一样（同一套清单、卸载），
// 只是没有旧配置可合，AWG 配置等档案到了由 moonsaged 写（清单里先记下它，中途卸载也删得到）。

// EnrollOpts 是 moonsage enroll 的参数。
type EnrollOpts struct {
	Name, Front, Panel string
	TestCAFile         string // 只给测试机用（同 moonsaged.json 的 test_ca_file）
	Container          bool   // Linux 容器里只写配置，入口脚本起 moonsaged
	New                bool   // 作废手上的登记，换新钥匙、新令牌
	Offline            bool   // 等本地档案文件，配对地址为空
	Version            string
	Rand               io.Reader        // 空就用 crypto/rand
	Now                func() time.Time // 空就用 time.Now
}

// EnrollState 是登记状态的位置（moonsaged 的状态目录里）。
func (p Paths) EnrollState() string { return filepath.Join(p.State, enroll.StateFile) }

// pendingEnroll：装成了待登记、还没取到档案（有清单、有登记状态）。
// Pending：装成了待登记（moonsage enroll 生成过登记码、还没登记成）。
func Pending(p Paths) bool { return pendingEnroll(p) }

func pendingEnroll(p Paths) bool {
	return exists(p.Manifest()) && exists(p.EnrollState())
}

func (o EnrollOpts) now() time.Time {
	if o.Now != nil {
		return o.Now()
	}
	return time.Now()
}

func (o EnrollOpts) rand() io.Reader {
	if o.Rand != nil {
		return o.Rand
	}
	return rand.Reader
}

// MacEnroll 是 macOS 上的 moonsage enroll。
func MacEnroll(ctx context.Context, e *Env, o EnrollOpts) (*enroll.State, error) {
	return doEnroll(ctx, e, o, enrollMac{})
}

// LinuxEnroll 是 Linux 上的 moonsage enroll。
func LinuxEnroll(ctx context.Context, e *Env, o EnrollOpts) (*enroll.State, error) {
	if o.Container {
		return doEnroll(ctx, e, o, enrollContainer{})
	}
	return doEnroll(ctx, e, o, enrollLinux{})
}

// enrollPlatform 是两个平台不一样的那几步。
type enrollPlatform interface {
	checkFree(ctx context.Context, e *Env) error
	iface() string
	planned(p Paths) []string
	config(p Paths, testCA string) ([]byte, error)
	start(ctx context.Context, e *Env, m *Manifest) error
}

func doEnroll(ctx context.Context, e *Env, o EnrollOpts, pf enrollPlatform) (*enroll.State, error) {
	p := e.Paths
	if err := e.needRoot(); err != nil {
		return nil, err
	}
	if o.Offline && o.Front != "" {
		return nil, errors.New("--offline 和 --front 二选一")
	}
	now := o.now()
	if pendingEnroll(p) {
		return reEnroll(e, o, now)
	}
	if m, err := loadManifest(p.Manifest()); err == nil {
		return nil, fmt.Errorf("已经装过了（%s，节点 %s）；要重来先 "+asadmin.Cmd("uninstall"), m.At.Local().Format("2006-01-02 15:04"), m.Node)
	}
	if !o.Offline {
		if err := enroll.CheckFront(o.Front); err != nil {
			return nil, err
		}
	}
	// 先核参数、生成钥匙，再动磁盘：核不过什么都不写
	st, err := enroll.NewState(o.rand(), o.Name, o.Front, o.Panel, p.Conf(), now)
	if err != nil {
		return nil, err
	}
	if err := pf.checkFree(ctx, e); err != nil {
		return nil, err
	}
	cfg, err := pf.config(p, o.TestCAFile)
	if err != nil {
		return nil, err
	}
	_, container := pf.(enrollContainer)
	m := &Manifest{Schema: 1, At: now, Iface: pf.iface(), Version: o.Version, Written: pf.planned(p), Container: container}
	if fs, err := fileState(p.Hosts); err == nil {
		m.Hosts = fs
	}
	for _, b := range []string{p.Bin, p.Sbin, p.Lib} {
		if !container && exists(b) {
			m.Binaries = append(m.Binaries, b)
		}
	}
	if err := saveManifest(p.Manifest(), m); err != nil {
		return nil, fmt.Errorf("写不了清单：%w", err)
	}
	fail := func(err error) (*enroll.State, error) {
		e.say("装到一半出错（%v），退回原样", err)
		q := *e
		q.Out = io.Discard
		if uerr := uninstallFor(ctx, &q, m, pf); uerr != nil {
			e.say("退回时也出错：%v", uerr)
		}
		return nil, err
	}
	if err := os.MkdirAll(p.Etc, 0o755); err != nil {
		return fail(err)
	}
	if err := m.writeFile(p.Config(), cfg, 0o600); err != nil {
		return fail(err)
	}
	if err := copyTestCA(m, p, pf, o.TestCAFile); err != nil {
		return fail(err)
	}
	if err := enroll.Save(p.EnrollState(), st); err != nil {
		return fail(err)
	}
	if !exists(p.HooksDir()) {
		if err := os.MkdirAll(p.HooksDir(), 0o755); err != nil {
			return fail(err)
		}
	}
	if err := saveManifest(p.Manifest(), m); err != nil {
		return fail(err)
	}
	if err := pf.start(ctx, e, m); err != nil {
		return fail(err)
	}
	if container {
		e.say("容器配置已保存，moonsaged 启动后进入待登记")
	} else if st.Front == "" {
		e.say("已装成待登记（开机自启）：moonsaged 等待导入离线档案")
	} else {
		e.say("已装成待登记（开机自启）：moonsaged 每 %d 秒问一次前门 %s，批准了自动连上", int(enroll.PollEvery/time.Second), st.Front)
	}
	return st, nil
}

// errNotPending：盘上没有登记状态——moonsaged 已经登记成了、转成平常模式（或者这台是 import 装的）。
// 重来、撤销都不动它（审查 11-17）：建一份新的登记状态，下次重启 moonsaged 又进登记模式，内网起不来。
var errNotPending = errors.New("这台不在待登记（已经登记成了、或是 import 装的），不改；要重新登记：先 " + asadmin.Cmd("uninstall") + "，再 " + asadmin.Cmd("enroll"))

// reEnroll：已经装成待登记。码还有效、没要换的，就还是这一份；不然换新钥匙、新令牌（设备名、前门、面板没给新的照旧）。
// 读、判、写都在登记状态的锁里（moonsaged 登记成、作废也在这把锁里）：登记成了就拒，不会再建一份。
func reEnroll(e *Env, o EnrollOpts, now time.Time) (*enroll.State, error) {
	p := e.Paths
	var out *enroll.State
	var said []string
	err := enroll.Locked(p.EnrollState(), func(tx *enroll.Tx) error {
		cur, err := tx.Load()
		if os.IsNotExist(err) {
			return errNotPending
		}
		if err != nil {
			return err
		}
		name, front, panel := pick(o.Name, cur.Name), pick(o.Front, cur.Front), pick(o.Panel, cur.Panel)
		if o.Offline {
			front = ""
		}
		same := name == cur.Name && front == cur.Front && panel == cur.Panel
		if !o.New && cur.Phase == enroll.Waiting && exists(p.Profile()) {
			// 批准了、档案取到了，moonsaged 正在写配置：不拿这份去换新的（批准就白费了），也不再给码（令牌用掉了）
			return errors.New("已经批准了，moonsaged 正在写配置：过几秒看 moonsage status；一直没好再 " + asadmin.Cmd("enroll --new") + " 重来")
		}
		if !o.New && same && cur.Phase == enroll.Waiting && cur.Code() != "" && now.Before(cur.CodeExpires()) {
			out = cur
			said = append(said, fmt.Sprintf("已经在等批准（%s 生成），还是这个登记码", cur.Created.Local().Format("15:04:05")))
			return nil
		}
		st, err := enroll.NewState(o.rand(), name, front, panel, cur.ConfPath, now)
		if err != nil {
			return err
		}
		// 先删上一份取到、没用上的档案和没写完的配置，再存新登记（都在锁里，moonsaged 读不到一新一旧）
		dropped, err := dropUnfinished(p, cur.ConfPath)
		if err != nil {
			return err
		}
		if err := tx.Save(st); err != nil {
			return err
		}
		out = st
		if dropped {
			said = append(said, droppedNote)
		}
		if cur.Phase == enroll.Waiting && cur.Code() != "" {
			said = append(said, "生成了新的登记码，旧的作废（旧钥匙已删）")
		} else {
			said = append(said, "生成了新的登记码")
		}
		return nil
	})
	if err != nil {
		return nil, err
	}
	for _, l := range said {
		e.say("%s", l)
	}
	return out, nil
}

func pick(given, cur string) string {
	if given != "" {
		return given
	}
	return cur
}

// EnrollCancel 是 moonsage enroll cancel：删钥匙、令牌，状态记成已撤销；服务留着，还是待登记。全部退回用 uninstall。
// 在登记状态的锁里先写「已撤销」，写成了再删取到的档案、没写完的配置；读不了、写不进就整体失败，什么都不删。
// 登记已经成了（盘上没有登记状态）就拒。
func EnrollCancel(e *Env) (*enroll.State, error) {
	if err := e.needRoot(); err != nil {
		return nil, err
	}
	if !exists(e.Paths.Manifest()) {
		return nil, errors.New("这台没在登记（没有 moonsage enroll 装的待登记服务）")
	}
	var out *enroll.State
	var dropped bool
	err := enroll.Locked(e.Paths.EnrollState(), func(tx *enroll.Tx) error {
		s, err := tx.Load()
		if os.IsNotExist(err) {
			return errNotPending
		}
		if err != nil {
			return err
		}
		s.Wipe(enroll.Cancelled, "用户撤销")
		if err := tx.Save(s); err != nil {
			return err
		}
		out = s
		dropped, err = dropUnfinished(e.Paths, s.ConfPath)
		return err
	})
	if err != nil {
		return nil, err
	}
	if dropped {
		e.say("%s", droppedNote)
	}
	return out, nil
}

const droppedNote = "删了上一份登记取到、还没用上的档案和没写完的配置（配不上新钥匙）"

// dropUnfinished：待登记时盘上要是有档案、AWG 配置，那是上一份登记取到了、还没登记成的（令牌已经用掉，
// 配置里是旧私钥）：重来、撤销时在锁里删掉，免得 moonsaged 拿旧档案配新私钥、撤销后旧私钥留在盘上。
func dropUnfinished(p Paths, conf string) (bool, error) {
	dropped := false
	for _, f := range []string{p.Profile(), conf} {
		if f == "" {
			continue
		}
		err := os.Remove(f)
		if err == nil {
			dropped = true
		} else if !os.IsNotExist(err) {
			return dropped, fmt.Errorf("删不掉上一份登记没用上的 %s：%w", f, err)
		}
	}
	return dropped, nil
}

// NoteNode 登记成了以后把节点名记进清单（moonsaged 的登记模式调；节点名以档案为准）。
func NoteNode(stateDir, node string) error {
	path := filepath.Join(stateDir, "install.json")
	m, err := loadManifest(path)
	if err != nil {
		return err
	}
	m.Node = node
	return saveManifest(path, m)
}

// dropPending：import 接手一台待登记的（第一节 9）：先作废登记（删钥匙、令牌、待登记的服务），再照常装。
func dropPending(ctx context.Context, e *Env, pf enrollPlatform) error {
	m, err := loadManifest(e.Paths.Manifest())
	if err != nil {
		return err
	}
	e.say("这台在待登记（moonsage enroll 生成过登记码）：先作废登记、删掉它的钥匙，再导入")
	q := *e
	q.Out = &problemsOnly{w: e.Out}     // 卸载的过程不印；✗、! 那几行（比如 WFP 撤不掉和手工撤法）照印（Z9c 第二轮审查低 2 顺带）
	return uninstallFor(ctx, &q, m, pf) // 按平台：Windows 上是停服务、撤 WFP（不是 launchd）
}

// problemsOnly 只把以 ✗、! 开头（去掉前面的空格）的整行写给 w，别的丢掉。
type problemsOnly struct {
	w   io.Writer
	buf []byte
}

func (p *problemsOnly) Write(b []byte) (int, error) {
	p.buf = append(p.buf, b...)
	for {
		i := bytes.IndexByte(p.buf, '\n')
		if i < 0 {
			return len(b), nil
		}
		line := p.buf[:i+1]
		if t := bytes.TrimLeft(line, " "); bytes.HasPrefix(t, []byte("✗")) || bytes.HasPrefix(t, []byte("!")) {
			p.w.Write(line)
		}
		p.buf = p.buf[i+1:]
	}
}

func uninstallFor(ctx context.Context, e *Env, m *Manifest, pf enrollPlatform) error {
	switch pf.(type) {
	case enrollMac:
		return macUninstall(ctx, e, m, false)
	case enrollWin:
		return winUninstall(ctx, e, m, false)
	}
	return uninstall(ctx, e, m, false)
}

type enrollMac struct{}

func (enrollMac) checkFree(_ context.Context, e *Env) error { return CheckFreeMac(e.Paths) }
func (enrollMac) iface() string                             { return MacIface }
func (enrollMac) planned(p Paths) []string                  { return macPlannedWrites(p) }
func (enrollMac) config(p Paths, testCA string) ([]byte, error) {
	return macDaemonConfig(p, testCA)
}
func (enrollMac) start(ctx context.Context, e *Env, m *Manifest) error {
	if err := m.writeFile(e.Paths.Plist(), []byte(LaunchdPlist(e.Paths)), 0o644); err != nil {
		return err
	}
	if err := saveManifest(e.Paths.Manifest(), m); err != nil {
		return err
	}
	return bootstrap(ctx, e)
}

type enrollLinux struct{}

// checkFree：面板 Linux 节点脚本装的旧 AWG（sk-awg-*）在的话，该用 import 接过来，不另登记一个节点。
func (enrollLinux) checkFree(ctx context.Context, e *Env) error {
	for _, op := range OldProfiles {
		u := e.unitState(ctx, OldUnit(op))
		if exists(filepath.Join(e.Paths.AWGDir, OldIface(op)+".conf")) || u.Enabled == "enabled" || u.Active {
			return fmt.Errorf("这台已经有面板 Linux 节点脚本装的 AWG（%s）：用 "+asadmin.Cmd("import")+" 把它接过来，不另登记", OldIface(op))
		}
	}
	return CheckFree(e.Paths)
}
func (enrollLinux) iface() string            { return Iface }
func (enrollLinux) planned(p Paths) []string { return plannedWrites(p) }
func (enrollLinux) config(p Paths, testCA string) ([]byte, error) {
	return daemonConfig(p, testCA)
}
func (enrollLinux) start(ctx context.Context, e *Env, m *Manifest) error {
	for name, text := range Units(e.Paths) {
		if err := m.writeFile(e.Paths.Unit(name), []byte(text), 0o644); err != nil {
			return err
		}
	}
	if err := saveManifest(e.Paths.Manifest(), m); err != nil {
		return err
	}
	if _, err := e.systemctl(ctx, "daemon-reload"); err != nil {
		return fmt.Errorf("systemctl daemon-reload：%w", err)
	}
	if _, err := e.systemctl(ctx, "enable", "--now", UnitGuard, UnitMain); err != nil {
		return fmt.Errorf("起 %s：%w", UnitMain, err)
	}
	return nil
}

type enrollContainer struct{ enrollLinux }

func (enrollContainer) checkFree(_ context.Context, e *Env) error    { return CheckFree(e.Paths) }
func (enrollContainer) planned(p Paths) []string                     { return linuxConfigWrites(p) }
func (enrollContainer) start(context.Context, *Env, *Manifest) error { return nil }

// ReadLinkFile 读 App 传来的订阅链接（第一节 6、决定 2：链接是秘密，不进命令行，App 写一个 0600 的临时文件）。
// 不跟符号链接、只认普通文件、不超过 4 KB、只有一行 https 开头的。报错里不带文件内容。路径要是 Clean 过的（不带 ..、.、//）。
// 读完验过才删，只在 macOS、Linux 上、只删当前用户自己目录里的（openLinkFile）；Windows 上留给 App 删（Z9c 审查 M1）。
// note 是没删时给人看的一句（「链接文件 X 没删（原因），用完自己删」），删了或本来就留给 App 时是空。
func ReadLinkFile(path string) (link, note string, err error) {
	if path != filepath.Clean(path) {
		return "", "", errors.New("订阅链接的临时文件路径里不能有 ..、. 或重复的 /")
	}
	f, done, err := openLinkFile(path)
	if err != nil {
		return "", "", err
	}
	defer f.Close()
	link, err = readLink(f)
	note = done(err == nil)
	return link, note, err
}

var (
	errLinkUnreadable = errors.New("订阅链接的临时文件读不了")
	errLinkNotRegular = errors.New("订阅链接的临时文件不是普通文件（不跟着符号链接读）")
	errLinkUnopenable = errors.New("订阅链接的临时文件打不开")
	errLinkTooBig     = errors.New("订阅链接的临时文件太大（超过 4 KB）")
)

// readLink 读、验链接文件的内容（恰好一行 https:// 开头、不带空白）。
func readLink(f *os.File) (string, error) {
	b, err := io.ReadAll(io.LimitReader(f, 4097))
	if err != nil || len(b) > 4096 {
		return "", errLinkTooBig
	}
	sc := bufio.NewScanner(bytes.NewReader(b))
	var lines []string
	for sc.Scan() {
		if l := strings.TrimSpace(sc.Text()); l != "" {
			lines = append(lines, l)
		}
	}
	if len(lines) != 1 || !strings.HasPrefix(lines[0], "https://") || strings.ContainsAny(lines[0], " \t") {
		return "", errors.New("订阅链接的临时文件里要恰好一行 https:// 开头的链接")
	}
	return lines[0], nil
}
