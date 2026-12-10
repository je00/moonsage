// Package setup 是 Linux 上的装、导入、卸载（设计 8.1、4.3，Z4）：
//
//   - moonsage import：把旧的主入口、备用 1 两张 AWG 网卡（面板 Linux 节点脚本装的 sk-awg-main、sk-awg-backup1，
//     或刚从面板下载的 *-main.conf、*-backup1.conf）合成一张由 moonsaged 管的网卡，装 systemd 单元、开机自启；
//   - moonsage uninstall：退回装之前的样子——旧配置文件从头到尾一个字节没碰过，旧单元照装之前的启用、运行状态恢复，
//     最后逐个核对 sha256 报出来。
//
// 做法的要点：先把「装之前是什么样」写进清单（/var/lib/moonsage/install.json），再动手；卸载只照清单做，不猜。
// 旧文件只读不写；合成的配置另起一个文件（moonsage.conf）；/etc/hosts 是别人也会改的共享文件，不整份备份还原，
// 只拿掉自己那一段（internal/hostsfile 保证拿掉是加上的严格逆操作）。
package setup

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
	"time"

	"moonsage/client/internal/awgext"
	"moonsage/client/internal/winpaths"
)

// Iface 是合成后的网卡名（不和旧的 sk-awg-*、VPS 上的 awg0 撞）。
const Iface = "moonsage"

// Paths 是装到哪。测试里整套挪到临时目录下。
type Paths struct {
	AWGDir   string // awg-quick 的配置目录
	Etc      string // /etc/moonsage
	State    string // /var/lib/moonsage
	Units    string // systemd 单元目录
	Hosts    string
	Bin      string // moonsage 命令
	Sbin     string // moonsaged
	Lib      string // /usr/local/lib/moonsage（wstunnel）
	Run      string // 控制口所在目录
	SkipRoot bool   // 测试：不查 root
	Win      bool   // Windows 的布局（WindowsPaths）：程序带 .exe，控制口是命名管道
}

// DefaultPaths 是真机上的位置。
func DefaultPaths() Paths {
	return Paths{AWGDir: "/etc/amnezia/amneziawg", Etc: "/etc/moonsage", State: "/var/lib/moonsage",
		Units: "/etc/systemd/system", Hosts: "/etc/hosts", Bin: "/usr/local/bin/moonsage",
		Sbin: "/usr/local/sbin/moonsaged", Lib: "/usr/local/lib/moonsage", Run: "/run/moonsage"}
}

// Under 把每个路径挪到 root 下（测试用）。Windows 的路径先去掉盘符（C:\ProgramData → root\ProgramData，不然拼成 root\C:\…）。
func (p Paths) Under(root string) Paths {
	j := func(s string) string { return filepath.Join(root, strings.TrimPrefix(s, filepath.VolumeName(s))) }
	return Paths{AWGDir: j(p.AWGDir), Etc: j(p.Etc), State: j(p.State), Units: j(p.Units), Hosts: j(p.Hosts),
		Bin: j(p.Bin), Sbin: j(p.Sbin), Lib: j(p.Lib), Run: j(p.Run), SkipRoot: true, Win: p.Win}
}

func (p Paths) Config() string   { return filepath.Join(p.Etc, "moonsaged.json") }
func (p Paths) HooksDir() string { return filepath.Join(p.Etc, "hooks.d") }

// KillswitchAllow 是断网保护的手写直连例外表（Z8b）。
func (p Paths) KillswitchAllow() string { return filepath.Join(p.Etc, "killswitch-allow.conf") }

// ContainerInstalled reports whether Linux enrollment was prepared for a Compose service.
func (p Paths) ContainerInstalled() bool {
	m, err := loadManifest(p.Manifest())
	return err == nil && m.Container
}

func (p Paths) Manifest() string { return filepath.Join(p.State, "install.json") }
func (p Paths) Profile() string  { return filepath.Join(p.State, "profile.json") }
func (p Paths) Conf() string     { return filepath.Join(p.AWGDir, Iface+".conf") }
func (p Paths) Wstunnel() string {
	if p.Win {
		return filepath.Join(p.Lib, "wstunnel.exe")
	}
	return filepath.Join(p.Lib, "wstunnel")
}
func (p Paths) Socket() string {
	if p.Win {
		return winpaths.Pipe
	}
	return filepath.Join(p.Run, "moonsaged.sock")
}
func (p Paths) Unit(n string) string { return filepath.Join(p.Units, n) }

// 单元名。
const (
	UnitMain  = "moonsage.service"
	UnitGuard = "moonsage-guard.service"
)

// OldProfiles 是面板 Linux 节点脚本的几个入口和它们的网卡名（server-kit-awg-linux.sh）。
var OldProfiles = []string{"main", "backup1", "backup2"}

// OldIface 是旧入口的网卡名。
func OldIface(profile string) string { return "sk-awg-" + profile }

// OldUnit 是旧入口的 systemd 单元。
func OldUnit(profile string) string { return "awg-quick@" + OldIface(profile) + ".service" }

// Units 是两个单元的内容。
//
// moonsage-guard 开机时加黑洞路由：网卡还没起、moonsaged 还没跑的这段里发往内网的包也不外泄。它排在 systemd-networkd 之后——
// networkd 起来时会清掉不是它配的路由（systemd 252 实测，黑洞路由也清），排在它前面加了也白加；没有 networkd 的系统上这条排序不起作用，
// 照样在联网之前跑。之后 networkd 再清（重启它时），由 moonsaged 盯着路由变化马上补回（internal/blackhole.Watch）。
//
// moonsage 是守护进程，挂了 2 秒后拉起、不设重启次数上限（中转在数据通路上，设计 4.5）。
func Units(p Paths) map[string]string {
	run := p.Sbin + " -config " + p.Config()
	return map[string]string{
		UnitGuard: `[Unit]
Description=MoonSage 内网黑洞路由（开机先加上，隧道不在时发往内网的包不外泄）
DefaultDependencies=no
After=local-fs.target systemd-networkd.service
Before=network-online.target ` + UnitMain + `

[Service]
Type=oneshot
RemainAfterExit=yes
ExecStart=` + run + ` -guard

[Install]
WantedBy=multi-user.target
`,
		UnitMain: `[Unit]
Description=MoonSage 内网线路（moonsaged：AWG 平时走 UDP，被丢时自动切到 TCP）
Wants=network-online.target ` + UnitGuard + `
After=network-online.target ` + UnitGuard + `
StartLimitIntervalSec=0

[Service]
ExecStart=` + run + `
Restart=always
RestartSec=2
RuntimeDirectory=moonsage
RuntimeDirectoryMode=0755

[Install]
WantedBy=multi-user.target
`,
	}
}

// OldUnitState 是一个旧单元装之前的样子。
type OldUnitState struct {
	Unit    string `json:"unit"`
	Enabled string `json:"enabled"` // systemctl is-enabled 的回答：enabled、disabled、not-found……
	Active  bool   `json:"active"`
}

// FileState 是一个文件装之前的样子。
type FileState struct {
	Path   string `json:"path"`
	SHA256 string `json:"sha256"`
	Mode   string `json:"mode"`
}

// Manifest 是装之前是什么样、装了什么。动手之前写好；卸载只照它做。
type Manifest struct {
	Container bool           `json:"container,omitempty"`
	Schema    int            `json:"schema"`
	At        time.Time      `json:"installed_at"`
	Node      string         `json:"node"`
	Source    []string       `json:"source"` // 合成用的两份配置
	OldUnits  []OldUnitState `json:"old_units"`
	OldFiles  []FileState    `json:"old_files"` // 旧配置（卸载后核对一字不差）
	Hosts     *FileState     `json:"hosts,omitempty"`
	Written   []string       `json:"written"`  // 装的时候新写的文件（卸载时删）
	Binaries  []string       `json:"binaries"` // 安装脚本放的二进制（卸载时删）
	Iface     string         `json:"iface"`
	Version   string         `json:"version"`
	// Routes 是内网网段（AWG 配置的 AllowedIPs）。macOS 上卸载撤黑洞靠它：AWG 配置丢了也撤得掉
	Routes []string `json:"routes,omitempty"`
	// EtcOpened：Linux 电脑版的 desktop-setup 把 /etc/moonsage 设成了 0711（107，只给进、不给列，App 不提权读得到
	// desktop.json）。卸载删 desktop.json 时改回 0700。
	EtcOpened bool `json:"etc_opened,omitempty"`
}

func fileState(path string) (*FileState, error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	h := sha256.New()
	if _, err := io.Copy(h, f); err != nil {
		return nil, err
	}
	fi, err := f.Stat()
	if err != nil {
		return nil, err
	}
	return &FileState{Path: path, SHA256: hex.EncodeToString(h.Sum(nil)), Mode: fmt.Sprintf("%04o", fi.Mode().Perm())}, nil
}

func loadManifest(path string) (*Manifest, error) {
	b, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	var m Manifest
	if err := json.Unmarshal(b, &m); err != nil {
		return nil, fmt.Errorf("清单 %s 读不懂：%w", path, err)
	}
	if m.Schema != 1 {
		return nil, fmt.Errorf("清单 %s 的版本 %d 不认识", path, m.Schema)
	}
	return &m, nil
}

// writeFile 写一个文件（writeAtomic），记进清单。
func (m *Manifest) writeFile(path string, b []byte, mode os.FileMode) error {
	if err := writeAtomic(path, b, mode); err != nil {
		return err
	}
	for _, w := range m.Written {
		if w == path {
			return nil
		}
	}
	m.Written = append(m.Written, path)
	return nil
}

// writeAtomic 先写临时文件再改名；目录不在就建（放秘密的文件，目录也只给自己进）。
func writeAtomic(path string, b []byte, mode os.FileMode) error {
	dirMode := os.FileMode(0o755)
	if mode&0o077 == 0 {
		dirMode = 0o700 // 放秘密的目录（AWG 配置目录）别人进不去，同 amneziawg 包建的
	}
	if err := os.MkdirAll(filepath.Dir(path), dirMode); err != nil {
		return err
	}
	tmp := path + ".moonsage-tmp"
	if err := os.WriteFile(tmp, b, mode); err != nil {
		return err
	}
	if err := os.Chmod(tmp, mode); err != nil {
		os.Remove(tmp)
		return err
	}
	if err := os.Rename(tmp, path); err != nil {
		os.Remove(tmp)
		return err
	}
	return nil
}

func saveManifest(path string, m *Manifest) error {
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		return err
	}
	b, _ := json.MarshalIndent(m, "", "  ")
	tmp := path + ".tmp"
	if err := os.WriteFile(tmp, append(b, '\n'), 0o600); err != nil {
		return err
	}
	return os.Rename(tmp, path)
}

// Env 是装、卸载要用的外部东西（测试里换成假的）。
type Env struct {
	Paths Paths
	Run   awgext.Runner // systemctl、awg-quick、ip
	Out   io.Writer
	// Connected 等 moonsaged 连上（握手过、没在断线），最多等 d；返回连没连上和一句现状。
	Connected func(ctx context.Context, d time.Duration) (bool, string)
	// Logs 是 moonsaged 最近的日志（没连上时打出来）。
	Logs func() []string
	// Win 是 Windows 上的服务、WFP、ACL（win.go）；nil 用真的。
	Win WinSys
	// Self 是正在跑的这个 moonsage 程序在哪；空用 os.Executable()。Windows 卸载从程序目录起的会先把自己改名挪进
	// %SystemRoot%\Temp，之后 os.Executable()（GetModuleFileName）还报原来的路径，命令就在这里给挪去的新路径（Z9c 审查 L4 上机撞到）。
	Self string
	// ProcRoot 是进程表（--offline 核还有没有 moonsaged 活着）；空是 /proc，题里换成假的。
	ProcRoot string
	// Kept 是 Windows 卸载撤不掉 WFP 时留下来、好手工撤的那份 moonsage.exe（setup 填）：命令据此不把它标成重启后删
	// （Z9c 第二轮审查低 2）。
	Kept string
}

func (e *Env) say(format string, a ...any) { fmt.Fprintf(e.Out, format+"\n", a...) }

func (e *Env) run(ctx context.Context, name string, args ...string) ([]byte, error) {
	run := e.Run
	if run == nil {
		run = awgext.Exec
	}
	return run(ctx, name, args...)
}

// runQuick 跑 awg-quick（真机上最多 awgext.UpTimeout：卸载不赶时间，别把网卡拆在半路）。
func (e *Env) runQuick(ctx context.Context, name string, args ...string) ([]byte, error) {
	if e.Run != nil {
		return e.Run(ctx, name, args...)
	}
	return awgext.ExecLong(ctx, name, args...)
}

func (e *Env) systemctl(ctx context.Context, args ...string) (string, error) {
	out, err := e.run(ctx, "systemctl", args...)
	return strings.TrimSpace(string(out)), err
}

func (e *Env) needRoot() error {
	if e.Paths.SkipRoot || isAdmin() {
		return nil
	}
	return errNotAdmin
}

// unitState 是一个单元现在的启用、运行状态。
func (e *Env) unitState(ctx context.Context, unit string) OldUnitState {
	en, _ := e.systemctl(ctx, "is-enabled", unit)
	if en == "" {
		en = "not-found"
	}
	if i := strings.IndexByte(en, '\n'); i >= 0 {
		en = en[:i]
	}
	act, _ := e.systemctl(ctx, "is-active", unit)
	return OldUnitState{Unit: unit, Enabled: en, Active: act == "active"}
}
