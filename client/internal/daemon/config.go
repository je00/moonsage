package daemon

import (
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"os"
	"path/filepath"
	"reflect"
	"runtime"
	"strconv"
	"strings"
	"time"

	"moonsage/client/internal/desktop"
	"moonsage/client/internal/machine"
)

// Config 是 moonsaged 的配置（/etc/moonsage/moonsaged.json；没有这个文件就全用默认）。
// Linux 上由 moonsage import 写（只写和默认不同的几项）；NAS（Z5）另有写法。
type Config struct {
	Interface string `json:"interface"` // AWG 网卡名，默认 awg0
	AWGQuick  string `json:"awg_quick"` // awg-quick up/down 的参数（网卡名或配置文件路径），默认同 interface
	// AWGConf：电脑版（Z8）的 AWG 配置文件（awg-quick 格式，0600）。设了就用内嵌驱动（moonsaged 自己跑 amneziawg-go 建 utun，
	// interface 要写成 utunN），只在 macOS 上有；不设用 awg-quick 管的网卡（外挂驱动，Linux、NAS）。
	AWGConf   string `json:"awg_conf,omitempty"`
	Mode      string `json:"mode"`            // relay（本地中转，默认）或 endpoint（改对端地址）
	Relay     string `json:"relay_listen"`    // 中转口，默认 127.0.0.1:51900
	WSTListen string `json:"wstunnel_listen"` // wstunnel 的本地口，默认 127.0.0.1:51821
	Wstunnel  string `json:"wstunnel"`        // wstunnel 二进制，默认 /usr/lib/moonsage/wstunnel
	StateDir  string `json:"state_dir"`       // 档案缓存、状态、日志，默认 /var/lib/moonsage
	Socket    string `json:"socket"`          // 本机控制口，默认 /run/moonsage/moonsaged.sock
	// Timers 改状态机的参数（只给测试机实测用），键是 machine.Config 的字段名，值是时长（Retry 是逗号分开的几个）或整数。
	Timers map[string]string `json:"timers,omitempty"`
	// TestCAFile 只给测试机用（测试机前门是自签证书）：一个 PEM 文件。设了，wstunnel 和刷档案的 HTTPS 都只信这个文件里的 CA——
	// 是换掉系统证书库，不是追加，所以叫 test 不叫 extra。生产不设，两边都用系统证书库。验证本身没有关掉的开关。
	TestCAFile string `json:"test_ca_file,omitempty"`
	// Blackhole：给档案里的内网网段（awg.allowed_ips）加黑洞路由（设计第九节「内网不外泄」，只在 Linux 上），默认开。
	Blackhole *bool `json:"blackhole,omitempty"`
	// TunBypass：Linux 上给档案里的 VPS 地址加「查 main 表」的策略路由（internal/bypass，设计 8.1「TUN 旁路」，90），
	// 去 VPS 的包不进 Clash 的 TUN。默认开；NAS（docker）、电脑版不加（电脑版的 App 自己把 VPS 地址写进 TUN 的排除）。
	TunBypass *bool `json:"tun_bypass,omitempty"`
	// Direct：打洞直连（Z13）。默认开；false 不起直连（不建 awg1、不问名单口），ThinkPad 那样装着 Clash 的机器先关着（90，主线 11-20）。
	Direct *bool `json:"direct,omitempty"`
	// HostsFile：档案里的内网域名写进这个文件里 moonsaged 那一段，默认 /etc/hosts；设成空字符串就不碰。
	HostsFile string `json:"hosts_file"`
	// HooksDir：钩子目录（<目录>/<事件>/ 下的可执行文件），默认 /etc/moonsage/hooks.d；设成空字符串就不跑钩子。
	HooksDir string `json:"hooks_dir"`
	// HomeLAN：在家直连（设计 6.7，Z11b）：在家时把档案 home 段的名字解析到家里地址，默认开；false 是总走 AWG（不判在家、不问）。
	HomeLAN *bool `json:"home_lan,omitempty"`
	// Killswitch：断网保护（Z8b，设计 6.4），只在 macOS 的电脑版（有 awg_conf）上有。开没开不在这里：在状态目录的
	// killswitch.json，由 moonsage killswitch on|off（要 root）改。
	Killswitch *KillswitchConfig `json:"killswitch,omitempty"`
	Warnings   []string          `json:"-"`
	Desktop    desktop.Info      `json:"-"` // 启动记录和断网保护共用同一次读取，含权限不合格时的回退结果
}

// KillswitchConfig 是断网保护的配置。
type KillswitchConfig struct {
	// CoreNames 是认上网内核的名单（可执行文件名）。不写是 verge-mihomo、verge-mihomo-alpha（Windows 是 verge-mihomo.exe）；
	// 内核改名（Z8g 以后）改这里。Windows 上 K3 只放特权服务装内核的目录里这几个名字的程序。
	CoreNames []string `json:"core_names,omitempty"`
	// AllowFile 是手写直连例外表，不写是 /etc/moonsage/killswitch-allow.conf。
	AllowFile string `json:"allow_file,omitempty"`
}

// KSCoreNames 是认上网内核的名单。
func (c Config) KSCoreNames() []string {
	if c.Killswitch != nil && len(c.Killswitch.CoreNames) > 0 {
		return c.Killswitch.CoreNames
	}
	return defaultCoreNames
}

// KSAllowFile 是手写直连例外表。
func (c Config) KSAllowFile() string {
	if c.Killswitch != nil && c.Killswitch.AllowFile != "" {
		return c.Killswitch.AllowFile
	}
	return "/etc/moonsage/killswitch-allow.conf"
}

// KSStatePath 是断网保护的状态文件。
func (c Config) KSStatePath() string { return filepath.Join(c.StateDir, "killswitch.json") }

// BlackholeOn：加不加黑洞路由。
func (c Config) BlackholeOn() bool { return c.Blackhole == nil || *c.Blackhole }

// TunBypassOn：加不加 TUN 旁路规则（只在 Linux、不是 NAS 时才真加，见 bypassFor）。
func (c Config) TunBypassOn() bool { return c.TunBypass == nil || *c.TunBypass }

// DirectOn：起不起打洞直连。
func (c Config) DirectOn() bool { return c.Direct == nil || *c.Direct }

// HomeOn：判不判在家。
func (c Config) HomeOn() bool { return c.HomeLAN == nil || *c.HomeLAN }

// Defaults 是默认配置。
func Defaults() Config {
	c := Config{Interface: "awg0", Mode: "relay", Relay: "127.0.0.1:51900", WSTListen: "127.0.0.1:51821",
		Wstunnel: "/usr/lib/moonsage/wstunnel", StateDir: "/var/lib/moonsage", Socket: "/run/moonsage/moonsaged.sock",
		HostsFile: "/etc/hosts", HooksDir: "/etc/moonsage/hooks.d"}
	platformDefaults(&c) // Windows：安装时的固定位置
	return c
}

// LoadConfig 读配置；文件不在就用默认。
func LoadConfig(path string) (Config, error) {
	return loadConfig(path, readConfigFile, checkPlatform, missingConfigOK)
}

// LoadConfigWithDigest hashes the same bytes that passed the platform checks.
func LoadConfigWithDigest(path string) (Config, string, error) {
	var digest string
	cfg, err := loadConfig(path, func(name string) ([]byte, error) {
		b, err := readConfigFile(name)
		if err == nil {
			digest = fmt.Sprintf("%x", sha256.Sum256(b))
		}
		return b, err
	}, checkPlatform, missingConfigOK)
	if err == nil && runtime.GOOS == "linux" {
		cfg.Desktop = desktop.Read()
	}
	return cfg, digest, err
}

// loadConfig 是 LoadConfig 的身子，读、核两步和「配置不在行不行」由平台给（测试里换掉）：
//   - read：Windows 上不跟链接，文件和它所在的目录都只有 SYSTEM、管理员改得了（审查 B1）；
//   - check：Windows 上固定位置、数据目录整棵树可信；
//   - allowMissing：unix 上配置不在就全用默认；Windows 上不行（复审前自查：配置或 etc 目录不在时原来直接照默认值起，
//     整棵树的核对被跳过——比如卸载删服务失败、服务还登记着的那一支）。
func loadConfig(path string, read func(string) ([]byte, error), check func(Config) error, allowMissing bool) (Config, error) {
	c := Defaults()
	b, err := read(path)
	if errors.Is(err, os.ErrNotExist) {
		if !allowMissing {
			return c, fmt.Errorf("配置 %s 不在，不照默认值起：以管理员重跑安装包里的 moonsage-install.ps1", path)
		}
		return c, nil
	}
	if err != nil {
		return c, err
	}
	if err := json.Unmarshal(b, &c); err != nil {
		return c, fmt.Errorf("配置 %s 读不懂：%w", path, err)
	}
	c.Warnings = configWarnings(b, reflect.TypeFor[Config](), "")
	if c.Mode != "relay" && c.Mode != "endpoint" {
		return c, fmt.Errorf("配置 mode 只能是 relay 或 endpoint，不是 %q", c.Mode)
	}
	if _, err := c.Machine(); err != nil {
		return c, err
	}
	if c.TestCAFile != "" {
		if _, err := c.caPool(); err != nil {
			return c, err
		}
	}
	// 手写直连例外表只许放在配置目录这一层（审查低；Windows 是 %ProgramData%\MoonSage\etc，WK4）：那个目录只有 root、
	// 管理员写得了，表不会被别人换掉、挪走
	if c.Killswitch != nil && c.Killswitch.AllowFile != "" && !allowFileOK(c.Killswitch.AllowFile) {
		return c, fmt.Errorf("配置 killswitch.allow_file 只能放在 %s 下，不是 %q", etcDir(), c.Killswitch.AllowFile)
	}
	if err := check(c); err != nil { // Windows：固定位置、数据目录整棵树可信（审查 B1、低）
		return c, err
	}
	return c, nil
}

// caPool 读 test_ca_file 里的 CA。
func (c Config) caPool() (*x509.CertPool, error) {
	b, err := os.ReadFile(c.TestCAFile)
	if err != nil {
		return nil, fmt.Errorf("test_ca_file 读不了：%w", err)
	}
	pool := x509.NewCertPool()
	if !pool.AppendCertsFromPEM(b) {
		return nil, fmt.Errorf("test_ca_file %s 里没有 PEM 格式的证书", c.TestCAFile)
	}
	return pool, nil
}

// HTTPClient 是刷档案用的 HTTPS 客户端：设了 test_ca_file 就只信它（同 wstunnel），没设用系统证书库。
func (c Config) HTTPClient() (*http.Client, error) {
	cl := &http.Client{Timeout: 30 * time.Second}
	if c.TestCAFile == "" {
		return cl, nil
	}
	pool, err := c.caPool()
	if err != nil {
		return nil, err
	}
	tr := http.DefaultTransport.(*http.Transport).Clone()
	tr.TLSClientConfig = &tls.Config{RootCAs: pool, MinVersion: tls.VersionTLS12}
	cl.Transport = tr
	return cl, nil
}

// Paths 是状态目录下的几个文件。
func (c Config) ProfilePath() string { return filepath.Join(c.StateDir, "profile.json") }
func (c Config) StatePath() string   { return filepath.Join(c.StateDir, "state.json") }
func (c Config) LogPath() string     { return filepath.Join(c.StateDir, "moonsaged.log") }
func (c Config) WSTPid() string      { return filepath.Join(c.StateDir, "wstunnel.pid") }
func (c Config) WSTLog() string      { return filepath.Join(c.StateDir, "wstunnel.log") }

// Machine 是状态机的参数：默认值加 Timers 的改动。
func (c Config) Machine() (machine.Config, error) {
	m := machine.Defaults()
	m.Iface = c.Interface
	m.RelayAddr, m.TCPAddr = c.Relay, c.WSTListen
	if c.Mode == "endpoint" {
		m.Exec = machine.ExecEndpoint
	}
	v := reflect.ValueOf(&m).Elem()
	for k, s := range c.Timers {
		f := v.FieldByName(k)
		if !f.IsValid() {
			return m, fmt.Errorf("timers 里的 %s 不认识", k)
		}
		switch {
		case f.Type() == reflect.TypeOf(time.Duration(0)):
			d, err := time.ParseDuration(s)
			if err != nil {
				return m, fmt.Errorf("timers.%s：%w", k, err)
			}
			f.SetInt(int64(d))
		case f.Type() == reflect.TypeOf(0):
			n, err := strconv.Atoi(s)
			if err != nil {
				return m, fmt.Errorf("timers.%s：%w", k, err)
			}
			f.SetInt(int64(n))
		case k == "Retry":
			var ds []time.Duration
			for _, p := range strings.Split(s, ",") {
				d, err := time.ParseDuration(strings.TrimSpace(p))
				if err != nil {
					return m, fmt.Errorf("timers.Retry：%w", err)
				}
				ds = append(ds, d)
			}
			m.Retry = ds
		default:
			return m, fmt.Errorf("timers 里的 %s 不能改", k)
		}
	}
	return m, nil
}

// savedState 是存盘的状态（钉住、锁定、掉回记录、判断办法），文件 state.json。
type savedState struct {
	Pin       string      `json:"pin"`
	LockUntil time.Time   `json:"lock_until,omitempty"`
	Drops     []time.Time `json:"drops,omitempty"`
	Ports     []time.Time `json:"port_changes,omitempty"` // 1 小时内换端口的时刻（Z5b 的上限）
	Mode      string      `json:"probe_mode,omitempty"`
	LastRst   time.Time   `json:"last_restart,omitempty"`
}

var modeNames = map[string]machine.Mode{"ping": machine.ModePing, "rx": machine.ModeRx, "handshake": machine.ModeHS}

// LoadState 读存盘的状态；没有或读不懂就从头来。
func LoadState(path string) machine.Restore {
	var s savedState
	b, err := os.ReadFile(path)
	if err != nil || json.Unmarshal(b, &s) != nil {
		return machine.Restore{}
	}
	p, _ := machine.ParsePin(s.Pin)
	if s.LastRst.After(time.Now()) {
		s.LastRst = time.Time{} // 比现在还新：时钟往回跳过，当没有（不然冷却被拉长，审查低）
	}
	return machine.Restore{Pin: p, LockUntil: s.LockUntil, Drops: s.Drops, Mode: modeNames[s.Mode], LastRst: s.LastRst, PortTimes: s.Ports}
}

// SaveState 原子地存状态。
func SaveState(path string, r machine.Restore) error {
	s := savedState{Pin: r.Pin.String(), LockUntil: r.LockUntil, Drops: r.Drops, LastRst: r.LastRst, Ports: r.PortTimes}
	if r.Mode != machine.ModeUnknown {
		s.Mode = r.Mode.String()
	}
	b, _ := json.MarshalIndent(s, "", "  ")
	tmp := path + ".tmp"
	if err := os.WriteFile(tmp, append(b, '\n'), 0o600); err != nil {
		return err
	}
	return os.Rename(tmp, path)
}
