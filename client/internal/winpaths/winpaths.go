// Package winpaths 是 Windows 版装到哪（Z9 方案 D1）。三个根目录（ProgramData、Program Files、System32）
// 从系统取（known_windows.go：KnownFolder、GetSystemDirectory），不读环境变量；拼路径是不分平台的纯函数，
// 用反斜杠拼，在 mac 上跑单元题也拼出 Windows 的样子。
package winpaths

import "strings"

// Pipe 是控制口（D3）：ProtectedPrefix\Administrators 下只有管理员建得了管道，别的进程抢不了这个名。
// 普通用户连不连得上这个前缀下的管道由管道自己的 DACL 定【待测，Z9a 开工先测第 4 件】；连不上就换 PipePlain，
// 客户端改核对端是 SCM 登记的服务进程。
const (
	Pipe      = `\\.\pipe\ProtectedPrefix\Administrators\MoonSage\moonsaged`
	PipePlain = `\\.\pipe\MoonSage\moonsaged`
)

// Layout 是三个根目录。
type Layout struct {
	ProgramData  string // C:\ProgramData
	ProgramFiles string // C:\Program Files（本机架构的那个）
	System       string // C:\Windows\System32
}

// Join 用反斜杠拼（去掉多余的分隔符）。
func Join(parts ...string) string {
	var out []string
	for i, p := range parts {
		if i > 0 {
			p = strings.TrimLeft(p, `\/`)
		}
		if i < len(parts)-1 {
			p = strings.TrimRight(p, `\/`)
		}
		if p != "" {
			out = append(out, p)
		}
	}
	return strings.Join(out, `\`)
}

// Data 是 %ProgramData%\MoonSage（装的时候设受保护的 DACL：winsec.DataDirSDDL）。
func (l Layout) Data() string { return Join(l.ProgramData, "MoonSage") }

// Etc 是配置（moonsaged.json、awg 子目录、手写例外表）。
func (l Layout) Etc() string { return Join(l.Data(), "etc") }

// AWGDir 是 AWG 配置的目录。
func (l Layout) AWGDir() string { return Join(l.Etc(), "awg") }

// State 是状态和日志（档案缓存、登记状态、断网保护的状态文件）。
func (l Layout) State() string { return Join(l.Data(), "state") }

// Service 是程序目录（moonsaged.exe、moonsage.exe、wstunnel.exe、wintun.dll；winsec.ServiceDirSDDL）。
func (l Layout) Service() string { return Join(l.ProgramFiles, "MoonSage", "service") }

// Moonsaged、Moonsage、Wstunnel 是三个程序。
func (l Layout) Moonsaged() string { return Join(l.Service(), "moonsaged.exe") }
func (l Layout) Moonsage() string  { return Join(l.Service(), "moonsage.exe") }
func (l Layout) Wstunnel() string  { return Join(l.Service(), "wstunnel.exe") }

// Hosts 是系统的 hosts 文件。
func (l Layout) Hosts() string { return Join(l.System, "drivers", "etc", "hosts") }

// Cores 是 App 的特权服务装内核的地方（%ProgramData%\moonsage-service\cores，同 macOS 的
// /Library/Application Support/moonsage-service/cores）。断网保护的 K3 只放这里的内核（Z9 方案 D6）。
func (l Layout) Cores() string { return Join(l.ProgramData, "moonsage-service", "cores") }

// Under 判 p 在不在 dir 下（Windows 的路径不分大小写；dir 本身不算）。p 里有 .. 段、\\?\、UNC 一律不算：
// 这几种拼法能绕开前缀比较（WK4：例外表只许放在 Etc 下）。
func Under(p, dir string) bool {
	if strings.HasPrefix(p, `\\`) || strings.HasPrefix(p, `//`) || strings.Contains(p, "/") {
		return false
	}
	for _, seg := range strings.Split(p, `\`) {
		if seg == ".." || seg == "." {
			return false
		}
	}
	d := strings.ToLower(strings.TrimRight(dir, `\`)) + `\`
	return strings.HasPrefix(strings.ToLower(p), d) && len(p) > len(d)
}

// DirectlyIn 判 p 是不是正好在 dir 这一层（不在更深的子目录里）。
func DirectlyIn(p, dir string) bool {
	if !Under(p, dir) {
		return false
	}
	rest := p[len(strings.TrimRight(dir, `\`))+1:]
	return !strings.Contains(rest, `\`)
}

// TunnelGUID 是 awg0 那张 Wintun 的固定 GUID（D4：不设的话每次起都随机，Windows 每次多一个「网络 2、3…」）。
// 卸载时按它删设备节点（主线 11-19）。
const TunnelGUID = "{E33CA830-ACBE-45B6-AB71-4044FDDCB051}"

// TunnelInstanceID 是那张 Wintun 的设备实例 ID（pnputil、SetupAPI 认的那种）。
func TunnelInstanceID() string { return `SWD\WINTUN\` + TunnelGUID }

// P2PGUID 是直连网卡 awg1（MoonSageP2P）那张 Wintun 的固定 GUID（Z9d，D11：另一个固定 GUID），卸载时同样按它删设备节点。
const P2PGUID = "{7847E994-C43A-4044-B87D-706111EB1DD0}"

// P2PInstanceID 是直连网卡的设备实例 ID。
func P2PInstanceID() string { return `SWD\WINTUN\` + P2PGUID }

// FirewallRule 是装的时候加的那条 Defender 防火墙进站规则的名字（Z9d，D11）：只认 moonsaged.exe、UDP、本地 41000–41999。
// 卸载按名字删。名字只用 ASCII：netsh 按名字找，不碰编码。
const FirewallRule = "MoonSage P2P"
