// Package wfp 是 Windows 版的 WFP 规则（Z9 方案 D5、D6）。规则表是不分平台的纯函数（Base：这里出一份「层、权重、条件、
// 动作」的清单，在 mac 上跑金样本），把清单交给 WFP 的那一层在 apply_windows.go，绑定照 wireguard-windows
// tunnel/firewall 的写法（MIT）。
//
// Z9a 只有装上就在的两组（D6）：
//   - G 组「内网不外泄」：发往内网网段的包只能走虚拟网卡（W3），断网保护开没开、moonsaged 在不在都在；
//   - S 组「自放行」：moonsaged.exe、wstunnel.exe，并且账户是 NT SERVICE\MoonSage，硬放行（W1）。
//
// 断网保护的 K 组是 Z9b 的，接在同一个子层里（权重 13 往下）。
package wfp

import (
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"net/netip"
	"sort"
	"strings"

	"moonsage/client/internal/winsec"
)

// Layer 是 WFP 的层。macOS 只管出去；这里连接、接收两层都加，v4、v6 都加（同 WireGuard，D6）。
type Layer int

const (
	ConnectV4    Layer = iota // FWPM_LAYER_ALE_AUTH_CONNECT_V4
	ConnectV6                 // FWPM_LAYER_ALE_AUTH_CONNECT_V6
	RecvAcceptV4              // FWPM_LAYER_ALE_AUTH_RECV_ACCEPT_V4
	RecvAcceptV6              // FWPM_LAYER_ALE_AUTH_RECV_ACCEPT_V6
	ForwardV4                 // FWPM_LAYER_IPFORWARD_V4：本机转发的包（WSL2、Hyper-V、热点下面的机器），不经 ALE
	ForwardV6                 // FWPM_LAYER_IPFORWARD_V6
)

// Layers 是我们用到的全部层：撤规则、核对都按它枚举（审查低：只枚举 4 层的话，别的层里的规则删不掉、子层删不了）。
// Z9b 往别的层加规则时加在这里。
var Layers = []Layer{ConnectV4, ConnectV6, RecvAcceptV4, RecvAcceptV6, ForwardV4, ForwardV6}

var layerNames = [...]string{"connect_v4", "connect_v6", "recv_accept_v4", "recv_accept_v6", "forward_v4", "forward_v6"}

func (l Layer) String() string { return layerNames[l] }

// V6 是不是 IPv6 的层。
func (l Layer) V6() bool { return l == ConnectV6 || l == RecvAcceptV6 || l == ForwardV6 }

// Field 是条件看的哪一样。
type Field int

const (
	AppID         Field = iota // FWPM_CONDITION_ALE_APP_ID：程序路径（装时换成系统的 AppID）
	UserID                     // FWPM_CONDITION_ALE_USER_ID：账户（值是安全描述符的 SDDL，做访问检查）
	RemoteAddr                 // FWPM_CONDITION_IP_REMOTE_ADDRESS：远端地址（值是网段）
	InterfaceType              // FWPM_CONDITION_INTERFACE_TYPE：本机网卡类型（IANA ifType）
	Flags                      // FWPM_CONDITION_FLAGS
	DestAddr                   // FWPM_CONDITION_IP_DESTINATION_ADDRESS：转发层的目的地址（值是网段）
	ForwardIface               // FWPM_CONDITION_IP_FORWARD_INTERFACE：转发出去的那张网卡的 LUID（转发层不认网卡类型）
	Protocol                   // FWPM_CONDITION_IP_PROTOCOL：IP 协议号（6 TCP、17 UDP、58 ICMPv6）
	LocalPort                  // FWPM_CONDITION_IP_LOCAL_PORT
	RemotePort                 // FWPM_CONDITION_IP_REMOTE_PORT
	IcmpType                   // FWPM_CONDITION_ICMP_TYPE（系统里和 IP_LOCAL_PORT 是同一个 GUID：ICMP 的类型放在本地端口那一栏）
	SourceAddr                 // FWPM_CONDITION_IP_SOURCE_ADDRESS：转发层的源地址（值是网段）
	NextHopIfType              // FWPM_CONDITION_NEXTHOP_INTERFACE_TYPE：包真正出去那张网卡的类型（连接层）
	ArrivalIfType              // FWPM_CONDITION_ARRIVAL_INTERFACE_TYPE：包真正进来那张网卡的类型（接收层）
)

var fieldNames = [...]string{"app_id", "user_id", "remote_addr", "interface_type", "flags", "dest_addr", "forward_iface",
	"protocol", "local_port", "remote_port", "icmp_type", "src_addr", "nexthop_iftype", "arrival_iftype"}

func (f Field) String() string { return fieldNames[f] }

// Match 是比法。
type Match int

const (
	Equal    Match = iota // FWP_MATCH_EQUAL（网段是「在这一段里」）
	NotEqual              // FWP_MATCH_NOT_EQUAL
	NoneSet               // FWP_MATCH_FLAGS_NONE_SET：这几位一个都没设
	AllSet                // FWP_MATCH_FLAGS_ALL_SET：这几位都设了
)

var matchNames = [...]string{"==", "!=", "none_set", "all_set"}

func (m Match) String() string { return matchNames[m] }

// Cond 是一个条件。WFP 里同一个 Field 的几个条件是「或」，不同 Field 是「且」；这里每条规则每个 Field 只许一个条件
// （Check 核），所以一条规则的条件全是「且」，读的时候不用想「或」。
type Cond struct {
	Field Field
	Match Match
	// 值：AppID 是程序的完整路径，UserID 是 SDDL，RemoteAddr、DestAddr 是网段，别的是数。
	Path   string
	SDDL   string
	Prefix netip.Prefix
	Num    uint64
	// Built：AppID 照路径自己拼（BuildAppID），不碰文件。K3 用（审查 M1）：内核那个位置在 Z9c 装好以前普通用户能先建，
	// 放拒绝 SYSTEM 的文件、目录联接，系统取 AppID 就回别的错，整份加不上。
	Built bool
	// appID 是加规则时真正用的那串 AppID（Windows 上 ResolveAppIDs 填：系统给的，或照路径拼的）。它进指纹（审查第三轮低 2）：
	// 卷号变了、系统给的和以前拼的不一样时 Key 跟着变，按 Key 换规则会重写这条，不会一直带着旧的设备路径。没填时（金样本、
	// mac 上的题、z9lab expect）说法和以前一样。
	appID []byte
}

func (c Cond) String() string {
	v := ""
	switch c.Field {
	case AppID:
		v = c.Path
		if c.appID != nil {
			sum := sha256.Sum256(c.appID)
			v += fmt.Sprintf(" {%x}", sum[:6])
		}
	case UserID:
		v = c.SDDL
	case RemoteAddr, DestAddr, SourceAddr:
		v = c.Prefix.String()
	case ForwardIface:
		v = fmt.Sprintf("0x%x", c.Num)
	default:
		v = fmt.Sprint(c.Num)
	}
	return fmt.Sprintf("%s %s %s", c.Field, c.Match, v)
}

// Action 是动作。
type Action int

const (
	Block      Action = iota
	Permit            // 软放行：别的子层还能拦
	PermitHard        // 硬放行（FWPM_FILTER_FLAG_CLEAR_ACTION_RIGHT）：后判的子层拦不住，只有 callout 推得翻
)

var actionNames = [...]string{"block", "permit", "permit_hard"}

func (a Action) String() string { return actionNames[a] }

// Filter 是一条规则。
type Filter struct {
	Name       string // 给人看（WFP 的 displayData），按它排序、去重
	Layer      Layer
	Weight     uint8 // 子层里的权重：大的先判，判到第一条对得上的就定
	Conds      []Cond
	Action     Action
	Persistent bool // 重启以后还在（D5：G、S 两组）
}

// 权重（D6 那张表）。
const (
	WeightG1 = 15 // 压过 S1、K3 两条硬放行：pf 里 block … to <awg> 排在 root 放行之前
	WeightS1 = 14
	// 转发那两层自成一套（层不同，权重各算各的）：放行我们的 Wintun 在前，拦在后。
	WeightG1FwdTunnel = 15
	WeightG1Fwd       = 14
	// G2「隧道地址不从别的网卡出去」（Z9b，主线 11-19）：放行在 15（同 G1 那条），局域网的回包 13，拦 12。
	// K 组转发层「到虚拟网卡」那条排在它下面（killswitch.WeightK2Fwd = 11）。
	WeightG2FwdTunnel = 15
	WeightG2FwdLAN    = 13
	WeightG2Fwd       = 12
)

// LAN4、LAN6 是局域网（同 pf 的 $lan4、$lan6）：K6 的放行、G2 给下面的机器的回包都用这一份。
var (
	LAN4 = []string{"10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16", "169.254.0.0/16", "224.0.0.0/4", "255.255.255.255/32"}
	LAN6 = []string{"fe80::/10", "ff00::/8"}
)

// IfTypeVirtual 是 IF_TYPE_PROP_VIRTUAL（53）：Wintun 一类的虚拟网卡（Meta、我们的两张、AmneziaWG App 的）。
const IfTypeVirtual = 53

// FlagIsLoopback 是 FWP_CONDITION_FLAG_IS_LOOPBACK。
const FlagIsLoopback = 0x1

// FlagIsReauthorize 是 FWP_CONDITION_FLAG_IS_REAUTHORIZE（fwptypes.h 0x00000004，ALE 连接、接收两层都有）：已有连接因为规则
// 增删、网卡变了重新授权时置上，第一次授权时没有。
const FlagIsReauthorize = 0x4

// BaseInput 是装上就在的两组要的东西（都不读档案：W4，只读 awg_conf 和装的位置）。
type BaseInput struct {
	Apps       []string       // 自放行的程序：moonsaged.exe、wstunnel.exe 的完整路径（都在 Program Files 里）
	ServiceSID string         // NT SERVICE\MoonSage（winsec.ServiceSID）
	UserSDDL   string         // 按账户核的安全描述符（winsec.MatchSDDL(ServiceSID)）
	CIDRs      []netip.Prefix // 内网网段：awg_conf 的 AllowedIPs（同 macOS 黑洞那份）
	// TunnelLUIDs 是「我们的 Wintun」：awg0，加上可选的 awg1（Z9d 打洞直连那张，主线 11-19）。转发层按网卡判的放行都认这一组：
	// G1 的「转发到我们网卡」、G2 的「隧道地址从我们的网卡出去」，每张一条。空是还不知道（装的时候、网卡还没起），那就只有拦。
	TunnelLUIDs []uint64
}

// luids 是去掉 0、去重以后的那一组（照先后）。
func (in BaseInput) luids() []uint64 {
	var out []uint64
	seen := map[uint64]bool{}
	for _, l := range in.TunnelLUIDs {
		if l != 0 && !seen[l] {
			seen[l] = true
			out = append(out, l)
		}
	}
	return out
}

// Ours 是 moonsage 自己那份输入：自放行 moonsaged、wstunnel 两个程序，账户是 NT SERVICE\MoonSage，网段是 awg_conf 的。
// 装服务（setup）、moonsaged 起来时（daemon）、doctor 算应有几条，都用这一份。
// luids 是「我们的 Wintun」的 LUID（awg0，有 awg1 时加上它；0 不算）。
func Ours(moonsaged, wstunnel string, routes []netip.Prefix, luids ...uint64) BaseInput {
	sid := winsec.ServiceSID(winsec.ServiceName)
	return BaseInput{Apps: []string{moonsaged, wstunnel}, ServiceSID: sid, UserSDDL: winsec.MatchSDDL(sid), CIDRs: routes,
		TunnelLUIDs: luids}
}

// Base 出 G、S 两组规则（D6），排好序（层、权重从大到小、名字）。
//
// G1：远端在内网网段、本机网卡不是虚拟网卡（类型 53）、不是回环 → 拦。只看网卡类型、不只认我们自己那张：
// 迁移期 AmneziaWG App 的隧道（也是 Wintun）照通（照 macOS D12「别人的隧道占着那段不接管」），物理网卡上一个都不出（W3）。
// 回环要放过：本机连自己的隧道地址走回环网卡（类型 24），不放过就连不上自己。
// ALE 层认不认「网卡类型」这个条件【待测，Z9a 开工先测第 5 件】；不认就照 macOS 扫网卡、按 LUID 放行，补状态表交主线定。
//
// S1：程序是 moonsaged.exe 或 wstunnel.exe，并且账户是 NT SERVICE\MoonSage → 硬放行。每个程序每层一条（不靠同字段「或」）。
// 一并管了 DoH、打洞（D6）；moonsaged 连 VPS 也靠它。档案来的自动例外另出 K7、任何进程都放（主线 11-20，同 pf）。
func Base(in BaseInput) ([]Filter, error) {
	if len(in.Apps) == 0 || in.UserSDDL == "" || in.ServiceSID == "" {
		return nil, errors.New("自放行要程序路径和服务账户")
	}
	var out []Filter
	for _, p := range in.CIDRs {
		if !p.IsValid() {
			return nil, fmt.Errorf("内网网段 %v 不对", p)
		}
		p = p.Masked()
		layers := []Layer{ConnectV4, RecvAcceptV4}
		if p.Addr().Is6() {
			layers = []Layer{ConnectV6, RecvAcceptV6}
		}
		for _, l := range layers {
			out = append(out, Filter{Name: "MoonSage G1 内网只走虚拟网卡 " + p.String(), Layer: l, Weight: WeightG1,
				Conds: []Cond{
					{Field: RemoteAddr, Match: Equal, Prefix: p},
					{Field: InterfaceType, Match: NotEqual, Num: IfTypeVirtual},
					{Field: Flags, Match: NoneSet, Num: FlagIsLoopback},
				},
				Action: Block, Persistent: true})
		}
		// G1 转发那组（审查 M1，主线 11-19 定直接加）：本机转发的包（WSL2 的 NAT、Hyper-V 默认交换机、热点下面的机器）
		// 走 IPFORWARD 层、不经 ALE。moonsaged 不在时 Wintun 的路由跟着网卡没了，这类包按默认路由从物理网卡出去。
		// 转发层不认网卡类型，只认出口网卡的 LUID：出口是我们那张 Wintun 的放过（软放行），其余发往内网段的一律拦，
		// 和 macOS 的黑洞路由对齐。别人的隧道（AmneziaWG App）转发不过去，记在仍然有的缝里。
		fwd := ForwardV4
		if p.Addr().Is6() {
			fwd = ForwardV6
		}
		for _, luid := range in.luids() {
			out = append(out, Filter{Name: fmt.Sprintf("MoonSage G1 内网转发走我们的网卡 %s 0x%x", p, luid), Layer: fwd, Weight: WeightG1FwdTunnel,
				Conds: []Cond{
					{Field: DestAddr, Match: Equal, Prefix: p},
					{Field: ForwardIface, Match: Equal, Num: luid},
				},
				Action: Permit, Persistent: true})
		}
		out = append(out, Filter{Name: "MoonSage G1 内网不经别的网卡转发 " + p.String(), Layer: fwd, Weight: WeightG1Fwd,
			Conds:  []Cond{{Field: DestAddr, Match: Equal, Prefix: p}},
			Action: Block, Persistent: true})
		out = append(out, g2(in, p, fwd)...)
	}
	for _, app := range in.Apps {
		for _, l := range []Layer{ConnectV4, ConnectV6, RecvAcceptV4, RecvAcceptV6} {
			out = append(out, Filter{Name: "MoonSage S1 自放行 " + app, Layer: l, Weight: WeightS1,
				Conds: []Cond{
					{Field: AppID, Match: Equal, Path: app},
					{Field: UserID, Match: Equal, SDDL: in.UserSDDL},
				},
				Action: PermitHard, Persistent: true})
		}
	}
	Sort(out)
	return out, Check(out)
}

// Key 是比对用的样子：层、权重、名字，加上这一条内容（动作、寿命、每个条件）的指纹（同 Installed.Key）。名字在一层里不重
// （Check 核）。加规则时指纹写进规则的说明（Desc），5 秒一次的核对连条件一起比（审查 L3）。
func (f Filter) Key() string {
	return fmt.Sprintf("%s/%d/%s#%s", f.Layer, f.Weight, f.Name, f.Fingerprint())
}

// Installed 是我们 provider 下装着的一条规则（枚举出来的样子）。
type Installed struct {
	ID         uint64
	Persistent bool
	Name       string
	Layer      Layer
	Weight     uint8
	Desc       string // 说明：加的时候写进去的「DescPrefix 指纹」
}

// Key 是比对用的样子：层、权重、名字、说明里的指纹（K 组 5 秒一次的核对按它比，同 Filter.Key）。
func (i Installed) Key() string {
	return fmt.Sprintf("%s/%d/%s#%s", i.Layer, i.Weight, i.Name, FingerprintOfDesc(i.Desc))
}

// PlanReplace 是把我们 provider 下 persistent（或静态）那一份换成 fs 要删哪些、加哪些（审查第二轮中 1）：按 Key（层、权重、名字、
// 内容指纹）比，一样的留着不动，变了的删旧加新，fs 里没有的删掉；同一个 Key 装了不止一条的只留一条。另一种寿命的不碰。
// 规则一增删，已有连接的下一个包要重新授权：没变的不重写，加 awg1（SetP2P）这类只动转发层，ALE 层的连接不受牵连。
func PlanReplace(installed []Installed, persistent bool, fs []Filter) (del []uint64, add []Filter) {
	have := map[string][]uint64{}
	for _, i := range installed {
		if i.Persistent == persistent {
			have[i.Key()] = append(have[i.Key()], i.ID)
		}
	}
	for _, f := range fs {
		k := f.Key()
		if ids := have[k]; len(ids) > 0 {
			have[k] = ids[1:] // 留一条，多的下面删
			continue
		}
		add = append(add, f)
	}
	for _, ids := range have {
		del = append(del, ids...)
	}
	sort.Slice(del, func(i, j int) bool { return del[i] < del[j] })
	return del, add
}

// DescPrefix 是我们规则说明的开头；后面跟一个空格和指纹。
const DescPrefix = "MoonSage moonsaged"

// Fingerprint 是这一条 Dump 出来的样子的 sha256 前 12 位。
func (f Filter) Fingerprint() string {
	h := sha256.Sum256([]byte(Dump([]Filter{f})))
	return hex.EncodeToString(h[:6])
}

// Desc 是加规则时写进说明的那句。
func (f Filter) Desc() string { return DescPrefix + " " + f.Fingerprint() }

// FingerprintOfDesc 从说明里取回指纹；不是我们写的样子回空。
func FingerprintOfDesc(desc string) string {
	fp, ok := strings.CutPrefix(desc, DescPrefix+" ")
	if !ok {
		return ""
	}
	return fp
}

// g2 是「隧道地址不从别的网卡出去」（Z9b，主线 11-19，常开）：awg0 开着 Windows 的弱主机发送时，绑在隧道地址上的
// 套接字发往公网，包从物理网卡出去、源地址是隧道地址。ALE 层的「网卡类型」看的是源地址那张（awg0，类型 53），K2 会放过；
// 这种包要过转发层，转发层看得到真正出去的那张（Z9d B1 实测）。转发层不认网卡类型，只认出口的 LUID：
//   - 15 源地址在内网网段、出口是我们的 Wintun（awg0、awg1）→ 放；
//   - 13 源地址在内网网段、目的在局域网 → 放：本机下面的机器（WSL2、Hyper-V）经我们的隧道去内网，回包源地址是内网的，
//     要从 vEthernet 转给它们（G1 转发那组放的就是去的那一半）；目的在内网网段的先被 14 那条 G1 拦了。从哪张网卡出去都放：
//     弱主机下绑隧道地址发往局域网的也放，隧道地址会出现在物理局域网上，不漏真实 IP（审查二轮低 7，方案记在缝里）；
//   - 12 源地址在内网网段 → 拦。
//
// 别人的隧道用它自己网段的包，源地址不在我们的网段里，这条不管（V16）。
func g2(in BaseInput, p netip.Prefix, fwd Layer) []Filter {
	var out []Filter
	for _, luid := range in.luids() {
		out = append(out, Filter{Name: fmt.Sprintf("MoonSage G2 隧道地址走我们的网卡 %s 0x%x", p, luid), Layer: fwd, Weight: WeightG2FwdTunnel,
			Conds:  []Cond{{Field: SourceAddr, Match: Equal, Prefix: p}, {Field: ForwardIface, Match: Equal, Num: luid}},
			Action: Permit, Persistent: true})
	}
	lan := LAN4
	if p.Addr().Is6() {
		lan = LAN6
	}
	for _, l := range lan {
		out = append(out, Filter{Name: "MoonSage G2 隧道地址转给局域网 " + p.String() + " → " + l, Layer: fwd, Weight: WeightG2FwdLAN,
			Conds:  []Cond{{Field: SourceAddr, Match: Equal, Prefix: p}, {Field: DestAddr, Match: Equal, Prefix: netip.MustParsePrefix(l)}},
			Action: Permit, Persistent: true})
	}
	return append(out, Filter{Name: "MoonSage G2 隧道地址不从别的网卡出去 " + p.String(), Layer: fwd, Weight: WeightG2Fwd,
		Conds:  []Cond{{Field: SourceAddr, Match: Equal, Prefix: p}},
		Action: Block, Persistent: true})
}

// Sort 按层、权重从大到小、名字排。
func Sort(fs []Filter) {
	sort.SliceStable(fs, func(i, j int) bool {
		a, b := fs[i], fs[j]
		if a.Layer != b.Layer {
			return a.Layer < b.Layer
		}
		if a.Weight != b.Weight {
			return a.Weight > b.Weight
		}
		return a.Name < b.Name
	})
}

// numLimit 是几个数值条件的上限（Windows 上按 UINT8、UINT16 交给 WFP，超了会被截断成别的数）。
var numLimit = map[Field]uint64{Protocol: 0xff, LocalPort: 0xffff, RemotePort: 0xffff, IcmpType: 0xffff}

// Check 核一份规则的不变量，不对就不交给 WFP：
//   - 每条规则每个 Field 只有一个条件（全是「且」）；
//   - W1：按程序放行的每一条都同时核账户（没提权的用户自己起一份同名程序借不了放行）；
//   - 地址条件和层的 IP 版本对得上；
//   - 同一层里名字不重（5 秒一次的核对按层、权重、名字比）。
func Check(fs []Filter) error {
	keys := map[string]bool{}
	for _, f := range fs {
		if keys[f.Layer.String()+"/"+f.Name] {
			return fmt.Errorf("%s：同一层里有两条同名规则（核对按名字比）", f.Name)
		}
		keys[f.Layer.String()+"/"+f.Name] = true
		seen := map[Field]bool{}
		for _, c := range f.Conds {
			if seen[c.Field] {
				return fmt.Errorf("%s：%s 有两个条件（WFP 里是「或」）", f.Name, c.Field)
			}
			seen[c.Field] = true
			if (c.Field == RemoteAddr || c.Field == DestAddr || c.Field == SourceAddr) && c.Prefix.Addr().Is6() != f.Layer.V6() {
				return fmt.Errorf("%s：网段 %s 和层 %s 的 IP 版本对不上", f.Name, c.Prefix, f.Layer)
			}
			if lim, ok := numLimit[c.Field]; ok && c.Num > lim {
				return fmt.Errorf("%s：%s 的值 %d 超出范围", f.Name, c.Field, c.Num)
			}
		}
		if seen[LocalPort] && seen[IcmpType] {
			return fmt.Errorf("%s：本地端口和 ICMP 类型在 WFP 里是同一栏，不能都写", f.Name)
		}
		if f.Action != Block && seen[AppID] && !seen[UserID] {
			return fmt.Errorf("%s：按程序放行却不核账户（W1）", f.Name)
		}
	}
	return nil
}

// Dump 是给金样本、doctor 看的文本：一行一条。
func Dump(fs []Filter) string {
	s := ""
	for _, f := range fs {
		s += fmt.Sprintf("%s w=%d %s persistent=%v %q", f.Layer, f.Weight, f.Action, f.Persistent, f.Name)
		for _, c := range f.Conds {
			s += " [" + c.String() + "]"
		}
		s += "\n"
	}
	return s
}

// SubLayer 是 WFP 里的一个子层（Engine.SubLayers 读，doctor 看排位，Z9e 方案 E6 第 5 条）。Ours 是我们的（SublayerKey）。
// 排位规律（97 上机核的，微软没写）：新建的子层要 0xFFFF，被占就排 0xFFFE，排下去的不升回（占着的走了不升，重启照存下的）。
type SubLayer struct {
	Name   string
	Weight uint16
	Ours   bool
}
