// Package ctl 是 moonsaged 的本机控制口（Unix 套接字，设计第四节）：一问一答，各一行 JSON。
// moonsage 命令（status、path、logs）用它；以后电脑版 App（Z8）、上报（Z6）也读同一份 Status。
package ctl

import (
	"bufio"
	"encoding/json"
	"errors"
	"net"
	"time"
)

// Request 是一问。
type Request struct {
	Cmd   string `json:"cmd"`             // status、path、logs、home、link、app、enroll、devices、killswitch、refresh-profile（89）
	Pin   string `json:"pin,omitempty"`   // path：auto、udp、tcp；空是只看
	N     int    `json:"n,omitempty"`     // logs：最多几行
	After uint64 `json:"after,omitempty"` // logs：这个序号之后的
	// home：Answer 是 yes、no（空是只看），MAC 是用户看到、要答的那个网关 MAC（home.go）
	Answer string `json:"answer,omitempty"`
	MAC    string `json:"mac,omitempty"`
	// link：up、down（空是只看）；手动连接、断开内网，改要 root（Z8c）
	Link string `json:"link,omitempty"`
	// devices（Z8f，设计 6.6）：Probe 是这一轮探谁（none、open、all、one，空是 none），Name 是选中的、要探的那台；
	// Star 是 pin、unpin 时改置顶（Name 是哪台），这时不取设备。admin 组能问（主线 11-18 定）。
	Probe string `json:"probe,omitempty"`
	Name  string `json:"name,omitempty"`
	Star  string `json:"star,omitempty"`
	// killswitch（Z8b，killswitch.go）：KS 是 on、off、pause、allow-add、allow-del（空是只看），改的只认 root；
	// Minutes 是 pause 多少分钟（1–120），Allow 是 allow-add、allow-del 那一条。
	KS      string   `json:"ks,omitempty"`
	Minutes int      `json:"minutes,omitempty"`
	Allow   *KSAllow `json:"allow,omitempty"`
	// ProfileFile 是档案文件内容；import-profile 和 import-enrollment-profile 只收已提权管理员的请求。
	ProfileFile []byte `json:"profile_file,omitempty"`

	// PeerUID 是连进来的那一头的 uid（Serve 从套接字上读：macOS LOCAL_PEERCRED、Linux SO_PEERCRED），不从 JSON 读；
	// 读不出来是 -1。要特权的命令（Z8b 的关断网保护这类）用 FromRoot 核。Windows 上已提权的管理员、SYSTEM 记成 0，
	// 没提权的管理员记成 -1，别的连接在 Serve 里就拒了（winsec.Gate）。
	PeerUID int `json:"-"`
}

// FromRoot：问的那一头是 root。读不出对端是谁时当不是。
func (r Request) FromRoot() bool { return r.PeerUID == 0 }

// LogLine 是一行日志。
type LogLine struct {
	Seq  uint64    `json:"seq"`
	Time time.Time `json:"time"`
	Text string    `json:"text"`
}

// Socket 是中转的一个套接字。
type Socket struct {
	Local   string    `json:"local"`
	Remote  string    `json:"remote"`
	TxBytes uint64    `json:"tx_bytes"`
	RxBytes uint64    `json:"rx_bytes"`
	LastRx  time.Time `json:"last_rx"`
}

const (
	DriverKernel   = "kernel"
	DriverEmbedded = "embedded"
)

// Status 是现状（moonsage status）。时刻都是零值时表示没有。
type Status struct {
	Version   string    `json:"version"`
	Node      string    `json:"node"`
	Started   time.Time `json:"started"`
	Exec      string    `json:"exec"`  // relay、endpoint
	Path      string    `json:"path"`  // udp、tcp
	Phase     string    `json:"phase"` // 状态机在哪一步；手动断开（link down）时是 paused
	Pin       string    `json:"pin"`   // auto、udp、tcp
	ProbeMode string    `json:"probe_mode"`
	Target    string    `json:"probe_target"`
	UDPEntry  string    `json:"udp_entry"` // 当前（或最近一次）用的 UDP 入口
	// UDPEntries 是档案里各 UDP 入口给人看的名字，照档案的顺序（App 的线路卡一个入口一行，Z8d）；不带主机、端口。
	UDPEntries []string  `json:"udp_entries"`
	TCPAvail   bool      `json:"tcp_available"`
	Down       bool      `json:"down"`
	DownSince  time.Time `json:"down_since"`
	TCPSince   time.Time `json:"tcp_since"`
	NextTry    time.Time `json:"next_try"`
	LockUntil  time.Time `json:"lock_until"`

	LastSwitch    time.Time `json:"last_switch"`
	LastSwitchWhy string    `json:"last_switch_why"`
	Switches24h   int       `json:"switches_24h"`

	Iface     string    `json:"interface"`
	Driver    string    `json:"driver,omitempty"`
	AWGOK     bool      `json:"awg_ok"`
	Endpoint  string    `json:"endpoint"`
	Handshake time.Time `json:"handshake"`
	RxBytes   int64     `json:"rx_bytes"`
	TxBytes   int64     `json:"tx_bytes"`

	Upstream string  `json:"relay_upstream,omitempty"`
	RelayUDP *Socket `json:"relay_udp,omitempty"`
	RelayTCP *Socket `json:"relay_tcp,omitempty"`

	WstunnelPid int `json:"wstunnel_pid"`

	ProfileRefreshed  time.Time `json:"profile_refreshed"`
	ProfileFailed     time.Time `json:"profile_failed"`
	ProfilePending    bool      `json:"profile_pending,omitempty"`
	ProfileMACInvalid bool      `json:"profile_mac_invalid,omitempty"`

	Address   string    `json:"address"`    // 本机内网地址（档案 awg.address 去掉掩码）
	LinkDown  bool      `json:"link_down"`  // 手动断开了（moonsage link down）：不探测、AWG 下线
	LinkSince time.Time `json:"link_since"` // 手动断开的时刻

	Home *HomeStatus `json:"home,omitempty"` // 在家直连（home.go）

	// Enroll 是登记模式（Z8e，设计 7.4）：还没登记、moonsaged 在等批准时才有，Phase 是 enroll；只有不秘密的几样。
	Enroll *EnrollStatus `json:"enroll,omitempty"`

	// Killswitch 是断网保护（Z8b，killswitch.go）：电脑版上有，没装电脑版的 Linux（NAS、服务器）上没有这一段。
	Killswitch *KillswitchStatus `json:"killswitch,omitempty"`
	// Direct 是打洞直连（Z13，direct.go）：moonsaged 是旧版本时没有这一段。
	Direct *DirectStatus `json:"direct,omitempty"`
	// BlackholeWarn：内网那一整段被别的路由占着、没加上黑洞时的说明（Z8b 方案 D12）：moonsaged 停了时发往内网的包
	// 走那条路由，不是黑洞。没有这回事是空。
	BlackholeWarn string `json:"blackhole_warning,omitempty"`
	// IfaceBusy：网卡没起来、因为隧道地址被别的网卡占着（Z9e，只在 Windows 上会有），例「10.20.0.101 被网卡 test-desktop 占着」。
	// 这时 down 是 true、phase 停在稳定那一步，不在抢救；App、命令行显示「断开」带出这句。手动断开时清掉。没有是空。
	IfaceBusy string `json:"iface_busy,omitempty"`
}

// EnrollStatus 是登记到哪了（moonsage enroll，Z8e）。时刻都是墙上时间，零值表示没有。不带任何秘密：
// 私钥、预共享密钥、一次性令牌、登记码都不在这里（登记码只在 enroll 命令的回话里，见 EnrollCode）。
type EnrollStatus struct {
	Phase       string    `json:"phase"` // waiting 等批准、expired 作废、cancelled 撤销、failed 取到的档案不对
	Name        string    `json:"name"`  // 新设备自报的名字（批准时面板能改，最后以档案里的节点名为准）
	Fingerprint string    `json:"fingerprint"`
	Front       string    `json:"front"` // 前门主机（问一次性令牌的地方）
	Panel       string    `json:"panel"` // 面板地址（二维码里的批准页在它下面）
	Created     time.Time `json:"created"`
	CodeExpires time.Time `json:"code_expires"`       // 过了这一刻二维码作废，不再回登记码
	GiveUp      time.Time `json:"give_up"`            // 过了这一刻不再问前门、删钥匙
	Polled      time.Time `json:"polled"`             // 最近一次问前门
	PollErr     string    `json:"poll_err,omitempty"` // 最近一次问前门出的错（带前门主机，不带令牌）；还没批准不算错
	Why         string    `json:"why,omitempty"`      // 作废、撤销、失败的原因
}

// EnrollCode 是二维码的内容：登记码和批准页地址（# 后面是登记码）。里面有预共享密钥和一次性令牌：
// 控制口只在等批准、二维码还没作废时回它（主线 11-17 定放给 admin 组）；不进日志、logs、doctor。
type EnrollCode struct {
	Code string `json:"code"`
	URL  string `json:"url,omitempty"`
}

// Response 是一答。
type Response struct {
	Err    string    `json:"err,omitempty"`
	Status *Status   `json:"status,omitempty"`
	Pin    string    `json:"pin,omitempty"`
	Logs   []LogLine `json:"logs,omitempty"`

	Home            *HomeStatus `json:"home,omitempty"`             // home（home.go）
	Msg             string      `json:"msg,omitempty"`              // home、link 答完给人看的一句
	ProfileVerified bool        `json:"profile_verified,omitempty"` // refresh-profile 确认本次取到了已认证的档案
	Link            string      `json:"link,omitempty"`             // link：现在是 up 还是 down
	App             *AppFacts   `json:"app,omitempty"`              // app

	Enroll *EnrollStatus `json:"enroll,omitempty"` // enroll：登记到哪了
	Code   *EnrollCode   `json:"code,omitempty"`   // enroll：二维码内容（只在等批准、没作废时有）

	// Devices 是 devices 的回话：和 moonsage devices --json 一样的那份（devices.Report.JSON），原样转出去。
	// ctl 不 import devices（devices 要读 ctl.Status），所以这里存成 JSON。
	Devices json.RawMessage `json:"devices,omitempty"`

	Killswitch *KillswitchStatus `json:"killswitch,omitempty"` // killswitch：现状（改了的话是改完以后的），Msg 是给人看的一句
}

// AppFacts 是电脑版 App 合 mihomo 配置要的几样（app 命令，设计 6.5、6.7，Z8d）：自动配置的订阅和虚拟网卡参数，
// 内网保底层要的网段、名字、VPS 地址。只给这几样，不给整份档案：档案地址、wstunnel 路径密钥都不给。
// 控制口对 admin 组开着，订阅地址里有令牌：这是主线 11-17 定的放宽（App 本来就要把它写进用户读得到的订阅列表）；
// 它不进 moonsaged 的日志、logs 的回话、doctor 报告。
type AppFacts struct {
	Node         string          `json:"node"`
	Subscription string          `json:"subscription"` // 档案 clash_subscription
	PanelURL     string          `json:"panel_url,omitempty"`
	Tun          json.RawMessage `json:"tun,omitempty"` // 档案 tun 段原样（mihomo 的写法）；档案里没有时不带
	AWGCIDRs     []string        `json:"awg_cidrs"`     // 档案 awg.allowed_ips
	// Iface 是 AWG 网卡名。macOS 动态网卡没起来时为空。
	Iface string `json:"interface"`
	// VPS 是 VPS 的公网地址（IPv4，不带掩码）：moonsaged 现在解析到的，加档案 tun 段排除里的 /32；去重、排好序。
	VPS []string `json:"vps"`
	// FrontDomains 是前门的名字：UDP 入口、TCP 线路、订阅地址、档案地址的主机名（是 IP 的不算），去重、排好序。
	FrontDomains []string          `json:"front_domains"`
	Hosts        map[string]string `json:"hosts"`                // 档案 hosts：内网名字 → 地址
	HomeNames    map[string]string `json:"home_names,omitempty"` // 在家时，对上的那个家里网络的 names；不在家时没有
	// ProfileRefreshed 同 Status：App 看它往前走了就下一次订阅、比内容（Z8d 决定 2）。
	ProfileRefreshed time.Time `json:"profile_refreshed"`
	ProfilePending   bool      `json:"profile_pending,omitempty"`
	ProfileVerified  bool      `json:"profile_verified,omitempty"` // 当前档案刷新成功，且晚于上一次失败
}

// Call 问一次。
func Call(socket string, req Request) (*Response, error) {
	c, err := dial(socket, 3*time.Second)
	if err != nil {
		return nil, err
	}
	defer c.Close()
	c.SetDeadline(time.Now().Add(10 * time.Second))
	if err := json.NewEncoder(c).Encode(req); err != nil {
		return nil, err
	}
	var resp Response
	sc := bufio.NewScanner(c)
	sc.Buffer(make([]byte, 64<<10), 16<<20)
	if !sc.Scan() {
		if sc.Err() != nil {
			return nil, sc.Err()
		}
		return nil, errors.New("moonsaged 没回话")
	}
	if err := json.Unmarshal(sc.Bytes(), &resp); err != nil {
		return nil, err
	}
	if resp.Err != "" {
		return &resp, errors.New(resp.Err)
	}
	return &resp, nil
}

// Handler 答一问。
type Handler func(Request) Response

// Serve 在 l 上一直答，直到 l 关掉。
func Serve(l net.Listener, h Handler) {
	for {
		c, err := l.Accept()
		if err != nil {
			if errors.Is(err, net.ErrClosed) {
				return
			}
			continue
		}
		go func(c net.Conn) {
			defer c.Close()
			c.SetDeadline(time.Now().Add(10 * time.Second))
			sc := bufio.NewScanner(c)
			// import-profile 可携带 2 MiB 的档案文件，[]byte 在线上编码为 base64。
			sc.Buffer(make([]byte, 4096), 3<<20)
			if !sc.Scan() {
				return
			}
			var req Request
			var resp Response
			if uid, deny := peerOf(c); deny != "" {
				resp.Err = deny // Windows：认不出是管理员的连接，什么命令都不答（D3）
			} else if err := json.Unmarshal(sc.Bytes(), &req); err != nil {
				resp.Err = "问的不是 JSON"
			} else {
				req.PeerUID = uid
				resp = h(req)
			}
			json.NewEncoder(c).Encode(resp)
		}(c)
	}
}

// Listen 开控制口（unix：建目录、清掉上次留下的套接字、设权限 SetSocketPerms；Windows：建命名管道，带安全描述符）。
// 权限设不上时口照开，第三个返回值说为什么（那样只有 root 连得上）。登记模式（Z8e）和平常模式（daemon.Run）都用它。
func Listen(path string) (net.Listener, error, error) { return listen(path) }

// peerOf 认控制口对端：返回 PeerUID 和拒绝的话（不空就不交给 handler）。unix 上读对端 uid，谁连得上由套接字文件的权限挡；
// Windows 上按对端令牌判（winsec.RoleOf）。测试里换掉它。
var peerOf = peerCheck
