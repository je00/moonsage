package ctl

import "time"

// 打洞直连里一台对端的协调状态（DirectPeer.State，Z13c：只协调、不改包的走向）。
const (
	DirectWaiting = "waiting" // 发了 hello，还没回音
	DirectHeard   = "heard"   // 最近收到过它的 hello：它在、能协调
	DirectSilent  = "silent"  // 连发几次都没回音：多半没装新版或不在线
)

// 一台对端的包走哪条路（DirectPeer.Path，Z13d）：空是经 VPS。
const (
	DirectTrying  = "trying"    // 在打洞
	DirectShaking = "handshake" // 路验过，直连网卡在握手
	DirectUp      = "direct"    // 直连：包走直连网卡
)

// 直连走的是哪一族（DirectPeer.Via）。
const (
	DirectViaIPv6 = "ipv6"
	DirectViaLAN  = "lan"  // 私网 IPv4（两台在一个局域网）
	DirectViaIPv4 = "ipv4" // 公网 IPv4（Z13e 打洞）
)

// DirectStatus 是打洞直连的现状（方案 docs/client/z13-p2p-方案.md）。moonsage status 看它；不上报给 VPS。
// 只有名字、地址、状态、个数和往返：对端的候选地址、公钥不出这里。时刻是零值时表示没有。
type DirectStatus struct {
	List     string       `json:"list"`                      // 最近一次取名单的结果（给人看）
	Fetched  time.Time    `json:"fetched"`                   // 最近一次续上的时刻
	LeaseEnd time.Time    `json:"lease_end"`                 // 名单在这一刻以前有效
	Coord    bool         `json:"coord"`                     // 协调口开着
	Iface    string       `json:"interface,omitempty"`       // 直连网卡（awg1）的名字；没建是空
	IfaceErr string       `json:"interface_error,omitempty"` // 建不了直连网卡的原因（C7）
	LocalV6  int          `json:"local_v6"`                  // 本机的候选个数
	LocalV4  int          `json:"local_v4"`
	Peers    []DirectPeer `json:"peers"`
}

// DirectPeer 是名单里的一台。
type DirectPeer struct {
	Name    string    `json:"name"`
	Address string    `json:"address"`
	State   string    `json:"state"`
	RTTms   int       `json:"rtt_ms,omitempty"` // 隧道里 hello 来回一趟（经 VPS）
	V6      int       `json:"v6"`               // 对方报来的候选个数
	V4      int       `json:"v4"`
	Heard   time.Time `json:"heard"` // 最近一次收到它的 hello

	Path        string    `json:"path,omitempty"`          // 包走哪条路：空是经 VPS，见 DirectTrying 那几个
	Via         string    `json:"via,omitempty"`           // 直连走的哪一族：DirectViaIPv6 那几个（不给地址）
	DirectRTTms int       `json:"direct_rtt_ms,omitempty"` // 直连的往返（探测包）
	Fails       int       `json:"fails,omitempty"`         // 连着几轮没打通
	Retry       time.Time `json:"retry,omitzero"`          // 退避中：这一刻再打
}
