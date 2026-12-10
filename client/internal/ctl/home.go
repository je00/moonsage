package ctl

import "time"

// 在家直连的几种状态（HomeStatus.State）。
const (
	HomeIn      = "home"    // 在家：档案 home 段的名字解析到家里地址
	HomeAway    = "away"    // 在外：名字留在档案里的地址或公网解析，走 AWG
	HomeAsk     = "ask"     // 像是家里的网络，但网关 MAC 没登记或和登记的不同：等用户答 moonsage home yes|no
	HomePending = "pending" // 用户答了是、已报给面板，等管理员确认
	HomeOff     = "off"     // 配置里关了
	HomeNone    = "none"    // 档案里没有在家直连（面板没登记家里网络）
)

// HomeStatus 是在家直连的现状（设计 6.7，Z11b）。moonsage status、home、doctor 看它；不上报给 VPS。时刻是零值时表示没有。
type HomeStatus struct {
	State      string    `json:"state"`
	Why        string    `json:"why"`               // 为什么是这个状态（给人看）
	Network    string    `json:"network,omitempty"` // 对上的家里网络（档案里的名称）
	Iface      string    `json:"interface,omitempty"`
	Gateway    string    `json:"gateway,omitempty"`        // 默认网关
	MAC        string    `json:"gateway_mac,omitempty"`    // 邻居表里网关的 MAC（规整过）
	Registered string    `json:"registered_mac,omitempty"` // 档案里登记的网关 MAC
	Names      int       `json:"names,omitempty"`          // 在家时改了几个名字
	Confirming bool      `json:"confirming,omitempty"`     // 判成在家一次了，过几秒再核一次一致才切
	Since      time.Time `json:"since"`                    // 进这个状态的时刻
	Checked    time.Time `json:"checked"`                  // 最近一次判
	Reported   time.Time `json:"reported"`                 // 报给面板的时刻（pending）
}
