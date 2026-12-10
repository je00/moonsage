package ctl

import (
	"bytes"
	"encoding/json"
	"flag"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

// 电脑版 App（moonsage-app 仓库，Z8c）的 Rust 端照这份协议读写控制口。这里把控制口真正发出去的那一行
// （json.Encoder，和 Call、Serve 一样）存成样本，App 的测试读同一批文件，两边不手敲。
// ctl 改了字段：go test ./internal/ctl -run Golden -update 重出，再拷到 App 仓库的 src-tauri/src/moonsage/testdata/。
var update = flag.Bool("update", false, "重写 testdata 里的样本")

var (
	t0      = time.Date(2026, 11, 17, 9, 31, 0, 0, time.UTC) // 样本里的「现在」，App 的测试按它算多久以前
	started = t0.Add(-2 * time.Hour)
)

func baseStatus() *Status {
	return &Status{
		Version: "0.9.0", Node: "z8c-test", Started: started,
		Exec: "relay", Path: "udp", Phase: "udp", Pin: "auto", ProbeMode: "ping", Target: "10.99.0.1",
		UDPEntry: "主入口", UDPEntries: []string{"主入口", "备用 1"}, TCPAvail: true,
		LastSwitch: t0.Add(-2 * time.Minute), LastSwitchWhy: "切回 UDP 主入口，观察 60 秒稳定", Switches24h: 2,
		Iface: "utun4", Driver: DriverEmbedded, AWGOK: true, Endpoint: "127.0.0.1:51830", Handshake: t0.Add(-41 * time.Second), Address: "10.99.0.2",
		RxBytes: 123456, TxBytes: 65432,
		Upstream:         "203.0.113.10:443",
		RelayUDP:         &Socket{Local: "127.0.0.1:51830", Remote: "203.0.113.10:443", TxBytes: 1000, RxBytes: 2000, LastRx: t0.Add(-3 * time.Second)},
		ProfileRefreshed: t0.Add(-3 * time.Hour),
		Home:             &HomeStatus{State: HomeAway, Why: "默认网关的 MAC 不是登记的家里网关", Since: t0.Add(-time.Hour), Checked: t0.Add(-30 * time.Second)},
	}
}

// goldenSamples：文件名 → 控制口发出去的那一个值。边界照 dev-workflow：零值时刻、缺字段、第一次。
func goldenSamples() map[string]any {
	udp := baseStatus()

	tcp := baseStatus()
	tcp.Path, tcp.Phase, tcp.UDPEntry = "tcp", "tcp", "主入口"
	tcp.TCPSince, tcp.NextTry = t0.Add(-12*time.Minute), t0.Add(4*time.Minute)
	tcp.LastSwitchWhy = "断线（ping 两轮不通），换端口仍不通，切到 TCP"
	tcp.Endpoint = "127.0.0.1:51830"
	tcp.RelayTCP = &Socket{Local: "127.0.0.1:51831", Remote: "127.0.0.1:51820", TxBytes: 500, RxBytes: 900, LastRx: t0.Add(-1 * time.Second)}
	tcp.WstunnelPid = 4242

	down := baseStatus() // 断了 90 秒，停在走 TCP（不是过渡阶段）
	down.Path, down.Phase, down.Down, down.DownSince = "tcp", "tcp", true, t0.Add(-90*time.Second)
	down.AWGOK, down.Handshake = false, t0.Add(-4*time.Minute)

	switching := baseStatus() // 刚断 20 秒，正在换端口
	switching.Phase, switching.Down, switching.DownSince = "port", true, t0.Add(-20*time.Second)

	pinned := baseStatus() // 钉在 TCP，正在进 TCP（不带 down）
	pinned.Pin, pinned.Phase = "tcp", "enter-tcp"

	linkDown := baseStatus() // 手动断开了 5 分钟（moonsage link down）：daemon 的 markPaused 那样，阶段 paused、AWG 不在
	linkDown.LinkDown, linkDown.LinkSince = true, t0.Add(-5*time.Minute)
	linkDown.Phase, linkDown.AWGOK, linkDown.Endpoint, linkDown.Handshake = "paused", false, "", time.Time{}

	direct := baseStatus() // Z13d：打洞直连，名单里四台各在一步（地址和 App 设备页的样本对得上，Z8j）
	direct.Direct = &DirectStatus{
		List: "取到名单，4 个对端", Fetched: t0.Add(-3 * time.Minute), LeaseEnd: t0.Add(42 * time.Minute),
		Coord: true, Iface: "utun7", LocalV6: 1, LocalV4: 2,
		Peers: []DirectPeer{
			{Name: "test-nas", Address: "10.99.0.3", State: DirectHeard, RTTms: 41, V6: 1, V4: 1, Heard: t0.Add(-10 * time.Second),
				Path: DirectUp, Via: DirectViaIPv6, DirectRTTms: 9},
			{Name: "test-desktop", Address: "10.99.0.21", State: DirectHeard, V4: 1, Heard: t0.Add(-12 * time.Second),
				Path: DirectShaking, Via: DirectViaLAN},
			{Name: "office-pc", Address: "10.99.0.25", State: DirectHeard, V6: 1, Heard: t0.Add(-8 * time.Second), Path: DirectTrying},
			{Name: "build-server", Address: "10.99.0.24", State: DirectHeard, V6: 1, Heard: t0.Add(-20 * time.Second),
				Fails: 5, Retry: t0.Add(5 * time.Minute)},
		},
	}

	busy := baseStatus() // Z9e：网卡没起来（隧道地址被别的网卡占着）：停在 UDP 稳定那一步、算断，AWG 读不到，带出原因
	busy.Down, busy.DownSince = true, t0.Add(-40*time.Second)
	busy.AWGOK, busy.Endpoint, busy.Handshake, busy.RxBytes, busy.TxBytes = false, "", time.Time{}, 0, 0
	busy.Iface, busy.IfaceBusy = "MoonSage", "10.99.0.2 被网卡 awgA 占着"

	first := &Status{ // 刚装好、第一次起来：时刻全是零值，没有 home、没有中转
		Version: "0.9.0", Started: t0.Add(-5 * time.Second), Exec: "endpoint", Path: "udp", Phase: "udp", Pin: "auto",
		ProbeMode: "detect", Iface: "utun4",
	}
	offline := enrollWaiting()
	offline.Front, offline.Panel = "", ""
	offline.CodeExpires, offline.GiveUp = offline.Created.Add(30*time.Minute), offline.Created.Add(30*time.Minute)
	tierOne := withKS(baseStatus(), ksNever())
	tierOne.Killswitch.Gate, tierOne.ProfilePending = KSGateNoProxy, true
	tierOne.ProfileRefreshed = time.Time{}

	return map[string]any{
		"status-udp.json":        Response{Status: udp},
		"status-tcp.json":        Response{Status: tcp},
		"status-down.json":       Response{Status: down},
		"status-switching.json":  Response{Status: switching},
		"status-pinned-tcp.json": Response{Status: pinned},
		"status-first.json":      Response{Status: first},
		"status-tier-one.json":   Response{Status: tierOne},
		"status-link-down.json":  Response{Status: linkDown},
		"status-direct.json":     Response{Status: direct},
		"status-iface-busy.json": Response{Status: busy},
		"status-err.json":        Response{Err: "不认识的命令 statuz"},
		"logs.json": Response{Logs: []LogLine{
			{Seq: 41, Time: t0.Add(-2 * time.Minute), Text: "切回 UDP 主入口，观察 60 秒稳定，停掉 TCP 备用线路"},
			{Seq: 42, Time: t0.Add(-1 * time.Minute), Text: "换了网络（家里 Wi-Fi），马上试 UDP：通"},
		}},
		"request-status.json": Request{Cmd: "status"},
		"request-logs.json":   Request{Cmd: "logs", N: 20, After: 40},
		"request-app.json":    Request{Cmd: "app"},
		// App 的刷新按钮先问一次（89 留下的，Z9e 方案 E3 a）：admin 组能问，Windows 上没提权的 App 也能问
		"request-refresh-profile.json":  Request{Cmd: "refresh-profile"},
		"refresh-profile-verified.json": Response{Msg: "档案取到了，和本机那份一样", ProfileVerified: true},
		// app（Z8d）：在家时带 home_names；地址、名字都是测试值（App 的源码包要公开）
		"app-home.json": Response{App: &AppFacts{
			Node: "z8c-test", Subscription: "https://www.moonsage.test/" + strings.Repeat("ab", 32) + "/clash-z8c-test.yaml",
			Tun:      json.RawMessage(`{"enable":true,"stack":"mixed","auto-route":true,"strict-route":true,"auto-detect-interface":true,"dns-hijack":["any:53"],"mtu":1500,"route-exclude-address":["192.168.0.0/16","172.16.0.0/12","10.99.0.0/24","203.0.113.10/32"]}`),
			AWGCIDRs: []string{"10.99.0.0/24"}, Iface: "utun4",
			VPS: []string{"203.0.113.10"}, FrontDomains: []string{"www.moonsage.test"},
			Hosts:            map[string]string{"git.moonsage.test": "10.99.0.3", "vps.moonsage.test": "10.99.0.1"},
			HomeNames:        map[string]string{"git.moonsage.test": "192.168.104.1"},
			ProfileRefreshed: t0.Add(-3 * time.Hour),
			ProfileVerified:  true,
		}},
		// 刚装好：档案里没有 tun 段、没有 hosts（旧服务端，null），没解析过 VPS（空列表）
		"app-first.json": Response{App: &AppFacts{Node: "z8c-test", AWGCIDRs: []string{"10.99.0.0/24"}, Iface: "utun4", VPS: []string{}, FrontDomains: []string{"www.moonsage.test"}}},
		"app-tier-one.json": Response{App: &AppFacts{Node: "z8c-test", PanelURL: "http://10.99.0.1:19080", AWGCIDRs: []string{"10.99.0.0/24"},
			Iface: "utun4", VPS: []string{}, FrontDomains: []string{}, ProfilePending: true}},

		// 登记模式（Z8e）：status 只带不秘密的 enroll 段；enroll 在等批准、5 分钟内才回码。码、地址都是测试值。
		"request-enroll.json":        Request{Cmd: "enroll"},
		"status-enroll-waiting.json": Response{Status: enrollStatus(enrollWaiting())},
		"status-enroll-offline.json": Response{Status: enrollStatus(offline)},
		"status-enroll-expired.json": Response{Status: enrollStatus(enrollExpired())},
		"enroll-waiting.json": Response{Enroll: enrollWaiting(), Code: &EnrollCode{
			Code: enrollTestCode, URL: "http://10.20.0.1:9080/network/devices/approve/#" + enrollTestCode}},
		"enroll-expired.json": Response{Enroll: enrollExpired()},
		"enroll-offline.json": Response{Enroll: offline, Code: &EnrollCode{Code: enrollTestCode}},
		"enroll-err.json":     Response{Err: "还没登记：先 sudo moonsage enroll"},

		// 断网保护（Z8b）：问的三种、答的几种边界。地址都是测试值（203.0.113.0/24、moonsage.test）。
		"request-killswitch.json":           Request{Cmd: "killswitch"},
		"request-killswitch-pause.json":     Request{Cmd: "killswitch", KS: "pause", Minutes: 5},
		"request-killswitch-allow-add.json": Request{Cmd: "killswitch", KS: "allow-add", Allow: &KSAllow{Domain: "www.moonsage.test", Port: 2222, Proto: "tcp"}},
		"killswitch-never.json":             Response{Killswitch: ksNever()},
		"killswitch-on-core.json":           Response{Killswitch: ksOnCore(), Msg: "断网保护开了：上网内核不在时外网断开，内网照通"},
		"killswitch-on-nocore.json":         Response{Killswitch: ksOnNoCore()},
		"killswitch-paused.json":            Response{Killswitch: ksPaused(), Msg: "临时直连 5 分钟，到点自动恢复"},
		"killswitch-load-error.json":        Response{Killswitch: ksLoadError()},
		"killswitch-other-anchor.json":      Response{Killswitch: ksOtherAnchor()},
		"killswitch-err-root.json":          Response{Err: "改断网保护要管理员认证：sudo moonsage killswitch off"},
		"killswitch-err-pause-off.json":     Response{Err: "断网保护是关着的，不用临时直连"},
		"killswitch-err-platform.json":      Response{Err: "这台没装电脑版，没有断网保护"},
		"status-killswitch.json":            Response{Status: withKS(baseStatus(), ksOnCore())},
		"status-blackhole-taken.json": Response{Status: func() *Status {
			s := withKS(baseStatus(), ksNever())
			s.BlackholeWarn = "内网 10.99.0.0/24 被 utun7 上的路由占着：moonsaged 停了时发往内网的包走它，不是黑洞"
			return s
		}()},
	}
}

func withKS(s *Status, k *KillswitchStatus) *Status { s.Killswitch = k; return s }

// 从没开过：没规则、pf 没开（也没被它开过）；没有例外（关着时不解析、不写 hosts）
func ksNever() *KillswitchStatus {
	return &KillswitchStatus{State: KSOff, Rules: KSRulesNone, CoreNames: []string{"verge-mihomo", "verge-mihomo-alpha"},
		Tunnels: []string{}, Physical: "en0", AWGCIDRs: []string{"10.99.0.0/24"}, Exceptions: []KSException{}, Checked: t0.Add(-3 * time.Second)}
}

// 开着、内核在：例外一条自动的（DoH 解析过）、一条自动的写的是 IP、一条手写的（还没解析过，用行里的初始 IP）
func ksOnCore() *KillswitchStatus {
	k := ksNever()
	k.State, k.Rules, k.PFEnabled = KSOn, KSRulesCore, true
	k.Core = &KSCore{PID: 4321, Name: "verge-mihomo", Since: t0.Add(-40 * time.Minute)}
	k.Tunnels = []string{"utun1024", "utun4"}
	k.Egress = &KSEgress{Iface: "utun1024", Tunnel: true}
	k.Exceptions = []KSException{
		{Source: "auto", Domain: "www.moonsage.test", Port: 443, Proto: "udp", Addrs: []string{"203.0.113.10"}, From: "doh", Resolved: t0.Add(-30 * time.Second)},
		{Source: "auto", Domain: "203.0.113.11", Port: 443, Proto: "tcp", Addrs: []string{"203.0.113.11"}, From: "ip"},
		{Source: "manual", Domain: "www.moonsage.test", Port: 2222, Proto: "tcp", Addrs: []string{"203.0.113.10"}, From: "seed"},
	}
	return k
}

// 开着、内核不在：外网出口没有隧道（物理网卡），例外照样有地址（存下的上次结果）
func ksOnNoCore() *KillswitchStatus {
	k := ksOnCore()
	k.Rules, k.Core = KSRulesBlocked, nil
	k.Tunnels = []string{"utun4"}
	k.Egress = &KSEgress{Iface: "en0", Tunnel: false}
	k.Exceptions[0].From = "cache"
	return k
}

// 临时直连：到点时刻在 4 分 30 秒后，规则撤了
func ksPaused() *KillswitchStatus {
	k := ksOnCore()
	k.State, k.Rules, k.PausedUntil = KSPaused, KSRulesNone, t0.Add(270*time.Second)
	return k
}

// 开着，加载失败：pf 里没有规则（第一次就失败），带上错
func ksLoadError() *KillswitchStatus {
	k := ksOnCore()
	k.Rules, k.PFEnabled = KSRulesNone, false
	k.Error = "加载 pf 规则失败（5 秒后再试）：pfctl: DIOCADDRULE: Device busy"
	return k
}

// 旧版外部断网保护还加载着
func ksOtherAnchor() *KillswitchStatus {
	k := ksOnCore()
	k.OtherAnchor = "com.apple/100.clash-killswitch"
	return k
}

// enrollTestCode 是一段形状对的登记码（测试值，不是真钥匙）。
var enrollTestCode = strings.Repeat("eyJmb3JtYXQiOiJtb29uc2FnZS1kZXZpY2UtdjEi", 8)

func enrollWaiting() *EnrollStatus {
	return &EnrollStatus{Phase: "waiting", Name: "z8e-test", Fingerprint: "0123456789abcdef", Front: "www.moonsage.test",
		Panel: "http://10.20.0.1:9080", Created: t0.Add(-90 * time.Second), CodeExpires: t0.Add(210 * time.Second),
		GiveUp: t0.Add(510 * time.Second), Polled: t0.Add(-2 * time.Second)}
}

// 作废了：钥匙删了，最近一次问前门连不上（带原因），没有码
func enrollExpired() *EnrollStatus {
	e := enrollWaiting()
	e.Phase, e.Why = "expired", "10 分钟没批准，登记码作废、钥匙已删"
	e.Created, e.CodeExpires, e.GiveUp = t0.Add(-11*time.Minute), t0.Add(-6*time.Minute), t0.Add(-time.Minute)
	e.Polled, e.PollErr = t0.Add(-time.Minute), "前门 www.moonsage.test 连不上：i/o timeout"
	return e
}

func enrollStatus(e *EnrollStatus) *Status {
	return &Status{Version: "0.9.0", Started: t0.Add(-2 * time.Minute), Phase: "enroll", Down: true, Enroll: e}
}

func TestGolden(t *testing.T) {
	dir := "testdata"
	if *update {
		if err := os.MkdirAll(dir, 0o755); err != nil {
			t.Fatal(err)
		}
	}
	for name, v := range goldenSamples() {
		var b bytes.Buffer
		if err := json.NewEncoder(&b).Encode(v); err != nil { // 和 Call、Serve 发的一样：一行 JSON 加换行
			t.Fatal(err)
		}
		p := filepath.Join(dir, name)
		if *update {
			if err := os.WriteFile(p, b.Bytes(), 0o644); err != nil {
				t.Fatal(err)
			}
			continue
		}
		want, err := os.ReadFile(p)
		if err != nil {
			t.Fatalf("%s：%v（先跑 go test -run Golden -update）", name, err)
		}
		if !bytes.Equal(b.Bytes(), want) {
			t.Errorf("%s 和样本不一样，ctl 的字段改了就 -update 重出、再拷到 App 仓库：\n现在 %s样本 %s", name, b.Bytes(), want)
		}
	}
}

// 样本读回来是同一个值：Rust 那边照样本写结构，读回不丢字段。
func TestGoldenRoundTrip(t *testing.T) {
	for name, v := range goldenSamples() {
		want, err := os.ReadFile(filepath.Join("testdata", name))
		if err != nil {
			t.Fatal(err)
		}
		switch v.(type) {
		case Response:
			var r Response
			if err := json.Unmarshal(want, &r); err != nil {
				t.Fatalf("%s：%v", name, err)
			}
			var b bytes.Buffer
			json.NewEncoder(&b).Encode(r)
			if !bytes.Equal(b.Bytes(), want) {
				t.Errorf("%s 读回再写不一样", name)
			}
		}
	}
}
