package direct

import (
	"bytes"
	"net/netip"
	"time"
)

// CoordPort 是协调口（主线 11-18：9082/udp，设备的隧道地址上）：收 VPS 的「名单变了」信号（方案接口二）、
// 名单里对端的协调消息（接口三）。
const CoordPort = 9082

// MaxMessage 是协调口一个包最大多少字节（方案接口三）。
const MaxMessage = 1200

// Poke 是 VPS 发来的「名单变了」信号的全部内容（方案接口二）。不带名单，收到只是去取：冒充也只是多取一次（D4）。
var Poke = []byte("moonsage-direct v1")

// Verdict 是协调口收到一个包以后怎么办。
type Verdict int

const (
	Drop    Verdict = iota // 丢
	Signal                 // VPS 的信号：去取名单
	Message                // 名单里对端的协调消息
)

func (v Verdict) String() string {
	switch v {
	case Signal:
		return "信号"
	case Message:
		return "消息"
	}
	return "丢"
}

// Tunnels 是本机的两张隧道网卡的名字：awg0（经 VPS）、awg1（直连，没建是空）。
type Tunnels struct{ Awg0, Awg1 string }

// Classify 判协调口收到的一个包（I10、方案状态表「不在名单的设备冒充」）。iface 是包从哪张网卡进来的（认不出是空）。
// 源地址就是身份（D5），但只在包经 AWG 进来时才算数：VPS 只收各台自己的地址，awg1 的过滤层也只放名单里的对端。
// 从物理网卡、回环进来的，源地址谁都能写（Linux 的 rp_filter 是 0 或 2、macOS 的弱主机模型都会收），一律丢（Z13c 审查中 2）。
// VPS 的信号只认 awg0 进来的；对端的消息 awg0、awg1 都认（直连以后对端的消息走 awg1）。
func Classify(from netip.AddrPort, iface string, b []byte, s Self, peers []Peer, t Tunnels) Verdict {
	viaAwg0 := t.Awg0 != "" && iface == t.Awg0
	viaAwg1 := t.Awg1 != "" && iface == t.Awg1
	a := from.Addr().Unmap()
	if a == s.VPS {
		if viaAwg0 && bytes.Equal(b, Poke) {
			return Signal
		}
		return Drop
	}
	if (!viaAwg0 && !viaAwg1) || len(b) == 0 || len(b) > MaxMessage {
		return Drop
	}
	for _, p := range peers {
		if p.Address == a {
			return Message
		}
	}
	return Drop
}

// minGap 是两次取名单至少隔多久（方案接口二：信号来得再密，也是 2 秒最多取一次）。
const minGap = 2 * time.Second

// Schedule 定下一次什么时候取名单：平时每 poll 一次；收到信号就提前到「上次取以后 2 秒」，几个信号并成一次。
// 时刻用单调钟（Clock.Mono）。不并发：只由取名单的那个 goroutine 用。
type Schedule struct {
	fetched bool
	last    time.Duration
	signal  bool
}

// Signal 记下收到了一个信号。
func (s *Schedule) Signal() { s.signal = true }

// Fetched 记下 at 这一刻取过一次（不管结果），信号清掉。
func (s *Schedule) Fetched(at time.Duration) { s.fetched, s.last, s.signal = true, at, false }

// Wait 是从 now 起还要等多久再取；0 是马上取。
func (s *Schedule) Wait(now, poll time.Duration) time.Duration {
	if !s.fetched {
		return 0
	}
	due := s.last + poll
	if s.signal {
		due = min(due, s.last+minGap)
	}
	return max(due-now, 0)
}
