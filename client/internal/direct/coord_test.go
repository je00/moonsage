package direct

// 验收题 C2（方案）：协调口只收 10.20.0.1 发来的信号和名单里对端的消息，别的丢；
// 收到信号 2 秒内去取名单（两次取之间至少隔 2 秒），平时每 poll 取一次。

import (
	"bytes"
	"net/netip"
	"testing"
	"time"
)

func TestClassify(t *testing.T) {
	peers := []Peer{{Name: "nas", Address: netip.MustParseAddr("10.20.0.103"), PublicKey: [32]byte{1}}}
	from := func(s string) netip.AddrPort { return netip.MustParseAddrPort(s) }
	big := bytes.Repeat([]byte{'x'}, MaxMessage+1)
	cases := []struct {
		name  string
		from  netip.AddrPort
		b     []byte
		want  Verdict
		iface string // 空是 awg0
	}{
		{"VPS 的信号", from("10.20.0.1:40000"), Poke, Signal, ""},
		{"VPS 发来别的内容", from("10.20.0.1:40000"), []byte("hello"), Drop, ""},
		{"VPS 的信号多一个字节", from("10.20.0.1:40000"), append(append([]byte(nil), Poke...), '\n'), Drop, ""},
		{"名单里的对端", from("10.20.0.103:9082"), []byte(`{"v":1}`), Message, ""},
		{"名单里的对端发信号的内容", from("10.20.0.103:9082"), Poke, Message, ""},
		{"名单里的对端发空包", from("10.20.0.103:9082"), nil, Drop, ""},
		{"名单里的对端发太大的包", from("10.20.0.103:9082"), big, Drop, ""},
		{"不在名单的设备", from("10.20.0.104:9082"), []byte(`{"v":1}`), Drop, ""},
		{"不在名单的设备冒充信号", from("10.20.0.104:9082"), Poke, Drop, ""},
		{"本机自己", from("10.20.0.105:9082"), Poke, Drop, ""},
		{"公网地址", from("203.0.113.5:9082"), Poke, Drop, ""},
		{"IPv4 映射的 IPv6 写法", netip.AddrPortFrom(netip.MustParseAddr("::ffff:10.20.0.1"), 1), Poke, Signal, ""},
		// 入口网卡（Z13c 审查中 2）：源地址只在经 AWG 进来时才是身份。从物理网卡进来、源地址伪造成 VPS 或对端的都丢
		{"物理网卡进来冒充 VPS", from("10.20.0.1:40000"), Poke, Drop, "eth0"},
		{"物理网卡进来冒充对端", from("10.20.0.103:9082"), []byte(`{"v":1}`), Drop, "en0"},
		{"对端经直连网卡来的", from("10.20.0.103:9082"), []byte(`{"v":1}`), Message, "awg1"},
		{"直连网卡进来的 VPS 信号", from("10.20.0.1:40000"), Poke, Drop, "awg1"},
		{"回环进来冒充对端", from("10.20.0.103:9082"), []byte(`{"v":1}`), Drop, "lo"},
		{"认不出入口网卡", from("10.20.0.1:40000"), Poke, Drop, "?"},
	}
	for _, c := range cases {
		in := c.iface
		switch in {
		case "":
			in = "awg0"
		case "?":
			in = ""
		}
		if got := Classify(c.from, in, c.b, self, peers, Tunnels{Awg0: "awg0", Awg1: "awg1"}); got != c.want {
			t.Errorf("%s：判成 %v，要 %v", c.name, got, c.want)
		}
	}
}

// TestSchedule：平时每 poll 取一次；信号让下一次提前到「上次取以后 2 秒」和「现在」里晚的那个；几个信号并成一次。
func TestSchedule(t *testing.T) {
	const poll = 15 * time.Second
	s := &Schedule{}
	if w := s.Wait(0, poll); w != 0 {
		t.Fatalf("还没取过：马上取，却要等 %v", w)
	}
	s.Fetched(10 * time.Second)
	if w := s.Wait(11*time.Second, poll); w != 14*time.Second {
		t.Fatalf("取完 1 秒：还要等 14 秒，却是 %v", w)
	}
	s.Signal()
	if w := s.Wait(10500*time.Millisecond, poll); w != 1500*time.Millisecond {
		t.Fatalf("取完 0.5 秒来了信号：再等 1.5 秒（隔满 2 秒），却是 %v", w)
	}
	s.Signal() // 第二个信号并进去
	if w := s.Wait(12*time.Second, poll); w != 0 {
		t.Fatalf("隔满 2 秒了：马上取，却要等 %v", w)
	}
	s.Fetched(12 * time.Second)
	if w := s.Wait(13*time.Second, poll); w != 14*time.Second {
		t.Fatalf("取过以后信号清掉了：照 poll 等 14 秒，却是 %v", w)
	}
	s.Signal()
	if w := s.Wait(20*time.Second, poll); w != 0 {
		t.Fatalf("隔了 8 秒来信号：马上取，却要等 %v", w)
	}
	if w := s.Wait(40*time.Second, poll); w != 0 {
		t.Fatalf("过了 poll 还没取：马上取，却要等 %v", w)
	}
}

// TestClassifyNoAwg0Name：不知道 awg0 叫什么（没配）时什么都不收：宁可不协调，不认物理网卡来的。
func TestClassifyNoAwg0Name(t *testing.T) {
	if got := Classify(netip.MustParseAddrPort("10.20.0.1:1"), "", Poke, self, nil, Tunnels{}); got != Drop {
		t.Fatalf("判成 %v", got)
	}
}
