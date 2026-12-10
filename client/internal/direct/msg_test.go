package direct

// 协调消息（方案接口三）：hello 报本机这一轮的令牌和候选（带端口）、回对方的序号；一个包不超过 MaxMessage。

import (
	"net/netip"
	"reflect"
	"strings"
	"testing"

	"moonsage/client/internal/direct/punch"
)

var tok1 = punch.Token{1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16}

func TestHelloRoundTrip(t *testing.T) {
	h := Hello{Seq: 7, Ack: 3, Token: tok1, V6: aps("2001:db8:1::10"), V4: []netip.AddrPort{netip.MustParseAddrPort("192.168.0.5:41000"), netip.MustParseAddrPort("10.1.2.3:41999")}}
	b, err := h.Encode()
	if err != nil {
		t.Fatal(err)
	}
	if len(b) > MaxMessage {
		t.Fatalf("%d 字节，超过 %d", len(b), MaxMessage)
	}
	got, err := DecodeHello(b, self)
	if err != nil {
		t.Fatal(err)
	}
	if !reflect.DeepEqual(got, h) {
		t.Fatalf("来回一趟变了：%+v → %+v", h, got)
	}
	// 没在打：没有令牌、不带候选；对端报了候选也不收
	got, err = DecodeHello([]byte(`{"v":3,"t":"hello","seq":1,"c6":[],"c4":["192.168.0.5:41000"]}`), self)
	if err != nil || !got.Token.IsZero() || len(got.V4) != 0 {
		t.Fatalf("没令牌的候选不收：%+v %v", got, err)
	}
}

func TestHelloFullFits(t *testing.T) {
	h := Hello{Token: tok1}
	h.Seq, h.Ack = 1<<32-1, 1<<32-1
	for i := 0; i < MaxCands; i++ {
		h.V6 = append(h.V6, netip.AddrPortFrom(a("2001:db8:ffff:ffff:ffff:ffff:ffff:fff"+string(rune('0'+i))), 41999))
		h.V4 = append(h.V4, netip.AddrPortFrom(netip.AddrFrom4([4]byte{192, 168, 255, byte(250 + i)}), 41999))
	}
	b, err := h.Encode()
	if err != nil || len(b) > MaxMessage {
		t.Fatalf("候选报满也要装得下一个包：%d 字节 %v", len(b), err)
	}
}

func TestDecodeHelloRejects(t *testing.T) {
	cases := map[string]string{
		"不是 JSON":    `{`,
		"Z13c 的版本 1": `{"v":1,"t":"hello","seq":1,"v6":[],"v4":[]}`,
		"类型不认识":      `{"v":3,"t":"go","seq":1,"c6":[],"c4":[]}`,
		"序号是 0":      `{"v":3,"t":"hello","seq":0,"c6":[],"c4":[]}`,
		"序号超范围":      `{"v":3,"t":"hello","seq":4294967296,"c6":[],"c4":[]}`,
		"候选不是字符串列表":  `{"v":3,"t":"hello","seq":1,"c6":"[2001:db8::1]:41000","c4":[]}`,
		"多了不认识的字段":   `{"v":3,"t":"hello","seq":1,"c6":[],"c4":[],"cmd":"rm"}`,
		"令牌不是十六进制":   `{"v":3,"t":"hello","seq":1,"tok":"zz","c6":[],"c4":[]}`,
		"令牌全是 0":     `{"v":3,"t":"hello","seq":1,"tok":"00000000000000000000000000000000","c6":[],"c4":[]}`,
		"太大":         `{"v":3,"t":"hello","seq":1,"c6":["` + strings.Repeat("a", MaxMessage) + `"],"c4":[]}`,
	}
	for name, s := range cases {
		if h, err := DecodeHello([]byte(s), self); err == nil {
			t.Errorf("%s：该拒，却读成 %+v", name, h)
		}
	}
}

// TestDecodeHelloCleans：读得懂的消息里，不合 D14 的候选丢掉，不整份拒（对端的网卡上本来就会有回环、链路本地这些）。
func TestDecodeHelloCleans(t *testing.T) {
	h, err := DecodeHello([]byte(`{"v":3,"t":"hello","seq":5,"tok":"`+tok1.String()+`","c6":["[2001:db8::1]:41000","[fe80::1]:41000"],"c4":["10.20.0.1:41000","192.168.0.9:41000","192.168.0.9:53"]}`), self)
	if err != nil {
		t.Fatal(err)
	}
	if !reflect.DeepEqual(h.V6, aps("2001:db8::1")) || !reflect.DeepEqual(h.V4, aps("192.168.0.9")) {
		t.Fatalf("没筛：%+v", h)
	}
}
