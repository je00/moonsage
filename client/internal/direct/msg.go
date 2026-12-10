package direct

import (
	"bytes"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"net/netip"

	"moonsage/client/internal/direct/punch"
)

// Hello 是协调消息（方案接口三）：经隧道（VPS 转）发给名单里的对端，回对方的序号（Ack 是 0 表示不是回）。
// Z13d 起带本机这一轮的打洞令牌和候选（套接字绑的地址和端口）；没在打时令牌是零、没有候选。
// Z13e 起（版本 3）还带 IPv4 打洞要的：本机的映射判成什么（NAT：还在问是空）、本机这一轮是第几轮（Round，定先后）、
// 后发的那头冲收信这头的哪一轮（它令牌的前 4 字节）用小 TTL 打开了自己这头（Opened，零是还没有；收信的只认对得上自己这一轮的）；
// IPv4 的候选里多了 STUN 问到的映射。
// 版本只认 3：Z13c 的 1、Z13d 的 2 和它互不认，旧版的对端当没回音（照旧经 VPS）。
type Hello struct {
	Seq, Ack uint32
	Token    punch.Token
	V6, V4   []netip.AddrPort
	NAT      string
	Round    uint32
	Opened   [4]byte
}

type wireHello struct {
	V   int      `json:"v"`
	T   string   `json:"t"`
	Seq uint32   `json:"seq"`
	Ack uint32   `json:"ack,omitempty"`
	Tok string   `json:"tok,omitempty"`
	C6  []string `json:"c6"`
	C4  []string `json:"c4"`
	NAT string   `json:"nat,omitempty"`
	N   uint32   `json:"n,omitempty"`
	O   string   `json:"o,omitempty"`
}

// Encode 编成一个包。
func (h Hello) Encode() ([]byte, error) {
	w := wireHello{V: 3, T: "hello", Seq: h.Seq, Ack: h.Ack, C6: []string{}, C4: []string{}, NAT: h.NAT, N: h.Round}
	if h.Opened != ([4]byte{}) {
		w.O = hex.EncodeToString(h.Opened[:])
	}
	if !h.Token.IsZero() {
		w.Tok = h.Token.String()
	}
	for _, a := range h.V6 {
		w.C6 = append(w.C6, a.String())
	}
	for _, a := range h.V4 {
		w.C4 = append(w.C4, a.String())
	}
	b, err := json.Marshal(w)
	if err != nil {
		return nil, err
	}
	if len(b) > MaxMessage {
		return nil, fmt.Errorf("hello 有 %d 字节，超过 %d", len(b), MaxMessage)
	}
	return b, nil
}

// DecodeHello 读一个 hello：格式不对整个拒（多字段、版本、类型、序号是 0、令牌不对），候选照 D14 筛（CleanPeerCands）。
// 没有令牌的不带候选（候选只对那一轮的令牌有意义）。
func DecodeHello(b []byte, s Self) (Hello, error) {
	if len(b) > MaxMessage {
		return Hello{}, errors.New("消息太大")
	}
	var w wireHello
	d := json.NewDecoder(bytes.NewReader(b))
	d.DisallowUnknownFields()
	if err := d.Decode(&w); err != nil {
		return Hello{}, fmt.Errorf("消息读不懂：%w", err)
	}
	if d.More() {
		return Hello{}, errors.New("消息后面还有东西")
	}
	if w.V != 3 || w.T != "hello" || w.Seq == 0 {
		return Hello{}, fmt.Errorf("消息不认识（v=%d t=%q seq=%d）", w.V, w.T, w.Seq)
	}
	if w.NAT != punch.NATPending && w.NAT != punch.NATEIM && w.NAT != punch.NATOther {
		return Hello{}, fmt.Errorf("消息里的映射判定不认识：%q", w.NAT)
	}
	var opened [4]byte
	if w.O != "" {
		b, err := hex.DecodeString(w.O)
		if err != nil || len(b) != 4 {
			return Hello{}, fmt.Errorf("消息里的「打开了」不是 8 位十六进制：%q", w.O)
		}
		opened = [4]byte(b)
	}
	tok, err := punch.ParseToken(w.Tok)
	if err != nil {
		return Hello{}, fmt.Errorf("消息里的%w", err)
	}
	h := Hello{Seq: w.Seq, Ack: w.Ack, Token: tok}
	if !tok.IsZero() { // 映射、轮次、小 TTL 都只对那一轮的令牌有意义
		h.V6, h.V4 = CleanPeerCands(w.C6, w.C4, s)
		h.NAT, h.Round, h.Opened = w.NAT, w.N, opened
	}
	return h, nil
}
