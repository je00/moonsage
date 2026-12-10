// Package punch 是直连网卡 awg1 的收发层（方案 D2、D9、I7、I9）：每一对设备、每个地址族一个 UDP 套接字，打洞包、探测包、
// AWG 加密包都走它，映射一定对得上。对外只给「往对端发、从对端收、这条路通不通」：
//   - 往哪发只由带令牌的回包（pong）定（I7）；令牌经隧道交换（direct 的 hello），每轮换新的；
//   - 只有验过的那条路上来的包交给 AWG，别的来源一律丢；
//   - 每个候选地址每一轮最多发 MaxPerAddr 个打洞包，不查 DNS（I9）。
//
// 名单、租期、轮次、退避、路由都不在这里，归 direct。
package punch

import (
	"bytes"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"errors"
)

// Token 是一对设备这一轮的令牌：每台自己出一个，经隧道告诉对端。打洞包里带的是收包那头的令牌（证明发包的人从隧道里拿到过它）。
type Token [16]byte

// NewToken 出一个新令牌。
func NewToken() Token {
	var t Token
	if _, err := rand.Read(t[:]); err != nil {
		panic(err) // crypto/rand 读不了是系统坏了
	}
	return t
}

// IsZero：没有令牌（对端还没开打、或已经撤了）。
func (t Token) IsZero() bool { return t == Token{} }

func (t Token) String() string { return hex.EncodeToString(t[:]) }

// ParseToken 读 32 位十六进制的令牌；空串是零令牌。
func ParseToken(s string) (Token, error) {
	var t Token
	if s == "" {
		return t, nil
	}
	b, err := hex.DecodeString(s)
	if err != nil || len(b) != len(t) {
		return t, errors.New("令牌不是 32 位十六进制")
	}
	copy(t[:], b)
	if t.IsZero() {
		return t, errors.New("令牌全是 0")
	}
	return t, nil
}

// 打洞包（ping）、回包（pong）的样子，一共 ProbeLen 字节（补满的后面跟着 0，见 encode）：
//
//	0..4   "MSD\x01"
//	4      1 是 ping，2 是 pong
//	5..8   0
//	8..16  这个 ping 的编号（pong 原样带回）
//	16..32 HMAC-SHA256(收包那头的令牌, 前 16 字节) 截 16 字节
//
// 令牌原文不上网（审查中 1，主线 11-18）：在路上嗅包的人拿不到能再用的东西，伪造不了 ping、pong；嗅到的旧 ping 重放，
// 收包那头按编号认出来、不回（seen）。ping 用收包那头（对端）的令牌算，pong 用发 ping 那头的令牌算，所以两种包都由收包的那头
// 用自己的令牌核。不带内网的任何东西（I9）。AWG 的包（含混淆的垃圾包）凑巧长成这样的机会是 2^-32 乘上长度正好 32 的那一点，
// 再过 HMAC 就没有了。
const ProbeLen = 32

// MaxProbeLen 是打洞包（含补满的）最长多少字节，是协议上限，不跟本机的 BigLen 走（Z13e 审查阻断 1，主线 11-19）：
// 两头的 MTU、S4 可以不一样，发 ping 的那头只认和自己的 ping 一样长的 pong，所以收的这头不能拿自己的 BigLen 卡。
// 服务端发的档案里 MTU 在 1180–1420（server_kit_client_profile.py），S4 在 4–16（amneziawg-setup.sh），最长的补满包
// 1420 + 32 + 16 = 1468，留 32 字节余量。长过它的一律不认、不回、不交给 AWG：不然 64KB 的 ping 换 64KB 的 pong，
// 作恶的对端把受害者报成候选、伪造它的来源，本机就成了藏住来源的反射器。本机的 BigLen 也夹在它以内（SetBigLen）。
const MaxProbeLen = 1500

var magic = []byte("MSD\x01")

const (
	kindPing = 1
	kindPong = 2
)

func mac(key Token, head []byte) []byte {
	m := hmac.New(sha256.New, key[:])
	m.Write(head)
	return m.Sum(nil)[:16]
}

// encode 编一个打洞包；key 是收包那头的令牌。size 比 ProbeLen 大时后面补 0（补满到 MTU 的那种，Z13d 审查低 6）。
func encode(kind byte, key Token, tx uint64, size int) []byte {
	b := make([]byte, max(size, ProbeLen))
	copy(b, magic)
	b[4] = kind
	binary.BigEndian.PutUint64(b[8:16], tx)
	copy(b[16:], mac(key, b[:16]))
	return b
}

// looksProbe：开头长得像打洞包（开头、种类、保留位，不短于 ProbeLen）；不像的交给 AWG 那条路去判。补满的更长，后面全是 0 也不核：
// 补的那段不进 HMAC，改了它也只是改了长短，pong 照收到的 ping 一样长回（不放大）。长过 MaxProbeLen 的也算像（handle 当场丢，
// 不交给 AWG），open 不认。
func looksProbe(b []byte) bool {
	return len(b) >= ProbeLen && bytes.Equal(b[:4], magic) && b[5] == 0 && b[6] == 0 && b[7] == 0 &&
		(b[4] == kindPing || b[4] == kindPong)
}

// open 用本机的令牌核一个打洞包：不长过 MaxProbeLen、HMAC 对得上才认，返回种类和编号。
func open(b []byte, key Token) (kind byte, tx uint64, ok bool) {
	if !looksProbe(b) || len(b) > MaxProbeLen || !hmac.Equal(b[16:ProbeLen], mac(key, b[:16])) {
		return 0, 0, false
	}
	return b[4], binary.BigEndian.Uint64(b[8:16]), true
}
