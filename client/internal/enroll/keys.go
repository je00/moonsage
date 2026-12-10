package enroll

import (
	"crypto/ecdh"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"io"
)

// Keys 是新设备的一套钥匙（base64，同 wg genkey、wg pubkey、wg genpsk 的写法）。
type Keys struct {
	Private, Public, PSK string
}

// NewKeys 生成私钥（照 wg genkey 钳位）、公钥、预共享密钥。r 是随机数源（真用时是 crypto/rand.Reader）。
func NewKeys(r io.Reader) (Keys, error) {
	var priv [32]byte
	if _, err := io.ReadFull(r, priv[:]); err != nil {
		return Keys{}, err
	}
	priv[0] &= 248
	priv[31] = priv[31]&127 | 64
	psk := make([]byte, 32)
	if _, err := io.ReadFull(r, psk); err != nil {
		return Keys{}, err
	}
	enc := base64.StdEncoding.EncodeToString
	pub, err := PublicKey(enc(priv[:]))
	if err != nil {
		return Keys{}, err
	}
	return Keys{Private: enc(priv[:]), Public: pub, PSK: enc(psk)}, nil
}

// PublicKey 由私钥算公钥（X25519，同 wg pubkey）。
func PublicKey(private string) (string, error) {
	b, err := base64.StdEncoding.DecodeString(private)
	if err != nil || len(b) != 32 {
		return "", errors.New("私钥形状不对")
	}
	k, err := ecdh.X25519().NewPrivateKey(b)
	if err != nil {
		return "", errors.New("私钥形状不对")
	}
	return base64.StdEncoding.EncodeToString(k.PublicKey().Bytes()), nil
}

// NewToken 是一次性取档案令牌：32 字节随机，64 位小写十六进制（服务端只认这个形状）。
func NewToken(r io.Reader) (string, error) {
	b := make([]byte, 32)
	if _, err := io.ReadFull(r, b); err != nil {
		return "", err
	}
	return hex.EncodeToString(b), nil
}

// Fingerprint 是公钥指纹：公钥 32 字节的 sha256 取前 16 位十六进制（同 control_plane/core.py，面板确认页上显示的）。
// 公钥形状不对时是空串。
func Fingerprint(public string) string {
	b, err := base64.StdEncoding.DecodeString(public)
	if err != nil || len(b) != 32 {
		return ""
	}
	sum := sha256.Sum256(b)
	return hex.EncodeToString(sum[:])[:16]
}
