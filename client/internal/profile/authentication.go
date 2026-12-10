package profile

import (
	"crypto/hmac"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"os"
)

const (
	MACHeader    = "X-MoonSage-Profile-MAC"
	FileFormat   = "moonsage-profile-file-v1"
	maxBodyBytes = 256 << 10
	maxFileBytes = 2 << 20 // JSON 字符串的转义会让档案文件比 HTTP 原文大
)

var ErrMAC = errors.New("档案认证码不对：发布地址可能已经不是原来那台服务器")

// MAC 按档案协议，用设备的 AWG 预共享密钥认证档案的原始字节。
func MAC(body []byte, psk string) (string, error) {
	key, err := base64.StdEncoding.DecodeString(psk)
	if err != nil || len(key) != 32 {
		return "", errors.New("本机 AWG 预共享密钥无效")
	}
	derive := hmac.New(sha256.New, key)
	derive.Write([]byte("moonsage-profile-mac-v1"))
	mac := hmac.New(sha256.New, derive.Sum(nil))
	mac.Write(body)
	return hex.EncodeToString(mac.Sum(nil)), nil
}

func Verify(body []byte, mac, psk string) error {
	expected, err := MAC(body, psk)
	if err != nil {
		return err
	}
	if !hmac.Equal([]byte(expected), []byte(mac)) {
		return ErrMAC
	}
	return nil
}

// ReadBody 读完整的档案，超限时整份拒绝。
func ReadBody(r io.Reader) ([]byte, error) { return readBounded(r, maxBodyBytes) }

func readBounded(r io.Reader, maxBytes int64) ([]byte, error) {
	b, err := io.ReadAll(io.LimitReader(r, maxBytes+1))
	if err == nil && int64(len(b)) > maxBytes {
		err = errors.New("档案超过大小上限")
	}
	return b, err
}

// ReadFile 读离线档案文件。先限大小，内容交给 ParseFile 认证。
func ReadFile(path string) ([]byte, error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	return readBounded(f, maxFileBytes)
}

// ParseFile 先认证信封里档案的字节，再解档案内容。
func ParseFile(b []byte, psk string) (*Profile, error) {
	var f struct {
		Format string `json:"format"`
		Body   string `json:"profile"`
		MAC    string `json:"mac"`
	}
	if len(b) > maxFileBytes || json.Unmarshal(b, &f) != nil || f.Format != FileFormat || f.Body == "" || len(f.Body) > maxBodyBytes {
		return nil, errors.New("档案文件格式无效（需要从面板下载的 MoonSage 档案文件）")
	}
	body := []byte(f.Body)
	if err := Verify(body, f.MAC, psk); err != nil {
		return nil, err
	}
	return Parse(body)
}
