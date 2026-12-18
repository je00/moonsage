// Package upgrade verifies signed desktop releases before a privileged switch.
package upgrade

import (
	"bytes"
	"crypto/ed25519"
	"encoding/base64"
	"errors"
	"fmt"
	"io"
	"strings"

	"golang.org/x/crypto/blake2b"
	"golang.org/x/mod/semver"
)

// Public key inside the App's tauri.conf.json plugins.updater.pubkey.
// Both sources must use this key, never one supplied by the manifest.
const releaseKey = "RWTy5bBunlRRFXK0sEyOOrAvgYM8398ob1qQk/Y2FNO0eYxP2m8nzfP2"

func newer(version, current string) bool {
	valid := func(v string) bool {
		core, _, _ := strings.Cut(v, "-")
		core, _, _ = strings.Cut(core, "+")
		return strings.Count(core, ".") == 2 && semver.IsValid("v"+v)
	}
	return valid(current) && valid(version) && semver.Compare("v"+version, "v"+current) > 0
}

// Tauri wraps the four-line minisign file in base64. Only ED (prehashed)
// is published. The second signature binds the version to the first.
func verifyUpdate(file io.Reader, signature, key, current, offer string) (string, error) {
	decode := base64.StdEncoding.DecodeString
	pub, err := decode(key)
	if err != nil || len(pub) != 42 || string(pub[:2]) != "Ed" {
		return "", errors.New("无效的内置公钥")
	}
	data, err := decode(strings.TrimSpace(signature))
	lines := strings.Split(strings.ReplaceAll(strings.TrimSpace(string(data)), "\r\n", "\n"), "\n")
	if err != nil || len(lines) != 4 || !strings.HasPrefix(lines[0], "untrusted comment: ") {
		return "", errors.New("不是 Tauri 的 minisign 签名")
	}
	raw, err := decode(lines[1])
	if err != nil || len(raw) != 74 || string(raw[:2]) != "ED" || !bytes.Equal(raw[2:10], pub[2:10]) {
		return "", errors.New("签名格式或公钥编号不符")
	}
	trusted, ok := strings.CutPrefix(lines[2], "trusted comment: ")
	global, err := decode(lines[3])
	if !ok || err != nil || !ed25519.Verify(pub[10:], append(raw[10:], trusted...), global) {
		return "", errors.New("minisign 版本签名无效")
	}
	var version string
	for _, field := range strings.Split(trusted, "\t") {
		if v, ok := strings.CutPrefix(field, "version:"); ok {
			if version != "" || v == "" {
				return "", errors.New("签名中的版本不唯一或为空")
			}
			version = v
		}
	}
	if offer != "" && version != offer {
		return "", errors.New("签名与清单版本不一致")
	}
	if !newer(version, current) {
		return "", fmt.Errorf("拒绝升级：签名版本 %q 必须高于当前版本 %q", version, current)
	}
	h, _ := blake2b.New512(nil)
	if _, err := io.Copy(h, file); err != nil {
		return "", err
	}
	if !ed25519.Verify(pub[10:], h.Sum(nil), raw[10:]) {
		return "", errors.New("minisign 文件签名无效")
	}
	return version, nil
}

// VerifyRelease 验提权后暂存的包。公钥不从请求或清单里取。
func VerifyRelease(file io.Reader, signature, current string) (string, error) {
	return verifyUpdate(file, signature, releaseKey, current, "")
}
