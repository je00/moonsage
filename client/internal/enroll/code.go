// Package enroll 是新设备登记（设计 7.4，Z8e）：没连上内网的新设备自己生成钥匙，已连内网的设备在面板上批准，
// 新设备经前门（公网 443）取一次性档案，拼出 AWG 配置，接着照平常那样跑。
//
//   - 钥匙、令牌、登记码、字符画二维码（这个文件、keys.go、qr.go）：sudo moonsage enroll 生成，写进登记状态（state.go）；
//   - 登记模式（daemon.go）：moonsaged 看到「没有档案、有登记状态」就进这个模式，答控制口、每 3 秒问一次前门，
//     取到档案就先落盘、再拼配置、删登记状态，回到 cmd/moonsaged 转进平常的 daemon.Run。
//
// 私钥只在登记状态和最后的 AWG 配置里（都是 root 0600）；预共享密钥、一次性令牌、登记码只在登记状态里，
// 控制口只在等批准、二维码没作废时经 enroll 命令回登记码（主线 11-17）；这几样都不进日志、logs、doctor、status。
package enroll

import (
	"encoding/base64"
	"encoding/json"
	"errors"
	"regexp"
	"strconv"
	"strings"
)

// Format 是登记码的格式名（服务端 lib/server_kit_bootstrap.py 的 DEVICE_CODE_FORMAT）。
const Format = "moonsage-device-v1"

// Code 是登记码：base64url(JSON)，不带填充。JSON 恰好这五个键、照这个顺序（服务端 decode_device_code 只认这五个）。
// 没有私钥。
func Code(name, public, psk, token string) string {
	b, _ := json.Marshal(struct {
		Format       string `json:"format"`
		Name         string `json:"name"`
		PublicKey    string `json:"public_key"`
		PresharedKey string `json:"preshared_key"`
		ProfileToken string `json:"profile_token"`
	}{Format, name, public, psk, token})
	return base64.RawURLEncoding.EncodeToString(b)
}

// ApproveURL 是面板「批准新设备」页，# 后面的登记码不发给服务器、不进日志。
func ApproveURL(panel, code string) string {
	if panel == "" || code == "" {
		return ""
	}
	return strings.TrimRight(panel, "/") + "/network/devices/approve/#" + code
}

// ProfileURL 是前门上取一次性档案的地址（设计 7.4：对外文件名一律 moonsage-enroll.json，看不出是哪台）。
// 里面有令牌：只拿来发请求，不进日志、报错。
func ProfileURL(front, token string) string {
	return "https://" + front + "/" + token + "/moonsage-enroll.json"
}

var (
	nameRE  = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9_.-]{0,63}$`) // 同服务端节点名（NAME_PATTERN）
	labelRE = regexp.MustCompile(`^[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?$`)
	portRE  = regexp.MustCompile(`^[1-9][0-9]{0,4}$`)
)

// CheckName 核设备名：照服务端的节点名规则。核不过就拒，不转义（主线 11-17 决定 2）。
func CheckName(s string) error {
	if !nameRE.MatchString(s) {
		return errors.New("设备名只能用字母、数字、点、下划线、连字符，字母或数字开头，最多 64 个字")
	}
	return nil
}

func checkHost(s string) bool {
	if s == "" || len(s) > 253 {
		return false
	}
	for _, l := range strings.Split(s, ".") {
		if !labelRE.MatchString(l) {
			return false
		}
	}
	return true
}

func checkPort(s string) bool {
	if !portRE.MatchString(s) {
		return false
	}
	n, _ := strconv.Atoi(s)
	return n <= 65535
}

// hostPort 核「主机名[:端口]」：主机名照 DNS 的写法（小写字母、数字、连字符，点分段）。
func hostPort(s string) bool {
	host, port, hasPort := strings.Cut(s, ":")
	return checkHost(host) && (!hasPort || checkPort(port))
}

// CheckFront 核前门：主机名[:端口]，例 door.example.com。
func CheckFront(s string) error {
	if !hostPort(s) {
		return errors.New("服务器配对地址填域名或公网 IPv4，可带端口（例如 203.0.113.5:8444）；省略 https:// 和路径")
	}
	return nil
}

// CheckPanel 核面板地址：只认 http(s)://主机[:端口]，后面最多一个 /。
func CheckPanel(s string) error {
	if s == "" {
		return nil
	}
	rest, ok := strings.CutPrefix(s, "http://")
	if !ok {
		rest, ok = strings.CutPrefix(s, "https://")
	}
	if ok {
		rest = strings.TrimSuffix(rest, "/")
	}
	if !ok || !hostPort(rest) {
		return errors.New("面板地址填 HTTP(S) 主机，可带端口（例如 http://10.99.0.1:19080）；省略路径")
	}
	return nil
}

// DefaultName 由主机名得一个合规矩的设备名：别的字换成 -，开头不是字母数字的去掉，截到 64 个字；什么都不剩就用 moonsage-device。
func DefaultName(host string) string {
	b := []byte{}
	for _, r := range host {
		switch {
		case r < 128 && (r >= 'a' && r <= 'z' || r >= 'A' && r <= 'Z' || r >= '0' && r <= '9' || r == '_' || r == '.' || r == '-'):
			b = append(b, byte(r))
		default:
			b = append(b, '-')
		}
	}
	s := strings.TrimLeft(string(b), "-_.")
	if len(s) > 64 {
		s = s[:64]
	}
	if CheckName(s) != nil {
		return "moonsage-device"
	}
	return s
}
