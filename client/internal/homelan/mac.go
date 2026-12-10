// Package homelan 是在家直连的客户端那一半（设计 6.7、7.6，Z11b）：moonsaged 判断这台机器是不是在家里的网络上，
// 在家时把档案 home 段的名字解析到家里地址（hosts 那一段的在家一层），出门撤掉；第一次在家时问用户、经隧道报网关 MAC。
//
// 判据（照顺序）：默认网关是登记网络的网关、本机地址在它的网段里 → 网关在邻居表里的 MAC 等于登记的（不发包）→
// 连锚点核证书（SNI 用锚点名字，验链和名字）。都过才算在家；判在家要连续两次一致，判出门立刻切。
// 不动路由、不动 AWG，线路状态机照旧。
package homelan

import (
	"errors"
	"regexp"
	"strings"
)

var (
	macGroups = regexp.MustCompile(`^[0-9A-Fa-f]{1,2}([:-])[0-9A-Fa-f]{1,2}(?:[:-][0-9A-Fa-f]{1,2}){4}$`)
	macPlain  = regexp.MustCompile(`^[0-9A-Fa-f]{12}$`)
)

// NormalizeMAC 把 MAC 规整成两位小写十六进制、冒号分隔（00:00:5e:00:53:01），和服务端
// lib/server_kit_home_lan.py 的 normalize_mac 认同样的写法：
//   - macOS 的 arp 省掉每段开头的 0（0:0:5e:0:53:1）：每段补成两位；
//   - 冒号或连字符分隔（一个 MAC 里只能用一种）、12 位连写；大小写都认，前后的空白去掉。
//
// 组播（第一个字节最低位是 1，广播 ff:ff:… 也是）、全零不收：网关不会是这种地址，邻居表里没解析出来时才是全零。
// 电脑版（Z8）读 macOS 的 arp 时也用它。
func NormalizeMAC(s string) (string, error) {
	s = strings.TrimSpace(s)
	var parts []string
	switch {
	case macPlain.MatchString(s):
		for i := 0; i < 12; i += 2 {
			parts = append(parts, s[i:i+2])
		}
	case macGroups.MatchString(s):
		sep := ":"
		if strings.Contains(s, "-") {
			sep = "-"
		}
		parts = strings.Split(s, sep)
		if len(parts) != 6 {
			return "", errors.New("MAC 里冒号和连字符混着用")
		}
	default:
		return "", errors.New("不是 MAC 的写法")
	}
	for i, p := range parts {
		p = strings.ToLower(p)
		if len(p) == 1 {
			p = "0" + p
		}
		parts[i] = p
	}
	out := strings.Join(parts, ":")
	if out == "00:00:00:00:00:00" {
		return "", errors.New("MAC 是全零")
	}
	if b := parts[0][1]; strings.IndexByte("13579bdf", b) >= 0 {
		return "", errors.New("MAC 是组播或广播地址")
	}
	return out, nil
}
