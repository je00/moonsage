// Package desktop 读 /etc/moonsage/desktop.json：Linux 电脑版才有的那个文件（102，方案 E1）。有它，moonsaged 开断网保护、
// 控制口给 sudo 组（E2），断网保护认内核的 cgroup 名单也在这里（E8）。服务器、NAS 没有这个文件，行为一点不变。
//
// 不往 moonsaged.json 里加键：那份拒认不得的键，加了以后装回旧包，旧 moonsaged 起不来、内网就断了。这份反过来：认不得的键忽略，
// 整份读不懂也不挡 moonsaged 起来（当成有这个文件、名单照默认，doctor 报「!」）。
//
// 只用标准库：控制口（ctl）、守护进程、setup、doctor、开机单元都读它，不能带进别的包。
package desktop

import (
	"bytes"
	"encoding/json"
	"os"
	"regexp"
)

// Path 是这份文件的位置（root 0644）。
const Path = "/etc/moonsage/desktop.json"

// Version 是现在的格式版本。
const Version = 1

// 名单默认：我们的特权服务，加上上游 Clash Verge 的（不带它的话退回 Verge 就全拦，审查阻断 3）。名单里每个 cgroup 各判各的，
// 不在的那个只是少一条规则。
var Defaults = []string{"system.slice/moonsage-service.service", "system.slice/clash-verge-service.service"}

// Info 是读出来的样子。
type Info struct {
	Digest      string   // 通过属主、权限和内容检查的原始字节的 SHA-256，退回默认名单时为空
	Present     bool     // 有这个文件（读不懂也算有）
	CoreCgroups []string // 认内核的 cgroup 名单（读不懂时是默认的）
	Problem     string   // 整份读不懂的原因；空是好的
	Dropped     []string // core_cgroups 里形状不对、丢掉的项
}

type file struct {
	Version     int      `json:"version"`
	CoreCgroups []string `json:"core_cgroups"`
}

var cgRE = regexp.MustCompile(`^system\.slice/[A-Za-z0-9_@:.-]+\.service$`)

// ServiceCgroup：s 是 system.slice/<名字>.service 这种形状（普通用户进不去的 cgroup；名字里没有斜杠、不是「.」「..」开头的怪名）。
func ServiceCgroup(s string) bool {
	if !cgRE.MatchString(s) {
		return false
	}
	name := s[len("system.slice/") : len(s)-len(".service")]
	return name != "" && name[0] != '.'
}

// Read 读 Path，属主要是 root。
func Read() Info { return ReadAs(Path, 0) }

// Exists：有这个文件（控制口、开机单元只要知道是不是电脑版）。链接也算有：读不懂照样当电脑版。
func Exists(path string) bool {
	_, err := os.Lstat(path)
	return err == nil
}

// Marshal 是 desktop-setup 写的样子（格式写死；内容没变就不写，比的就是这串字节）。
func Marshal(cgroups []string) []byte {
	var b bytes.Buffer
	e := json.NewEncoder(&b)
	e.SetIndent("", "  ")
	e.SetEscapeHTML(false)
	e.Encode(file{Version: Version, CoreCgroups: append([]string{}, cgroups...)})
	return b.Bytes()
}
