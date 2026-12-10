package setup

import (
	"path/filepath"
	"strings"
)

// LaunchdLabel 是 macOS 上 moonsaged 的 launchd 标签（电脑版，Z8）。
const LaunchdLabel = "io.github.je00.moonsaged"

// DarwinPaths 是 macOS 上装到哪（Z8）：
//   - 配置在 /etc/moonsage；合成的 AWG 配置（0600，有私钥）在它下面单独的 awg/（0700，免得整个 /etc/moonsage 只有 root 进得去）；
//   - 状态在 /var/db/moonsage（macOS 上守护进程的状态一般放 /var/db）；
//   - root 跑的二进制放 /usr/local/libexec/moonsage，不放在用户可写的 .app 里；命令 /usr/local/bin/moonsage；
//   - launchd 配置在 /Library/LaunchDaemons。
func DarwinPaths() Paths {
	return Paths{AWGDir: "/etc/moonsage/awg", Etc: "/etc/moonsage", State: "/var/db/moonsage",
		Units: "/Library/LaunchDaemons", Hosts: "/etc/hosts", Bin: "/usr/local/bin/moonsage",
		Sbin: "/usr/local/libexec/moonsage/moonsaged", Lib: "/usr/local/libexec/moonsage", Run: "/var/run/moonsage"}
}

// Plist 是 launchd 配置文件的位置。
func (p Paths) Plist() string { return filepath.Join(p.Units, LaunchdLabel+".plist") }

// LaunchdPlist 是 moonsaged 的 launchd 配置：开机就起、挂了就拉（设计 4.5：中转在数据通路上，要秒级拉起）。
//   - ProcessType Interactive：不写的话 launchd 在负载高时给它限流（曾观测到 0.5 秒一轮拖到 3 秒），
//     断网保护（Z8b）也跑在这个进程里；
//   - ThrottleInterval 2：两次拉起至少隔 2 秒（默认 10 秒，内网要断 10 秒）；
//   - 标准输出不留（守护进程自己写 moonsaged.log），标准错误留一份，崩了看得到。
func LaunchdPlist(p Paths) string {
	x := func(s string) string {
		return strings.NewReplacer("&", "&amp;", "<", "&lt;", ">", "&gt;").Replace(s)
	}
	return `<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
<dict>
	<key>Label</key>
	<string>` + LaunchdLabel + `</string>
	<key>ProgramArguments</key>
	<array>
		<string>` + x(p.Sbin) + `</string>
		<string>-config</string>
		<string>` + x(p.Config()) + `</string>
	</array>
	<key>RunAtLoad</key>
	<true/>
	<key>KeepAlive</key>
	<true/>
	<key>ProcessType</key>
	<string>Interactive</string>
	<key>ThrottleInterval</key>
	<integer>2</integer>
	<key>StandardOutPath</key>
	<string>/dev/null</string>
	<key>StandardErrorPath</key>
	<string>` + x(filepath.Join(p.State, "stderr.log")) + `</string>
</dict>
</plist>
`
}
