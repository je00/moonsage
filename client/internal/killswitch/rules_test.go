package killswitch

import (
	"flag"
	"go/parser"
	"go/token"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"

	"moonsage/client/internal/profile"
)

// K1（方案第七节）：同样的输入，规则文本应与旧版外部断网保护脚本的输出逐字相同，DHCP 行除外。
// 例外按 ParseAllow 解析，地址用 state/ 里上次的解析结果，没有就用行里的初始 IP。
func TestRulesMatchLegacy(t *testing.T) {
	cases, _ := filepath.Glob("testdata/legacy/*/args")
	if len(cases) < 5 {
		t.Fatalf("夹具不全：%v", cases)
	}
	for _, a := range cases {
		dir := filepath.Dir(a)
		t.Run(filepath.Base(dir), func(t *testing.T) {
			in := legacyInput(t, dir)
			want, err := os.ReadFile(filepath.Join(dir, "rules.pf"))
			if err != nil {
				t.Fatal(err)
			}
			got := Rules(in)
			// 只许差 DHCP 那一行（改：只放发往广播的，Z9b 审查 M2），其余逐字相同
			if !strings.Contains(got, DHCPRule+"\n") || strings.Contains(got, LegacyDHCPRule) {
				t.Fatalf("DHCP 那行不对：\n%s", got)
			}
			if got = strings.Replace(got, DHCPRule+"\n", LegacyDHCPRule+"\n", 1); got != string(want) {
				t.Fatalf("与旧版规则不一致：\n--- 当前规则\n%s--- 旧版规则\n%s", got, want)
			}
		})
	}
}

// legacyInput 按旧版脚本的直连例外解析规则从夹具读取 Input。
func legacyInput(t *testing.T, dir string) Input {
	t.Helper()
	args, err := os.ReadFile(filepath.Join(dir, "args"))
	if err != nil {
		t.Fatal(err)
	}
	lines := strings.SplitN(string(args), "\n", 3)
	in := Input{Core: lines[0] == "1"}
	if len(lines) > 1 && strings.TrimSpace(lines[1]) != "" {
		in.Extra = strings.Fields(lines[1])
	}
	conf, err := os.ReadFile(filepath.Join(dir, "allow.conf"))
	if err != nil && !os.IsNotExist(err) {
		t.Fatal(err)
	}
	entries, _ := ParseAllow(conf)
	for _, e := range entries {
		f := "allow-" + e.Domain + "-" + strconv.Itoa(e.Port) + ".ip"
		if e.Proto == "udp" {
			f = "allow-" + e.Domain + "-" + strconv.Itoa(e.Port) + "-udp.ip"
		}
		addrs := e.Seeds
		if b, err := os.ReadFile(filepath.Join(dir, "state", f)); err == nil && len(strings.TrimSpace(string(b))) > 0 {
			addrs = strings.Fields(string(b))
		}
		in.Allow = append(in.Allow, Allow{Port: e.Port, Proto: e.Proto, Addrs: addrs})
	}
	return in
}

// K2：内网网段只新增两行规则，去掉这两行就和不带内网网段的规则逐字相同。
func TestRulesAWGLinesOnly(t *testing.T) {
	base := legacyInput(t, "testdata/legacy/shape-nocore")
	with := base
	with.AWG = []string{"10.99.0.0/24", "10.98.0.0/24"}
	got := strings.Split(Rules(with), "\n")
	want := strings.Split(Rules(base), "\n")
	table := "table <awg> persist { 10.99.0.0/24 10.98.0.0/24 }"
	block := "block return out quick to <awg>"
	ti, bi := index(got, table), index(got, block)
	if ti < 0 || bi < 0 {
		t.Fatalf("少了加的两行：\n%s", strings.Join(got, "\n"))
	}
	if !strings.HasPrefix(got[ti-1], "table <allow_") || got[bi-1] != "pass out quick on $tun all no state" {
		t.Fatalf("位置不对：table 要跟在 allow 表后、block 要跟在 $tun 放行后：\n%s", strings.Join(got, "\n"))
	}
	if root := index(got, "pass out quick proto { tcp udp } all user root keep state"); root >= 0 && root < bi {
		t.Fatal("内网那条要排在 root 放行之前")
	}
	rest := append(append([]string{}, got[:ti]...), got[ti+1:]...)
	bi = index(rest, block)
	rest = append(rest[:bi], rest[bi+1:]...)
	if strings.Join(rest, "\n") != strings.Join(want, "\n") {
		t.Fatalf("去掉两行后与无内网网段的规则不一致：\n%s\n---\n%s", strings.Join(rest, "\n"), strings.Join(want, "\n"))
	}
	// 没有 allow 表时 table <awg> 排在最前
	in := Input{Core: true, AWG: []string{"10.99.0.0/24"}}
	if first := strings.SplitN(Rules(in), "\n", 2)[0]; first != "table <awg> persist { 10.99.0.0/24 }" {
		t.Fatalf("第一行：%s", first)
	}
}

func index(lines []string, s string) int {
	for i, l := range lines {
		if l == s {
			return i
		}
	}
	return -1
}

// 结构（方案第八节）：规则生成、例外、状态机这些不带 _darwin、_windows 的文件不碰系统：不 import os/exec、syscall、
// x/sys/unix、x/sys/windows。加载、认进程、绑网卡只在 *_darwin.go、*_windows.go（Z9b）、*_linux.go（102）里。*_unix.go 只放读文件属主、不跟链接这类文件元数据（Linux、macOS 一样，
// 测试照样能跑），可以用 syscall，照样不许起子进程、碰 x/sys/unix（审查低：手写表要核属主、权限）。
func TestPortableFilesDontTouchSystem(t *testing.T) {
	files, _ := filepath.Glob("*.go")
	banned := map[string]bool{`"os/exec"`: true, `"syscall"`: true, `"golang.org/x/sys/unix"`: true, `"golang.org/x/sys/windows"`: true}
	for _, f := range files {
		if strings.HasSuffix(f, "_test.go") || strings.HasSuffix(f, "_darwin.go") || strings.HasSuffix(f, "_windows.go") ||
			strings.HasSuffix(f, "_linux.go") {
			continue
		}
		unixOnly := strings.HasSuffix(f, "_unix.go")
		af, err := parser.ParseFile(token.NewFileSet(), f, nil, parser.ImportsOnly)
		if err != nil {
			t.Fatal(err)
		}
		for _, im := range af.Imports {
			if banned[im.Path.Value] && !(unixOnly && im.Path.Value == `"syscall"`) {
				t.Errorf("%s import 了 %s：碰系统的只放 *_darwin.go、*_windows.go", f, im.Path.Value)
			}
		}
	}
}

// K4（Z13d，D16、I10）：开着直连时多两行：一张空的 <direct> 表、一条「打洞套接字那一段本地端口发往这张表的 UDP 放行」，
// 不按 user（11-13 pf 按 user 查死锁过）。排在 53 端口那条拦截之后（53 永远拦），IPv4、IPv6 都管（不写 inet）。
// 表里的地址不进规则文本：候选变了只换表（pfctl -T replace），不重载规则。拿掉这两行就和不带直连的那份逐字相同。
func TestRulesDirectLines(t *testing.T) {
	base := legacyInput(t, "testdata/legacy/shape-nocore")
	base.AWG = []string{"10.99.0.0/24"}
	with := base
	with.Direct = true
	got := strings.Split(Rules(with), "\n")
	lines := []string{"table <direct> persist", "table <direct_wan> persist",
		"pass out quick proto udp from any port 41000:41999 to <direct> port 41000:41999 no state",
		// Z13e：公网 IPv4（对端 NAT 的映射、STUN）另一张表，只放 IPv4、目的端口不小于 1024（53 在前面拦了，也不在这一段）
		"pass out quick inet proto udp from any port 41000:41999 to <direct_wan> port 1024:65535 no state"}
	var at []int
	for _, l := range lines {
		i := index(got, l)
		if i < 0 {
			t.Fatalf("少了直连那几行（%s）：\n%s", l, strings.Join(got, "\n"))
		}
		at = append(at, i)
		if strings.Contains(l, "user") {
			t.Fatal("不按 user")
		}
	}
	for _, pi := range at[2:] {
		if b53 := index(got, "block return out quick proto { tcp udp } to any port 53"); b53 < 0 || pi < b53 {
			t.Fatal("直连那几条要排在 53 端口拦截之后")
		}
		if awg := index(got, "block return out quick to <awg>"); awg < 0 || pi < awg {
			t.Fatal("直连那几条要排在内网网段拦截之后")
		}
	}
	if ti := at[0]; !strings.HasPrefix(got[ti-1], "table <") || at[1] != ti+1 || strings.HasPrefix(got[ti+2], "table <") {
		t.Fatalf("两张表跟在别的表后面、是最后两张：\n%s", strings.Join(got, "\n"))
	}
	var rest []string
	for _, l := range got {
		if index(lines, l) < 0 {
			rest = append(rest, l)
		}
	}
	if strings.Join(rest, "\n") != Rules(base) {
		t.Fatalf("拿掉那几行以后和不带直连的那份不一样：\n%s", strings.Join(rest, "\n"))
	}
	if !strings.Contains(Rules(with), "41000:41999") || DirectPortLo != 41000 || DirectPortHi != 41999 {
		t.Fatal("端口段和打洞套接字那一段（punch.PortLo、PortHi）一致")
	}
}

var update = flag.Bool("update", false, "重写 testdata/moonsaged 下的金样本")

// TestRulesProductionGolden（Z13d 审查低 3）：照生产的设置（电脑版 moonsaged：内网网段、档案来的自动例外、直连那两行），
// 内核在跑、不在跑各一份，和 testdata/moonsaged 下的金样本逐字相同。改规则时用 -update 重写，读改动时看金样本的差。
func TestRulesProductionGolden(t *testing.T) {
	p := &profile.Profile{ProfileURL: "https://front.example.test/0123456789abcdef/moonsage-macbook.json"}
	p.AWG.Endpoints = []profile.Endpoint{{Profile: "main", Host: "203.0.113.10", Port: 51820}, {Profile: "backup1", Host: "203.0.113.10", Port: 443}}
	p.TCP = &profile.TCP{URL: "wss://front.example.test:443"}
	for _, core := range []bool{false, true} {
		in := Input{Core: core, Extra: []string{"utun97"}, AWG: []string{"10.20.0.0/24"}, Direct: true}
		for _, e := range AutoEntries(p) {
			a, _ := e.addrs(nil)
			in.Allow = append(in.Allow, Allow{Port: e.Port, Proto: e.Proto, Addrs: a})
		}
		name := filepath.Join("testdata", "moonsaged", map[bool]string{false: "nocore.pf", true: "core.pf"}[core])
		got := Rules(in)
		if *update {
			os.MkdirAll(filepath.Dir(name), 0o755)
			if err := os.WriteFile(name, []byte(got), 0o644); err != nil {
				t.Fatal(err)
			}
		}
		want, err := os.ReadFile(name)
		if err != nil {
			t.Fatalf("没有金样本 %s（go test -run Golden -update 生成）：%v", name, err)
		}
		if got != string(want) {
			t.Fatalf("%s 变了：\n--- 现在\n%s--- 金样本\n%s", name, got, want)
		}
	}
}
