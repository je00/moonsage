package doctor

import (
	"bytes"
	"flag"
	"os"
	"path/filepath"
	"regexp"
	"runtime"
	"strings"
	"testing"
)

// 电脑版 App（moonsage-app 仓库，Z8c）的「诊断」跑 sudo moonsage doctor，按行解析这份报告：
// 开头一行、【节】、两个空格开头的内容行（带 ✓ ✗ ! · 的是一项，不带的是原文，例如日志）、最后「共 N 处 ✗、M 处 !」。这里守住这个格式，改了就红，提醒 App 的解析跟着改。
// 样本：go test ./internal/doctor -run Golden -update 重出 testdata/report.txt，再拷到 App 仓库的 src-tauri/src/moonsage/testdata/。
// 平时逐字比对；假环境的临时目录换成 /fake，跑测试的机器的平台换成 linux-amd64，在哪台机器上出都一样。
var update = flag.Bool("update", false, "重写 testdata 里的样本")

var (
	reportHead    = regexp.MustCompile(`^MoonSage 诊断报告 `)
	reportSection = regexp.MustCompile(`^【[^】]+】$`)
	reportLine    = regexp.MustCompile(`^  \S`) // 内容行：带记号的是一项，不带的照原文显示
	reportSum     = regexp.MustCompile(`^共 \d+ 处 ✗、\d+ 处 !$`)
)

func TestGoldenReportFormat(t *testing.T) {
	raw, root := fullReport(t)
	out := strings.ReplaceAll(raw, root, "/fake")
	out = strings.ReplaceAll(out, runtime.GOOS+"-"+runtime.GOARCH, "linux-amd64")
	lines := strings.Split(strings.TrimRight(out, "\n"), "\n")
	if !reportHead.MatchString(lines[0]) {
		t.Errorf("第一行不是报告头：%q", lines[0])
	}
	if !reportSum.MatchString(lines[len(lines)-1]) {
		t.Errorf("最后一行不是合计：%q", lines[len(lines)-1])
	}
	for _, l := range lines[1 : len(lines)-1] {
		if l == "" || reportSection.MatchString(l) || reportLine.MatchString(l) {
			continue
		}
		t.Errorf("App 解析不了的一行：%q", l)
	}
	p := filepath.Join("testdata", "report.txt")
	if *update {
		if err := os.WriteFile(p, []byte(out), 0o644); err != nil {
			t.Fatal(err)
		}
		return
	}
	want, err := os.ReadFile(p)
	if err != nil {
		t.Fatalf("%v（先跑 go test -run Golden -update）", err)
	}
	if !bytes.Equal([]byte(out), want) {
		t.Errorf("报告和样本不一样：doctor 改了就 -update 重出，再拷到 App 仓库")
	}
}
