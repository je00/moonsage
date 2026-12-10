package setup

import (
	"encoding/xml"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
)

func TestLaunchdPlist(t *testing.T) {
	p := DarwinPaths()
	s := LaunchdPlist(p)
	for _, want := range []string{
		"<string>io.github.je00.moonsaged</string>",
		"<string>/usr/local/libexec/moonsage/moonsaged</string>",
		"<string>/etc/moonsage/moonsaged.json</string>",
		"<key>ProcessType</key>\n\t<string>Interactive</string>",
		"<key>KeepAlive</key>\n\t<true/>",
		"<string>/var/db/moonsage/stderr.log</string>",
	} {
		if !strings.Contains(s, want) {
			t.Errorf("少了 %q", want)
		}
	}
	if p.Plist() != "/Library/LaunchDaemons/io.github.je00.moonsaged.plist" {
		t.Errorf("位置 %s", p.Plist())
	}
	// 合法的 XML；路径里的特殊字符要转义
	q := p.Under("/tmp/a&b")
	d := xml.NewDecoder(strings.NewReader(LaunchdPlist(q)))
	d.Strict = true
	d.Entity = map[string]string{}
	for {
		_, err := d.Token()
		if err != nil {
			if err.Error() != "EOF" {
				t.Fatalf("不是合法的 XML：%v", err)
			}
			break
		}
	}
	// 在 Mac 上再让 plutil 核一遍格式（Linux 上没有 plutil，跳过）
	if _, err := exec.LookPath("plutil"); err == nil {
		f := filepath.Join(t.TempDir(), "x.plist")
		os.WriteFile(f, []byte(s), 0o644)
		if out, err := exec.Command("plutil", "-lint", f).CombinedOutput(); err != nil {
			t.Fatalf("plutil -lint：%v %s", err, out)
		}
	}
}
