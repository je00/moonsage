package bypass

import (
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
)

// ipRule 认 ip 命令的 rule 子命令（"-4", "rule"），不认 netsh 防火墙的 "rule"（Windows 的 Defender 进站规则）。
var ipRule = regexp.MustCompile(`"-[46]",\s*"rule"`)

// 结构题 B8（90）：策略路由（ip rule）只在这个包里拼。别处要加、删、读规则都走 Guard，
// 这样「只认 pref 8990、from all to x、lookup main」这一条记号只有一处，卸载、doctor、守护进程不会各认各的。
func TestOnlyHereTouchesIPRule(t *testing.T) {
	root := filepath.Join("..", "..")
	err := filepath.WalkDir(root, func(p string, d os.DirEntry, err error) error {
		if err != nil {
			return err
		}
		if d.IsDir() || !strings.HasSuffix(p, ".go") || strings.HasSuffix(p, "_test.go") {
			return nil
		}
		if filepath.Dir(p) == "." || strings.HasPrefix(filepath.ToSlash(p), "../../internal/bypass/") {
			return nil
		}
		b, err := os.ReadFile(p)
		if err != nil {
			return err
		}
		if ipRule.Match(b) {
			t.Errorf("%s 自己拼了 ip rule：改用 bypass.Guard", p)
		}
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
}
