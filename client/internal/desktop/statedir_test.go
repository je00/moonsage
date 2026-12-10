package desktop

import (
	"os"
	"path/filepath"
	"testing"
)

// 审查复看新低 1：--offline 和开机单元宽松地取 state_dir，同一份。
func TestStateDir(t *testing.T) {
	d := t.TempDir()
	p := filepath.Join(d, "moonsaged.json")
	for body, want := range map[string]string{
		"":                        "/def",
		`{"state_dir": "/srv/x"}`: "/srv/x",
		`{"state_dir": "/srv/x", "direkt": false}`: "/srv/x", // moonsaged 不认的键：照样取
		`{"interface": "moonsage"}`:                "/def",
		`{坏的`:                                      "/def",
	} {
		os.Remove(p)
		if body != "" {
			os.WriteFile(p, []byte(body), 0o644)
		}
		got, warn := StateDir(p, "/def")
		if got != want || (body == `{坏的` && warn == "") || (body != `{坏的` && warn != "") {
			t.Errorf("%q：%q %q", body, got, warn)
		}
	}
}
