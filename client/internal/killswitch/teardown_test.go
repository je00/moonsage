package killswitch

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// K9：卸载清自己 anchor 的规则和表、还状态文件里的令牌；令牌在 pf 那边已经作废（重启过、被 pfctl -d 过）当还过了，不报错。
func TestTeardown(t *testing.T) {
	p := filepath.Join(t.TempDir(), "killswitch.json")
	os.WriteFile(p, []byte(`{"enabled":true,"pf_tokens":["live","stale"]}`), 0o600)
	var calls []string
	run := func(_ context.Context, name string, args ...string) ([]byte, error) {
		c := name + " " + strings.Join(args, " ")
		calls = append(calls, c)
		if strings.HasSuffix(c, "-X stale") {
			return []byte("pfctl: pf: token invalid\n"), errors.New("exit status 1")
		}
		return nil, nil
	}
	if probs := Teardown(context.Background(), run, p); len(probs) != 0 {
		t.Fatalf("作废的令牌不算问题：%q", probs)
	}
	want := "pfctl -q -a com.apple/100.moonsage -F rules|pfctl -q -a com.apple/100.moonsage -F Tables|pfctl -q -X live|pfctl -q -X stale"
	if got := strings.Join(calls, "|"); got != want {
		t.Fatalf("%s", got)
	}
}
