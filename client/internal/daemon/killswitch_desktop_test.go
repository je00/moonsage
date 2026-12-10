//go:build darwin || windows

package daemon

import (
	"context"
	"os"
	"path/filepath"
	"sync"
	"testing"
	"time"

	"moonsage/client/internal/killswitch"
)

// countSys 是只记调了几次加载、几次撤的假 Sys（规则用 pf 文本，平台无关）。
type countSys struct {
	mu          sync.Mutex
	load, flush int
}

func (c *countSys) Render(in killswitch.Input) string { return killswitch.Rules(in) }
func (c *countSys) Load(killswitch.Input) error {
	c.mu.Lock()
	c.load++
	c.mu.Unlock()
	return nil
}
func (c *countSys) Flush() error {
	c.mu.Lock()
	c.flush++
	c.mu.Unlock()
	return nil
}
func (c *countSys) counts() (int, int) {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.load, c.flush
}
func (*countSys) SetTable(string, []string) error  { return nil }
func (*countSys) FlushStates() error               { return nil }
func (*countSys) PFEnabled() (bool, error)         { return true, nil }
func (*countSys) EnablePF() (string, error)        { return "", nil }
func (*countSys) ReleasePF(string) error           { return nil }
func (*countSys) AnchorPoint() (bool, error)       { return true, nil }
func (*countSys) ReloadMain() error                { return nil }
func (*countSys) Present() (bool, error)           { return true, nil }
func (*countSys) Other() string                    { return "" }
func (*countSys) Tunnels() ([]string, error)       { return nil, nil }
func (*countSys) Procs([]string) []killswitch.Proc { return nil }
func (*countSys) Proc(int) (killswitch.Proc, bool) { return killswitch.Proc{}, false }
func (*countSys) Egress() string                   { return "" }
func (*countSys) Physical() string                 { return "" }

// 正常退出不撤（方案 N6、W5；WK2 点名的那条）：开着时循环跑着，ctx 一结束就回，规则一条不撤，moonsaged 不在的这段照样靠它。
func TestKillswitchRunExitKeepsRules(t *testing.T) {
	dir := t.TempDir()
	os.WriteFile(filepath.Join(dir, "killswitch.json"), []byte(`{"enabled":true}`), 0o600)
	sys := &countSys{}
	h := &ksHandle{}
	h.k = &killswitch.Keeper{Sys: sys, StatePath: filepath.Join(dir, "killswitch.json"), AllowPath: filepath.Join(dir, "allow.conf"),
		Names: []string{"verge-mihomo"}, Log: func(string) {}, OnPins: h.onPins}
	h.k.Start(time.Now())
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() { h.run(ctx, sys, func(string) {}); close(done) }()
	time.Sleep(1200 * time.Millisecond) // 跑过两轮
	cancel()
	select {
	case <-done:
	case <-time.After(2 * time.Second):
		t.Fatal("ctx 结束了循环还没回")
	}
	if load, flush := sys.counts(); load != 1 || flush != 0 {
		t.Fatalf("加载 %d 次、撤 %d 次：正常退出不该撤", load, flush)
	}
}
