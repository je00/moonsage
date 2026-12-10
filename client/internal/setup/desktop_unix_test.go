//go:build unix

package setup

import (
	"os"
	"path/filepath"
	"syscall"
	"testing"
	"time"
)

// 审查一轮低 2：desktop.json 被换成 FIFO 时，写它的那一步不挂住，照样换成普通文件。
func TestDesktopSetupDesktopFIFO(t *testing.T) {
	w := newDSWorld(t)
	w.installed("0.7.0-abc1234")
	os.MkdirAll(filepath.Dir(w.l.DesktopJSON), 0o755)
	if err := syscall.Mkfifo(w.l.DesktopJSON, 0o644); err != nil {
		t.Skip(err)
	}
	done := make(chan int, 1)
	go func() { done <- w.setup(DesktopOpts{}) }()
	select {
	case code := <-done:
		fi, err := os.Lstat(w.l.DesktopJSON)
		if code != 0 || err != nil || !fi.Mode().IsRegular() {
			t.Fatalf("%d %v %v", code, err, fi)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("卡住了")
	}
}
