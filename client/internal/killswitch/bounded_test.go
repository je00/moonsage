package killswitch

import (
	"context"
	"errors"
	"strings"
	"testing"
	"time"
)

// 审查待核4：命令卡在内核里（连 ctx 到点的 SIGKILL 都不理，Wait 永远不回）时，到点不等、回错；
// 卡着的那条没退之前，同一样命令再叫立刻回错、不再起；别的命令照常；它退了就恢复。
func TestLimiterStuck(t *testing.T) {
	l := &limiter{Timeout: 30 * time.Millisecond, Grace: 20 * time.Millisecond}
	release := make(chan struct{})
	t.Cleanup(func() {
		select {
		case <-release:
		default:
			close(release)
		}
	})
	start := time.Now()
	_, err := l.run("pfctl", func(context.Context) ([]byte, error) { <-release; return nil, nil })
	if err == nil || !strings.Contains(err.Error(), "不等了") || time.Since(start) > time.Second {
		t.Fatalf("卡住的要到点回错：%v（%v）", err, time.Since(start))
	}
	start = time.Now()
	_, err = l.run("pfctl", func(context.Context) ([]byte, error) { t.Error("卡着时不该再起 pfctl"); return nil, nil })
	if err == nil || !strings.Contains(err.Error(), "还卡着") || time.Since(start) > 20*time.Millisecond {
		t.Fatalf("卡着时再叫要立刻回错：%v（%v）", err, time.Since(start))
	}
	if out, err := l.run("route", func(context.Context) ([]byte, error) { return []byte("ok"), nil }); err != nil || string(out) != "ok" {
		t.Fatalf("别的命令照常：%q %v", out, err)
	}
	close(release)
	for deadline := time.Now().Add(2 * time.Second); l.busy("pfctl") > 0; {
		if time.Now().After(deadline) {
			t.Fatal("卡着的那条退了，要恢复")
		}
		time.Sleep(time.Millisecond)
	}
	if out, err := l.run("pfctl", func(context.Context) ([]byte, error) { return []byte("ok"), nil }); err != nil || string(out) != "ok" {
		t.Fatalf("恢复以后照常：%q %v", out, err)
	}
}

// 到点被 ctx 停下、自己退了的（平常的超时）：回它自己的错，不算卡着。
func TestLimiterTimeoutExits(t *testing.T) {
	l := &limiter{Timeout: 20 * time.Millisecond, Grace: time.Second}
	_, err := l.run("pfctl", func(ctx context.Context) ([]byte, error) { <-ctx.Done(); return nil, ctx.Err() })
	if !errors.Is(err, context.DeadlineExceeded) || l.busy("pfctl") != 0 {
		t.Fatalf("%v %d", err, l.busy("pfctl"))
	}
}
