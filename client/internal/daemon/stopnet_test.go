package daemon

import (
	"context"
	"errors"
	"strings"
	"testing"
	"time"
)

// 规划 79（Z9a 复审低）：退出时撤放行最多等这么久；撤的那一下不认 ctx（WFP 的调用是同步的）也照样到点就走。
func TestForgetWithin(t *testing.T) {
	var logs []string
	log := func(s string) { logs = append(logs, s) }
	block := make(chan struct{})
	defer close(block)
	start := time.Now()
	forgetWithin(func(context.Context) error { <-block; return nil }, 50*time.Millisecond, log)
	if d := time.Since(start); d > time.Second {
		t.Fatalf("等了 %v，超时没管用", d)
	}
	if len(logs) != 1 || !strings.Contains(logs[0], "没撤完") {
		t.Fatalf("超时要记一句：%v", logs)
	}
	logs = nil
	forgetWithin(func(context.Context) error { return errors.New("BFE 没跑") }, time.Second, log)
	if len(logs) != 1 || !strings.Contains(logs[0], "BFE 没跑") {
		t.Fatalf("撤不成要记原因：%v", logs)
	}
	logs = nil
	forgetWithin(func(context.Context) error { return nil }, time.Second, log)
	if len(logs) != 0 {
		t.Fatalf("撤成了不记：%v", logs)
	}
}
