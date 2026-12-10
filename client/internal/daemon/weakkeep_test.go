package daemon

import (
	"errors"
	"fmt"
	"testing"

	"moonsage/client/internal/winnet"
)

// TestWeakKeeper（Z9 D11 的 B）：awg1 建着时设不上就回 false（Runner 拆 awg1）；awg0 不在时等；改回关设不上不拆；同样的话不刷屏。
func TestWeakKeeper(t *testing.T) {
	var logs []string
	cur := false   // awg0 此刻的弱主机发
	var fail error // set 回的错
	k := weakKeeper(func(on bool) (bool, error) {
		if fail != nil {
			return false, fail
		}
		ch := cur != on
		cur = on
		return ch, nil
	}, nil, "MoonSage", "MoonSageP2P", func(s string) { logs = append(logs, s) })

	steps := []struct {
		name string
		on   bool
		fail error
		want bool
		cur  bool
		logs int // 这一步之后一共几行日志
	}{
		{"起来、没有 awg1：本来就是关，不记", false, nil, true, false, 0},
		{"建了 awg1：打开，记一句", true, nil, true, true, 1},
		{"再一步：不变不记", true, nil, true, true, 1},
		{"awg0 重建中（不在）：等", true, fmt.Errorf("MoonSage：%w", winnet.ErrNoIface), true, true, 1},
		{"设不上：回 false，记一句", true, errors.New("拒绝访问"), false, true, 2},
		{"还是设不上：照回 false，不刷屏", true, errors.New("拒绝访问"), false, true, 2},
		{"拆了 awg1：改回关，记一句", false, nil, true, false, 3},
		{"没有 awg1、改回关设不上：不拆什么，回 true", false, errors.New("拒绝访问"), true, false, 4},
	}
	for _, s := range steps {
		fail = s.fail
		if got := k(s.on); got != s.want || cur != s.cur || len(logs) != s.logs {
			t.Fatalf("%s：回 %v（要 %v），弱主机发 %v（要 %v），日志 %d 行（要 %d）：%q", s.name, got, s.want, cur, s.cur, len(logs), s.logs, logs)
		}
	}
}

// TestWeakKeeperAwg1Receive（审查低 3）：awg1 建着时每一步也核 awg1 的弱主机收：被关了补回（记一句）；补不上回 false（拆 awg1）；
// 没有 awg1 时不碰它。
func TestWeakKeeperAwg1Receive(t *testing.T) {
	var logs []string
	recvOn, calls := true, 0
	var fail error
	k := weakKeeper(func(bool) (bool, error) { return false, nil }, func() (bool, error) {
		calls++
		if fail != nil {
			return false, fail
		}
		ch := !recvOn
		recvOn = true
		return ch, nil
	}, "MoonSage", "MoonSageP2P", func(s string) { logs = append(logs, s) })
	if !k(true) || len(logs) != 0 {
		t.Fatalf("开着就不动：%q", logs)
	}
	recvOn = false
	if !k(true) || !recvOn || len(logs) != 1 {
		t.Fatalf("被关了：补回、记一句：%v %q", recvOn, logs)
	}
	fail = errors.New("拒绝访问")
	if k(true) {
		t.Fatal("补不上该回 false")
	}
	c := calls
	if !k(false) || calls != c {
		t.Fatal("没有 awg1 时不碰它、回 true")
	}
}
