package daemon

import (
	"fmt"
	"regexp"
	"strconv"
	"time"

	"moonsage/client/internal/machine"
)

func matched(re, s string) bool { return regexp.MustCompile(re).MatchString(s) }

func fmtSscan(s string, n *int) { fmt.Sscan(s, n) }

// secondCall 是第二次匹配 re 的动作的秒数；没有是 -1。
func secondCall(s *sim, re string) int {
	k := 0
	for _, c := range s.calls {
		if matched(re, c) {
			k++
			if k == 2 {
				var n int
				fmtSscan(c, &n)
				return n
			}
		}
	}
	return -1
}

// secondCallOr：中转做法启动时先开一次 UDP 套接字，换端口是第二次；改对端地址是第一次。
func secondCallOr(s *sim, ex machine.Exec, re string) int {
	if ex == machine.ExecRelay {
		return secondCall(s, re)
	}
	return s.firstCall(re)
}

// numIn 是第一条匹配 re 的日志里第一个括号抓到的数；没有是 -1。
func numIn(s *sim, re string) int {
	r := regexp.MustCompile(re)
	for _, l := range s.logs {
		if m := r.FindStringSubmatch(l); m != nil {
			n, err := strconv.Atoi(m[1])
			if err == nil {
				return n
			}
		}
	}
	return -1
}

// times 是匹配 re 的日志的时刻。
func times(s *sim, re string) []time.Duration {
	r := regexp.MustCompile(re)
	var out []time.Duration
	for _, l := range s.logs {
		if r.MatchString(l) {
			var n int
			fmtSscan(l, &n)
			out = append(out, time.Duration(n)*time.Second)
		}
	}
	return out
}
