package killswitch

import (
	"crypto/sha256"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"moonsage/client/internal/ctl"
)

// 102（Linux 断网保护）改了共用的 keeper.go、keeper_fallback.go、keeper_ctl.go：macOS、Windows 的行为要一字不变。
// 这道题在改之前的代码上生成金样本（go test -run TestKeeperTrace -update-trace），之后每一步调了系统什么、现状、日志都逐字比。
var updateTrace = flag.Bool("update-trace", false, "重写 testdata/keeper_trace_*.txt")

type tracer struct {
	b     strings.Builder
	logs  *[]string
	seen  int
	take  func() string
	rules func() string
	k     *Keeper
}

func (tr *tracer) step(name string, at time.Time) {
	st, _ := json.Marshal(tr.k.Status(at))
	sum := sha256.Sum256([]byte(tr.rules()))
	fmt.Fprintf(&tr.b, "== %s\ncalls: %s\nrules: %x\nstatus: %s\n", name, tr.take(), sum[:8], st)
	for _, l := range (*tr.logs)[tr.seen:] {
		fmt.Fprintf(&tr.b, "log: %s\n", l)
	}
	tr.seen = len(*tr.logs)
}

func checkTrace(t *testing.T, name, got string) {
	t.Helper()
	path := filepath.Join("testdata", "keeper_trace_"+name+".txt")
	if *updateTrace {
		os.MkdirAll("testdata", 0o755)
		if err := os.WriteFile(path, []byte(got), 0o644); err != nil {
			t.Fatal(err)
		}
		return
	}
	want, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	if got != string(want) {
		gl, wl := strings.Split(got, "\n"), strings.Split(string(want), "\n")
		for i := range gl {
			if i >= len(wl) || gl[i] != wl[i] {
				w := ""
				if i < len(wl) {
					w = wl[i]
				}
				t.Fatalf("%s 第 %d 行变了：\n得 %s\n要 %s", path, i+1, gl[i], w)
			}
		}
		t.Fatalf("%s 少了几行", path)
	}
}

// macOS：起来、内核来去、被清、加载失败、临时直连、到点、例外、直连表、关。
func TestKeeperTraceDarwin(t *testing.T) {
	r := newRig(t, on)
	r.k.Direct = true
	tr := &tracer{logs: &r.logs, take: r.sys.take, rules: func() string { return r.sys.rules }, k: r.k}
	at := k0
	r.k.Start(at)
	tr.step("start", at)
	r.sys.procs = []Proc{core}
	at = at.Add(500 * time.Millisecond)
	r.k.Tick(at)
	tr.step("core-up", at)
	r.k.SetDirect([]string{"192.0.2.7", "2001:db8::7"}, []string{"198.51.100.9"})
	tr.step("set-direct", at)
	r.sys.rules = ""
	at = at.Add(5 * time.Second)
	r.k.Check(at)
	tr.step("cleared", at)
	r.sys.procs = nil
	r.sys.loadErr = errors.New("pfctl: 卡住")
	at = at.Add(500 * time.Millisecond)
	r.k.Tick(at)
	tr.step("core-down-load-fails", at)
	r.sys.loadErr = nil
	at = at.Add(5 * time.Second)
	r.k.Check(at)
	tr.step("retry", at)
	r.k.SetAuto([]Entry{{Domain: "front.example.com", Port: 443, Proto: "tcp", Seeds: []string{"203.0.113.5"}}})
	tr.step("set-auto", at)
	r.k.Handle(ctl.Request{Cmd: "killswitch", KS: "allow-add", Allow: &ctl.KSAllow{Domain: "git.example.com", Port: 22, Proto: "tcp"}}, at)
	tr.step("allow-add", at)
	r.k.Resolved("git.example.com", []string{"198.51.100.20"}, at)
	tr.step("resolved", at)
	r.k.Handle(ctl.Request{Cmd: "killswitch", KS: "pause", Minutes: 5, PeerUID: 0}, at)
	tr.step("pause", at)
	at = at.Add(6 * time.Minute)
	r.k.Tick(at)
	tr.step("pause-ends", at)
	r.k.Handle(user, at)
	r.k.Handle(ctl.Request{Cmd: "killswitch", KS: "off", PeerUID: 501}, at)
	tr.step("user-denied", at)
	r.sys.flushErr = errors.New("pfctl: 超时")
	r.k.Handle(ctl.Request{Cmd: "killswitch", KS: "off", PeerUID: 0}, at)
	tr.step("off-flush-fails", at)
	r.sys.flushErr = nil
	at = at.Add(5 * time.Second)
	r.k.Check(at)
	tr.step("off-retry", at)
	checkTrace(t, "darwin", tr.b.String())
}

// Windows：同上，加兜底两档的来回。
func TestKeeperTraceWindows(t *testing.T) {
	r := newWinRig(t, on)
	tr := &tracer{logs: &r.logs, take: r.sys.take, rules: func() string { return r.sys.rules }, k: r.k}
	at := k0
	r.k.Start(at)
	tr.step("start", at)
	r.sys.procs = []Proc{winCoreProc}
	at = at.Add(500 * time.Millisecond)
	r.k.Tick(at)
	tr.step("core-up", at)
	r.k.SetDirect([]string{"192.0.2.7"}, []string{"198.51.100.9"})
	tr.step("set-direct", at)
	r.sys.rules = ""
	at = at.Add(5 * time.Second)
	r.k.Check(at)
	tr.step("cleared", at)
	r.k.SetAuto([]Entry{{Domain: "front.example.com", Port: 443, Proto: "tcp", Seeds: []string{"203.0.113.5"}}})
	tr.step("set-auto", at)
	r.sys.rejectFull = true
	r.sys.rules = ""
	at = at.Add(5 * time.Second)
	r.k.Check(at)
	tr.step("fallback-1", at)
	r.sys.rejectK2 = true
	r.sys.rules = ""
	at = at.Add(5 * time.Second)
	r.k.Check(at)
	tr.step("fallback-2", at)
	r.sys.rejectK2 = false
	at = at.Add(5 * time.Second)
	r.k.Check(at)
	tr.step("back-to-1", at)
	r.sys.rejectFull = false
	at = at.Add(5 * time.Second)
	r.k.Check(at)
	tr.step("back-to-full", at)
	r.sys.procs = nil
	at = at.Add(500 * time.Millisecond)
	r.k.Tick(at)
	tr.step("core-down", at)
	r.k.Handle(ctl.Request{Cmd: "killswitch", KS: "pause", Minutes: 5, PeerUID: 0}, at)
	tr.step("pause", at)
	at = at.Add(6 * time.Minute)
	r.k.Tick(at)
	tr.step("pause-ends", at)
	r.k.Handle(ctl.Request{Cmd: "killswitch", KS: "off", PeerUID: 501}, at)
	tr.step("user-denied", at)
	r.k.Handle(ctl.Request{Cmd: "killswitch", KS: "off", PeerUID: 0}, at)
	tr.step("off", at)
	checkTrace(t, "windows", tr.b.String())
}
