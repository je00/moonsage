package daemon

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"moonsage/client/internal/asadmin"
	"moonsage/client/internal/ctl"
	"moonsage/client/internal/machine"
)

// 手动连接、断开内网（Z8c，主线 11-17）：断开时主循环暂停，不探测、不切换；恢复后照刚起来那样重新开始。
// 这里用一个很小的假世界，不碰 sim_test.go（Z5 在改它）。

type pauseWorld struct {
	start, now, end time.Time
	loop            *Loop
	script          []pauseStep // 到点就做的事
	measures        []time.Duration
	onPause         []bool
	logs            []string
}

type pauseStep struct {
	at     time.Duration
	paused bool
}

func (w *pauseWorld) el() time.Duration { return w.now.Sub(w.start) }

func (w *pauseWorld) Measure(context.Context, machine.Sched) machine.Reading {
	w.measures = append(w.measures, w.el())
	return machine.Reading{DriverOK: true, PingAvail: true, Pinged: true, PingOK: true, RxKnown: true, Rx: int64(w.el() / time.Second),
		HSAge: 5 * time.Second, Endpoint: "127.0.0.1:51830", UpRx: true}
}
func (w *pauseWorld) Do(context.Context, machine.Action) error { return nil }
func (w *pauseWorld) Env() (bool, []string)                    { return true, []string{"主入口"} }
func (w *pauseWorld) Now() time.Time                           { return w.now }

func (w *pauseWorld) Sleep(_ context.Context, t time.Time, _ <-chan struct{}) error {
	if len(w.script) > 0 {
		s := w.script[0]
		due := w.start.Add(s.at)
		if !due.After(t) {
			w.script = w.script[1:]
			if due.After(w.now) {
				w.now = due
			}
			w.loop.SetPaused(s.paused)
			return nil
		}
	}
	if t.After(w.end) {
		w.now = w.end
		return errStop
	}
	if t.After(w.now) {
		w.now = t
	}
	return nil
}

func runPause(t *testing.T, pausedAtStart bool, script []pauseStep, d time.Duration) *pauseWorld {
	t.Helper()
	st := time.Date(2026, 11, 17, 8, 0, 0, 0, time.UTC)
	w := &pauseWorld{start: st, now: st, end: st.Add(d), script: script}
	c := machine.Defaults()
	c.Exec, c.ProbeTarget, c.RestartDesc = machine.ExecRelay, "10.20.0.1", "重拉网卡"
	w.loop = &Loop{Cfg: &c, World: w, Clock: w, Log: func(m string) { w.logs = append(w.logs, m) },
		OnPause: func(_ context.Context, p bool) { w.onPause = append(w.onPause, p) }}
	if pausedAtStart {
		w.loop.SetPaused(true)
	}
	if err := w.loop.Run(context.Background(), machine.Restore{}); !errors.Is(err, errStop) {
		t.Fatalf("主循环提前退出：%v", err)
	}
	return w
}

func TestLinkDownPausesProbing(t *testing.T) {
	w := runPause(t, false, []pauseStep{{30 * time.Second, true}, {300 * time.Second, false}}, 400*time.Second)
	for _, m := range w.measures {
		if m > 30*time.Second && m < 300*time.Second {
			t.Errorf("断开期间还在探测：%v", m)
		}
	}
	if !hasMeasureAfter(w.measures, 300*time.Second) {
		t.Errorf("连上以后没重新探测：%v", w.measures)
	}
	if len(w.onPause) != 2 || !w.onPause[0] || w.onPause[1] {
		t.Errorf("下线、拉起 AWG 的回调不对：%v", w.onPause)
	}
	joined := strings.Join(w.logs, "\n")
	for _, want := range []string{"内网手动断开了", "内网手动连上了"} {
		if !strings.Contains(joined, want) {
			t.Errorf("日志里没有 %q：\n%s", want, joined)
		}
	}
}

func TestLinkDownAtStartDoesNotProbe(t *testing.T) {
	w := runPause(t, true, []pauseStep{{120 * time.Second, false}}, 200*time.Second)
	if len(w.measures) == 0 || w.measures[0] < 120*time.Second {
		t.Errorf("开机时就是断开的，不该在连上之前探测：%v", w.measures)
	}
	if len(w.onPause) != 2 || !w.onPause[0] || w.onPause[1] {
		t.Errorf("回调不对：%v", w.onPause)
	}
	if p, _ := w.loop.Paused(); p {
		t.Error("连上以后还是暂停的")
	}
}

func TestSnapshotCarriesPause(t *testing.T) {
	w := runPause(t, false, []pauseStep{{30 * time.Second, true}}, 60*time.Second)
	s := w.loop.Snapshot()
	if !s.Paused || s.PausedAt.IsZero() {
		t.Errorf("现状里看不出手动断开：%+v", s)
	}
}

func hasMeasureAfter(ms []time.Duration, at time.Duration) bool {
	for _, m := range ms {
		if m >= at {
			return true
		}
	}
	return false
}

// ---------------------------------------------------------------- link.json

func TestLinkFile(t *testing.T) {
	dir := t.TempDir()
	p := filepath.Join(dir, "link.json")
	if s, err := LoadLink(p); err != nil || s.Down {
		t.Fatalf("没有文件该当连着：%+v %v", s, err)
	}
	at := time.Date(2026, 11, 17, 9, 0, 0, 0, time.UTC)
	if err := SaveLink(p, LinkState{Down: true, Since: at}); err != nil {
		t.Fatal(err)
	}
	if fi, _ := os.Stat(p); fi.Mode().Perm() != 0o600 {
		t.Errorf("link.json 的权限 %v，要 0600", fi.Mode().Perm())
	}
	if s, err := LoadLink(p); err != nil || !s.Down || !s.Since.Equal(at) {
		t.Errorf("读回来不对：%+v %v", s, err)
	}
	os.WriteFile(p, []byte("{坏的"), 0o600)
	if s, err := LoadLink(p); err == nil || s.Down {
		t.Errorf("读不懂：该报错、当连着（宁可连上，不能悄悄断着）：%+v %v", s, err)
	}
}

// ---------------------------------------------------------------- 控制口的 link

func TestHandleLink(t *testing.T) {
	dir := t.TempDir()
	p := filepath.Join(dir, "link.json")
	c := machine.Defaults()
	loop := &Loop{Cfg: &c, Clock: RealClock{}}
	var logs []string
	log := func(m string) { logs = append(logs, m) }
	now := time.Date(2026, 11, 17, 9, 0, 0, 0, time.UTC)

	if r := handleLink(ctl.Request{Cmd: "link"}, loop, p, now, true, log); r.Err != "" || r.Link != "up" {
		t.Errorf("只看：%+v", r)
	}
	user := ctl.Request{Cmd: "link", Link: "down", PeerUID: 501}
	if r := handleLink(user, loop, p, now, true, log); !strings.Contains(r.Err, asadmin.Need()) {
		t.Errorf("不是 root 该拒：%+v", r)
	}
	if paused, _ := loop.Paused(); paused {
		t.Error("不是 root 也断开了")
	}
	root := ctl.Request{Cmd: "link", Link: "down", PeerUID: 0}
	if r := handleLink(root, loop, p, now, true, log); r.Err != "" || r.Link != "down" || r.Msg == "" {
		t.Errorf("root 断开：%+v", r)
	}
	if paused, _ := loop.Paused(); !paused {
		t.Error("断开后主循环没暂停")
	}
	if s, _ := LoadLink(p); !s.Down || !s.Since.Equal(now) {
		t.Errorf("没存下来：%+v", s)
	}
	if r := handleLink(ctl.Request{Cmd: "link"}, loop, p, now, true, log); r.Link != "down" {
		t.Errorf("只看：%+v", r)
	}
	if r := handleLink(ctl.Request{Cmd: "link", Link: "up", PeerUID: 0}, loop, p, now, true, log); r.Err != "" || r.Link != "up" {
		t.Errorf("root 连上：%+v", r)
	}
	if s, _ := LoadLink(p); s.Down {
		t.Error("连上后文件里还是断开")
	}
	if r := handleLink(ctl.Request{Cmd: "link", Link: "sideways", PeerUID: 0}, loop, p, now, true, log); !strings.Contains(r.Err, "up、down") {
		t.Errorf("乱写的该拒：%+v", r)
	}
	if !strings.Contains(strings.Join(logs, "\n"), "手动断开内网") {
		t.Errorf("日志：%v", logs)
	}
}

// ---------------------------------------------------------------- status 里的地址

func TestHostOnly(t *testing.T) {
	for in, want := range map[string]string{"10.20.0.12/32": "10.20.0.12", "10.20.0.12": "10.20.0.12", "": "", "fd00::2/128": "fd00::2"} {
		if got := hostOnly(in); got != want {
			t.Errorf("hostOnly(%q) = %q，要 %q", in, got, want)
		}
	}
}

// ---------------------------------------------------------------- 独立审查 11-17 那一轮

// 阻断：macOS 上断开内网后重启，路由表清了、又不起网卡，发往内网的包走物理网卡。起来第一件事就加黑洞，不管 link。
type guardDriver struct {
	AWG
	guarded int
}

func (g *guardDriver) Guard(context.Context) error { g.guarded++; return nil }

func TestGuardAtStartAlways(t *testing.T) {
	g := &guardDriver{}
	var logs []string
	guardAtStart(context.Background(), g, func(m string) { logs = append(logs, m) })
	if g.guarded != 1 {
		t.Errorf("起来时没加黑洞：%d", g.guarded)
	}
	// 外挂驱动（Linux）没有 Guard：那边由 moonsage-guard.service 和 system 管，这里什么都不做
	guardAtStart(context.Background(), struct{ AWG }{}, func(m string) { logs = append(logs, m) })
	if len(logs) != 0 {
		t.Errorf("不该记日志：%v", logs)
	}
}

// 阻断：断开期间不往内网上报地址发。
func TestNoReportWhilePaused(t *testing.T) {
	c := machine.Defaults()
	loop := &Loop{Cfg: &c, Clock: RealClock{}}
	url := pausedURL(loop, func() string { return "http://10.20.0.1:9081/report" })
	if url() == "" {
		t.Error("连着时该照常报")
	}
	loop.SetPaused(true)
	if got := url(); got != "" {
		t.Errorf("断开期间还在报：%q", got)
	}
}

// 中：驱动下不了线（NAS 的 docker 驱动）时，回话照实说，不说「AWG 下线」。
func TestLinkReplyWhenDriverCannotGoDown(t *testing.T) {
	c := machine.Defaults()
	loop := &Loop{Cfg: &c, Clock: RealClock{}}
	p := filepath.Join(t.TempDir(), "link.json")
	r := handleLink(ctl.Request{Cmd: "link", Link: "down", PeerUID: 0}, loop, p, time.Now(), false, func(string) {})
	if r.Err != "" || strings.Contains(r.Msg, "AWG 下线") || !strings.Contains(r.Msg, "下不了线") {
		t.Errorf("回话：%+v", r)
	}
}

// 低：link.json 的 since 读回来，重启后 link_since 还是断开的时刻。
func TestLinkSinceSurvivesRestart(t *testing.T) {
	c := machine.Defaults()
	loop := &Loop{Cfg: &c, Clock: RealClock{}}
	at := time.Date(2026, 11, 17, 9, 0, 0, 0, time.UTC)
	restoreLink(loop, LinkState{Down: true, Since: at})
	if p, since := loop.Paused(); !p || !since.Equal(at) {
		t.Errorf("重启后：%v %v", p, since)
	}
	loop2 := &Loop{Cfg: &c, Clock: RealClock{}}
	restoreLink(loop2, LinkState{})
	if p, _ := loop2.Paused(); p {
		t.Error("连着的不该暂停")
	}
}

// 低：两条 root 的 up/down 同时来，文件和内存对得上。
func TestLinkConcurrent(t *testing.T) {
	c := machine.Defaults()
	loop := &Loop{Cfg: &c, Clock: RealClock{}}
	p := filepath.Join(t.TempDir(), "link.json")
	var wg sync.WaitGroup
	for i := 0; i < 40; i++ {
		wg.Add(1)
		go func(i int) {
			defer wg.Done()
			want := "up"
			if i%2 == 0 {
				want = "down"
			}
			handleLink(ctl.Request{Cmd: "link", Link: want, PeerUID: 0}, loop, p, time.Now(), true, func(string) {})
		}(i)
	}
	wg.Wait()
	s, err := LoadLink(p)
	paused, _ := loop.Paused()
	if err != nil || s.Down != paused {
		t.Errorf("文件说 down=%v，内存说暂停=%v（%v）", s.Down, paused, err)
	}
	if left, _ := filepath.Glob(p + ".*"); len(left) != 0 {
		t.Errorf("留下了临时文件：%v", left)
	}
}

// 低：暂停期间 Status 照实给：phase 是 paused，不算断线，AWG 不在。
func TestStatusWhilePaused(t *testing.T) {
	at := time.Date(2026, 11, 17, 9, 0, 0, 0, time.UTC)
	s := &ctl.Status{Phase: "port", Down: true, DownSince: at, NextTry: at, AWGOK: true, Endpoint: "127.0.0.1:51830", Handshake: at}
	markPaused(s)
	if s.Phase != "paused" || s.Down || !s.DownSince.IsZero() || !s.NextTry.IsZero() || s.AWGOK || s.Endpoint != "" || !s.Handshake.IsZero() {
		t.Errorf("暂停时：%+v", s)
	}
}
