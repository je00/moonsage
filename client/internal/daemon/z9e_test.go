package daemon

import (
	"context"
	"errors"
	"fmt"
	"net/netip"
	"strings"
	"sync"
	"testing"
	"time"

	"moonsage/client/internal/awgemb"
	"moonsage/client/internal/awgext"
	"moonsage/client/internal/ctl"
	"moonsage/client/internal/machine"
)

// Z9e（方案 E6 第 4 条，审查 B2）：daemon 这一层接「网卡没起来」：Measure 从驱动读 IfaceBusy（只有内嵌驱动有）；
// ActUp 调 Driver.Up，地址被占时不算失败（状态机记那句），别的错照回；status 带 iface_busy，手动断开时清掉；直连停着。

// busyDrv 是一个起不来的驱动：Read 总是出错；Up 回 upErr；IfaceBusy 回 busy（nil 时不实现那个方法，见 plainDrv）。
type busyDrv struct {
	mu    sync.Mutex
	upErr error
	busy  string
	ups   int
	reads int
}

func (d *busyDrv) Read(context.Context) (awgext.Reading, error) {
	d.mu.Lock()
	defer d.mu.Unlock()
	d.reads++
	return awgext.Reading{}, errors.New("内嵌 AWG 网卡没起来")
}
func (d *busyDrv) Endpoint(context.Context) (string, error)        { return "", errors.New("没起来") }
func (d *busyDrv) SetEndpoint(context.Context, string, bool) error { return errors.New("没起来") }
func (d *busyDrv) Pull(ctx context.Context) error                  { return d.Up(ctx) }
func (d *busyDrv) Restart(ctx context.Context) error               { return d.Up(ctx) }
func (d *busyDrv) UpDesc() string                                  { return "建网卡" }
func (d *busyDrv) RestartDesc() string                             { return "重建网卡" }
func (d *busyDrv) Up(context.Context) error {
	d.mu.Lock()
	defer d.mu.Unlock()
	d.ups++
	return d.upErr
}
func (d *busyDrv) IfaceBusy() string          { d.mu.Lock(); defer d.mu.Unlock(); return d.busy }
func (d *busyDrv) Down(context.Context) error { return nil }
func (d *busyDrv) set(busy string, err error) {
	d.mu.Lock()
	d.busy, d.upErr = busy, err
	d.mu.Unlock()
}
func (d *busyDrv) count() int { d.mu.Lock(); defer d.mu.Unlock(); return d.ups }
func addrBusy(iface string) error {
	return fmt.Errorf("给 MoonSage 配地址：%w", &awgemb.AddrBusyError{Addr: netip.MustParseAddr("10.99.0.2"), Ifaces: []string{iface}})
}

// plainDrv 是外挂驱动那样没有 IfaceBusy 的。
type plainDrv struct{ busyDrv }

func (*plainDrv) IfaceBusy() {} // 签名不对：不算实现了 IfaceBusy() string

func TestMeasureIfaceBusy(t *testing.T) {
	d := &busyDrv{busy: "10.99.0.2 被网卡 awgA 占着"}
	w := &RealWorld{Driver: d}
	if r := w.Measure(context.Background(), machine.Sched{}); r.IfaceBusy != d.busy || r.DriverOK {
		t.Fatalf("内嵌驱动的读数要带上：%+v", r)
	}
	// 外挂驱动（awgext）Read 出错：不立读数，照旧走梯子
	w = &RealWorld{Driver: &plainDrv{busyDrv{busy: "x"}}}
	if r := w.Measure(context.Background(), machine.Sched{}); r.IfaceBusy != "" {
		t.Fatalf("外挂驱动不立读数：%+v", r)
	}
}

func TestDoActUp(t *testing.T) {
	ctx := context.Background()
	d := &busyDrv{}
	w := &RealWorld{Driver: d, Exec: machine.ExecEndpoint, Log: func(string) {}}
	d.set("10.99.0.2 被网卡 awgA 占着", addrBusy("awgA"))
	if err := w.Do(ctx, machine.Action{Kind: machine.ActUp}); err != nil || d.count() != 1 {
		t.Fatalf("地址被占不算动作失败（那句由状态机记一次）：%v，Up %d 次", err, d.count())
	}
	d.set("", errors.New("建不了网卡 MoonSage：Wintun 没装"))
	if err := w.Do(ctx, machine.Action{Kind: machine.ActUp}); err == nil || !strings.Contains(err.Error(), "Wintun") {
		t.Fatalf("别的错照回：%v", err)
	}
	d.set("", nil)
	if err := w.Do(ctx, machine.Action{Kind: machine.ActUp}); err != nil || d.count() != 3 {
		t.Fatalf("起成了：%v %d", err, d.count())
	}
}

// 中转做法：起成了以后把 AWG 的对端地址核回中转口、经隧道发个包（同 ActPull）；地址被占时不碰中转。
func TestDoActUpRelay(t *testing.T) {
	w, f := newWorld(t, machine.ExecRelay, false, "")
	n := f.mark()
	do(t, w, machine.Action{Kind: machine.ActUp})
	if got := strings.Join(f.since(n), "；"); !strings.HasPrefix(got, "awg-quick up /tmp/z3/z3a.conf；") || !strings.Contains(got, "awg show z3a endpoints") {
		t.Fatalf("外挂驱动的 Up 照跑、起完核中转口：%s", got)
	}
}

func TestStatusIfaceBusy(t *testing.T) {
	w, _ := newWorld(t, machine.ExecRelay, false, "")
	w.Driver = &busyDrv{busy: "10.99.0.2 被网卡 awgA 占着"}
	snap := Snapshot{State: machine.State{Busy: true, Down: true, DownAt: time.Now()},
		Reading: machine.Reading{IfaceBusy: "10.99.0.2 被网卡 awgA 占着"}, At: time.Now()}
	s := BuildStatus(snap, w, Config{}, w.Store)
	if s.IfaceBusy != "10.99.0.2 被网卡 awgA 占着" || !s.Down || s.Phase != "udp" {
		t.Fatalf("status 要带 iface_busy、算断、停在稳定那一步：%+v", s)
	}
	snap.Paused = true
	if s := BuildStatus(snap, w, Config{}, w.Store); s.IfaceBusy != "" || s.Phase != "paused" {
		t.Fatalf("手动断开时「手动断开」顶替，iface_busy 清掉：%+v", s)
	}
	snap.Paused, snap.State.Busy = false, false // 状态机已经离开忙（读数是上一步的）：不带
	if s := BuildStatus(snap, w, Config{}, w.Store); s.IfaceBusy != "" {
		t.Fatalf("不忙了不带：%q", s.IfaceBusy)
	}
}

func TestMarkPausedClearsIfaceBusy(t *testing.T) {
	s := &ctl.Status{IfaceBusy: "x", Down: true}
	markPaused(s)
	if s.IfaceBusy != "" {
		t.Fatal("markPaused 要清 iface_busy")
	}
}

// 直连在网卡没起来时也停着（同 link down，审查 L5）。
func TestDirectPausedWhileBusy(t *testing.T) {
	l := &Loop{Clock: RealClock{}}
	paused := directPaused(l)
	if w := paused(); w != "" {
		t.Fatalf("平时不停：%q", w)
	}
	l.mu.Lock()
	l.snap.State.Busy, l.snap.Reading.IfaceBusy = true, "10.99.0.2 被网卡 awgA 占着"
	l.mu.Unlock()
	if w := paused(); w != "网卡没起来（10.99.0.2 被网卡 awgA 占着）" {
		t.Fatalf("网卡没起来时停、说原因：%q", w)
	}
	l.mu.Lock()
	l.snap.State.Busy = false
	l.mu.Unlock()
	l.SetPaused(true)
	if w := paused(); w != "手动断开（moonsage link down）" {
		t.Fatalf("手动断开时照旧停、字不变：%q", w)
	}
}

// 主循环带着真状态机跑一遍：起来时地址被占，30 秒一次 Up，地址空了 10 秒内连上；这段里不 ping、不切线路。
func TestLoopIfaceBusy(t *testing.T) {
	d := &busyDrv{busy: "10.99.0.2 被网卡 awgA 占着", upErr: addrBusy("awgA")}
	cfg := machine.Defaults()
	cfg.ProfileEvery = 1000 * time.Hour
	start := time.Date(2026, 11, 20, 9, 0, 0, 0, time.UTC)
	sw := &busyWorld{d: d, now: start, start: start, freeAt: 95 * time.Second}
	l := &Loop{Cfg: &cfg, World: sw, Clock: sw, Log: func(s string) { sw.logs = append(sw.logs, s) }}
	ctx, cancel := context.WithCancel(context.Background())
	sw.stop = cancel
	sw.end = 3 * time.Minute
	l.Run(ctx, machine.Restore{Mode: machine.ModePing})
	if sw.pingsBusy > 0 {
		t.Errorf("忙着时 ping 了 %d 次", sw.pingsBusy)
	}
	// 30、60、90 秒各一次 Up；95 秒地址空了，120 秒那次起成
	if got := sw.upAt; len(got) < 4 || got[0] != 30*time.Second || got[3] != 120*time.Second {
		t.Errorf("Up 的时刻：%v", got)
	}
	if sw.connected == 0 || sw.connected > 130*time.Second {
		t.Errorf("起成以后 10 秒内连上：%v（日志 %v）", sw.connected, sw.logs)
	}
	for _, s := range sw.logs {
		if strings.Contains(s, "换端口") || strings.Contains(s, "切到 TCP") || strings.Contains(s, "失败") {
			t.Errorf("忙着时不进梯子、不记失败：%q", s)
		}
	}
	if n := countMatch(sw.logs, "^网卡没起来"); n != 1 {
		t.Errorf("同一句只记一次：%d（%v）", n, sw.logs)
	}
}

func countMatch(logs []string, re string) int {
	n := 0
	for _, s := range logs {
		if matched(re, s) {
			n++
		}
	}
	return n
}

// busyWorld 是假时钟加假世界：freeAt 以后 Up 起得来；起来以后 ping 通。
type busyWorld struct {
	d          *busyDrv
	now, start time.Time
	freeAt     time.Duration
	end        time.Duration
	stop       func()
	up         bool
	upAt       []time.Duration
	pingsBusy  int
	connected  time.Duration
	logs       []string
}

func (w *busyWorld) el() time.Duration { return w.now.Sub(w.start) }

func (w *busyWorld) Measure(_ context.Context, sc machine.Sched) machine.Reading {
	r := machine.Reading{PingAvail: true, HSAge: machine.NeverHS}
	if !w.up {
		r.IfaceBusy = w.d.IfaceBusy()
		if sc.Ping {
			w.pingsBusy++
		}
		return r
	}
	r.DriverOK, r.RxKnown, r.HSAge, r.Endpoint = true, true, 3*time.Second, "127.0.0.1:51900"
	if sc.Ping {
		r.Pinged, r.PingOK = true, true
		if w.connected == 0 {
			w.connected = w.el()
		}
	}
	return r
}

func (w *busyWorld) Do(_ context.Context, a machine.Action) error {
	if a.Kind != machine.ActUp {
		return nil
	}
	w.upAt = append(w.upAt, w.el())
	if w.el() >= w.freeAt {
		w.d.set("", nil)
		w.up = true
		return nil
	}
	return nil
}

func (w *busyWorld) Env() (bool, []string) { return true, []string{"主入口"} }
func (w *busyWorld) Now() time.Time        { return w.now }
func (w *busyWorld) Sleep(_ context.Context, t time.Time, _ <-chan struct{}) error {
	if t.After(w.now) {
		w.now = t
	}
	if w.el() >= w.end {
		w.stop()
		return context.Canceled
	}
	return nil
}

// Windows 那一层「内网被别人占着」（方案 E6 第 3 条）：每次重算、没了就清；网卡没起来（地址被占）时不出这一句（只走第 4 条）；
// 隔 5 秒才真去读一次路由表，说法变了记一行。
func TestTakenWatch(t *testing.T) {
	now := time.Date(2026, 11, 20, 9, 0, 0, 0, time.UTC)
	busy, warn, scans := "", "内网 10.99.0.0/24 被网卡 awgB 占着（多半是 AmneziaWG 或别的 WireGuard 隧道开着）：先在 AmneziaWG 里断开它", 0
	var logs []string
	tw := &takenWatch{
		busy:  func() string { return busy },
		scan:  func() (string, error) { scans++; return warn, nil },
		now:   func() time.Time { return now },
		every: 5 * time.Second,
		log:   func(s string) { logs = append(logs, s) },
	}
	if tw.Warning() != warn || scans != 1 || len(logs) != 1 || logs[0] != warn {
		t.Fatalf("第一次：%q 读 %d 次 日志 %v", tw.Warning(), scans, logs)
	}
	now = now.Add(2 * time.Second)
	if tw.Warning() != warn || scans != 1 {
		t.Fatalf("5 秒内不再读：%d", scans)
	}
	warn = ""
	now = now.Add(4 * time.Second)
	if tw.Warning() != "" || scans != 2 {
		t.Fatalf("它断开以后那句要没了：%q %d", tw.Warning(), scans)
	}
	if len(logs) != 2 || !strings.Contains(logs[1], "不再被别的网卡占着") {
		t.Fatalf("没了也记一行：%v", logs)
	}
	warn, busy = "内网 10.99.0.0/24 被网卡 awgA 占着（多半是 AmneziaWG 或别的 WireGuard 隧道开着）：先在 AmneziaWG 里断开它", "10.99.0.2 被网卡 awgA 占着"
	now = now.Add(6 * time.Second)
	if w := tw.Warning(); w != "" {
		t.Fatalf("网卡没起来时只走那一条：%q", w)
	}
	// 读不了路由表：不报、记一次
	busy = ""
	tw.scan = func() (string, error) { return "", errors.New("拒绝访问") }
	now = now.Add(6 * time.Second)
	if w := tw.Warning(); w != "" {
		t.Fatalf("读不了不报：%q", w)
	}
}
