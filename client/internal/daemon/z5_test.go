package daemon

import (
	"context"
	"errors"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"moonsage/client/internal/awgext"
	"moonsage/client/internal/hooks"
	"moonsage/client/internal/machine"
)

// 验收题 A2（冷却存盘）、A4（on-tick）和 docker 一段的配置（docs/client/z5-client-nas-方案.md）。

// A2：重启 AWG 之前先把冷却存盘（moonsaged 中途退出后也保留冷却）。
func TestZ5RestartSavesCooldownFirst(t *testing.T) {
	both(t, func(t *testing.T, ex machine.Exec) {
		s := newSim(t, ex)
		s.downFrom, s.hsDown, s.heal, s.tcpAvail = fromStart, 700*sec, "restart", false
		s.run(150 * sec)
		s.expect("重启了 AWG", len(s.restarts) == 1)
		at := -1
		for i, c := range s.calls {
			if strings.HasSuffix(c, " restart") {
				at = i
			}
		}
		ok := false
		for _, sv := range s.saves {
			if sv.nCalls <= at && !sv.r.LastRst.IsZero() {
				ok = true
			}
		}
		s.expect("重启之前存了盘，存的里有这次重启的时刻", at >= 0 && ok)
	})
}

// A2：moonsaged 被拉起来时读回冷却：30 分钟内同样断着，只换端口、重拉，不再重启。
func TestZ5CooldownSurvivesRestart(t *testing.T) {
	both(t, func(t *testing.T, ex machine.Exec) {
		s := newSim(t, ex)
		s.downFrom, s.hsDown, s.tcpAvail = fromStart, 700*sec, false
		s.restore = machine.Restore{LastRst: s.start.Add(-5 * mn)}
		s.run(20 * mn)
		s.expect("冷却没过，不重启", len(s.restarts) == 0)
		s.expect("记冷却", s.has(`重启冷却中，还剩 \d+ 秒`))
		s.expect("照样换端口、重拉", s.count(`换端口（第`) >= 1 && s.ncalls(`pull`) >= 1)
	})
}

func TestZ5SaveLoadLastRestart(t *testing.T) {
	p := filepath.Join(t.TempDir(), "state.json")
	rst := time.Date(2026, 11, 17, 8, 0, 0, 0, time.UTC)
	if err := SaveState(p, machine.Restore{LastRst: rst}); err != nil {
		t.Fatal(err)
	}
	if r := LoadState(p); !r.LastRst.Equal(rst) {
		t.Fatalf("冷却没读回来：%+v", r)
	}
	if s := machine.Initial(machine.Restore{LastRst: rst}); !s.LastRst.Equal(rst) || !s.Saved().LastRst.Equal(rst) {
		t.Fatalf("Initial、Saved 要带上冷却：%+v", s)
	}
}

// A4：on-tick 只在通的时候发，带当前线路。
func TestZ5TickEvent(t *testing.T) {
	st := machine.Initial(machine.Restore{})
	if _, ok := tickEvent(st, false); ok {
		t.Error("刚起来、还没通过一次：不发")
	}
	st.Startup = false
	e, ok := tickEvent(st, false)
	if !ok || e.Name != hooks.Tick || e.Vars["MOONSAGE_PATH"] != "udp" {
		t.Errorf("通着走 UDP：%+v %v", e, ok)
	}
	st.Path = machine.PathTCP
	if e, _ := tickEvent(st, false); e.Vars["MOONSAGE_PATH"] != "tcp" {
		t.Errorf("走 TCP：%+v", e)
	}
	st.Down = true
	if _, ok := tickEvent(st, false); ok {
		t.Error("断着：不发")
	}
	found := false
	for _, n := range hooks.Events {
		found = found || n == "on-tick"
	}
	if hooks.Tick != "on-tick" || !found {
		t.Error("事件名是 on-tick，要在 hooks.Events 里")
	}
	if TickEvery != time.Minute {
		t.Errorf("每分钟一次：%v", TickEvery)
	}
}

func TestZ5FutureLastRestartIgnored(t *testing.T) {
	p := filepath.Join(t.TempDir(), "state.json")
	if err := SaveState(p, machine.Restore{LastRst: time.Now().Add(2 * time.Hour)}); err != nil {
		t.Fatal(err)
	}
	if r := LoadState(p); !r.LastRst.IsZero() {
		t.Fatalf("比现在还新的冷却要当没有：%v", r.LastRst)
	}
}

// 权限不对自己改回（去掉组和别人的写；属主不是 root 就 chown，测试里不是 root，属主是自己算对），记一行，接着起；
// 是链接的不跟、不改它指向的东西，记一行，接着起。不再核程序的 sha256。
type downAWG struct {
	up    bool
	downs int
}

func (f *downAWG) Read(context.Context) (awgext.Reading, error) {
	if !f.up {
		return awgext.Reading{}, errors.New("网卡不在")
	}
	return awgext.Reading{Peer: "p"}, nil
}
func (f *downAWG) Endpoint(context.Context) (string, error)        { return "", nil }
func (f *downAWG) SetEndpoint(context.Context, string, bool) error { return nil }
func (f *downAWG) Pull(context.Context) error                      { return nil }
func (f *downAWG) Restart(context.Context) error                   { return nil }
func (f *downAWG) Up(context.Context) error                        { f.up = true; return nil }
func (f *downAWG) Down(context.Context) error                      { f.up = false; f.downs++; return nil }
func (f *downAWG) UpDesc() string                                  { return "" }
func (f *downAWG) RestartDesc() string                             { return "" }

func TestZ5KeepLinkDown(t *testing.T) {
	ctx := context.Background()
	log := func(string) {}
	d := &downAWG{up: true}
	keepLinkDown(ctx, true, d, &RealWorld{}, log)
	if d.downs != 1 || d.up {
		t.Fatalf("断开着、网卡又起来了：要让它下线：%+v", d)
	}
	keepLinkDown(ctx, true, d, &RealWorld{}, log)
	if d.downs != 1 {
		t.Fatalf("网卡本来就不在：不动：%+v", d)
	}
	d.up = true
	keepLinkDown(ctx, false, d, &RealWorld{}, log)
	if d.downs != 1 || !d.up {
		t.Fatalf("没断开：不动：%+v", d)
	}
}

// link down 期间不发 on-tick（Z8c 合进来以后，主线 11-17）。
func TestZ5NoTickWhilePaused(t *testing.T) {
	st := machine.Initial(machine.Restore{})
	st.Startup = false
	if _, ok := tickEvent(st, true); ok {
		t.Fatal("手动断开期间不该发 on-tick")
	}
	if _, ok := tickEvent(st, false); !ok {
		t.Fatal("连着、通着要发")
	}
}
