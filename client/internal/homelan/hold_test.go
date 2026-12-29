package homelan

import (
	"context"
	"errors"
	"net/netip"
	"strings"
	"testing"
	"time"

	"moonsage/client/internal/ctl"
	"moonsage/client/internal/profile"
)

var (
	errAnchorTimeout = &AnchorError{Why: "连不上（5 秒没连通）", Err: context.DeadlineExceeded}
	errAnchorCert    = &AnchorError{Why: "证书没验过：名字对不上", Err: errors.New("x509"), Cert: true}
	errRoutes        = errors.New("读不了路由表：sysctl: cannot allocate memory")
)

// inHome 连续两次核过，家里地址已经生效。
func inHome(t *testing.T) *fake {
	t.Helper()
	f := newFake(t, homeSection(t, homeMAC, "http://x/y"))
	f.step()
	if st, _ := f.step(); st.State != ctl.HomeIn || len(f.applied) != 1 {
		t.Fatalf("先在家：%+v", st)
	}
	return f
}

func TestHoldOnTransientFailure(t *testing.T) {
	for _, c := range []struct {
		name           string
		obsErr, anchor error
	}{
		{"读路由表报错", errRoutes, nil},
		{"锚点超时", nil, errAnchorTimeout},
		{"锚点连不上", nil, &AnchorError{Why: "连不上", Err: errors.New("refused")}},
	} {
		name := c.name
		f := inHome(t)
		before := *f.detector.Status()
		// 单次：不撤，5 秒后复核；现状还是在家，网关、名字数照旧
		f.obsErr, f.anchor = c.obsErr, c.anchor
		st, wait := f.step()
		if st.State != ctl.HomeIn || wait != Confirm || len(f.applied) != 1 || st.Names != 2 || st.MAC != homeMAC || !st.Since.Equal(before.Since) || !strings.Contains(st.Why, "没核成") {
			t.Fatalf("%s：单次先不撤：%+v %v %v", name, st, wait, f.applied)
		}
		// 恢复：清零，之后又一次单次失败还是不撤
		f.obsErr, f.anchor = nil, nil
		if st, wait = f.step(); st.State != ctl.HomeIn || wait != Every || strings.Contains(st.Why, "没核成") {
			t.Fatalf("%s：恢复：%+v %v", name, st, wait)
		}
		f.obsErr, f.anchor = c.obsErr, c.anchor
		if st, _ = f.step(); st.State != ctl.HomeIn || len(f.applied) != 1 {
			t.Fatalf("%s：恢复后重新数：%+v", name, st)
		}
		// 连续第二次：撤
		if st, _ = f.step(); st.State != ctl.HomeAway || len(f.applied) != 2 || f.applied[1] != nil {
			t.Fatalf("%s：连续两次要撤：%+v %v", name, st, f.applied)
		}
		if l := strings.Join(f.logs, "\n"); !strings.Contains(l, "又核上了") || !strings.Contains(l, "判成在外") {
			t.Fatalf("%s：%v", name, f.logs)
		}
	}
}

// 没核成一次以后，看到明确离家的证据马上撤，不等第二次。
func TestHoldEndsAtOnceOnClearEvidence(t *testing.T) {
	for name, change := range map[string]func(f *fake){
		"没有默认路由": func(f *fake) { f.obs = Obs{} },
		"换了网关":   func(f *fake) { f.obs.Gateway = netip.MustParseAddr("172.20.10.1") },
		"网关已换但网卡读不了": func(f *fake) {
			f.detector.Observe = func() (Obs, error) {
				return Obs{Gateway: netip.MustParseAddr("172.20.10.1")}, errors.New("no such network interface")
			}
		},
		"换了 MAC": func(f *fake) { f.obs.MAC = otherMAC },
		"MAC 没了": func(f *fake) { f.obs.MAC = "" },
		"换了网段":   func(f *fake) { f.obs.Local = []netip.Addr{netip.MustParseAddr("10.1.0.5")} },
		"证书不对":   func(f *fake) { f.anchor = errAnchorCert },
		"档案清空":   func(f *fake) { f.home = nil },
		"配置关了":   func(f *fake) { f.detector.Off = "关了" },
	} {
		for _, held := range []bool{false, true} {
			f := inHome(t)
			if held {
				f.obsErr = errRoutes
				start := f.now
				f.step()
				f.now = start.Add(time.Second) // Watch 在复核前通知了变化
				f.obsErr = nil
			}
			change(f)
			if st, _ := f.step(); st.State == ctl.HomeIn || len(f.applied) != 2 || f.applied[1] != nil {
				t.Errorf("%s（先没核成过：%v）要马上撤：%+v %v", name, held, st, f.applied)
			}
		}
	}
}

// 即使新 MAC 也登记过，核它的锚点之前也要撤掉旧地址。
func TestLeaveBeforeCheckingNewRouter(t *testing.T) {
	for _, registered := range []bool{false, true} {
		f := inHome(t)
		f.obs.MAC = otherMAC
		if registered {
			f.home = homeSection(t, otherMAC, "http://x/y")
		}
		checked := false
		f.detector.Verify = func(context.Context, profile.HomeAnchor, time.Duration) error {
			checked = true
			if st := f.detector.Status(); st.State != ctl.HomeAway || len(f.applied) != 2 || f.applied[1] != nil {
				t.Errorf("新 MAC 已登记 %v，握手前应已撤：%+v %v", registered, st, f.applied)
			}
			return errAnchorTimeout
		}
		if st, _ := f.step(); !checked || st.State != ctl.HomeAway || len(f.applied) != 2 {
			t.Errorf("新 MAC 已登记 %v：%+v", registered, st)
		}
	}
}

// 先不撤时也能标「不是家里」。即使读表仍报错，也不能多等一次。
func TestHoldNotForMarkedNetwork(t *testing.T) {
	for _, held := range []bool{false, true} {
		f := inHome(t)
		f.obsErr = errRoutes
		if held {
			start := f.now
			f.step()
			f.now = start.Add(time.Second)
		}
		if _, err := f.detector.Answer(context.Background(), false, homeMAC); err != nil {
			t.Fatal(err)
		}
		if st, _ := f.step(); st.State != ctl.HomeAway || len(f.applied) != 2 || f.applied[1] != nil {
			t.Fatalf("先没核成过 %v：%+v", held, st)
		}
	}
}

// 复核的 5 秒从判完算（锚点超时一次就花 5 秒）；中间来的 Kick 再没核成不算第二次，也不把复核往后推。
func TestHoldSpacing(t *testing.T) {
	f := inHome(t)
	f.detector.Verify = func(context.Context, profile.HomeAnchor, time.Duration) error {
		f.now = f.now.Add(AnchorTimeout)
		return errAnchorTimeout
	}
	start := f.now
	next := f.detector.Step(context.Background(), start)
	if want := start.Add(AnchorTimeout + Confirm); !next.Equal(want) || len(f.applied) != 1 {
		t.Fatalf("复核时刻 %v，要 %v", next.Sub(start), want.Sub(start))
	}
	g := inHome(t)
	g.obsErr = errRoutes
	start = g.now
	g.detector.Step(context.Background(), start)
	g.now = start.Add(time.Second)
	if next = g.detector.Step(context.Background(), g.now); !next.Equal(start.Add(Confirm)) || len(g.applied) != 1 {
		t.Fatalf("1 秒后的 Kick：%v %v", next.Sub(start), g.applied)
	}
	g.now = next
	g.detector.Step(context.Background(), g.now)
	if len(g.applied) != 2 {
		t.Fatal("满 5 秒还没核成要撤")
	}
}

// 从 Watch 用的通道送一次通知。假时钟不走，只有收到通知才能在复核之前看到默认路由消失。
func TestWatchDuringHold(t *testing.T) {
	f := inHome(t)
	ctx, cancel := context.WithTimeout(context.Background(), time.Second)
	defer cancel()
	f.detector.Log = func(string) {
		if f.detector.Status().State == ctl.HomeIn {
			f.detector.Kicks() <- struct{}{}
		}
	}
	calls := 0
	f.detector.Observe = func() (Obs, error) {
		calls++
		if calls == 1 {
			return Obs{}, errRoutes
		}
		cancel()
		return Obs{}, nil
	}
	f.detector.Run(ctx)
	if st := f.detector.Status(); calls != 2 || st.State != ctl.HomeAway || !strings.Contains(st.Why, "没有默认路由") {
		t.Fatalf("通知后应立即重判：判了 %d 次，%+v", calls, st)
	}
}

// 还没判成在家时没核成：照旧当在外，不用等。
func TestNoHoldBeforeHome(t *testing.T) {
	f := newFake(t, homeSection(t, homeMAC, "http://x/y"))
	f.step()
	f.anchor = errAnchorTimeout
	if st, wait := f.step(); st.State != ctl.HomeAway || st.Confirming || wait != Every || len(f.applied) != 0 {
		t.Fatalf("%+v %v", st, wait)
	}
}
