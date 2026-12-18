package setup

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"slices"
	"testing"
	"time"
)

// 假控制口在切换后立即返回等待结果，离线测试不依赖 SCM 或真实时钟。
func (f *fakeWin) ProxyReady() error {
	err := f.proxyErr
	f.proxyErr = nil
	return err
}

func (f *fakeWin) Preflight(context.Context, Paths, string) (daemonHealth, error) {
	return daemonHealth{Protection: "on", Peer: true}, f.preflightErr
}

func (f *fakeWin) CheckDaemon(ctx context.Context, p Paths, base daemonHealth) error {
	if f.check != nil {
		return f.check(ctx, p, base)
	}
	return nil
}

func TestWinRollback(t *testing.T) {
	for _, scenario := range []string{"reject", "other down", "stopped", "healthy", "timeout", "boot"} {
		t.Run(scenario, func(t *testing.T) {
			w, f := newFreshWinWorld(t)
			p, ctx := w.p, context.Background()
			e := w.winEnv(f, true)
			o := WinInstallOpts{PkgDir: winPkg(t, w.root, "")}
			if err := WinInstall(ctx, e, o); err != nil {
				t.Fatal(err)
			}
			if err := os.WriteFile(p.Sbin, []byte("previous"), 0o755); err != nil {
				t.Fatal(err)
			}
			f.CreateService(p.Sbin, p.Config())
			if scenario != "stopped" {
				f.StartService()
			}
			f.log = nil
			reject := scenario == "reject" || scenario == "other down" || scenario == "stopped"
			if scenario == "other down" {
				f.proxyErr = errors.New("proxy down")
			}
			if scenario == "reject" {
				f.preflightErr = errors.New("bad -version")
			}
			read := func(name string) string {
				b, err := os.ReadFile(name)
				if err != nil {
					t.Fatal(err)
				}
				return string(b)
			}
			checks := 0
			f.check = func(ctx context.Context, active Paths, base daemonHealth) error {
				checks++
				if deadline, ok := ctx.Deadline(); !ok || deadline.Before(f.lastStart.Add(winTrialLimit)) {
					t.Fatal("SCM 启动占用了健康检查的时间")
				}
				if !base.Peer || base.Protection != "on" || active.Sbin != p.Sbin || !f.running {
					t.Fatalf("未按原路径、连通基线和限时验收：%+v", base)
				}
				if checks == 1 {
					if read(p.Sbin) != "new moonsaged.exe" || read(filepath.Join(p.Lib, ".old-moonsaged.exe")) != "previous" {
						t.Fatal("候选没有原地切换或提前删除了留底")
					}
					switch scenario {
					case "timeout":
						return context.DeadlineExceeded
					case "boot":
						f.proxyErr = errors.New("proxy starting")
						panic("power loss")
					}
				}
				return nil
			}
			var err error
			func() {
				defer func() {
					if v := recover(); v != nil {
						if v != "power loss" {
							panic(v)
						}
						err = recoverWinInstall(e, f)
					}
				}()
				err = WinInstall(ctx, e, o)
			}()
			want := "previous"
			if scenario == "healthy" {
				want = "new moonsaged.exe"
			}
			if scenario == "timeout" && f.stopWait < 15*time.Second {
				t.Fatalf("换回没等足 SCM 的停机时限，只有 %s", f.stopWait)
			}
			if (err != nil) != (reject || scenario == "timeout") || read(p.Sbin) != want ||
				f.running != (scenario != "stopped") || f.cleared || f.baseCalls > 0 || exists(p.winMarker()) {
				t.Fatalf("结果 %v，检查 %d 次，SCM %v", err, checks, f.log)
			}
			if reject && slices.Contains(f.log, "stop") || checks != map[string]int{"healthy": 1, "boot": 2, "timeout": 2}[scenario] {
				t.Fatalf("检查 %d 次，SCM %v", checks, f.log)
			}
		})
	}
}
