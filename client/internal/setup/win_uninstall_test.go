package setup

import (
	"context"
	"errors"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"moonsage/client/internal/winpaths"
)

// Windows 上的卸载（D7、Z9c C12）：从 win_test.go 拆出来（门禁：新文件 800 行上限）。

// 服务停不下：什么都不删（W5：它还在跑，撤了规则它又加回来）。
func TestWinUninstallStopsWhenStuck(t *testing.T) {
	w, f := newWinWorld(t)
	ctx := context.Background()
	if err := WinImport(ctx, w.winEnv(f, true), w.opts(t)); err != nil {
		t.Fatal(err)
	}
	f.stopErr = errors.New("moonsaged 停了 15s，服务还没报停")
	f.log = nil
	err := WinUninstall(ctx, w.winEnv(f, true), UninstallOpts{})
	if err == nil || !strings.Contains(err.Error(), "什么都没删") {
		t.Fatalf("应当停下：%v", err)
	}
	if strings.Join(f.log, ",") != "stop" || f.cleared || !exists(w.p.Config()) {
		t.Fatalf("停不下还动了东西：%v", f.log)
	}
	// WFP 撤不掉（审查 L4）：再试一次；还不行照实报，moonsage.exe 留在程序目录、给能跑的手工办法，说重启也不会清；别的照删
	f.stopErr, f.clearErr = nil, errors.New("BFE 写事务被占着")
	f.log = nil
	w.out.Reset()
	exe := filepath.Join(w.p.Lib, "moonsage.exe")
	os.WriteFile(exe, []byte("moonsage"), 0o700)
	env := w.winEnv(f, true)
	env.Self = filepath.Join(t.TempDir(), "没有这个.exe") // 程序目录里的还在，不该去拷
	err = WinUninstall(ctx, env, UninstallOpts{})
	if err == nil || !strings.Contains(w.out.String(), "\""+exe+"\" wfp-clear") || !strings.Contains(w.out.String(), "重启也不会清") ||
		exists(w.p.Config()) || !exists(exe) || exists(filepath.Join(w.p.Lib, "moonsaged.exe")) {
		t.Fatalf("WFP 撤不掉时：%v\n%s", err, w.out.String())
	}
	if b, _ := os.ReadFile(exe); string(b) != "moonsage" {
		t.Fatalf("程序目录里原来那份要留着，不是删了再拷：%q", b)
	}
	if n := strings.Count(strings.Join(f.log, ","), "clear"); n != 2 {
		t.Fatalf("要再试一次：%v", f.log)
	}
}

// 审查 L4：卸载从程序目录起的那份已经挪走了（uninstallMovingSelf），WFP 撤不掉时拷一份回程序目录；只失败一次的，重试撤成了照常卸干净。
func TestWinUninstallKeepsWFPClear(t *testing.T) {
	w, f := newWinWorld(t)
	ctx := context.Background()
	if err := WinImport(ctx, w.winEnv(f, true), w.opts(t)); err != nil {
		t.Fatal(err)
	}
	exe := filepath.Join(w.p.Lib, "moonsage.exe")
	moved := filepath.Join(t.TempDir(), "moonsage-uninstall-1.exe")
	os.WriteFile(moved, []byte("moonsage"), 0o700)
	f.clearErr = errors.New("BFE 写事务被占着")
	env := w.winEnv(f, true)
	env.Self = moved
	if err := WinUninstall(ctx, env, UninstallOpts{}); err == nil || !exists(exe) {
		t.Fatalf("要拷一份回程序目录：%v\n%s", err, w.out.String())
	}
	if b, _ := os.ReadFile(exe); string(b) != "moonsage" {
		t.Fatalf("拷回来的不是正在跑的那份：%q", b)
	}
	if env.Kept != exe {
		t.Fatalf("留下的那份要记进 Env.Kept（命令据此不标重启后删）：%q", env.Kept)
	}

	// 正在跑的那份也打不开（上机撞到的：挪走以后 os.Executable() 还报原来的路径）：不能说「留着」，要如实说没留住
	w, f = newWinWorld(t)
	if err := WinImport(ctx, w.winEnv(f, true), w.opts(t)); err != nil {
		t.Fatal(err)
	}
	f.clearErr = errors.New("BFE 写事务被占着")
	env = w.winEnv(f, true)
	env.Self = filepath.Join(t.TempDir(), "已经挪走了.exe")
	w.out.Reset()
	if err := WinUninstall(ctx, env, UninstallOpts{}); err == nil || !strings.Contains(w.out.String(), "也没留住") ||
		strings.Contains(w.out.String(), "留着：") {
		t.Fatalf("没留住要如实说：%v\n%s", err, w.out.String())
	}
	if env.Kept != "" {
		t.Fatalf("没留住时 Env.Kept 要空：%q", env.Kept)
	}

	w, f = newWinWorld(t)
	if err := WinImport(ctx, w.winEnv(f, true), w.opts(t)); err != nil {
		t.Fatal(err)
	}
	f.clearOnce = errors.New("BFE 写事务被占着")
	w.out.Reset()
	if err := WinUninstall(ctx, w.winEnv(f, true), UninstallOpts{}); err != nil || !f.cleared || exists(w.p.Lib) {
		t.Fatalf("重试撤成了要照常卸干净：%v\n%s", err, w.out.String())
	}
}

// 主线 11-19：Wintun 的设备节点删不掉只警告，不挡卸载。
func TestWinUninstallDeviceWarnOnly(t *testing.T) {
	w, f := newWinWorld(t)
	ctx := context.Background()
	if err := WinImport(ctx, w.winEnv(f, true), w.opts(t)); err != nil {
		t.Fatal(err)
	}
	f.devErr = errors.New("pnputil 删了还在")
	w.out.Reset()
	if err := WinUninstall(ctx, w.winEnv(f, true), UninstallOpts{}); err != nil {
		t.Fatalf("设备节点删不掉不该挡卸载：%v\n%s", err, w.out.String())
	}
	if !strings.Contains(w.out.String(), "pnputil /remove-device") || !strings.Contains(w.out.String(), winpaths.TunnelInstanceID()) {
		t.Fatalf("要给手工删的办法：\n%s", w.out.String())
	}
}

// Z9c C12（e7 上机撞到）：只 install、还没 import 或 enroll（装包以后、向导走完以前）时，uninstall --yes 照默认位置撤干净，
// 不要 --force；什么都没装过时拒，而且先核、核过才动（命令先核这一步，过了才把自己挪出程序目录）。
func TestWinUninstallInstallOnly(t *testing.T) {
	w, f := newFreshWinWorld(t)
	ctx := context.Background()
	// 没装过：拒，什么都不动
	if _, err := WinUninstallPlan(w.winEnv(f, true), UninstallOpts{}); err == nil || !strings.Contains(err.Error(), "没装过") {
		t.Fatalf("没装过应当拒：%v", err)
	}
	if len(f.log) != 0 {
		t.Fatalf("核的时候动了东西：%v", f.log)
	}
	if err := WinInstall(ctx, w.winEnv(f, true), WinInstallOpts{PkgDir: winPkg(t, w.root, "")}); err != nil {
		t.Fatal(err)
	}
	f.log = nil
	m, err := WinUninstallPlan(w.winEnv(f, true), UninstallOpts{})
	if err != nil {
		t.Fatalf("只放了程序也要能卸：%v", err)
	}
	if len(f.log) != 0 || !exists(filepath.Join(w.p.Lib, "moonsage.exe")) {
		t.Fatalf("核的时候动了东西：%v", f.log)
	}
	os.MkdirAll(w.p.Replies(), 0o700) // App 用 UAC 跑过的命令留下的回话（Z9c C5）：卸载一起删
	os.WriteFile(filepath.Join(w.p.Replies(), "0123456789abcdef0123456789abcdef.txt"), []byte("x"), 0o600)
	if err := WinUninstallRun(ctx, w.winEnv(f, true), m); err != nil {
		t.Fatalf("%v\n%s", err, w.out.String())
	}
	for _, p := range []string{w.p.Lib, w.p.Data(), filepath.Dir(w.p.Lib)} {
		if exists(p) {
			t.Errorf("%s 还在", p)
		}
	}
	if !strings.Contains(w.out.String(), "只放了程序") {
		t.Errorf("要说清是照默认位置撤的：\n%s", w.out.String())
	}
}

// 审查 L11：没清单、程序在、服务却注册着，是清单丢了，不是「只放了程序」：照旧要 --force。
func TestWinUninstallLostManifestNeedsForce(t *testing.T) {
	w, f := newWinWorld(t)
	ctx := context.Background()
	if err := WinImport(ctx, w.winEnv(f, true), w.opts(t)); err != nil {
		t.Fatal(err)
	}
	os.WriteFile(filepath.Join(w.p.Lib, "moonsage.exe"), []byte("moonsage"), 0o700)
	os.Remove(w.p.Manifest())
	f.log = nil
	if _, err := WinUninstallPlan(w.winEnv(f, true), UninstallOpts{}); err == nil || !strings.Contains(err.Error(), "--force") {
		t.Fatalf("清单丢了、服务注册着要 --force：%v", err)
	}
	if strings.Contains(strings.Join(f.log, ","), "stop") {
		t.Fatalf("核的时候动了东西：%v", f.log)
	}
	if _, err := WinUninstallPlan(w.winEnv(f, true), UninstallOpts{Force: true}); err != nil {
		t.Fatalf("加了 --force 要能卸：%v", err)
	}
}

// Z9c 第二轮审查低 2 顺带：接管待登记（dropPending）时卸载的过程不印，可 WFP 撤不掉的 ✗ 和手工撤法要印出来（原来接 io.Discard，
// 用户只看到「见上面 ✗」，上面什么都没有）。
func TestWinTakeOverPendingShowsProblems(t *testing.T) {
	w, f := newWinWorld(t)
	ctx := context.Background()
	now := time.Date(2026, 11, 19, 12, 0, 0, 0, time.UTC)
	if _, err := WinEnroll(ctx, w.winEnv(f, true), enrollOpts(&now)); err != nil {
		t.Fatalf("%v\n%s", err, w.out.String())
	}
	f.clearErr = errors.New("BFE 写事务被占着")
	w.out.Reset()
	o := w.opts(t)
	o.HTTP = &http.Client{}
	err := WinImport(ctx, w.winEnv(f, true), o)
	out := w.out.String()
	if err == nil || !strings.Contains(out, "✗ 撤不掉 WFP 规则") || !strings.Contains(out, "wfp-clear") {
		t.Fatalf("WFP 撤不掉要印 ✗ 和手工撤法：%v\n%s", err, out)
	}
	if strings.Contains(out, "核对：") || strings.Contains(out, "停 moonsaged") {
		t.Fatalf("卸载的过程不该印：\n%s", out)
	}
}

func TestProblemsOnly(t *testing.T) {
	var b strings.Builder
	p := &problemsOnly{w: &b}
	p.Write([]byte("停 moonsaged\n  ✗ 撤不掉 WFP"))
	p.Write([]byte(" 规则\n  ! 删不掉网卡\n核对：\n"))
	if got := b.String(); got != "  ✗ 撤不掉 WFP 规则\n  ! 删不掉网卡\n" {
		t.Fatalf("%q", got)
	}
}
