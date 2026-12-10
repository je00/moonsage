package main

import (
	"bytes"
	"context"
	"errors"
	"go/ast"
	"go/parser"
	"go/token"
	"os"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"testing"
	"time"

	"moonsage/client/internal/ctl"
	"moonsage/client/internal/setup"
)

// 102：sudo moonsage killswitch off --offline（方案 E8「关法」，给 92b 的 prerm 的接口）。
// 退出码：0 关了或本来就关；2 只给用法错（旧版不认就是靠「打用法、退 2」被 prerm 认出来的）；真失败一律 1。
func TestKillswitchOfflineArgs(t *testing.T) {
	defer func(f func(context.Context, *setup.Env) error) { doOffline = f }(doOffline)
	calls := 0
	doOffline = func(context.Context, *setup.Env) error { calls++; return nil }
	for _, args := range [][]string{{"off", "--offline"}, {"--offline", "off"}, {"off", "-offline"}, {"-offline", "off"}} {
		var out, errw bytes.Buffer
		if code := runKillswitch(args, &out, &errw); code != 0 {
			t.Errorf("%v：退 %d %s", args, code, errw.String())
		}
	}
	if calls != 4 {
		t.Fatalf("调了 %d 次", calls)
	}
	for _, args := range [][]string{{"--offline"}, {"on", "--offline"}, {"off", "--offline", "x"}, {"pause", "5", "--offline"}, {"off", "--offline", "--json"}} {
		var out, errw bytes.Buffer
		if code := runKillswitch(args, &out, &errw); code != 2 || !strings.Contains(errw.String(), "用法") {
			t.Errorf("%v：要打用法、退 2，得 %d", args, code)
		}
	}
	if calls != 4 {
		t.Fatal("用法错不该动手")
	}
	// 真失败（不是 root、停不下 moonsaged、删不了表）一律 1
	for _, err := range []error{errors.New("要 root：用 sudo"), errors.New("停不下 moonsaged"), errors.New("删不了表")} {
		doOffline = func(context.Context, *setup.Env) error { return err }
		var out, errw bytes.Buffer
		if code := runKillswitch([]string{"off", "--offline"}, &out, &errw); code != 1 || !strings.Contains(errw.String(), err.Error()) {
			t.Errorf("%v：退 %d %s", err, code, errw.String())
		}
	}
}

// desktop-setup：参数只有 --front、--name、--check（不收任何路径）；别的打用法退 2。
func TestDesktopSetupArgs(t *testing.T) {
	oldS, oldC, oldLayout := doDesktopSetup, doDesktopCheck, findDesktopLayout
	defer func() { doDesktopSetup, doDesktopCheck, findDesktopLayout = oldS, oldC, oldLayout }()
	findDesktopLayout = func() (setup.DesktopLayout, error) { return setup.DefaultDesktopLayout(), nil }
	var got setup.DesktopOpts
	doDesktopSetup = func(_ context.Context, _ *setup.Env, _ setup.DesktopLayout, o setup.DesktopOpts) int {
		got = o
		return 3
	}
	checked := false
	doDesktopCheck = func(context.Context, *setup.Env, setup.DesktopLayout) int { checked = true; return 4 }
	var out, errw bytes.Buffer
	if code := run([]string{"desktop-setup", "--front", "www.moonsage.test", "--name", "thinkpad"}, &out, &errw); code != 3 ||
		got.Front != "www.moonsage.test" || got.Name != "thinkpad" {
		t.Fatalf("%d %+v", code, got)
	}
	if code := run([]string{"desktop-setup", "--check"}, &out, &errw); code != 4 || !checked {
		t.Fatalf("--check：%d", code)
	}
	for _, args := range [][]string{{"desktop-setup", "x"}, {"desktop-setup", "--pkg", "/tmp"}, {"desktop-setup", "--link-file", "/tmp/l"},
		{"desktop-setup", "--check", "--front", "a.test"}, {"desktop-setup", "--front", "bad domain"}, {"desktop-setup", "--name", "a b"}} {
		errw.Reset()
		if code := run(args, &out, &errw); code != 2 {
			t.Errorf("%v：要退 2，得 %d", args, code)
		}
	}
}

// 102 A13（审查低 7）：pkexec 把被授权程序的退出码原样交回，126、127 是 pkexec 自己的（取消、没认证）。moonsage 的所有子命令都不退
// 126、127：源码里没有写死的 126、127 当退出码；子进程的退出码不原样交出去（desktop-setup 的安装器退 127 时它退 1，见 setup 的题）。
func TestNoExitCode126or127(t *testing.T) {
	fset := token.NewFileSet()
	files, _ := filepath.Glob("*.go")
	for _, f := range files {
		if strings.HasSuffix(f, "_test.go") {
			continue
		}
		af, err := parser.ParseFile(fset, f, nil, 0)
		if err != nil {
			t.Fatal(err)
		}
		ast.Inspect(af, func(n ast.Node) bool {
			var lits []ast.Expr
			switch x := n.(type) {
			case *ast.ReturnStmt:
				lits = x.Results
			case *ast.CallExpr:
				if sel, ok := x.Fun.(*ast.SelectorExpr); ok && sel.Sel.Name == "Exit" {
					lits = x.Args
				}
			}
			for _, l := range lits {
				if b, ok := l.(*ast.BasicLit); ok && b.Kind == token.INT {
					if v, _ := strconv.Atoi(b.Value); v == 126 || v == 127 {
						t.Errorf("%s：退出码 %d", fset.Position(b.Pos()), v)
					}
				}
			}
			return true
		})
	}
	// 子进程退出码不原样交出去：main 不拿别的程序的 ExitCode() 当自己的
	for _, f := range files {
		b, _ := os.ReadFile(f)
		if !strings.HasSuffix(f, "_test.go") && strings.Contains(string(b), "ExitCode()") {
			t.Errorf("%s 拿子进程的退出码当自己的", f)
		}
	}
	// 用到的入口都过一遍：用法错 2、连不上 1，没有 126、127
	for _, args := range [][]string{{}, {"nope"}, {"killswitch", "off", "--offline", "x"}, {"desktop-setup", "x"}, {"status", "-socket", "/nonexistent"}} {
		var out, errw bytes.Buffer
		if code := run(args, &out, &errw); code == 126 || code == 127 {
			t.Errorf("%v：退 %d", args, code)
		}
	}
}

// Linux 电脑版的一屏：说 nft、tun 网卡，不出 pf、utun；第 1 档说例外照放，第 2 档说内网也断了；撤不掉时的办法是 --offline。
func TestKillswitchLinuxWords(t *testing.T) {
	ksLinux = true
	defer func() { ksLinux = runtime.GOOS == "linux" }()
	now := time.Now()
	for _, k := range ksGoldenStatuses(now)[1:] {
		out := FormatKillswitch(k, now)
		for _, bad := range []string{"pf：", "utun0–15", "WFP", "BFE", "root 进程可以直连"} {
			if strings.Contains(out, bad) {
				t.Errorf("Linux 的一屏里有 %q：\n%s", bad, out)
			}
		}
	}
	k := &ctl.KillswitchStatus{State: ctl.KSOn, Rules: ctl.KSRulesBlocked, PFEnabled: true, Fallback: 1, Error: "x"}
	if out := FormatKillswitch(k, now); !strings.Contains(out, "直连例外照放") {
		t.Errorf("第 1 档：\n%s", out)
	}
	k.Fallback = 2
	if out := FormatKillswitch(k, now); !strings.Contains(out, "内网也断了") || strings.Contains(out, "照放") {
		t.Errorf("第 2 档：\n%s", out)
	}
	k = &ctl.KillswitchStatus{State: ctl.KSOn, Rules: ctl.KSRulesCore, PFEnabled: true, Tunnels: []string{"moonsage", "moontun"},
		Core: &ctl.KSCore{PID: 9, Name: "moonsage-mihomo", Since: now}, Egress: &ctl.KSEgress{Iface: "moontun", Tunnel: true}}
	if out := FormatKillswitch(k, now); !strings.Contains(out, "放行的虚拟网卡：moonsage moontun") || !strings.Contains(out, "cgroup") {
		t.Errorf("\n%s", out)
	}
}
