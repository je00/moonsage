package hooks

import (
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"
)

type logs struct {
	mu sync.Mutex
	l  []string
}

func (x *logs) add(s string) { x.mu.Lock(); x.l = append(x.l, s); x.mu.Unlock() }
func (x *logs) all() string  { x.mu.Lock(); defer x.mu.Unlock(); return strings.Join(x.l, "\n") }

func script(t *testing.T, dir, event, name, body string, mode os.FileMode) {
	d := filepath.Join(dir, event)
	os.MkdirAll(d, 0o755)
	p := filepath.Join(d, name)
	if err := os.WriteFile(p, []byte("#!/bin/sh\n"+body+"\n"), mode); err != nil {
		t.Fatal(err)
	}
	os.Chmod(p, mode)
}

func TestRunsInOrderWithEnvOnly(t *testing.T) {
	dir := t.TempDir()
	out := filepath.Join(t.TempDir(), "out")
	t.Setenv("MOONSAGE_SECRET_TEST", "不该传下去")
	script(t, dir, Recovered, "20-b", `echo "b $MOONSAGE_EVENT $MOONSAGE_DOWN_SECONDS $MOONSAGE_IFACE" >> `+out, 0o755)
	script(t, dir, Recovered, "10-a", `env | sort >> `+out+`; echo a >> `+out, 0o755)
	script(t, dir, Recovered, "30-c.bak", `echo bak >> `+out, 0o755)
	script(t, dir, Recovered, "40-noexec", `echo noexec >> `+out, 0o644)
	script(t, dir, Recovered, "50-gw", `echo gw >> `+out, 0o775)
	var lg logs
	r := &Runner{Dir: dir, Log: lg.add, Base: map[string]string{"MOONSAGE_IFACE": "moonsage"}}
	r.Fire(Recovered, map[string]string{"MOONSAGE_DOWN_SECONDS": "42"})
	r.Wait()
	b, _ := os.ReadFile(out)
	s := string(b)
	if !strings.Contains(s, "a\nb on-recovered 42 moonsage\n") {
		t.Errorf("顺序或变量不对：%q", s)
	}
	if strings.Contains(s, "不该传下去") || strings.Contains(s, "bak") || strings.Contains(s, "noexec") || strings.Contains(s, "gw\n") {
		t.Errorf("跑了不该跑的、或带了不该带的变量：%q", s)
	}
	l := lg.all()
	if !strings.Contains(l, "40-noexec 没跑：不可执行") || !strings.Contains(l, "50-gw 没跑：组或别人可写") || strings.Contains(l, "30-c.bak") {
		t.Errorf("日志：%s", l)
	}
	if !strings.Contains(l, "钩子 on-recovered/10-a 跑完") {
		t.Errorf("日志：%s", l)
	}
}

func TestTimeoutKillsGroupAndFailureLogged(t *testing.T) {
	dir := t.TempDir()
	script(t, dir, Down, "10-hang", "sleep 30 & sleep 30", 0o755)
	script(t, dir, Down, "20-fail", "echo 坏了 >&2; exit 3", 0o755)
	// macOS 第一次执行新写出来的脚本要先做安全扫描，mini 上实测约 1.4 秒，
	// 比这里的时限还长，20-fail 会被当成超时。先空跑一次，让扫描落在时限外。
	exec.Command(filepath.Join(dir, Down, "20-fail")).Run()
	var lg logs
	r := &Runner{Dir: dir, Log: lg.add, Timeout: 300 * time.Millisecond}
	start := time.Now()
	r.Fire(Down, nil)
	r.Wait()
	if time.Since(start) > 4*time.Second {
		t.Errorf("超时没杀干净：%v", time.Since(start))
	}
	l := lg.all()
	if !strings.Contains(l, "10-hang 超时（0.3 秒）") || !strings.Contains(l, "20-fail 失败：退出码 3") || !strings.Contains(l, "最后一行：坏了") {
		t.Errorf("日志：%s", l)
	}
}

func TestCoalesceAndNoDir(t *testing.T) {
	dir := t.TempDir()
	out := filepath.Join(t.TempDir(), "out")
	script(t, dir, Up, "10-slow", "sleep 0.3; echo up >> "+out, 0o755)
	script(t, dir, PathChange, "10-p", `echo "p $MOONSAGE_PATH" >> `+out, 0o755)
	r := &Runner{Dir: dir}
	r.Fire(Up, nil)                                               // 开始跑
	r.Fire(PathChange, map[string]string{"MOONSAGE_PATH": "tcp"}) // 排着
	r.Fire(PathChange, map[string]string{"MOONSAGE_PATH": "udp"}) // 并进上一个
	r.Wait()
	b, _ := os.ReadFile(out)
	if string(b) != "up\np udp\n" {
		t.Errorf("得到 %q", b)
	}
	(&Runner{}).Fire(Up, nil) // 没配目录：什么都不做
	var nilR *Runner
	nilR.Fire(Up, nil)
}

// on-tick 每分钟一次（Z5）：钩子没事可做（没输出、退出码 0）时不记日志，不然一天几千行；有输出、失败照记。
func TestTickQuietWhenNothingToSay(t *testing.T) {
	dir := t.TempDir()
	script(t, dir, Tick, "10-quiet", "#!/bin/sh\nexit 0\n", 0o755)
	script(t, dir, Tick, "20-says", "#!/bin/sh\necho 重启了 gitea\n", 0o755)
	script(t, dir, Tick, "30-fails", "#!/bin/sh\nexit 3\n", 0o755)
	var lg logs
	r := &Runner{Dir: dir, Log: lg.add}
	r.Fire(Tick, nil)
	r.Wait()
	got := lg.all()
	if strings.Contains(got, "10-quiet") {
		t.Errorf("没输出的 on-tick 钩子不该记：%s", got)
	}
	if !strings.Contains(got, "20-says") || !strings.Contains(got, "重启了 gitea") || !strings.Contains(got, "30-fails") {
		t.Errorf("有输出、失败的要记：%s", got)
	}
	// 别的事件照旧每次都记
	script(t, dir, Up, "10-quiet", "#!/bin/sh\nexit 0\n", 0o755)
	r.Fire(Up, nil)
	r.Wait()
	if !strings.Contains(lg.all(), "on-up/10-quiet") {
		t.Errorf("on-up 的钩子照旧要记：%s", lg.all())
	}
}

// 审查中 3：钩子是链接（文件或事件目录）一律不跑：权限检查用 Lstat，不跟链接。
func TestSymlinkHooksNotRun(t *testing.T) {
	dir := t.TempDir()
	out := filepath.Join(t.TempDir(), "out")
	real := filepath.Join(t.TempDir(), "real")
	os.WriteFile(real, []byte("#!/bin/sh\necho ran >> "+out+"\n"), 0o755)
	os.MkdirAll(filepath.Join(dir, Up), 0o755)
	os.Symlink(real, filepath.Join(dir, Up, "10-link"))
	realDir := filepath.Join(t.TempDir(), "evt")
	script(t, filepath.Dir(realDir), "evt", "10-x", "echo ran >> "+out, 0o755)
	os.Symlink(realDir, filepath.Join(dir, Down))
	var lg logs
	r := &Runner{Dir: dir, Log: lg.add}
	r.Fire(Up, nil)
	r.Fire(Down, nil)
	r.Wait()
	if b, _ := os.ReadFile(out); len(b) > 0 {
		t.Fatalf("链接的钩子不该跑：%s", b)
	}
	if !strings.Contains(lg.all(), "链接") {
		t.Fatalf("要说是链接：%s", lg.all())
	}
}
