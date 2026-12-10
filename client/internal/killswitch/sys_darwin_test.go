package killswitch

import (
	"os"
	"path/filepath"
	"testing"
)

// 读进程表、真路径照本测试进程自己核（只读，不碰 pf）：real uid、euid 对得上，真路径解析过链接，起始时刻每次读一样。
func TestProcSelf(t *testing.T) {
	s := darwinSys{}
	p, ok := s.Proc(os.Getpid())
	if !ok || p.Ruid != os.Getuid() || p.Euid != os.Geteuid() || p.Start.IsZero() {
		t.Fatalf("%+v", p)
	}
	again, _ := s.Proc(os.Getpid())
	if !again.Start.Equal(p.Start) {
		t.Fatal("起始时刻每次读要一样")
	}
	exe, _ := os.Executable()
	exe, _ = filepath.EvalSymlinks(exe)
	if got := pidPath(os.Getpid()); got != exe {
		t.Fatalf("真路径 %q，要 %q", got, exe)
	}
	if _, ok := s.Proc(0x7ffffff0); ok {
		t.Fatal("不存在的进程")
	}
	found := false
	for _, x := range s.Procs([]string{filepath.Base(exe)}) {
		found = found || x.PID == os.Getpid()
	}
	if !found {
		t.Fatal("按名字扫进程表要找得到自己")
	}
}
