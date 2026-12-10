//go:build unix

package killswitch

import (
	"os"
	"path/filepath"
	"strings"
	"syscall"
	"testing"
)

// 102 A2：认内核（方案 E8「认内核」）。假的 /proc、假的 cgroup 目录：名单里每个 cgroup 在不在、id（inode）多少，里面有没有
// real uid、euid 都是 0、exe 正好在那个服务的 cores 目录里、名字在名单里、comm 是名字前缀的进程。

type fakeHost struct {
	t        *testing.T
	proc, cg string
	nextPID  int
}

func newFakeHost(t *testing.T) *fakeHost {
	d := t.TempDir()
	h := &fakeHost{t: t, proc: filepath.Join(d, "proc"), cg: filepath.Join(d, "cgroup"), nextPID: 100}
	os.MkdirAll(h.proc, 0o755)
	os.MkdirAll(h.cg, 0o755)
	return h
}

// unit 建一个服务的 cgroup 目录，返回它的 inode。
func (h *fakeHost) unit(path string) uint64 {
	dir := filepath.Join(h.cg, path)
	os.MkdirAll(dir, 0o755)
	if _, err := os.Stat(filepath.Join(dir, "cgroup.procs")); err != nil {
		os.WriteFile(filepath.Join(dir, "cgroup.procs"), nil, 0o644)
	}
	return h.ino(path)
}

func (h *fakeHost) ino(path string) uint64 {
	fi, err := os.Stat(filepath.Join(h.cg, path))
	if err != nil {
		return 0
	}
	return fi.Sys().(*syscall.Stat_t).Ino
}

// add 放一个进程进 cgroup：uid 是 real、effective；exe 是 /proc/<pid>/exe 读出来的样子；comm 是内核给的名字。
func (h *fakeHost) add(cgroup string, ruid, euid int, exe, comm string) int {
	h.nextPID++
	pid := h.nextPID
	pd := filepath.Join(h.proc, itoa(pid))
	os.MkdirAll(pd, 0o755)
	os.WriteFile(filepath.Join(pd, "status"), []byte("Name:\t"+comm+"\nUid:\t"+itoa(ruid)+"\t"+itoa(euid)+"\t"+itoa(euid)+"\t"+itoa(euid)+"\n"), 0o644)
	os.WriteFile(filepath.Join(pd, "comm"), []byte(comm+"\n"), 0o644)
	os.WriteFile(filepath.Join(pd, "stat"), []byte(itoa(pid)+" ("+comm+") S 1 1 1 0 -1 4194560 1 0 0 0 0 0 0 0 20 0 1 0 98765 0 0"), 0o644)
	os.Symlink(exe, filepath.Join(pd, "exe"))
	f := filepath.Join(h.cg, cgroup, "cgroup.procs")
	b, _ := os.ReadFile(f)
	os.WriteFile(f, append(b, []byte(itoa(pid)+"\n")...), 0o644)
	return pid
}

func (h *fakeHost) cores(cgroups ...string) []CoreCG {
	return CoreCgroups(h.proc, h.cg, cgroups, linuxNames)
}

func TestCoreCgroupsBasic(t *testing.T) {
	h := newFakeHost(t)
	id := h.unit(ourCG)
	h.add(ourCG, 0, 0, "/var/lib/moonsage-service/bin/moonsage-service", "moonsage-servic") // 服务本身：不是内核
	pid := h.add(ourCG, 0, 0, ourCore, "moonsage-mihomo")
	got := h.cores(ourCG, vergeCG)
	if len(got) != 1 || got[0].Cgroup.Path != ourCG || got[0].Cgroup.ID != id || got[0].Proc.PID != pid || got[0].Proc.Name() != "moonsage-mihomo" {
		t.Fatalf("%+v", got)
	}
}

// cgroup 在，但里面没有对得上的进程：算不在（服务起来了、内核还没起）。
func TestCoreCgroupsNeedCore(t *testing.T) {
	h := newFakeHost(t)
	h.unit(ourCG)
	h.add(ourCG, 0, 0, "/var/lib/moonsage-service/bin/moonsage-service", "moonsage-servic")
	if got := h.cores(ourCG); len(got) != 0 {
		t.Fatalf("没有内核也认了：%+v", got)
	}
}

// 四关：real uid 不是 0（setuid）不认；名字对、exe 不在那个服务的 cores 目录里不认（别的服务的 cores、前缀像的目录）；
// 名字不在名单不认；comm 不是名字前缀不认。
func TestCoreCgroupsFourGates(t *testing.T) {
	cases := []struct {
		name      string
		ruid      int
		exe, comm string
	}{
		{"real uid 不是 0", 1000, ourCore, "moonsage-mihomo"},
		{"别的服务的 cores 目录", 0, vergeBin, "verge-mihomo"},
		{"前缀像的目录", 0, "/var/lib/moonsage-service/cores-x/moonsage-mihomo", "moonsage-mihomo"},
		{"子目录", 0, "/var/lib/moonsage-service/cores/x/moonsage-mihomo", "moonsage-mihomo"},
		{"名字不在名单", 0, "/var/lib/moonsage-service/cores/curl", "curl"},
		{"comm 不对", 0, ourCore, "bash"},
		{"两个 deleted 尾巴", 0, ourCore + " (deleted) (deleted)", "moonsage-mihomo"},
	}
	for _, c := range cases {
		h := newFakeHost(t)
		h.unit(ourCG)
		h.add(ourCG, c.ruid, 0, c.exe, c.comm)
		if got := h.cores(ourCG); len(got) != 0 {
			t.Errorf("%s：认了 %+v", c.name, got)
		}
	}
}

// 服务没停就换了内核文件：exe 读出来带「 (deleted)」，去掉结尾那一个照认（复看第 7 处）。
func TestCoreCgroupsDeletedExe(t *testing.T) {
	h := newFakeHost(t)
	h.unit(ourCG)
	h.add(ourCG, 0, 0, ourCore+" (deleted)", "moonsage-mihomo")
	if got := h.cores(ourCG); len(got) != 1 {
		t.Fatal("exe 带 (deleted) 要照认")
	}
}

// 上游 Verge 的服务：内核在 /var/lib/clash-verge-service/cores/ 下。两个 cgroup 一个在一个不在时只出在的那个。
func TestCoreCgroupsEachOnItsOwn(t *testing.T) {
	h := newFakeHost(t)
	h.unit(vergeCG)
	h.add(vergeCG, 0, 0, vergeBin, "verge-mihomo")
	got := h.cores(ourCG, vergeCG)
	if len(got) != 1 || got[0].Cgroup.Path != vergeCG {
		t.Fatalf("%+v", got)
	}
	h.unit(ourCG)
	h.add(ourCG, 0, 0, ourCore, "moonsage-mihomo")
	if got := h.cores(ourCG, vergeCG); len(got) != 2 || got[0].Cgroup.Path != ourCG {
		t.Fatalf("两个都在时照名单的先后：%+v", got)
	}
}

// 服务重启：cgroup 删了再建，id 换了，认出来的 id 跟着换（规则文本跟着变、重载）。
func TestCoreCgroupsIDChanges(t *testing.T) {
	h := newFakeHost(t)
	h.unit(ourCG)
	h.add(ourCG, 0, 0, ourCore, "moonsage-mihomo")
	a := h.cores(ourCG)
	os.RemoveAll(filepath.Join(h.cg, ourCG))
	os.MkdirAll(filepath.Join(h.cg, "system.slice", "placeholder"), 0o755) // 占一下 inode，别让文件系统马上复用
	h.unit(ourCG)
	h.add(ourCG, 0, 0, ourCore, "moonsage-mihomo")
	b := h.cores(ourCG)
	if len(a) != 1 || len(b) != 1 || a[0].Cgroup.ID == b[0].Cgroup.ID || b[0].Cgroup.ID != h.ino(ourCG) {
		t.Fatalf("%+v %+v", a, b)
	}
}

// 名单里不是 system.slice/<名字>.service 形状的不看（desktop.json 写歪了也认不到别处去）。
func TestCoreCgroupsShapeOnly(t *testing.T) {
	h := newFakeHost(t)
	for _, bad := range []string{"user.slice/user-1000.slice/session-2.scope", "system.slice/../user.slice", "system.slice/a/b.service", "/system.slice/x.service"} {
		h.unit(strings.TrimPrefix(bad, "/"))
		h.add(strings.TrimPrefix(bad, "/"), 0, 0, ourCore, "moonsage-mihomo")
		if got := h.cores(bad); len(got) != 0 {
			t.Errorf("%s：认了 %+v", bad, got)
		}
	}
}

// 自己的 cgroup 从 /proc/self/cgroup 取（审查一轮阻断 1）：只在 system.slice/<名字>.service 下才算（审查二轮低 2），
// 在根 cgroup、会话里（手工 sudo moonsaged）不算。
func TestSelfCgroup(t *testing.T) {
	for _, c := range []struct {
		line string
		ok   bool
	}{
		{"0::/system.slice/moonsage.service\n", true},
		{"0::/system.slice/z102-ks.service\n", true},
		{"0::/user.slice/user-1000.slice/session-4.scope\n", false},
		{"0::/\n", false},
		{"12:pids:/system.slice/moonsage.service\n", false}, // 只认 cgroup v2 那一行
	} {
		h := newFakeHost(t)
		os.MkdirAll(filepath.Join(h.proc, "self"), 0o755)
		os.WriteFile(filepath.Join(h.proc, "self", "cgroup"), []byte(c.line), 0o644)
		p := strings.TrimSuffix(strings.TrimPrefix(c.line[strings.LastIndex(c.line, ":")+1:], "/"), "\n")
		var id uint64
		if p != "" {
			id = h.unit(p)
		}
		got := SelfCgroup(h.proc, h.cg)
		if c.ok != (got != nil) {
			t.Errorf("%q：%+v", c.line, got)
		}
		if got != nil && (got.Path != p || got.ID != id) {
			t.Errorf("%q：%+v，要 %s %d", c.line, got, p, id)
		}
	}
}
