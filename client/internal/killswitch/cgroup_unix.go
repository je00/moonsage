//go:build unix

package killswitch

import (
	"bytes"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"syscall"
	"time"

	"moonsage/client/internal/desktop"
)

// 认内核（102，方案 E8「认内核」）：名单里每个 cgroup（/sys/fs/cgroup/<路径>）在不在、id（目录的 inode）多少，里面有没有
// 一个对得上的进程——real uid、euid 都是 0；/proc/<pid>/exe 去掉结尾那一个「 (deleted)」以后，所在目录正好是那个服务装内核的目录
// （/var/lib/<服务名>/cores，整串比，不用前缀）；最后一段在名单里；comm 是名字的前缀（comm 只有 15 个字）。要同时过这四关
// （cgroup 只有 root 挪得进去、cores 目录只有 root 放得进文件），冒认不了（复看第 7 处）。
//
// 不在规则里带 meta skuid 0（K8：进程 close 以后内核替它发的尾巴认不出 skuid）：「是 root」在这里核，不进规则。
// procRoot、cgRoot 在真机上是 /proc、/sys/fs/cgroup，题里换成假的目录。

// CoreCgroups 是名单里此刻在、并且核过有内核的 cgroup，照名单的先后；形状不是 system.slice/<名字>.service 的不看。
func CoreCgroups(procRoot, cgRoot string, cgroups, names []string) []CoreCG {
	var out []CoreCG
	for _, cg := range cgroups {
		dir := coreDir(cg)
		if dir == "" {
			continue
		}
		id, ok := cgID(cgRoot, cg)
		if !ok {
			continue
		}
		b, err := os.ReadFile(filepath.Join(cgRoot, cg, "cgroup.procs"))
		if err != nil {
			continue
		}
		for _, f := range strings.Fields(string(b)) {
			pid, err := strconv.Atoi(f)
			if err != nil {
				continue
			}
			if p, ok := coreProc(procRoot, pid, dir, names); ok {
				out = append(out, CoreCG{Cgroup: Cgroup{Path: cg, ID: id}, Proc: p})
				break
			}
		}
	}
	return out
}

// coreProc 核一个进程是不是那个服务的内核（四关）。
func coreProc(procRoot string, pid int, dir string, names []string) (Proc, bool) {
	pd := filepath.Join(procRoot, strconv.Itoa(pid))
	ruid, euid, ok := procUIDs(pd)
	if !ok || ruid != 0 || euid != 0 {
		return Proc{}, false
	}
	exe, err := os.Readlink(filepath.Join(pd, "exe"))
	if err != nil {
		return Proc{}, false
	}
	exe = strings.TrimSuffix(exe, " (deleted)") // 只去结尾那一个
	if filepath.Dir(exe) != dir || strings.HasSuffix(exe, " (deleted)") {
		return Proc{}, false
	}
	comm, _ := os.ReadFile(filepath.Join(pd, "comm"))
	p := Proc{PID: pid, Ruid: ruid, Euid: euid, Comm: strings.TrimSpace(string(comm)), Path: exe, Start: procStart(pd)}
	if c := pickCore([]Proc{p}, names); c != nil {
		return *c, true
	}
	return Proc{}, false
}

// procUIDs 读 /proc/<pid>/status 的 Uid 行：real、effective。
func procUIDs(pd string) (int, int, bool) {
	b, err := os.ReadFile(filepath.Join(pd, "status"))
	if err != nil {
		return 0, 0, false
	}
	for _, l := range strings.Split(string(b), "\n") {
		if f, ok := strings.CutPrefix(l, "Uid:"); ok {
			x := strings.Fields(f)
			if len(x) < 2 {
				return 0, 0, false
			}
			r, err1 := strconv.Atoi(x[0])
			e, err2 := strconv.Atoi(x[1])
			return r, e, err1 == nil && err2 == nil
		}
	}
	return 0, 0, false
}

// procStart 是 /proc/<pid>/stat 第 22 项（开机以后的时钟滴答），当成一个不会复用的记号（防 PID 复用），不是真时刻。
func procStart(pd string) time.Time {
	b, err := os.ReadFile(filepath.Join(pd, "stat"))
	if err != nil {
		return time.Time{}
	}
	if i := bytes.LastIndexByte(b, ')'); i >= 0 {
		b = b[i+1:]
	}
	f := strings.Fields(string(b))
	if len(f) < 20 {
		return time.Time{}
	}
	n, _ := strconv.ParseInt(f[19], 10, 64)
	return time.Unix(n, 0)
}

// cgID 是一个 cgroup 目录的 inode（cgroup v2 的 id，nft 加载时把路径换成的就是它）。
func cgID(cgRoot, cg string) (uint64, bool) {
	fi, err := os.Stat(filepath.Join(cgRoot, cg))
	if err != nil || !fi.IsDir() {
		return 0, false
	}
	st, ok := fi.Sys().(*syscall.Stat_t)
	if !ok {
		return 0, false
	}
	return uint64(st.Ino), true
}

// SelfCgroup 是 moonsaged 自己的 cgroup（/proc/self/cgroup 的 cgroup v2 那一行「0::/…」，不写死 moonsage.service，审查一轮阻断 1）。
// 不在 system.slice/<名字>.service 下（手工 sudo moonsaged 排查时在会话里、在根 cgroup）给 nil：不出第 5、9 条，
// 不然同一个会话里的普通进程也能走 DoH、打洞那两条（审查二轮低 2）。
func SelfCgroup(procRoot, cgRoot string) *Cgroup {
	b, err := os.ReadFile(filepath.Join(procRoot, "self", "cgroup"))
	if err != nil {
		return nil
	}
	for _, l := range strings.Split(string(b), "\n") {
		p, ok := strings.CutPrefix(l, "0::/")
		if !ok || !desktop.ServiceCgroup(p) {
			continue
		}
		if id, ok := cgID(cgRoot, p); ok {
			return &Cgroup{Path: p, ID: id}
		}
	}
	return nil
}
