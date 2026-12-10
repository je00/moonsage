package killswitch

import (
	"bufio"
	"bytes"
	"context"
	"errors"
	"fmt"
	"net"
	"os/exec"
	"strings"
	"time"
	"unsafe"

	"golang.org/x/sys/unix"
)

// LegacyAnchor 是旧版外部断网保护脚本的 anchor。它还加载着时，status 提示先卸那份（方案 D11）。
const LegacyAnchor = "com.apple/100.clash-killswitch"

// darwinSys 是真的那一头：pfctl 管规则，sysctl 读进程表，路由表看出口。
type darwinSys struct{}

// NewSys 是 macOS 上的 Sys。
func NewSys() Sys { return darwinSys{} }

// lim：每条命令 5 秒到点停它，再等 1 秒还不退就不等了（2026-11-13 pfctl 卡在内核里过，见 limiter）。
var lim = &limiter{Timeout: 5 * time.Second, Grace: time.Second}

func cmd(stdin string, name string, args ...string) ([]byte, error) {
	return lim.run(name, func(ctx context.Context) ([]byte, error) {
		c := exec.CommandContext(ctx, name, args...)
		c.WaitDelay = 500 * time.Millisecond // 停了以后管道还被占着也不死等
		if stdin != "" {
			c.Stdin = strings.NewReader(stdin)
		}
		return c.CombinedOutput()
	})
}

// query 只读标准输出，避免把 pfctl 在标准错误里打印的 ALTQ 提示误认成已加载的规则。
func query(name string, args ...string) ([]byte, error) {
	return lim.run(name, func(ctx context.Context) ([]byte, error) {
		c := exec.CommandContext(ctx, name, args...)
		c.WaitDelay = 500 * time.Millisecond
		return c.Output()
	})
}

// pfNoise 是 pfctl 的常规提示，包含 ALTQ 不可用时的两句说明。
func pfNoise(out []byte) string {
	var keep []string
	for _, l := range strings.Split(string(out), "\n") {
		if l == "" || strings.Contains(l, "Use of -f option") || strings.Contains(l, "present in the main") || strings.Contains(l, "See /etc/pf.conf") ||
			strings.Contains(l, "ALTQ") {
			continue
		}
		keep = append(keep, l)
	}
	return strings.Join(keep, "；")
}

func pfErr(out []byte, err error) error {
	if err == nil {
		return nil
	}
	if s := pfNoise(out); s != "" {
		return fmt.Errorf("%w：%s", err, s)
	}
	return err
}

// Render 是 pf 文本（Rules）。
func (darwinSys) Render(in Input) string { return Rules(in) }

// Load 用 -o none：优化器会把 user root 那条挪到回环、隧道前面，每个包都查 socket（11-13 死锁的起因）。
func (darwinSys) Load(in Input) error {
	return pfErr(cmd(Rules(in), "pfctl", "-q", "-o", "none", "-a", Anchor, "-f", "-"))
}

func (darwinSys) Flush() error {
	err := pfErr(cmd("", "pfctl", "-q", "-a", Anchor, "-F", "rules"))
	if terr := pfErr(cmd("", "pfctl", "-q", "-a", Anchor, "-F", "Tables")); err == nil {
		err = terr
	}
	return err
}

func (darwinSys) SetTable(name string, addrs []string) error {
	if len(addrs) == 0 {
		return pfErr(cmd("", "pfctl", "-q", "-a", Anchor, "-t", name, "-T", "flush"))
	}
	return pfErr(cmd("", "pfctl", append([]string{"-q", "-a", Anchor, "-t", name, "-T", "replace"}, addrs...)...))
}

func (darwinSys) FlushStates() error { return pfErr(cmd("", "pfctl", "-q", "-F", "states")) }

func (darwinSys) PFEnabled() (bool, error) {
	out, err := query("pfctl", "-s", "info")
	if err != nil {
		return false, err
	}
	return bytes.Contains(out, []byte("Status: Enabled")), nil
}

func (darwinSys) EnablePF() (string, error) {
	out, err := cmd("", "pfctl", "-E")
	if err != nil {
		return "", pfErr(out, err)
	}
	sc := bufio.NewScanner(bytes.NewReader(out))
	for sc.Scan() {
		if t, ok := strings.CutPrefix(strings.TrimSpace(sc.Text()), "Token : "); ok {
			return strings.TrimSpace(t), nil
		}
	}
	return "", errors.New("pfctl -E 没给令牌")
}

func (darwinSys) ReleasePF(token string) error { return pfErr(cmd("", "pfctl", "-q", "-X", token)) }

func (darwinSys) AnchorPoint() (bool, error) {
	out, err := query("pfctl", "-s", "rules")
	if err != nil {
		return false, err
	}
	for _, l := range strings.Split(string(out), "\n") {
		if strings.HasPrefix(l, `anchor "com.apple/*"`) {
			return true, nil
		}
	}
	return false, nil
}

func (darwinSys) ReloadMain() error { return pfErr(cmd("", "pfctl", "-q", "-f", "/etc/pf.conf")) }

func (darwinSys) Present() (bool, error) {
	out, err := query("pfctl", "-a", Anchor, "-s", "rules")
	if err != nil {
		return false, err
	}
	return bytes.Contains(out, []byte("block return out quick all")), nil
}

func (darwinSys) Other() string {
	out, err := query("pfctl", "-a", LegacyAnchor, "-s", "rules")
	if err == nil && strings.TrimSpace(string(out)) != "" {
		return LegacyAnchor
	}
	return ""
}

// Tunnels：在进程里读网卡列表（getifaddrs），不起子进程；每 0.5 秒一次。
func (darwinSys) Tunnels() ([]string, error) {
	ifs, err := net.Interfaces()
	if err != nil {
		return nil, err
	}
	var out []string
	for _, i := range ifs {
		if strings.HasPrefix(i.Name, "utun") {
			out = append(out, i.Name)
		}
	}
	return out, nil
}

// Procs 扫一遍进程表（sysctl kern.proc.all，进程里一次系统调用），挑出 p_comm 是名单里某个名字前缀的，补上真路径。
func (darwinSys) Procs(names []string) []Proc {
	all, err := unix.SysctlKinfoProcSlice("kern.proc.all")
	if err != nil {
		return nil
	}
	var out []Proc
	for i := range all {
		p := toProc(&all[i])
		for _, n := range names {
			if p.Comm != "" && strings.HasPrefix(n, p.Comm) {
				p.Path = pidPath(p.PID)
				out = append(out, p)
				break
			}
		}
	}
	return out
}

// Proc 读一个进程的现状（每 0.5 秒核认出来的那个：还在、起始时刻、两个 uid）。
func (darwinSys) Proc(pid int) (Proc, bool) {
	k, err := unix.SysctlKinfoProc("kern.proc.pid", pid)
	if err != nil || k == nil || int(k.Proc.P_pid) != pid {
		return Proc{}, false
	}
	return toProc(k), true
}

func toProc(k *unix.KinfoProc) Proc {
	comm := k.Proc.P_comm[:]
	if i := bytes.IndexByte(comm, 0); i >= 0 {
		comm = comm[:i]
	}
	return Proc{PID: int(k.Proc.P_pid), Ruid: int(k.Eproc.Pcred.P_ruid), Euid: int(k.Eproc.Ucred.Uid), Comm: string(comm),
		Start: time.Unix(k.Proc.P_starttime.Sec, int64(k.Proc.P_starttime.Usec)*1000)}
}

// pidPath 是 proc_pidpath：内核按可执行文件的 vnode 给的真路径（解析过链接）。kern.procargs2 里的是传给 execve 的原样，
// 可能是链接，不当身份用（方案 D1）。
func pidPath(pid int) string {
	const (
		callPIDInfo  = 2  // PROC_INFO_CALL_PIDINFO
		flavorPath   = 11 // PROC_PIDPATHINFO
		pathInfoSize = 4 * 1024
	)
	buf := make([]byte, pathInfoSize)
	// 同 libproc 的 proc_pidpath：返回值不是长度，成了就把以 0 结尾的路径写进 buf
	if _, _, errno := unix.Syscall6(unix.SYS_PROC_INFO, callPIDInfo, uintptr(pid), flavorPath, 0, uintptr(unsafe.Pointer(&buf[0])), pathInfoSize); errno != 0 {
		return ""
	}
	if i := bytes.IndexByte(buf, 0); i >= 0 {
		buf = buf[:i]
	}
	return string(buf)
}

func (darwinSys) Egress() string {
	out, err := cmd("", "route", "-n", "get", "1.1.1.1")
	if err != nil {
		return ""
	}
	for _, l := range strings.Split(string(out), "\n") {
		if v, ok := strings.CutPrefix(strings.TrimSpace(l), "interface:"); ok {
			return strings.TrimSpace(v)
		}
	}
	return ""
}

// Physical 是默认路由里第一张非 utun 的网卡。带网口的 Mac 使用 Wi-Fi 时可能是 en1。
func (darwinSys) Physical() string {
	out, err := cmd("", "netstat", "-rn", "-f", "inet")
	if err != nil {
		return ""
	}
	for _, l := range strings.Split(string(out), "\n") {
		f := strings.Fields(l)
		if len(f) >= 4 && f[0] == "default" && !strings.HasPrefix(f[3], "utun") {
			return f[3]
		}
	}
	return ""
}
