package wst

import (
	"bufio"
	"fmt"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"syscall"
)

// sysProcAttr：moonsaged 被 kill -9 时子进程跟着收到 SIGKILL，不留孤儿（附录 B 的 T1 见过孤儿）；
// 自成一个进程组，终端的 Ctrl-C 不直接打到它。
func sysProcAttr() *syscall.SysProcAttr {
	return &syscall.SysProcAttr{Setpgid: true, Pdeathsig: syscall.SIGKILL}
}

// udpListening：本网络命名空间里有没有套接字在 127.0.0.1:port 上（看 /proc/self/net/udp）。
func udpListening(_ int, port string) (ok, supported bool) {
	p, err := strconv.Atoi(port)
	if err != nil {
		return false, false
	}
	f, err := os.Open("/proc/self/net/udp")
	if err != nil {
		return false, false
	}
	defer f.Close()
	want := fmt.Sprintf("0100007F:%04X", p)
	sc := bufio.NewScanner(f)
	for sc.Scan() {
		fs := strings.Fields(sc.Text())
		if len(fs) > 1 && fs[1] == want {
			return true, true
		}
	}
	return false, true
}

// exePath：进程跑的可执行文件（/proc/<pid>/exe）。
func exePath(pid int) (string, error) {
	return os.Readlink(filepath.Join("/proc", strconv.Itoa(pid), "exe"))
}
