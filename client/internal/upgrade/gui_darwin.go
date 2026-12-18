package upgrade

import (
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"net"
	"os"
	"os/exec"
	"strconv"
	"strings"
	"time"

	"golang.org/x/sys/unix"
)

const (
	executable  = live + "/Contents/MacOS/clash-verge"
	readySocket = "/private/var/run/io.github.je00.moonsage.upgrade.sock"
	cores       = "/Library/Application Support/moonsage-service/cores/"
)

type desktop struct {
	uid, core int
	out       io.Writer
}

func console() (int, error) {
	var st unix.Stat_t
	if err := unix.Stat("/dev/console", &st); err != nil {
		return 0, err
	}
	if st.Uid == 0 {
		return 0, nil
	}
	uid := int(st.Uid)
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	if uid < 501 || exec.CommandContext(ctx, "/bin/launchctl", "print", "gui/"+strconv.Itoa(uid)).Run() != nil {
		return 0, fmt.Errorf("无法确认用户 %d 的图形会话", uid)
	}
	return uid, nil
}

// comm is the executable path, not the command line. Refuse ambiguous
// sessions rather than stopping another user's process or a sidecar.
func (d *desktop) processes() (app, core int, err error) {
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	data, err := exec.CommandContext(ctx, "/bin/ps", "-axww", "-o", "pid=,uid=,comm=").Output()
	if err != nil {
		return 0, 0, err
	}
	return d.identify(string(data), func(pid int) (string, error) {
		args, err := exec.CommandContext(ctx, "/bin/ps", "-ww", "-p", strconv.Itoa(pid), "-o", "command=").Output()
		return strings.TrimSpace(string(args)), err
	})
}

func (d *desktop) identify(data string, command func(int) (string, error)) (app, core int, err error) {
	for _, line := range strings.Split(data, "\n") {
		fields := strings.Fields(line)
		if len(fields) < 3 {
			continue
		}
		path := strings.Join(fields[2:], " ")
		pid, _ := strconv.Atoi(fields[0])
		switch path {
		case executable:
			// The PAC server runs the same image. It must outlive the desktop.
			args, err := command(pid)
			if err != nil || args == "" {
				return 0, 0, errors.New("无法辨识 App 和 PAC 辅助进程")
			}
			if parts := strings.Fields(args); len(parts) >= 2 && parts[1] == "--moonsage-pac" {
				continue
			}
			if app != 0 || d.uid == 0 || fields[1] != strconv.Itoa(d.uid) || pid <= 1 {
				return 0, 0, errors.New("App 在其他会话中运行或实例不唯一")
			}
			app = pid
		case cores + "verge-mihomo", cores + "verge-mihomo-alpha":
			if core != 0 || fields[1] != "0" || pid <= 1 {
				return 0, 0, errors.New("代理内核的属主或数量不符")
			}
			core = pid
		case live + "/Contents/MacOS/verge-mihomo":
			return 0, 0, errors.New("代理内核没有交由特权服务托管")
		}
	}
	return app, core, nil
}

func (d *desktop) owns(pid int) bool {
	ctx, cancel := context.WithTimeout(context.Background(), 4*time.Second)
	defer cancel()
	// Match the executable inode as well as its path. An instance still
	// mapped to the old bundle cannot acknowledge the replacement.
	return exec.CommandContext(ctx, "/usr/sbin/lsof", "-nP", "-a", "-p", strconv.Itoa(pid), "-u", strconv.Itoa(d.uid), "-d", "txt", executable).Run() == nil
}

func (d *desktop) stop() error {
	pid, _, err := d.processes()
	if err != nil || pid == 0 {
		return err
	}
	info, err := unix.SysctlKinfoProc("kern.proc.pid", pid)
	if err != nil || !d.owns(pid) {
		return errors.New("无法核对待退出 App 的身份")
	}
	fmt.Fprintf(d.out, "请 App（PID %d）交接退出\n", pid)
	for _, sig := range []unix.Signal{unix.SIGUSR1, unix.SIGKILL} {
		now, err := unix.SysctlKinfoProc("kern.proc.pid", pid)
		if err != nil || now.Proc.P_starttime != info.Proc.P_starttime || int(now.Eproc.Ucred.Uid) != d.uid || !d.owns(pid) {
			return errors.New("交接时 App 身份变化")
		}
		if sig == unix.SIGKILL {
			fmt.Fprintln(d.out, "交接超时，仅结束该 App")
		}
		if err := unix.Kill(pid, sig); err != nil && !errors.Is(err, unix.ESRCH) {
			return err
		}
		until := time.Now().Add(5 * time.Second)
		for time.Now().Before(until) {
			if errors.Is(unix.Kill(pid, 0), unix.ESRCH) {
				app, _, err := d.processes()
				if err != nil {
					return err
				}
				if app != 0 {
					return errors.New("交接时 App 又被启动")
				}
				return nil
			}
			time.Sleep(100 * time.Millisecond)
		}
	}
	return errors.New("App 未退出")
}

func (d *desktop) start() error {
	uid, err := console()
	if err != nil || uid != d.uid {
		return errors.New("图形登录会话已改变")
	}
	if err := checkQuarantine(live); err != nil {
		return err
	}
	if fi, err := os.Lstat(readySocket); err == nil && fi.Mode()&os.ModeSocket != 0 {
		if err := os.Remove(readySocket); err != nil {
			return err
		}
	}
	listener, err := net.ListenUnix("unix", &net.UnixAddr{Name: readySocket, Net: "unix"})
	if err != nil {
		return err
	}
	defer listener.Close()
	if err := os.Chown(readySocket, uid, -1); err != nil {
		return err
	}
	if err := os.Chmod(readySocket, 0600); err != nil {
		return err
	}
	ctx, cancel := context.WithTimeout(context.Background(), 25*time.Second)
	defer cancel()
	deadline, _ := ctx.Deadline()
	if err := listener.SetDeadline(deadline); err != nil {
		return err
	}
	mode := "--moonsage-reattach"
	if d.core == 0 {
		mode = "--moonsage-start"
	}
	user := strconv.Itoa(uid)
	cmd := exec.CommandContext(ctx, "/bin/launchctl", "asuser", user, "/usr/bin/sudo", "-n", "-H", "-u", "#"+user, "/usr/bin/open", "-g", "-n", live, "--args", mode)
	if b, err := cmd.CombinedOutput(); err != nil {
		return fmt.Errorf("启动 App：%w %s", err, b)
	}
	for {
		conn, err := listener.AcceptUnix()
		if err != nil {
			return fmt.Errorf("等待 App 接管超时：%w", err)
		}
		pid, core, err := acknowledgement(conn)
		conn.Close()
		if err != nil {
			continue
		}
		app, running, err := d.processes()
		if err != nil {
			return err
		}
		if app != pid || pid <= 1 || !d.owns(pid) {
			continue
		}
		if core != d.core || running == 0 || core != 0 && running != core {
			return errors.New("续接后的内核进程不符")
		}
		fmt.Fprintf(d.out, "App PID %d，特权服务内核 PID %d\n", pid, running)
		return nil
	}
}

func acknowledgement(conn *net.UnixConn) (int, int, error) {
	raw, err := conn.SyscallConn()
	if err != nil {
		return 0, 0, err
	}
	var pid int
	var sockErr error
	if err := raw.Control(func(fd uintptr) { pid, sockErr = unix.GetsockoptInt(int(fd), unix.SOL_LOCAL, unix.LOCAL_PEERPID) }); err != nil {
		return 0, 0, err
	}
	if sockErr != nil {
		return 0, 0, sockErr
	}
	if err := conn.SetReadDeadline(time.Now().Add(time.Second)); err != nil {
		return 0, 0, err
	}
	var core uint32
	err = binary.Read(conn, binary.BigEndian, &core)
	return pid, int(core), err
}
