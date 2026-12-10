package wst

import (
	"errors"
	"os"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"unsafe"

	"golang.org/x/sys/windows"
)

// procDir：空是跟 moonsaged 的工作目录（服务是 System32）。
const procDir = ""

// sysProcAttr：不开新控制台窗口。Windows 上没有 Pdeathsig、进程组：moonsaged 被杀时靠作业对象（adopt）带走 wstunnel。
func sysProcAttr() *syscall.SysProcAttr {
	return &syscall.SysProcAttr{CreationFlags: windows.CREATE_NO_WINDOW, HideWindow: true}
}

// terminate：Windows 上只有一个信号（Kill），wstunnel 没有要收尾的，直接杀（不白等 2 秒）。
func terminate(p *os.Process) { p.Kill() }

// samePath：Windows 的路径不分大小写。
func samePath(a, b string) bool { return strings.EqualFold(a, b) }

var (
	jobOnce sync.Once
	job     windows.Handle
	jobErr  error
)

// adopt 把 wstunnel 放进 moonsaged 的作业对象（WK5）：作业对象设了「关句柄就杀」，句柄只在 moonsaged 手里、从不关；
// moonsaged 一退出（包括被 taskkill /F），系统关掉句柄，wstunnel 跟着被杀，不留孤儿（对 Linux 的 Pdeathsig）。
// 起来以后才放进去，中间有一小段它不在作业里：wstunnel 不再起子进程，这段里 moonsaged 被杀才会留下它，重启时 KillLeftover 收。
func adopt(p *os.Process) error {
	jobOnce.Do(func() {
		job, jobErr = windows.CreateJobObject(nil, nil)
		if jobErr != nil {
			return
		}
		info := windows.JOBOBJECT_EXTENDED_LIMIT_INFORMATION{}
		info.BasicLimitInformation.LimitFlags = windows.JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE
		_, jobErr = windows.SetInformationJobObject(job, windows.JobObjectExtendedLimitInformation,
			uintptr(unsafe.Pointer(&info)), uint32(unsafe.Sizeof(info)))
	})
	if jobErr != nil {
		return jobErr
	}
	h, err := windows.OpenProcess(windows.PROCESS_SET_QUOTA|windows.PROCESS_TERMINATE, false, uint32(p.Pid))
	if err != nil {
		return err
	}
	defer windows.CloseHandle(h)
	return windows.AssignProcessToJobObject(job, h)
}

// exePath：进程的可执行文件（QueryFullProcessImageName）。
func exePath(pid int) (string, error) {
	h, err := windows.OpenProcess(windows.PROCESS_QUERY_LIMITED_INFORMATION, false, uint32(pid))
	if err != nil {
		return "", err
	}
	defer windows.CloseHandle(h)
	buf := make([]uint16, windows.MAX_LONG_PATH)
	n := uint32(len(buf))
	if err := windows.QueryFullProcessImageName(h, 0, &buf[0], &n); err != nil {
		return "", err
	}
	return windows.UTF16ToString(buf[:n]), nil
}

// alive：进程还在跑（退出码还是 STILL_ACTIVE）。Windows 上 os.Process.Signal(0) 不管用（原来恒当没在跑，WK5）。
func alive(pid int) bool {
	h, err := windows.OpenProcess(windows.PROCESS_QUERY_LIMITED_INFORMATION|windows.SYNCHRONIZE, false, uint32(pid))
	if err != nil {
		return false
	}
	defer windows.CloseHandle(h)
	var code uint32
	if windows.GetExitCodeProcess(h, &code) != nil {
		return false
	}
	return code == 259 // STILL_ACTIVE
}

var (
	modiphlpapi             = windows.NewLazySystemDLL("iphlpapi.dll")
	procGetExtendedUdpTable = modiphlpapi.NewProc("GetExtendedUdpTable")
)

// udpListening：pid 有没有在 127.0.0.1:port 上收 UDP（GetExtendedUdpTable，UDP_TABLE_OWNER_PID）。
func udpListening(pid int, port string) (ok, supported bool) {
	p, err := strconv.Atoi(port)
	if err != nil {
		return false, false
	}
	b, err := udpTable()
	if err != nil {
		return false, false
	}
	return udpRowsHave(b, uint32(pid), uint16(p)), true
}

func udpTable() ([]byte, error) {
	size := uint32(16 << 10)
	for i := 0; i < 4; i++ {
		b := make([]byte, size)
		r, _, _ := procGetExtendedUdpTable.Call(uintptr(unsafe.Pointer(&b[0])), uintptr(unsafe.Pointer(&size)), 0,
			windows.AF_INET, 1 /* UDP_TABLE_OWNER_PID */, 0)
		switch syscall.Errno(r) {
		case 0:
			return b, nil
		case windows.ERROR_INSUFFICIENT_BUFFER:
			continue
		default:
			return nil, syscall.Errno(r)
		}
	}
	return nil, errors.New("UDP 表一直在长")
}
