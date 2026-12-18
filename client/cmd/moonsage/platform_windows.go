package main

import (
	"context"
	"flag"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
	"time"

	"golang.org/x/sys/windows"
	"golang.org/x/sys/windows/svc"
	"golang.org/x/sys/windows/svc/mgr"

	"moonsage/client/internal/doctor"
	"moonsage/client/internal/setup"
	"moonsage/client/internal/wfp"
	"moonsage/client/internal/winpaths"
	"moonsage/client/internal/winsec"
)

// 电脑版 Windows（Z9a）：装到 setup.WindowsPaths，SCM 管 moonsaged，内嵌驱动自己建 Wintun 网卡。
var installPaths = func() setup.Paths { return setup.WindowsPaths(winpaths.Default()) } // 题里换成临时目录

var (
	checkFree   = setup.CheckFreeWin
	doImport    = setup.WinImport
	doUninstall = uninstallMovingSelf
	doRefresh   = setup.WinRefresh
)

const uninstallPrompt = "将停掉 moonsaged（服务 MoonSage）、撤掉它的 WFP 规则和 hosts 那一段、删掉服务和程序；面板下载的两份配置不动。"

var doEnroll = setup.WinEnroll

// saveReply 把回话写进数据目录下的 replies（Z9c C5）。
func saveReply(id string, b []byte) error {
	return winsec.WriteReply(installPaths().Replies(), id, b, time.Now())
}

// localHostName：Windows 的计算机名（设备名默认取它）。
func localHostName() string {
	n, _ := os.Hostname()
	return n
}

var platformCmds = map[string]func(args []string, out, errw io.Writer) int{
	"install": runWinInstall,
	"install-worker": func(args []string, out, errw io.Writer) int {
		if len(args) != 0 {
			return 2
		}
		if err := setup.WinInstallWorker(realEnv(out, defaultSocket())); err != nil {
			fmt.Fprintln(errw, err)
			return 1
		}
		return 0
	},
	"wfp-clear": runWFPClear,
}

// runWinInstall 是 moonsage install --pkg-dir <目录>：把包里的程序放进 %ProgramFiles%\MoonSage\service（D1）。
// 包里的 moonsage-install.ps1 先调它，再调放好的那个 moonsage.exe 去 import 或 enroll。
func runWinInstall(args []string, out, errw io.Writer) int {
	fs := flag.NewFlagSet("moonsage install", flag.ContinueOnError)
	fs.SetOutput(errw)
	pkg := fs.String("pkg-dir", "", "包解开的目录（里面有 SHA256SUMS 和程序）")
	if fs.Parse(args) != nil || fs.NArg() > 0 || *pkg == "" {
		fmt.Fprintln(errw, "用法：moonsage install --pkg-dir <包解开的目录>")
		return 2
	}
	if err := setup.WinInstallJob(context.Background(), realEnv(out, defaultSocket()), setup.WinInstallOpts{PkgDir: *pkg}); err != nil {
		fmt.Fprintln(errw, "moonsage install："+err.Error())
		return 1
	}
	return 0
}

func runWFPClear(args []string, out, errw io.Writer) int {
	if len(args) > 0 {
		fmt.Fprintln(errw, "用法：moonsage wfp-clear")
		return 2
	}
	if err := setup.WFPClear(realEnv(out, defaultSocket())); err != nil {
		fmt.Fprintln(errw, "moonsage wfp-clear："+err.Error())
		return 1
	}
	fmt.Fprintln(out, "撤了 WFP 里 moonsage 的规则、子层、provider")
	return 0
}

// uninstallMovingSelf：卸载要删程序目录，跑着的 moonsage.exe 删不掉自己（起一份副本去卸也不行：这一份还在跑、还被占着）。
// 从程序目录里起的，先把自己改名挪进 %SystemRoot%\Temp（跑着的程序能改名、不能删），再在这个进程里接着卸，卸完把正在跑的
// 这一份标成重启后删。挪不走就照旧卸，moonsage.exe 留在原地，卸载会照实报它删不掉，卸完同样标成重启后删。
// WFP 撤不掉、留下来好手工撤的正是这一份时（e.Kept）不标：提示说它「留着」（Z9c 第二轮审查低 2）。
func uninstallMovingSelf(ctx context.Context, e *setup.Env, o setup.UninstallOpts) error {
	// 先核能不能卸，过了才挪自己：没装过时拒，程序目录照原样（Z9c C12：原来先挪了自己再拒，程序目录剩半套）
	m, err := setup.WinUninstallPlan(e, o)
	if err != nil {
		return err
	}
	self, err := os.Executable()
	fromLib := err == nil && winpaths.Under(self, e.Paths.Lib)
	if fromLib {
		win, werr := windows.GetSystemWindowsDirectory()
		dst := filepath.Join(win, "Temp", fmt.Sprintf("moonsage-uninstall-%d.exe", os.Getpid()))
		if werr == nil && os.Rename(self, dst) == nil {
			self = dst
			e.Self = dst // 挪走以后 os.Executable() 还报原来的路径（Z9c 审查 L4 上机撞到）
		} else {
			fmt.Fprintln(e.Out, "  ! 挪不走正在跑的 moonsage.exe：它留在程序目录里，卸完标成重启后删")
		}
	}
	err = setup.WinUninstallRun(ctx, e, m)
	if fromLib && !strings.EqualFold(filepath.Clean(self), filepath.Clean(e.Kept)) {
		if p, perr := windows.UTF16PtrFromString(self); perr == nil {
			windows.MoveFileEx(p, nil, windows.MOVEFILE_DELAY_UNTIL_REBOOT)
		}
	}
	return err
}

// doctorWin 取 doctor 的 Windows 那几节要的事实：服务的配置和状态、WFP 里我们的规则数、两个目录的权限。
func doctorWin() doctor.WinFacts {
	p := installPaths()
	f := doctor.WinFacts{Elevated: windows.GetCurrentProcessToken().IsElevated(),
		DataDirBad: winsec.CheckInstalledTree(p.Data()), ServiceDirBad: winsec.CheckInstalledTree(p.Lib)}
	if m, err := mgr.Connect(); err == nil {
		if s, err := m.OpenService(winsec.ServiceName); err == nil {
			f.Service = true
			if st, err := s.Query(); err == nil {
				f.Running = st.State == svc.Running
			}
			if c, err := s.Config(); err == nil {
				f.AutoStart = c.StartType == mgr.StartAutomatic
				f.SidUnrestrict = c.SidType == windows.SERVICE_SID_TYPE_UNRESTRICTED
				f.NoBFEDep = true
				for _, d := range c.Dependencies {
					if strings.EqualFold(d, "BFE") {
						f.NoBFEDep = false
					}
				}
			}
			s.Close()
			f.FirewallBad = setup.FirewallProblem(p.Sbin) // Z9d：升级时会补，doctor 照实报
		}
		m.Disconnect()
	}
	if e, err := wfp.Open(); err != nil {
		f.WFPErr = err.Error()
	} else {
		f.WFPPersistent, f.WFPStatic, err = e.Count()
		if err != nil {
			f.WFPErr = err.Error()
		}
		if f.SubLayers, err = e.SubLayers(); err != nil { // Z9e：我们排第几
			f.SubLayers, f.SubLayersErr = nil, err.Error()
		}
		e.Close()
	}
	return f
}
