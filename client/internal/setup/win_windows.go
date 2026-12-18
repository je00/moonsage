package setup

import (
	"errors"
	"fmt"
	"os/exec"
	"path/filepath"
	"slices"
	"sort"
	"strings"
	"time"
	"unsafe"

	"golang.org/x/sys/windows"
	"golang.org/x/sys/windows/svc"
	"golang.org/x/sys/windows/svc/eventlog"
	"golang.org/x/sys/windows/svc/mgr"

	"moonsage/client/internal/wfp"
	"moonsage/client/internal/winnet"
	"moonsage/client/internal/winpaths"
	"moonsage/client/internal/winsec"
)

// realWinSys 是真的 SCM、WFP、ACL（只编过，没在 Windows 上跑过的部分见结果.md 的 Z9a 节）。
func realWinSys() (WinSys, error) { return winSys{}, nil }

type winSys struct{}

func (winSys) SecureTree(root, dirSDDL, fileSDDL string) error {
	return winsec.SecureTree(root, dirSDDL, fileSDDL)
}
func (winSys) MkdirSecure(path, sddl string) error { return winsec.MkdirSecure(path, sddl) }
func (winSys) CheckDir(path string) string         { return winsec.CheckInstalledTree(path) }

func withService(f func(s *mgr.Service) error) error {
	m, err := mgr.Connect()
	if err != nil {
		return fmt.Errorf("连不上服务管理器：%w", err)
	}
	defer m.Disconnect()
	s, err := m.OpenService(winsec.ServiceName)
	if err != nil {
		return err
	}
	defer s.Close()
	return f(s)
}

func (winSys) ServiceState() (bool, bool, error) {
	var running bool
	err := withService(func(s *mgr.Service) error {
		st, err := s.Query()
		if err != nil {
			return err
		}
		running = st.State != svc.Stopped
		return nil
	})
	if errors.Is(err, windows.ERROR_SERVICE_DOES_NOT_EXIST) {
		return false, false, nil
	}
	if err != nil {
		return false, false, err
	}
	return true, running, nil
}

func serviceDependencies(ds []string) string {
	var out []string
	for _, d := range ds {
		out = append(out, strings.ToLower(d))
	}
	sort.Strings(out)
	return strings.Join(out, ",")
}

func recoveryActions() []mgr.RecoveryAction {
	return []mgr.RecoveryAction{{Type: mgr.ServiceRestart, Delay: time.Second}, {Type: mgr.ServiceRestart, Delay: time.Second},
		{Type: mgr.ServiceRestart, Delay: 5 * time.Second}}
}

func serviceSettings(s *mgr.Service, p Paths) (bool, error) {
	c, err := s.Config()
	if err != nil {
		return false, err
	}
	args, err := windows.DecomposeCommandLine(c.BinaryPathName)
	if err != nil {
		return false, err
	}
	actions, err := s.RecoveryActions()
	if err != nil {
		return false, err
	}
	period, err := s.ResetPeriod()
	if err != nil {
		return false, err
	}
	recoverFailures, err := s.RecoveryActionsOnNonCrashFailures()
	if err != nil {
		return false, err
	}
	return slices.Equal(args, []string{p.Sbin, "-config", p.Config()}) &&
		c.ServiceType == windows.SERVICE_WIN32_OWN_PROCESS && c.StartType == mgr.StartAutomatic &&
		!c.DelayedAutoStart && c.ErrorControl == mgr.ErrorNormal && strings.EqualFold(c.ServiceStartName, "LocalSystem") &&
		c.SidType == windows.SERVICE_SID_TYPE_UNRESTRICTED && serviceDependencies(c.Dependencies) == serviceDependencies(ServiceDeps) &&
		slices.Equal(actions, recoveryActions()) && period == 300 && recoverFailures, nil
}

func (winSys) InstalledPID(p Paths) (int, error) {
	var pid int
	err := withService(func(s *mgr.Service) error {
		match, err := serviceSettings(s, p)
		if err != nil || !match {
			return err
		}
		st, err := s.Query()
		if err == nil && st.State == svc.Running {
			pid = int(st.ProcessId)
		}
		return err
	})
	return pid, err
}

// CreateService 照 D2：独立进程、自动启动、LocalSystem、依赖 ServiceDeps（Nsi、TcpIp、BFE）、服务 SID unrestricted（moonsaged 和它起的
// wstunnel 的令牌里带 NT SERVICE\MoonSage，S1 按它核账户）。恢复动作：第 1、2 次 1 秒拉起，之后 5 秒，300 秒清零；
// 非崩溃的失败（退出码非 0）也算（文档说「下次开机才生效」【待测】）。
func (winSys) CreateService(exe, config string) error {
	m, err := mgr.Connect()
	if err != nil {
		return err
	}
	defer m.Disconnect()
	s, err := m.CreateService(winsec.ServiceName, exe, mgr.Config{
		ServiceType:  windows.SERVICE_WIN32_OWN_PROCESS,
		StartType:    mgr.StartAutomatic,
		ErrorControl: mgr.ErrorNormal,
		Dependencies: ServiceDeps,
		DisplayName:  "MoonSage",
		Description:  "MoonSage 内网线路（moonsaged：AWG 平时走 UDP，被丢时自动切到 TCP）",
		SidType:      windows.SERVICE_SID_TYPE_UNRESTRICTED,
	}, "-config", config)
	if err != nil {
		return err
	}
	defer s.Close()
	if err := s.SetRecoveryActions(recoveryActions(), 300); err != nil {
		return fmt.Errorf("设恢复动作：%w", err)
	}
	if err := s.SetRecoveryActionsOnNonCrashFailures(true); err != nil {
		return fmt.Errorf("设非崩溃也拉起：%w", err)
	}
	// 事件日志来源：服务起来早期的错记在这里（服务没有控制台）。已经有了不算错。
	eventlog.InstallAsEventCreate(winsec.ServiceName, eventlog.Error|eventlog.Warning|eventlog.Info)
	return nil
}

// Restore the same SCM settings that the installer verifies before skipping.
func (winSys) FixServiceConfig(p Paths) (bool, error) {
	var changed bool
	err := withService(func(s *mgr.Service) error {
		same, err := serviceSettings(s, p)
		if err != nil || same {
			return err
		}
		c, err := s.Config()
		if err != nil {
			return err
		}
		c.BinaryPathName = windows.ComposeCommandLine([]string{p.Sbin, "-config", p.Config()})
		c.ServiceType = windows.SERVICE_WIN32_OWN_PROCESS
		c.StartType, c.DelayedAutoStart = mgr.StartAutomatic, false
		c.ErrorControl = mgr.ErrorNormal
		c.ServiceStartName = "LocalSystem"
		c.SidType = windows.SERVICE_SID_TYPE_UNRESTRICTED
		c.Dependencies = ServiceDeps
		if err := s.UpdateConfig(c); err != nil {
			return err
		}
		if err := s.SetRecoveryActions(recoveryActions(), 300); err != nil {
			return err
		}
		changed = true
		return s.SetRecoveryActionsOnNonCrashFailures(true)
	})
	if errors.Is(err, windows.ERROR_SERVICE_DOES_NOT_EXIST) {
		return false, nil
	}
	return changed, err
}

func (winSys) StartService() error {
	return withService(func(s *mgr.Service) error {
		err := s.Start()
		if errors.Is(err, windows.ERROR_SERVICE_ALREADY_RUNNING) {
			return nil
		}
		return err
	})
}

// StopService 停服务，等 SCM 报停、进程没了（D7 第 1 步，同 macOS 的 bootout）。
func (winSys) StopService(wait time.Duration) error {
	return withService(func(s *mgr.Service) error {
		st, err := s.Query()
		if err != nil {
			return err
		}
		pid := st.ProcessId
		if st.State != svc.Stopped {
			if _, err := s.Control(svc.Stop); err != nil && !errors.Is(err, windows.ERROR_SERVICE_NOT_ACTIVE) {
				return fmt.Errorf("停服务：%w", err)
			}
		}
		deadline := time.Now().Add(wait)
		for {
			if st, err = s.Query(); err == nil && st.State == svc.Stopped {
				break
			}
			if time.Now().After(deadline) {
				return fmt.Errorf("moonsaged 停了 %s，服务还没报停", wait)
			}
			time.Sleep(200 * time.Millisecond)
		}
		if pid == 0 {
			return nil
		}
		h, err := windows.OpenProcess(windows.SYNCHRONIZE, false, pid)
		if err != nil {
			return nil // 进程已经没了
		}
		defer windows.CloseHandle(h)
		left := time.Until(deadline)
		if left < 0 {
			left = 0
		}
		if ev, _ := windows.WaitForSingleObject(h, uint32(left/time.Millisecond)); ev != windows.WAIT_OBJECT_0 {
			return fmt.Errorf("moonsaged 停了 %s 还没退（进程 %d）", wait, pid)
		}
		return nil
	})
}

func (winSys) DeleteService() error {
	err := withService(func(s *mgr.Service) error { return s.Delete() })
	if errors.Is(err, windows.ERROR_SERVICE_DOES_NOT_EXIST) {
		err = nil
	}
	eventlog.Remove(winsec.ServiceName)
	return err
}

func withEngine(f func(e *wfp.Engine) error) error {
	e, err := wfp.Open()
	if err != nil {
		return err
	}
	defer e.Close()
	return f(e)
}

func (winSys) ReplaceBase(fs []wfp.Filter) error {
	return withEngine(func(e *wfp.Engine) error { return e.ReplaceBase(winsec.ServiceName, fs) })
}

func (winSys) ClearWFP() error { return withEngine(func(e *wfp.Engine) error { return e.Clear() }) }

func (winSys) WFPCount() (p, s int, err error) {
	err = withEngine(func(e *wfp.Engine) error {
		var err error
		p, s, err = e.Count()
		return err
	})
	return p, s, err
}

var procDnsFlushResolverCache = windows.NewLazySystemDLL("dnsapi.dll").NewProc("DnsFlushResolverCache")

func (winSys) FlushDNS() { procDnsFlushResolverCache.Call() }

var procCMLocateDevNodeW = windows.NewLazySystemDLL("cfgmgr32.dll").NewProc("CM_Locate_DevNodeW")

// devicePresent：一张 Wintun 的设备节点在不在（CM_LOCATE_DEVNODE_PHANTOM：不在场的也算在）。
func devicePresent(instanceID string) (bool, error) {
	id, err := windows.UTF16PtrFromString(instanceID)
	if err != nil {
		return false, err
	}
	var inst uint32
	r, _, _ := procCMLocateDevNodeW.Call(uintptr(unsafe.Pointer(&inst)), uintptr(unsafe.Pointer(id)), 1 /* CM_LOCATE_DEVNODE_PHANTOM */)
	switch r {
	case 0: // CR_SUCCESS
		return true, nil
	case 0xD: // CR_NO_SUCH_DEVNODE
		return false, nil
	}
	return false, fmt.Errorf("CM_Locate_DevNodeW 回 0x%x", r)
}

// RemoveTunnelDevice：在才删，pnputil /remove-device 按实例 ID 只删这一个；pnputil 不管设备在不在都回 0，所以删完再看一次。
func (winSys) RemoveTunnelDevice(id string) (bool, error) {
	if id != winpaths.TunnelInstanceID() && id != winpaths.P2PInstanceID() {
		return false, fmt.Errorf("只删我们的两张网卡，不认 %s", id)
	}
	ok, err := devicePresent(id)
	if err != nil || !ok {
		return false, err
	}
	sys, err := windows.GetSystemDirectory()
	if err != nil {
		return false, err
	}
	out, err := exec.Command(filepath.Join(sys, "pnputil.exe"), "/remove-device", id).CombinedOutput()
	if still, _ := devicePresent(id); still {
		return false, fmt.Errorf("pnputil 删了还在（%v，%s）", err, strings.TrimSpace(string(out)))
	}
	return true, nil
}

// ForgetP2PIface：直连网卡在 TCP/IP 参数里的注册表键（moonsaged 建 awg1 之前写了 IPAutoconfigurationEnabled = 0，Z9d B2）跟着删掉。
func (winSys) ForgetP2PIface() error {
	g, err := windows.GUIDFromString(winpaths.P2PGUID)
	if err != nil {
		return err
	}
	return winnet.ForgetIface(g)
}

// netsh 跑 System32 下的 netsh.exe（不靠 PATH）。它的输出是本地化的，只看退出码；有没有这条规则不靠它判（firewallRulePresent）。
func netsh(args ...string) ([]byte, error) {
	sys, err := windows.GetSystemDirectory()
	if err != nil {
		return nil, err
	}
	return exec.Command(filepath.Join(sys, "netsh.exe"), args...).CombinedOutput()
}

// firewallRulePresent：读回来有没有「MoonSage P2P」。查不了（防火墙服务停着、PowerShell 起不来）回错，不当成「没有」（审查低 6：
// 原来 netsh 的任何失败都当成没有，防火墙服务停着时卸载会无声地留下规则）。
func (w winSys) firewallRulePresent() (bool, error) {
	rs, err := w.FirewallRules()
	if err != nil {
		return false, fmt.Errorf("查不了「%s」：%w", winpaths.FirewallRule, err)
	}
	return len(rs) > 0, nil
}

// SetFirewallRule：先删同名的（程序路径可能变了），再加：只认 exe、UDP、本地 41000–41999，所有配置文件。
func (w winSys) SetFirewallRule(exe string) error {
	if had, err := w.firewallRulePresent(); err != nil {
		return err
	} else if had {
		if _, err := w.RemoveFirewallRule(); err != nil {
			return err
		}
	}
	out, err := netsh("advfirewall", "firewall", "add", "rule", "name="+winpaths.FirewallRule, "dir=in", "action=allow",
		"program="+exe, "protocol=UDP", fmt.Sprintf("localport=%d-%d", punchPortLo, punchPortHi), "profile=any", "enable=yes")
	if err != nil {
		return fmt.Errorf("netsh 加规则：%v（%s）", err, strings.TrimSpace(string(out)))
	}
	if has, err := w.firewallRulePresent(); err != nil {
		return err
	} else if !has {
		return errors.New("netsh 说加了，可是找不到")
	}
	return nil
}

// RemoveFirewallRule：在才删；删完再看一次。
func (w winSys) RemoveFirewallRule() (bool, error) {
	if has, err := w.firewallRulePresent(); err != nil {
		return false, err
	} else if !has {
		return false, nil
	}
	out, err := netsh("advfirewall", "firewall", "delete", "rule", "name="+winpaths.FirewallRule)
	if still, qerr := w.firewallRulePresent(); qerr != nil {
		return false, fmt.Errorf("删完核不了（%v；netsh：%v）", qerr, err)
	} else if still {
		return false, fmt.Errorf("netsh 删了还在（%v，%s）", err, strings.TrimSpace(string(out)))
	}
	return true, nil
}

// FirewallRules 用 PowerShell 读回「MoonSage P2P」：规则本身、程序筛选、端口筛选，出 JSON（枚举照英文名，不本地化；netsh 的
// 输出是本地化的，不读它）。没有这条回空。
func (winSys) FirewallRules() ([]FwRule, error) {
	sys, err := windows.GetSystemDirectory()
	if err != nil {
		return nil, err
	}
	// Windows 自带的是 PowerShell 5.1：没有 ConvertTo-Json -AsArray；用 -InputObject @(…) 一条也出数组、没有出 []
	// 找不到这条（ObjectNotFound）回空；别的错（防火墙服务停着这类）照样抛出来，powershell 退出码非 0，我们回错（审查低 6）
	script := `$ErrorActionPreference='Stop'; try { $rs = @(Get-NetFirewallRule -DisplayName '` + winpaths.FirewallRule + `') } ` +
		`catch { if ($_.CategoryInfo.Category -eq 'ObjectNotFound') { $rs = @() } else { throw } }; ` +
		`$r = @($rs | % { $a = $_ | Get-NetFirewallApplicationFilter; $p = $_ | Get-NetFirewallPortFilter; ` +
		`[pscustomobject]@{Enabled=[string]$_.Enabled; Direction=[string]$_.Direction; Action=[string]$_.Action; Profile=[string]$_.Profile; ` +
		`Program=[string]$a.Program; Protocol=[string]$p.Protocol; LocalPort=(@($p.LocalPort) -join ',')} }); ConvertTo-Json -Compress -InputObject $r`
	out, err := exec.Command(filepath.Join(sys, "WindowsPowerShell", "v1.0", "powershell.exe"), "-NoProfile", "-NonInteractive", "-Command", script).Output()
	if err != nil {
		return nil, fmt.Errorf("powershell 读规则：%w", err)
	}
	return parseFwRules(out)
}

// FirewallProblem 给 doctor 用：读回「MoonSage P2P」，exe 是 moonsaged.exe 的路径；对是空，不然是原因（FwRuleProblem）。
func FirewallProblem(exe string) string {
	rs, err := winSys{}.FirewallRules()
	if err != nil {
		return "读不了：" + err.Error()
	}
	return FwRuleProblem(rs, exe)
}
