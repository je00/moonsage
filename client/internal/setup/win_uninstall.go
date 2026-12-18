package setup

// Windows 上的卸载（D7、Z9c C12）：从 win.go 拆出来（门禁：新文件 800 行上限；Z9c 第一轮审查 L4、L11 加的都在这里）。

import (
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"time"

	"moonsage/client/internal/hostsfile"
	"moonsage/client/internal/winpaths"
	"moonsage/client/internal/winsec"
)

// WinUninstall 是 Windows 上的 moonsage uninstall。
func WinUninstall(ctx context.Context, e *Env, o UninstallOpts) error {
	m, err := WinUninstallPlan(e, o)
	if err != nil {
		return err
	}
	return WinUninstallRun(ctx, e, m)
}

// WinUninstallPlan 核能不能卸、照哪份清单卸，什么都不动（命令先调它，过了才把正在跑的 moonsage.exe 挪出程序目录，Z9c C12）：
//   - 有清单照清单；
//   - 没清单、程序目录里有我们放的程序、服务没注册：只跑过 moonsage install（装包以后、向导 import 或 enroll 以前），照默认位置撤；
//   - 没清单、服务却注册着：清单丢了，照旧要 --force（审查 L11：别说成「只放了程序」）；
//   - 都没有：没装过，拒；清单丢了要硬清加 --force。
func WinUninstallPlan(e *Env, o UninstallOpts) (*Manifest, error) {
	if err := e.needRoot(); err != nil {
		return nil, err
	}
	if err := noWinTrial(e.Paths); err != nil {
		return nil, err
	}
	m, err := loadManifest(e.Paths.Manifest())
	switch {
	case err == nil:
		return m, nil
	case !errors.Is(err, os.ErrNotExist):
		return nil, err
	case o.Force:
		e.say("没有清单：照默认位置清")
	case binariesPlaced(e.Paths):
		ws, err := e.win()
		if err != nil {
			return nil, err
		}
		if registered, _, err := ws.ServiceState(); err != nil {
			return nil, fmt.Errorf("查服务：%w", err)
		} else if registered {
			return nil, fmt.Errorf("没有清单（%s），服务 %s 却注册着：清单丢了，要硬清加 --force", e.Paths.Manifest(), winsec.ServiceName)
		}
		e.say("只放了程序、还没 import 或 enroll：照默认位置撤")
	default:
		return nil, fmt.Errorf("没装过（没有 %s）；清单丢了要硬清加 --force", e.Paths.Manifest())
	}
	return &Manifest{Schema: 1, Iface: WinIface, Written: winPlannedWrites(e.Paths)}, nil
}

// WinUninstallRun 照 WinUninstallPlan 给的清单卸。
func WinUninstallRun(ctx context.Context, e *Env, m *Manifest) error {
	return winUninstall(ctx, e, m, true)
}

// binariesPlaced：程序目录里有 moonsage install 放的程序。
func binariesPlaced(p Paths) bool {
	for _, f := range WinPkgFiles {
		if exists(filepath.Join(p.Lib, f)) {
			return true
		}
	}
	return false
}

// keepWFPClear：WFP 撤不掉时把 moonsage.exe 留在程序目录，好以后手工 wfp-clear（审查 L4）。从程序目录起的卸载已经把自己挪进
// %SystemRoot%\Temp、标成重启后删（uninstallMovingSelf），这时拷一份回来；程序目录只有 SYSTEM、管理员写得了，拷回来的跟着继承。
// 拷不成（程序目录也不在了也算）就给正在跑的这一份的路径（重启前还在）；那一份也打不开回空。
func keepWFPClear(e *Env, lib string) string {
	exe := filepath.Join(lib, "moonsage.exe")
	if exists(exe) {
		return exe
	}
	self := e.Self
	if self == "" {
		s, err := os.Executable()
		if err != nil {
			return ""
		}
		self = s
	}
	in, err := os.Open(self)
	if err != nil {
		return ""
	}
	defer in.Close()
	tmp, err := os.CreateTemp(lib, ".moonsage.exe.*.tmp")
	if err != nil {
		return self
	}
	_, err = io.Copy(tmp, in)
	if cerr := tmp.Close(); err == nil {
		err = cerr
	}
	if err == nil {
		err = os.Rename(tmp.Name(), exe)
	}
	if err != nil {
		os.Remove(tmp.Name())
		return self
	}
	return exe
}

// winUninstall 照 D7 的次序：停服务（停不下就什么都不删）→ 撤 WFP → 撤 hosts 那一段、刷 DNS → 删服务 → 删配置、状态、
// 程序 → 核对。Wintun 网卡跟着进程没了；Wintun 驱动不删（别人也在用）。
func winUninstall(_ context.Context, e *Env, m *Manifest, removeBinaries bool) error {
	p := e.Paths
	var problems []string
	note := func(format string, a ...any) {
		s := fmt.Sprintf(format, a...)
		problems = append(problems, s)
		e.say("  ✗ %s", s)
	}
	ws, err := e.win()
	if err != nil {
		return err
	}
	exists0, running, err := ws.ServiceState()
	if err != nil {
		return fmt.Errorf("查服务：%w：什么都没删", err)
	}
	if running {
		e.say("停 moonsaged（服务 %s）", winsec.ServiceName)
		if err := ws.StopService(15 * time.Second); err != nil {
			// 它还在跑就删东西：WFP 规则撤了它又加回来，状态目录删了它又写（同 macOS 审查待核5）
			return fmt.Errorf("%w：什么都没删。等它退了再卸一次；还不退看 sc queryex %s", err, winsec.ServiceName)
		}
	}
	// 撤不掉多半是别的程序占着 WFP 的写事务（等 TxnWaitTimeout 就回错）：再试一次；还不行就留下 moonsage.exe 好手工撤（审查 L4）
	wfpErr := ws.ClearWFP()
	if wfpErr != nil {
		e.say("  撤 WFP 规则没成（%v）：再试一次", wfpErr)
		wfpErr = ws.ClearWFP()
	}
	if wfpErr == nil {
		e.say("撤了 WFP 里 moonsage 的规则、子层、provider")
	}
	for _, h := range hostsFiles(p) {
		if ch, err := hostsfile.Apply(h, nil); err != nil {
			note("拿掉 %s 里 moonsage 那一段失败：%v", h, err)
		} else if ch {
			e.say("拿掉了 %s 里 moonsage 那一段", h)
			ws.FlushDNS()
		}
	}
	if exists0 {
		if err := ws.DeleteService(); err != nil {
			note("删不掉服务 %s：%v", winsec.ServiceName, err)
		} else {
			e.say("删了服务 %s", winsec.ServiceName)
		}
	}
	// Wintun 的设备节点（只删我们固定 GUID 的两个：awg0、直连的 awg1）：删不掉只警告，不挡卸载（主线 11-19）
	for _, d := range []struct{ iface, id string }{{WinIface, winpaths.TunnelInstanceID()}, {WinP2PIface, winpaths.P2PInstanceID()}} {
		if removed, err := ws.RemoveTunnelDevice(d.id); err != nil {
			e.say("  ! 删不掉网卡 %s 留下的设备节点（%v）：不影响别的，重启后或下次装时会清；要手工删：pnputil /remove-device \"%s\"",
				d.iface, err, d.id)
		} else if removed {
			e.say("删了网卡 %s 留下的设备节点", d.iface)
		}
	}
	if err := ws.ForgetP2PIface(); err != nil {
		e.say("  ! 删不掉直连网卡 %s 的 TCP/IP 注册表键（%v）：不影响别的", WinP2PIface, err)
	}
	// Defender 进站规则（D11）：删不掉只警告
	if removed, err := ws.RemoveFirewallRule(); err != nil {
		e.say("  ! 删不掉 Defender 防火墙的进站规则「%s」（%v）：要手工删：管理员终端里 netsh advfirewall firewall delete rule name=\"%s\"",
			winpaths.FirewallRule, err, winpaths.FirewallRule)
	} else if removed {
		e.say("删了 Defender 防火墙的进站规则「%s」", winpaths.FirewallRule)
	}
	for _, w := range append(m.Written, p.KillswitchAllow()) {
		if err := os.Remove(w); err != nil && !errors.Is(err, os.ErrNotExist) {
			note("删不掉 %s：%v", w, err)
		}
	}
	if err := os.RemoveAll(p.State); err != nil {
		note("删不掉 %s：%v", p.State, err)
	}
	removeIfEmpty(p.AWGDir)
	removeIfEmpty(p.Etc)
	if removeBinaries {
		// 数据目录是 moonsage install 建、设的权限：装到一半退回时留着（好再 import），整个卸载才删
		if err := os.RemoveAll(p.Replies()); err != nil {
			note("删不掉 %s：%v", p.Replies(), err)
		}
		if ws.CheckDir(p.Data()) == "" {
			os.Remove(filepath.Join(p.Data(), "upgrade.log"))
		}
		if ws.CheckDir(p.Lib) == "" {
			removeStale(p.Lib)
		}
		removeIfEmpty(p.Data())
		for _, f := range WinPkgFiles {
			if wfpErr != nil && f == "moonsage.exe" {
				continue
			}
			if err := os.Remove(filepath.Join(p.Lib, f)); err != nil && !errors.Is(err, os.ErrNotExist) {
				note("删不掉 %s：%v", filepath.Join(p.Lib, f), err)
			}
		}
	}
	if wfpErr != nil {
		if exe := keepWFPClear(e, p.Lib); exe != "" {
			e.Kept = exe
			note("撤不掉 WFP 规则（试了两次）：%v。这些规则重启也不会清（persistent）；%s 留着：等占着 WFP 的程序退了，"+
				"管理员终端里跑 \"%s\" wfp-clear，撤成了再跑 \"%s\" uninstall --yes 把它也删掉", wfpErr, exe, exe, exe)
		} else {
			note("撤不掉 WFP 规则（试了两次）：%v。这些规则重启也不会清（persistent），moonsage.exe 也没留住：重新运行 MoonSage 的"+
				"安装程序（或解开命令行包跑 moonsage.exe install），再在管理员终端里跑 moonsage wfp-clear、moonsage uninstall --yes", wfpErr)
		}
	}
	if removeBinaries {
		removeIfEmpty(p.Lib)
		removeIfEmpty(filepath.Dir(p.Lib))
	}
	e.say("核对：")
	for _, f := range m.OldFiles {
		now, err := fileState(f.Path)
		switch {
		case err != nil:
			e.say("  ! %s 不在了（装完以后被挪走或删了）", f.Path)
		case now.SHA256 != f.SHA256:
			note("%s 和装之前不一样（sha256 变了）", f.Path)
		default:
			e.say("  ✓ %s 和装之前一字不差（sha256 %s…）", f.Path, f.SHA256[:12])
		}
	}
	if m.Hosts != nil {
		if now, err := fileState(m.Hosts.Path); err == nil && now.SHA256 == m.Hosts.SHA256 {
			e.say("  ✓ %s 和装之前一字不差", m.Hosts.Path)
		} else if err == nil {
			e.say("  ! %s 和装之前不一样：moonsage 那一段已拿掉，剩下的是装之后别的程序改的", m.Hosts.Path)
		}
	}
	if ok, _, err := ws.ServiceState(); err == nil && ok {
		note("服务 %s 还在", winsec.ServiceName)
	}
	if pn, sn, err := ws.WFPCount(); err == nil && pn+sn > 0 {
		note("WFP 里还有 moonsage 的 %d 条规则", pn+sn)
	}
	if len(problems) > 0 {
		return fmt.Errorf("卸载完了，但有 %d 处不对（见上面 ✗）", len(problems))
	}
	e.say("卸载完了，退回到装之前的样子")
	return nil
}
