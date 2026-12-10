package killswitch

import (
	"errors"
	"fmt"
	"sort"
	"strings"
	"sync"
	"time"
	"unsafe"

	"golang.org/x/sys/windows"

	"moonsage/client/internal/homelan"
	"moonsage/client/internal/wfp"
	"moonsage/client/internal/winipcfg"
	"moonsage/client/internal/winsec"
)

// winSys 是 Windows 上真的那一头（Z9 方案 D6）：规则是我们子层里的静态规则（K 组，WFPRules），一个事务整份换；
// 「引擎开没开」是 BFE 服务在不在跑；进程表认的是特权服务装的那份内核（路径在 CoreApps 里），账户是 SYSTEM。
// Windows 没有 pf 的令牌、状态表和锚点，相关方法为空操作。
type winSys struct {
	coreApps []string // 只认这几个路径上的内核（同 Input.CoreApps）

	mu   sync.Mutex
	want []string // 上次加载成了的那份（层/权重/名字，排好序）；撤了以后是 nil
}

// NewWinSys 是 Windows 上的 Sys。coreApps 是 K3 放行的内核程序（特权服务装内核的位置）。
func NewWinSys(coreApps []string) Sys { return &winSys{coreApps: coreApps} }

// WindowsPlatform 是 Windows 的 Keeper.Platform。
var WindowsPlatform = &Platform{StaticCore: true, RawTunnels: true, BlockOnlyFallback: true, Words: WindowsWords}

func (s *winSys) Render(in Input) string {
	fs, err := WFPRules(in)
	if err != nil {
		return "!" + err.Error()
	}
	return wfp.Dump(fs)
}

func withEngine(f func(e *wfp.Engine) error) error {
	e, err := wfp.Open()
	if err != nil {
		return err
	}
	defer e.Close()
	return f(e)
}

// Load 在一个事务里把我们子层里的静态规则换成这份 K 组（persistent 的 G、S 两组不动）。没提交就是原来那份。
func (s *winSys) Load(in Input) error {
	fs, err := WFPRules(in)
	if err != nil {
		return err
	}
	// 先解出 AppID（进指纹）：加进去的和下面记的 Key 是同一份，5 秒一次的核对才对得上（审查第三轮低 2）
	if fs, err = wfp.ResolveAppIDs(fs); err != nil {
		return err
	}
	if err := withEngine(func(e *wfp.Engine) error { return e.ReplaceStatic(winsec.ServiceName, fs) }); err != nil {
		return err
	}
	s.mu.Lock()
	s.want = keys(fs)
	s.mu.Unlock()
	return nil
}

// Flush 撤掉我们子层里的静态规则（K 组）。
func (s *winSys) Flush() error {
	if err := withEngine(func(e *wfp.Engine) error { return e.ReplaceStatic(winsec.ServiceName, nil) }); err != nil {
		return err
	}
	s.mu.Lock()
	s.want = nil
	s.mu.Unlock()
	return nil
}

// Present：加载着时，上次加的一条不少（按层、权重、名字比；少了、多了都算不对，整份重加）；撤了以后是「还有没有静态规则」。
func (s *winSys) Present() (bool, error) {
	var got []wfp.Installed
	err := withEngine(func(e *wfp.Engine) (err error) {
		got, err = e.List()
		return err
	})
	if err != nil {
		return false, err
	}
	s.mu.Lock()
	want := s.want
	s.mu.Unlock()
	return presentStatic(got, want), nil
}

func (*winSys) FlushStates() error { return nil } // Windows 没有 pf 那种状态表：改规则时已有的连接由系统重新授权

// PFEnabled：BFE 服务在跑。停了 WFP 规则全不管事（连 Windows 防火墙一起），要管理员才停得了、也才起得来。
func (*winSys) PFEnabled() (bool, error) {
	m, err := windows.OpenSCManager(nil, nil, windows.SC_MANAGER_CONNECT)
	if err != nil {
		return false, err
	}
	defer windows.CloseServiceHandle(m)
	name, _ := windows.UTF16PtrFromString("BFE")
	h, err := windows.OpenService(m, name, windows.SERVICE_QUERY_STATUS)
	if err != nil {
		return false, err
	}
	defer windows.CloseServiceHandle(h)
	var st windows.SERVICE_STATUS
	if err := windows.QueryServiceStatus(h, &st); err != nil {
		return false, err
	}
	return st.CurrentState == windows.SERVICE_RUNNING, nil
}

// EnablePF：不替人起 BFE（停它的是管理员，照方案记成缝），照实报。
func (*winSys) EnablePF() (string, error)  { return "", errors.New("BFE 服务停着") }
func (*winSys) ReleasePF(string) error     { return nil }
func (*winSys) AnchorPoint() (bool, error) { return true, nil }
func (*winSys) ReloadMain() error          { return nil }
func (*winSys) Other() string              { return "" }
func (*winSys) SetTable(string, []string) error {
	return nil // 打洞直连由 S1 放行（按程序加服务 SID），Windows 上没有那两张表
}

// Tunnels 是此刻的虚拟网卡（类型 53：Meta、我们的两张、别的 Wintun），一张一项「名字#LUID」，按 LUID 排。
// 不算筛选器那类假网卡（「…-WFP Native MAC Layer LightWeight Filter-0000」）。
func (*winSys) Tunnels() ([]string, error) {
	rows, err := winipcfg.GetIfTable2Ex(winipcfg.MibIfEntryNormalWithoutStatistics)
	if err != nil {
		return nil, err
	}
	type tun struct {
		luid uint64
		name string
	}
	var ts []tun
	for i := range rows {
		r := &rows[i]
		if r.Type != winipcfg.IfTypePropVirtual || r.InterfaceAndOperStatusFlags&winipcfg.IAOSFFilterInterface != 0 {
			continue
		}
		ts = append(ts, tun{uint64(r.InterfaceLUID), strings.ReplaceAll(r.Alias(), "#", "＃")})
	}
	sort.Slice(ts, func(i, j int) bool { return ts[i].luid < ts[j].luid })
	out := make([]string, 0, len(ts))
	for _, t := range ts {
		out = append(out, fmt.Sprintf("%s#0x%x", t.name, t.luid))
	}
	return out, nil
}

// Procs 是名单里、路径正好是 coreApps 之一的进程（别处的同名程序不算：K3 也不放它）。账户是 SYSTEM 的记成 uid 0。
func (s *winSys) Procs(names []string) []Proc {
	snap, err := windows.CreateToolhelp32Snapshot(windows.TH32CS_SNAPPROCESS, 0)
	if err != nil {
		return nil
	}
	defer windows.CloseHandle(snap)
	want := map[string]bool{}
	for _, n := range names {
		want[strings.ToLower(n)] = true
	}
	var out []Proc
	e := windows.ProcessEntry32{Size: uint32(unsafe.Sizeof(windows.ProcessEntry32{}))}
	for err := windows.Process32First(snap, &e); err == nil; err = windows.Process32Next(snap, &e) {
		if want[strings.ToLower(windows.UTF16ToString(e.ExeFile[:]))] {
			if p, ok := s.Proc(int(e.ProcessID)); ok {
				out = append(out, p)
			}
		}
	}
	return out
}

// Proc 读一个进程：路径（QueryFullProcessImageName）不是 coreApps 之一就当没有；账户、起始时刻（防 PID 复用）。
func (s *winSys) Proc(pid int) (Proc, bool) {
	h, err := windows.OpenProcess(windows.PROCESS_QUERY_LIMITED_INFORMATION, false, uint32(pid))
	if err != nil {
		return Proc{}, false
	}
	defer windows.CloseHandle(h)
	buf := make([]uint16, windows.MAX_LONG_PATH)
	n := uint32(len(buf))
	if windows.QueryFullProcessImageName(h, 0, &buf[0], &n) != nil {
		return Proc{}, false
	}
	path := windows.UTF16ToString(buf[:n])
	var app string
	for _, a := range s.coreApps {
		if strings.EqualFold(a, path) {
			app = a
		}
	}
	if app == "" {
		return Proc{}, false
	}
	p := Proc{PID: pid, Path: app, Comm: procBase(app), Ruid: 1, Euid: 1}
	var tok windows.Token
	if windows.OpenProcessToken(h, windows.TOKEN_QUERY, &tok) == nil {
		if u, err := tok.GetTokenUser(); err == nil && u.User.Sid.String() == winsec.SIDSystem {
			p.Ruid, p.Euid = 0, 0
		}
		tok.Close()
	}
	var c, x, k, us windows.Filetime
	if windows.GetProcessTimes(h, &c, &x, &k, &us) == nil {
		p.Start = time.Unix(0, c.Nanoseconds())
	}
	return p, true
}

var procGetBestInterfaceEx = windows.NewLazySystemDLL("iphlpapi.dll").NewProc("GetBestInterfaceEx")

// Egress 是发往 1.1.1.1 的路由走哪张网卡（GetBestInterfaceEx）。
func (*winSys) Egress() string {
	sa := windows.RawSockaddrInet4{Family: windows.AF_INET, Addr: [4]byte{1, 1, 1, 1}}
	var idx uint32
	if r, _, _ := procGetBestInterfaceEx.Call(uintptr(unsafe.Pointer(&sa)), uintptr(unsafe.Pointer(&idx))); r != 0 {
		return ""
	}
	luid, err := winipcfg.LUIDFromIndex(idx)
	if err != nil {
		return ""
	}
	row, err := luid.Interface()
	if err != nil {
		return ""
	}
	return row.Alias()
}

// Physical 是物理网卡：默认路由里不是虚拟网卡、metric 最小的那张（同在家判断，homelan.PickDefault）。
func (*winSys) Physical() string {
	rows, err := winipcfg.GetIPForwardTable2(windows.AF_INET)
	if err != nil {
		return ""
	}
	var rs []homelan.WinRoute
	for i := range rows {
		r := &rows[i]
		if r.DestinationPrefix.PrefixLength != 0 {
			continue
		}
		w := homelan.WinRoute{LUID: uint64(r.InterfaceLUID), Gateway: r.NextHop.Addr(), Metric: r.Metric}
		if ipif, err := r.InterfaceLUID.IPInterface(windows.AF_INET); err == nil {
			w.Metric += ipif.Metric
		}
		if ifr, err := r.InterfaceLUID.Interface(); err == nil {
			w.IfType = uint32(ifr.Type)
			w.Alias = ifr.Alias()
		}
		rs = append(rs, w)
	}
	if best, ok := homelan.PickDefault(rs); ok {
		return best.Alias
	}
	return ""
}
