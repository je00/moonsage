package winnet

import (
	"context"
	"errors"
	"fmt"
	"net/netip"
	"strings"
	"sync"
	"time"

	"golang.org/x/sys/windows"
	"golang.org/x/sys/windows/registry"

	"moonsage/client/internal/winipcfg"
)

// P2PMetric 是直连网卡 awg1 的网卡 metric：设得比 awg0 大得多（它上面本来也没有路由，只有 direct 加的 /32）。
const P2PMetric = 5000

// P2P 实现 awgemb.PeersNet：直连网卡 awg1 在 Windows 上的配法（Z9 方案 D11 的 B，主线 11-19）。Windows 不许同一个 IPv4
// 配在两张网卡上（Z9d 开工先测：三条路都回 5010），所以：
//   - awg1 不配 IPv4 地址（系统自己配的 169.254 由 NoAPIPA 在建网卡之前关掉），打开弱主机收：对端直连发来、目的是本机隧道地址（在 awg0 上）的包，从 awg1 进来也收；
//   - awg0（Awg0）打开弱主机发：源地址在 awg0 上的包，照 /32 主机路由从 awg1 出去。
//
// 两项都回读对了才算配好（只开一半，包在 IP 层就丢，打洞的探测走物理网卡、发现不了）。awg0 那一项在 awg1 拆了以后由 Keep
// 改回关（daemon 的 awg0Loose）。不碰 WFP：awg1 是 Wintun（类型 53），G1 本来就不拦。
type P2P struct {
	Awg0 string // awg0 的网卡名
	Log  func(string)
}

// Configure 刚建的网卡 iphlpapi 可能还认不出（ERROR_NOT_FOUND）：同 Net.Configure，隔 1 秒重试，最多 15 次。
// addr（本机隧道地址）不配到 awg1 上：它在 awg0 上。
func (p P2P) Configure(ctx context.Context, iface string, _ netip.Prefix, mtu int, _ []netip.Prefix) error {
	var err error
	for try := 0; try < 15; try++ {
		if try > 0 {
			select {
			case <-ctx.Done():
				return ctx.Err()
			case <-time.After(time.Second):
			}
		}
		if err = p.configure(iface, mtu); !errors.Is(err, windows.ERROR_NOT_FOUND) {
			return err
		}
		if p.Log != nil {
			p.Log(fmt.Sprintf("配 %s 时系统还认不出这张网卡（%v），1 秒后再试", iface, err))
		}
	}
	return err
}

func (p P2P) configure(iface string, mtu int) error {
	if p.Awg0 == "" {
		return errors.New("不知道 awg0 叫什么，配不了弱主机发")
	}
	luid, err := LUIDOf(iface)
	if err != nil {
		return err
	}
	ifaceMu.Lock()
	defer ifaceMu.Unlock()
	ipif, err := luid.IPInterface(windows.AF_INET)
	if err != nil {
		return err
	}
	ipif.RouterDiscoveryBehavior = winipcfg.RouterDiscoveryDisabled
	ipif.DadTransmits = 0
	ipif.ManagedAddressConfigurationSupported = false
	ipif.OtherStatefulConfigurationSupported = false
	ipif.UseAutomaticMetric = false
	ipif.Metric = P2PMetric
	ipif.WeakHostSend = false
	ipif.WeakHostReceive = true
	if mtu > 0 {
		ipif.NLMTU = uint32(mtu)
	}
	if err := ipif.Set(); err != nil {
		return fmt.Errorf("设 %s（弱主机收、MTU、metric）：%w", iface, err)
	}
	if back, err := luid.IPInterface(windows.AF_INET); err != nil || !back.WeakHostReceive {
		return fmt.Errorf("%s 的弱主机收回读不对（%v）", iface, err)
	}
	// 再清一遍地址：169.254 由建网卡之前写的注册表开关关掉（NoAPIPA），这里只是兜底
	if err := luid.FlushIPAddresses(windows.AF_INET); err != nil && !errors.Is(err, windows.ERROR_NOT_FOUND) {
		return fmt.Errorf("清掉 %s 上的 IPv4 地址：%w", iface, err)
	}
	if _, err := setWeak(p.Awg0, true, false); err != nil {
		return err
	}
	return nil
}

// ifaceMu 管网卡 IPv4 接口参数的读改写（读整行、改几项、写整行）：awg0 的 Net.configure（Loop 那个 goroutine）和弱主机设置
// （Runner 那个 goroutine）交错的话，一边会把另一边刚写的几项（MTU、RouterDiscovery、DadTransmits、弱主机）写回旧值（审查低 5）。
var ifaceMu sync.Mutex

// SetWeakHostSend 把网卡 iface 的 IPv4 弱主机发设成 on，回读核对；changed 是原来不是 on、这次改了。网卡不在回 ErrNoIface。
func SetWeakHostSend(iface string, on bool) (changed bool, err error) {
	ifaceMu.Lock()
	defer ifaceMu.Unlock()
	return setWeak(iface, on, false)
}

// SetWeakHostReceive 同上，设的是弱主机收（awg1 建着时每一步核，审查低 3）。
func SetWeakHostReceive(iface string, on bool) (changed bool, err error) {
	ifaceMu.Lock()
	defer ifaceMu.Unlock()
	return setWeak(iface, on, true)
}

// setWeak 读改写一项弱主机设置并回读（拿着 ifaceMu 调）；recv 是弱主机收，不然是弱主机发。
func setWeak(iface string, on, recv bool) (changed bool, err error) {
	what := "弱主机发"
	if recv {
		what = "弱主机收"
	}
	luid, err := LUIDOf(iface)
	if err != nil {
		return false, fmt.Errorf("%s：%w（%v）", iface, ErrNoIface, err)
	}
	ipif, err := luid.IPInterface(windows.AF_INET)
	if err != nil {
		if errors.Is(err, windows.ERROR_NOT_FOUND) {
			return false, fmt.Errorf("%s：%w（%v）", iface, ErrNoIface, err)
		}
		return false, err
	}
	cur := &ipif.WeakHostSend
	if recv {
		cur = &ipif.WeakHostReceive
	}
	if *cur == on {
		return false, nil
	}
	*cur = on
	if err := ipif.Set(); err != nil {
		return false, fmt.Errorf("设 %s 的%s：%w", iface, what, err)
	}
	back, err := luid.IPInterface(windows.AF_INET)
	if err != nil || (recv && back.WeakHostReceive != on) || (!recv && back.WeakHostSend != on) {
		return false, fmt.Errorf("%s 的%s回读不对（%v）", iface, what, err)
	}
	return true, nil
}

// FlushRoutes4 撤掉网卡 iface 上的全部 IPv4 路由（拆直连网卡之前撤 /32，审查低 1；它上面只有 direct 加的 /32 和系统的组播、广播
// 两条，网卡马上要删）。网卡不在不算错。
func FlushRoutes4(iface string) error {
	luid, err := LUIDOf(iface)
	if err != nil {
		return nil
	}
	return luid.FlushRoutes(windows.AF_INET)
}

// tcpipIfaceKey 是一张网卡（按接口 GUID，Wintun 建的网卡就是建时给的那个）在 TCP/IP 参数里的注册表键。
func tcpipIfaceKey(guid windows.GUID) string {
	return `SYSTEM\CurrentControlSet\Services\Tcpip\Parameters\Interfaces\` + strings.ToLower(guid.String())
}

// NoAPIPA 在建网卡之前，给接口 GUID 是 guid 的网卡写上 IPAutoconfigurationEnabled = 0（Z9d B2）：不配 IPv4 地址的网卡，
// 系统过一会儿会自己配一个 169.254，连带一条 169.254/16 路由（上机一分钟内就有）。接口参数里的 LinkLocalAddressBehavior
// 对 IPv4 设成「永远关」系统回「参数不对」（上机核过），只能走这个开关（实验网卡上核过：写了以后不再配 169.254）。回读核对。
func NoAPIPA(guid windows.GUID) error {
	k, _, err := registry.CreateKey(registry.LOCAL_MACHINE, tcpipIfaceKey(guid), registry.QUERY_VALUE|registry.SET_VALUE)
	if err != nil {
		return fmt.Errorf("开注册表键：%w", err)
	}
	defer k.Close()
	if err := k.SetDWordValue("IPAutoconfigurationEnabled", 0); err != nil {
		return fmt.Errorf("写 IPAutoconfigurationEnabled：%w", err)
	}
	if v, _, err := k.GetIntegerValue("IPAutoconfigurationEnabled"); err != nil || v != 0 {
		return fmt.Errorf("IPAutoconfigurationEnabled 回读不对（%d，%v）", v, err)
	}
	return nil
}

// ForgetIface 删掉接口 GUID 是 guid 的网卡在 TCP/IP 参数里的注册表键（卸载用：直连网卡的键是 NoAPIPA 建的）。本来就没有不算错。
func ForgetIface(guid windows.GUID) error {
	err := registry.DeleteKey(registry.LOCAL_MACHINE, tcpipIfaceKey(guid))
	if errors.Is(err, windows.ERROR_FILE_NOT_FOUND) || errors.Is(err, registry.ErrNotExist) {
		return nil
	}
	return err
}
