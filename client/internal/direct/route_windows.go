package direct

import (
	"errors"
	"fmt"
	"net/netip"

	"golang.org/x/sys/windows"

	"moonsage/client/internal/winnet"
)

// HostRoutesWindows 是 Windows 上的 HostRoutes（Z9 方案 D11）：指向直连网卡的 /32 主机路由走 iphlpapi
// （CreateIpForwardEntry2、DeleteIpForwardEntry2），不用 route.exe、netsh（输出是本地化的）。下一跳空、metric 0：
// 比 awg0 上的整段具体，发往这一台的包就走直连网卡。
//   - 加：已经有了（上次没撤干净）不算错；
//   - 删：本来就没有、或网卡已经没了（路由跟着没了）不算错。
func HostRoutesWindows() func(iface string, peer netip.Addr, add bool) error {
	return func(iface string, peer netip.Addr, add bool) error {
		if !peer.Is4() || iface == "" {
			return fmt.Errorf("主机路由 %s → %q 不对", peer, iface)
		}
		dst := netip.PrefixFrom(peer, 32)
		luid, err := winnet.LUIDOf(iface)
		if err != nil {
			if !add {
				return nil
			}
			return err
		}
		if add {
			err := luid.AddRoute(dst, netip.IPv4Unspecified(), 0)
			if errors.Is(err, windows.ERROR_OBJECT_ALREADY_EXISTS) {
				return nil
			}
			return err
		}
		err = luid.DeleteRoute(dst, netip.IPv4Unspecified())
		if errors.Is(err, windows.ERROR_NOT_FOUND) || errors.Is(err, windows.ERROR_FILE_NOT_FOUND) {
			return nil
		}
		return err
	}
}
