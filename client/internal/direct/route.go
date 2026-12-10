package direct

import (
	"context"
	"fmt"
	"net/netip"
	"strings"
	"time"
)

// HostRoutes 加删指向直连网卡的 /32 主机路由（I3：发往对端走哪张网卡只由这一条定；awg0 上 VPS 照旧管整个网段）。
// 只拼命令，命令由 run 跑（测试里换成假的）；goos 定用哪套命令。Linux 用 ip（同 blackhole 那层），macOS 用 route（同 macnet）。
// 只有 direct 加删指向 awg1 的路由（方案第八节）。
func HostRoutes(goos string, run func(ctx context.Context, name string, args ...string) ([]byte, error)) func(iface string, peer netip.Addr, add bool) error {
	return func(iface string, peer netip.Addr, add bool) error {
		if !peer.Is4() || iface == "" {
			return fmt.Errorf("主机路由 %s → %q 不对", peer, iface)
		}
		ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		dst := netip.PrefixFrom(peer, 32).String()
		if goos == "darwin" {
			verb := "delete"
			if add {
				verb = "add"
			}
			out, err := run(ctx, "route", "-q", "-n", verb, "-inet", dst, "-interface", iface)
			switch {
			case err == nil:
				return nil
			case add && strings.Contains(string(out)+err.Error(), "File exists"):
				// 已经有一条（上次没撤干净、网卡换了号）：改成指向这张
				_, err = run(ctx, "route", "-q", "-n", "change", "-inet", dst, "-interface", iface)
				return err
			case !add && strings.Contains(string(out)+err.Error(), "not in table"):
				return nil
			}
			return err
		}
		if add {
			_, err := run(ctx, "ip", "-4", "route", "replace", dst, "dev", iface)
			return err
		}
		out, err := run(ctx, "ip", "-4", "route", "del", dst, "dev", iface)
		if err != nil && strings.Contains(string(out)+err.Error(), "No such process") {
			return nil // 本来就没有（网卡拆了，路由跟着没了）
		}
		return err
	}
}
