package daemon

import (
	"context"
	"errors"
	"fmt"
	"net/netip"
	"os"
	"path/filepath"
	"strconv"
	"strings"

	"golang.org/x/sys/unix"

	"moonsage/client/internal/awgemb"
	"moonsage/client/internal/awgext"
)

const awg1Iface = "moonsage-p2p"

func awg1Net(Config) awgemb.PeersNet { return linuxP2PNet{} }

type linuxP2PNet struct{}

func (linuxP2PNet) Configure(ctx context.Context, iface string, addr netip.Prefix, mtu int, _ []netip.Prefix) error {
	if err := configureLinuxLink(ctx, awgext.Exec, iface, addr, mtu); err != nil {
		return err
	}
	if err := os.WriteFile(rpPath(iface), []byte("2"), 0o644); err != nil {
		if !errors.Is(err, unix.EROFS) {
			return err
		}
		if strict, readErr := strictRP(iface); readErr != nil {
			return readErr
		} else if strict {
			return readOnlyRPError(iface)
		}
	}
	// The direct tunnel carries only IPv4. Docker can mount /proc/sys read-only.
	if err := os.WriteFile("/proc/sys/net/ipv6/conf/"+iface+"/disable_ipv6", []byte("1"), 0o644); err != nil &&
		!os.IsNotExist(err) && !errors.Is(err, unix.EROFS) {
		return err
	}
	return nil
}

func rpPath(iface string) string { return "/proc/sys/net/ipv4/conf/" + iface + "/rp_filter" }

func strictRP(iface string) (bool, error) {
	var values [2]int
	for i, name := range []string{"all", iface} {
		b, err := os.ReadFile(rpPath(name))
		if err != nil {
			return false, err
		}
		values[i], err = strconv.Atoi(strings.TrimSpace(string(b)))
		if err != nil {
			return false, err
		}
	}
	return rpStrict(values[0], values[1]), nil
}

func rpStrict(all, iface int) bool { return max(all, iface) == 1 }

func readOnlyRPError(iface string) error {
	return fmt.Errorf("%s 的 rp_filter 生效值是 1（严格），容器里 /proc/sys 只读：host 网络在宿主机设 net.ipv4.conf.all.rp_filter=2，桥接网络在 Compose 的 sysctls 里设", iface)
}

// awg0Loose lets the primary tunnel accept asymmetric traffic while P2P is active.
func awg0Loose(c Config, log func(string)) func(bool) bool {
	path := rpPath(c.Interface)
	var fs unix.Statfs_t
	if unix.Statfs("/proc/sys", &fs) == nil && fs.Flags&unix.ST_RDONLY != 0 {
		warned := false
		return func(on bool) bool {
			strict, err := strictRP(c.Interface)
			if on && err == nil && strict {
				if !warned {
					log(readOnlyRPError(c.Interface).Error())
				}
				warned = true
				return false
			}
			return true
		}
	}
	ident := func() (string, string) {
		boot, _ := os.ReadFile("/proc/sys/kernel/random/boot_id")
		idx, _ := os.ReadFile("/sys/class/net/" + c.Interface + "/ifindex")
		return strings.TrimSpace(string(boot)), strings.TrimSpace(string(idx))
	}
	keep := looseKeeper(path, filepath.Join(c.StateDir, "awg0-rp_filter.orig"), c.Interface, ident, log)
	return func(on bool) bool { keep(on); return true }
}
