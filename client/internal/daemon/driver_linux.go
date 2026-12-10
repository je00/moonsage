package daemon

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/netip"
	"os/exec"
	"strings"

	"moonsage/client/internal/awgemb"
	"moonsage/client/internal/awgext"
)

func newDriver(c Config, log func(string)) (AWG, error) {
	return linuxDriver(context.Background(), c, exec.LookPath, awgext.Exec, log)
}

func linuxDriver(ctx context.Context, c Config, lookup func(string) (string, error), run awgext.Runner, log func(string)) (AWG, error) {
	if c.AWGConf != "" {
		return nil, errors.New("Linux 上用 awg_quick 指定配置，不用 awg_conf")
	}
	link := linuxLink(ctx, run, c.Interface)
	why := kernelAWG(ctx, link, lookup, run, log)
	if why == "" {
		log("主隧道用内核 AmneziaWG")
		return &awgext.Driver{Iface: c.Interface, Quick: c.AWGQuick, Run: run}, nil
	}
	// Only a leftover AmneziaWG interface belongs to the kernel driver.
	if link == "amneziawg" {
		if _, err := run(ctx, "ip", "link", "del", "dev", c.Interface); err != nil {
			return nil, fmt.Errorf("拿不掉旧的 AmneziaWG 网卡 %s：%w", c.Interface, err)
		}
	}
	conf, err := awg1ConfPath(c, "linux")
	if err != nil {
		return nil, err
	}
	log("内核 AmneziaWG 用不了（" + why + "）：主隧道用内嵌 amneziawg-go")
	return &awgemb.Driver{Iface: c.Interface, Conf: conf, Net: linuxNet{run: run}, Log: log}, nil
}

func linuxLink(ctx context.Context, run awgext.Runner, iface string) string {
	out, err := run(ctx, "ip", "-d", "link", "show", "dev", iface)
	if err != nil {
		return ""
	}
	// ip -d prints the link kind on its own indented line after link/<type>.
	for _, line := range strings.Split(string(out), "\n") {
		fields := strings.Fields(line)
		if len(fields) > 0 && (fields[0] == "amneziawg" || fields[0] == "tun") {
			return fields[0]
		}
	}
	return "other"
}

func kernelAWG(ctx context.Context, link string, lookup func(string) (string, error), run awgext.Runner, log func(string)) string {
	for _, tool := range []string{"awg", "awg-quick"} {
		if _, err := lookup(tool); err != nil {
			return "没有 " + tool + " 命令"
		}
	}
	if link == "amneziawg" {
		return ""
	}
	const probe = "moonsage-probe"
	if linuxLink(ctx, run, probe) == "amneziawg" {
		if _, err := run(ctx, "ip", "link", "del", "dev", probe); err != nil {
			return "删不掉上次留下的探针网卡：" + err.Error()
		}
	}
	if _, err := run(ctx, "ip", "link", "add", "dev", probe, "type", "amneziawg"); err != nil {
		return "建不了 amneziawg 类型的探针网卡：" + err.Error()
	}
	if _, err := run(ctx, "ip", "link", "del", "dev", probe); err != nil {
		log("删不掉探针网卡 " + probe + "：" + err.Error())
	}
	return ""
}

type linuxNet struct{ run awgext.Runner }

func (n linuxNet) Configure(ctx context.Context, iface string, addr netip.Prefix, mtu int, routes []netip.Prefix) error {
	if err := configureLinuxLink(ctx, n.run, iface, addr, mtu); err != nil {
		return err
	}
	for _, route := range routes {
		prefix := route.Masked().String()
		found, err := n.run(ctx, "ip", "-j", "route", "show", "exact", prefix, "type", "unicast")
		if err != nil {
			return err
		}
		var current []struct {
			Dev string
		}
		if err := json.Unmarshal(found, &current); err != nil {
			return fmt.Errorf("读不了 %s 的路由：%w", prefix, err)
		}
		for _, entry := range current {
			if entry.Dev != iface {
				return fmt.Errorf("网段 %s 已有单播路由，不能交给网卡 %s", prefix, iface)
			}
		}
		if len(current) == 0 {
			if _, err := n.run(ctx, "ip", "route", "add", prefix, "dev", iface); err != nil {
				return err
			}
		}
	}
	return nil
}

func configureLinuxLink(ctx context.Context, run awgext.Runner, iface string, addr netip.Prefix, mtu int) error {
	if _, err := run(ctx, "ip", "addr", "replace", addr.String(), "dev", iface); err != nil {
		return err
	}
	_, err := run(ctx, "ip", "link", "set", "dev", iface, "mtu", fmt.Sprint(mtu), "up")
	return err
}

func (linuxNet) Remove(context.Context, string, []netip.Prefix) {}
func (linuxNet) Guard(context.Context, []netip.Prefix) error    { return nil }
