package doctor

import (
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"moonsage/client/internal/ctl"
	"moonsage/client/internal/daemon"
	"moonsage/client/internal/hostsfile"
	"moonsage/client/internal/profile"
)

// 89：老板的 MacBook 上核过是误报的三处。

// moonsaged 自己的直连网卡（地址同样是本机内网地址）不算别的 AWG 客户端；AmneziaWG App 的照报。
func TestZ89_OwnDirectIfaceNotOtherTunnel(t *testing.T) {
	base := macRun(true, false)
	direct := "utun9: flags=8051<UP,POINTOPOINT,RUNNING,MULTICAST> mtu 1280\n\tinet 10.99.0.2 --> 10.99.0.2 netmask 0xffffffff\n"
	app := "utun3: flags=8051<UP,POINTOPOINT,RUNNING,MULTICAST> mtu 1280\n\tinet 10.99.0.2 --> 10.99.0.2 netmask 0xffffffff\n"
	for _, c := range []struct {
		extra, want string
	}{
		{direct, "✓ 没有别的程序开着这个节点的隧道"},
		{direct + app, "✗ 这个节点的地址 10.99.0.2 也在网卡 utun3 上"},
	} {
		run := func(ctx context.Context, name string, args ...string) ([]byte, error) {
			if name == "ifconfig" {
				return []byte(ifconfigOut + c.extra), nil
			}
			return base(ctx, name, args...)
		}
		e := macEnv(t, run)
		status := e.Status
		e.Status = func() (*ctl.Status, error) {
			s, err := status()
			s.Direct = &ctl.DirectStatus{Iface: "utun9"}
			return s, err
		}
		out := Run(context.Background(), e)
		if !strings.Contains(out, c.want) || strings.Contains(out, "网卡 utun9") || strings.Contains(out, "utun9、") {
			t.Errorf("要 %q、不提 utun9：\n%s", c.want, out)
		}
	}
	// moonsaged 不在（没有 status）：照旧全报
	run := func(ctx context.Context, name string, args ...string) ([]byte, error) {
		if name == "ifconfig" {
			return []byte(ifconfigOut + direct), nil
		}
		return base(ctx, name, args...)
	}
	e := macEnv(t, run)
	e.Status = func() (*ctl.Status, error) { return nil, os.ErrNotExist }
	if out := Run(context.Background(), e); !strings.Contains(out, "也在网卡 utun4、utun9 上") {
		t.Errorf("moonsaged 不在时没法认，照报：\n%s", out)
	}
}

// launchd 上次退出码确切是 0（kickstart -k、升级重启）不报 !；被信号杀的、没有这一项的照报。
func TestZ89_LaunchdCleanExit(t *testing.T) {
	base := macRun(true, false)
	for _, c := range []struct {
		code, want, notWant string
	}{
		{"\tlast exit code = 0\n", "上次是正常退出（退出码 0，多半是手动重启或升级）", "! moonsaged 被 launchd 拉起过"},
		{"\tlast exit code = 9: Killed: 9\n", "! moonsaged 被 launchd 拉起过 2 次（上次退出：9: Killed: 9", "正常退出"},
		{"\tlast exit code = 15: Terminated: 15\n", "! moonsaged 被 launchd 拉起过 2 次（上次退出：15: Terminated: 15", "正常退出"},
		{"", "! moonsaged 被 launchd 拉起过 2 次（上次退出：没写", "正常退出"},
		// z8-mac 11-19 上 kill -9 以后 launchctl print 的样子：没有退出码，只有信号
		{"\tlast terminating signal = Killed: 9\n", "! moonsaged 被 launchd 拉起过 2 次（上次退出：被信号杀：Killed: 9", "正常退出"},
	} {
		out := strings.Replace(launchdRunning, "\tlast exit code = 9: Killed: 9\n", c.code, 1)
		run := func(ctx context.Context, name string, args ...string) ([]byte, error) {
			if name == "launchctl" {
				return []byte(out), nil
			}
			return base(ctx, name, args...)
		}
		rep := Run(context.Background(), macEnv(t, run))
		if !strings.Contains(rep, c.want) || strings.Contains(rep, c.notWant) {
			t.Errorf("退出码 %q：要 %q、不要 %q：\n%s", c.code, c.want, c.notWant, rep)
		}
	}
}

// hosts 那一段里断网保护直连例外那层（前门）也要算上：开着、临时直连时有，关着时没有；同名被档案盖。
func TestZ89_HostsCountsKillswitchLayer(t *testing.T) {
	p, err := profile.Parse([]byte(homeProf))
	if err != nil {
		t.Fatal(err)
	}
	hosts := filepath.Join(t.TempDir(), "hosts")
	cfg := daemon.Defaults()
	cfg.HostsFile = hosts
	ex := []ctl.KSException{
		{Source: "auto", Domain: "WWW.Example.Test", Port: 443, Proto: "tcp", Addrs: []string{"198.51.100.16", "198.51.100.17"}, From: "doh"},
		{Source: "auto", Domain: "www.example.test", Port: 8443, Proto: "tcp", Addrs: []string{"198.51.100.99"}, From: "doh"}, // 同名，先到的算
		{Source: "manual", Domain: "203.0.113.5", Port: 22, Proto: "tcp", Addrs: []string{"203.0.113.5"}, From: "ip"},         // 主机是 IP：不进 hosts
		{Source: "manual", Domain: "rescue.example.test", Port: 22, Proto: "tcp", Addrs: []string{}},                          // 还没地址
		{Source: "auto", Domain: "git.example.net", Port: 443, Proto: "tcp", Addrs: []string{"198.51.100.3"}, From: "cache"},  // 同名被档案盖
	}
	in := &ctl.HomeStatus{State: ctl.HomeIn, Network: "家里"}
	write := func(m map[string]string) {
		os.WriteFile(hosts, []byte("127.0.0.1 localhost\n"), 0o644)
		lines, _ := hostsfile.Entries(m)
		hostsfile.Apply(hosts, lines)
	}
	// 老板 MacBook 那样：在家、断网保护开着，段里是前门 + 档案 + 家里那层
	withFront := map[string]string{"www.example.test": "198.51.100.16", "git.example.net": "192.168.0.101", "hub.example.net": "192.168.0.105", "vps.z4.test": "10.99.0.1"}
	for _, state := range []string{ctl.KSOn, ctl.KSPaused} {
		write(withFront)
		r := &report{}
		(&Env{}).hosts(r, cfg, p, &ctl.Status{Home: in, Killswitch: &ctl.KillswitchStatus{State: state, Exceptions: ex}})
		if out := r.b.String(); !strings.Contains(out, "✓ "+hosts+" 里 moonsage 那一段和档案加断网保护直连例外那层、在家那层一致（4 个名字）") {
			t.Errorf("断网保护 %s：\n%s", state, out)
		}
	}
	// 关着：没有那一层，段里多了前门就不对
	r := &report{}
	(&Env{}).hosts(r, cfg, p, &ctl.Status{Home: in, Killswitch: &ctl.KillswitchStatus{State: ctl.KSOff, Exceptions: ex}})
	if out := r.b.String(); !strings.Contains(out, "! "+hosts+" 里 moonsage 那一段和档案加在家那层的不一样：段里 4 个，应该 3 个") {
		t.Errorf("断网保护关着：\n%s", out)
	}
}
