package doctor

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"moonsage/client/internal/ctl"
	"moonsage/client/internal/hostsfile"
	"moonsage/client/internal/setup"
	"moonsage/client/internal/wst"
)

// 命令输出照 11-17 在 macOS 15.6.1 虚拟机里真装 moonsaged 后看到的样子。
const (
	launchdRunning = "system/io.github.je00.moonsaged = {\n\tactive count = 1\n\tpath = /Library/LaunchDaemons/io.github.je00.moonsaged.plist\n" +
		"\tstate = running\n\n\tprogram = /usr/local/libexec/moonsage/moonsaged\n\truns = 3\n\tpid = 623\n\tlast exit code = 9: Killed: 9\n}\n"
	holeRoute = "   route to: 10.99.0.0\ndestination: 10.99.0.0\n       mask: 255.255.255.0\n    gateway: 127.0.0.1\n  interface: lo0\n" +
		"      flags: <UP,GATEWAY,DONE,STATIC,BLACKHOLE,PRCLONING>\n"
	utunRoute = "   route to: 10.99.0.1\ndestination: 10.99.0.1\n  interface: utun4\n      flags: <UP,HOST,DONE,WASCLONED,IFSCOPE,IFREF>\n"
	defRoute  = "   route to: 10.99.0.0\ndestination: default\n       mask: default\n    gateway: 192.168.104.2\n  interface: en0\n" +
		"      flags: <UP,GATEWAY,DONE,STATIC,PRCLONING,GLOBAL>\n"
	ifconfigOut = "lo0: flags=8049<UP,LOOPBACK,RUNNING,MULTICAST> mtu 16384\n\tinet 127.0.0.1 netmask 0xff000000\n" +
		"en0: flags=8863<UP,BROADCAST,SMART,RUNNING,SIMPLEX,MULTICAST> mtu 1500\n\tinet 192.168.104.3 netmask 0xffffff00 broadcast 192.168.104.255\n" +
		"utun4: flags=8051<UP,POINTOPOINT,RUNNING,MULTICAST> mtu 1280\n\tinet 10.99.0.2 --> 10.99.0.2 netmask 0xffffffff\n"
)

func macRun(hole bool, app bool) func(context.Context, string, ...string) ([]byte, error) {
	return func(_ context.Context, name string, args ...string) ([]byte, error) {
		switch c := strings.TrimSpace(name + " " + strings.Join(args, " ")); c {
		case "sw_vers -productVersion":
			return []byte("15.6.1\n"), nil
		case "uname -r":
			return []byte("24.6.0\n"), nil
		case "launchctl print system/io.github.je00.moonsaged":
			return []byte(launchdRunning), nil
		case "route -n get -net 10.99.0.0/24":
			if hole {
				return []byte(holeRoute), nil
			}
			return []byte(defRoute), nil
		case "route -n get 10.99.0.1":
			return []byte(utunRoute), nil
		case "ping -n -c 2 -D -s 1252 -t 4 10.99.0.1":
			return []byte("2 packets transmitted, 2 packets received, 0.0% packet loss\n"), nil
		case "ifconfig":
			if app { // AmneziaWG App 的隧道（网络扩展建的 utun）开着、同一个地址
				return []byte(ifconfigOut + "utun3: flags=8051<UP,POINTOPOINT,RUNNING,MULTICAST> mtu 1280\n\tinet 10.99.0.2 --> 10.99.0.2 netmask 0xffffffff\n"), nil
			}
			return []byte(ifconfigOut), nil
		default:
			return nil, errors.New("没想到的命令 " + c)
		}
	}
}

func macEnv(t *testing.T, run func(context.Context, string, ...string) ([]byte, error)) *Env {
	root := t.TempDir()
	p := setup.DarwinPaths().Under(root)
	os.MkdirAll(p.AWGDir, 0o700)
	os.WriteFile(p.Conf(), []byte(conf("127.0.0.1:51900")), 0o600)
	os.MkdirAll(p.State, 0o700)
	os.WriteFile(p.Profile(), []byte(prof), 0o600)
	os.MkdirAll(p.Etc, 0o755)
	os.WriteFile(p.Config(), []byte(`{"interface":"utun","awg_conf":"`+p.Conf()+`","state_dir":"`+p.State+`","hosts_file":"`+p.Hosts+
		`","hooks_dir":"`+p.HooksDir()+`","wstunnel":"`+filepath.Join(root, "wstunnel")+`"}`), 0o600)
	os.WriteFile(filepath.Join(root, "wstunnel"), []byte("bin"), 0o755)
	os.MkdirAll(filepath.Dir(p.Hosts), 0o755)
	os.WriteFile(p.Hosts, []byte("127.0.0.1 localhost\n"), 0o644)
	lines, _ := hostsfile.Entries(map[string]string{"vps.z4.test": "10.99.0.1"})
	hostsfile.Apply(p.Hosts, lines)
	now := time.Date(2026, 11, 17, 12, 0, 0, 0, time.UTC)
	return &Env{Paths: p, Run: run, Version: "test", OS: "darwin", Now: func() time.Time { return now },
		Status: func() (*ctl.Status, error) {
			return &ctl.Status{Version: "test", Node: "z4-dev", Path: "udp", UDPEntry: "主入口", Pin: "auto", ProbeMode: "ping",
				Iface: "utun4", AWGOK: true, Endpoint: "127.0.0.1:51900", Handshake: now.Add(-20 * time.Second), TCPAvail: true,
				Started: now.Add(-time.Hour), ProfileRefreshed: now.Add(-time.Minute)}, nil
		},
		Front: func(ctx context.Context, u, ca string) wst.Front {
			return wst.Front{Addr: "198.18.0.1:443", Names: []string{"www.moonsage.test"}, Issuer: "Test CA", NotAfter: now.Add(90 * 24 * time.Hour), Date: now}
		},
		Resolve: func(ctx context.Context, h string) ([]string, error) { return []string{"203.0.113.2"}, nil },
		Ping:    func(string) bool { return true },
	}
}

func TestReportMac(t *testing.T) {
	out := Run(context.Background(), macEnv(t, macRun(true, false)))
	for _, want := range []string{
		"macOS 15.6.1", "✓ io.github.je00.moonsaged：running", "! moonsaged 被 launchd 拉起过 2 次（上次退出：9: Killed: 9",
		"✓ 黑洞路由 10.99.0.0/24 在", "✓ 发往 10.99.0.1 的包走网卡 utun4", "wstunnel 用系统钥匙串里的根证书",
		"✓ 1280 字节的大包不分片也过得去", "✓ 没有别的程序开着这个节点的隧道", "共 0 处 ✗",
	} {
		if !strings.Contains(out, want) {
			t.Errorf("报告里没有 %q：\n%s", want, out)
		}
	}
	for _, linux := range []string{"systemctl", "内核和 AWG 模块", "sk-awg", "ca-certificates"} {
		if strings.Contains(out, linux) {
			t.Errorf("macOS 的报告里有 Linux 那套 %q：\n%s", linux, out)
		}
	}
}

func TestReportMacProblems(t *testing.T) {
	out := Run(context.Background(), macEnv(t, macRun(false, true)))
	for _, want := range []string{
		"✗ 黑洞路由 10.99.0.0/24 不在", "✗ 这个节点的地址 10.99.0.2 也在网卡 utun3 上", "共 2 处 ✗",
	} {
		if !strings.Contains(out, want) {
			t.Errorf("报告里没有 %q：\n%s", want, out)
		}
	}
}

// Z8b：内网那一段被别人的路由占着（方案 D12）报 ✗、说清是哪张网卡；断网保护开着、内核在跑，可外网出口不是隧道网卡，报 ✗；
// 旧版外部断网保护仍在、例外还没地址，报 !。
func TestReportMacKillswitch(t *testing.T) {
	base := macRun(true, false)
	run := func(ctx context.Context, name string, args ...string) ([]byte, error) {
		if name+" "+strings.Join(args, " ") == "route -n get -net 10.99.0.0/24" {
			return []byte("destination: 10.99.0.0\n       mask: 255.255.255.0\n  interface: utun7\n      flags: <UP,DONE,STATIC,PRCLONING>\n"), nil
		}
		return base(ctx, name, args...)
	}
	e := macEnv(t, run)
	status := e.Status
	e.Status = func() (*ctl.Status, error) {
		s, err := status()
		s.Killswitch = &ctl.KillswitchStatus{State: ctl.KSOn, Rules: ctl.KSRulesCore, PFEnabled: true, CoreNames: []string{"verge-mihomo"},
			Core: &ctl.KSCore{PID: 4321, Name: "verge-mihomo"}, Egress: &ctl.KSEgress{Iface: "en0"},
			Exceptions:  []ctl.KSException{{Source: "manual", Domain: "rescue.moonsage.test", Port: 2222, Proto: "tcp", Addrs: []string{}}},
			OtherAnchor: "com.apple/100.clash-killswitch"}
		return s, err
	}
	out := Run(context.Background(), e)
	for _, want := range []string{
		"✗ 内网 10.99.0.0/24 被 utun7 上的路由占着", "✓ 上网内核 verge-mihomo（进程 4321）在跑",
		"✗ 外网出口是 en0，不是隧道网卡", "! 已有其他断网保护规则", "! 直连例外 rescue.moonsage.test:2222/tcp 还没有地址",
	} {
		if !strings.Contains(out, want) {
			t.Errorf("报告里没有 %q：\n%s", want, out)
		}
	}
	// 关着：只记一句，不报错
	e.Status = func() (*ctl.Status, error) {
		s, err := status()
		s.Killswitch = &ctl.KillswitchStatus{State: ctl.KSOff}
		return s, err
	}
	if out := Run(context.Background(), e); !strings.Contains(out, "关着：上网内核不在时也能直连") {
		t.Errorf("%s", out)
	}
	// 关了却没撤掉规则（Z8b 审查中1）：报 ✗、带上错（里面有手工撤的命令）
	e.Status = func() (*ctl.Status, error) {
		s, err := status()
		s.Killswitch = &ctl.KillswitchStatus{State: ctl.KSOff, Rules: ctl.KSRulesBlocked, Error: "撤断网保护的规则失败（急用：sudo pfctl -a com.apple/100.moonsage -F rules）"}
		return s, err
	}
	if out := Run(context.Background(), e); !strings.Contains(out, "✗ 断网保护关着，可 pf 里它的规则没撤掉：撤断网保护的规则失败") {
		t.Errorf("%s", out)
	}
}
