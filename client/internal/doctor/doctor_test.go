package doctor

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"

	"moonsage/client/internal/ctl"
	"moonsage/client/internal/daemon"
	"moonsage/client/internal/hostsfile"
	"moonsage/client/internal/profile"
	"moonsage/client/internal/setup"
	"moonsage/client/internal/wst"
)

const (
	priv   = "aPrivAteKeyAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA="
	psk    = "pReSharedKeyBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBB="
	pub    = "sErverPubKeyCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCC="
	prefix = "0123456789abcdef0123456789abcdef"
	token  = "fedcba9876543210fedcba9876543210fedcba9876543210fedcba9876543210"
)

func conf(ep string) string {
	return "[Interface]\nPrivateKey = " + priv + "\nAddress = 10.99.0.2/24\nMTU = 1280\n\n" +
		"[Peer]\nPublicKey = " + pub + "\nPresharedKey = " + psk + "\nEndpoint = " + ep + "\nAllowedIPs = 10.99.0.0/24\nPersistentKeepalive = 25\n"
}

const prof = `{"schema":1,"node":"z4-dev","awg":{"address":"10.99.0.2/32","server_public_key":"` + pub + `",` +
	`"allowed_ips":["10.99.0.0/24"],"mtu":1280,"endpoints":[{"profile":"main","host":"vps.example.test","port":51820}]},` +
	`"tcp":{"url":"wss://www.moonsage.test:443","path_prefix":"` + prefix + `","remote":"127.0.0.1:51820","wstunnel":{"version":"11.0.0","sha256":{}}},` +
	`"probe":{"target":"10.99.0.1","mode":"auto"},` +
	`"profile_url":"https://www.moonsage.test/` + token + `/moonsage-z4-dev.json",` +
	`"clash_subscription":"https://www.moonsage.test/` + token + `/clash-z4-dev.yaml",` +
	`"hosts":{"vps.z4.test":"10.99.0.1"},` +
	`"tun":{"route-exclude-address":["192.168.0.0/16","10.99.0.0/24","203.0.113.2/32"]}}`

func fakeRun(_ context.Context, name string, args ...string) ([]byte, error) {
	c := name + " " + strings.Join(args, " ")
	switch {
	case c == "uname -r":
		return []byte("6.1.0-56-cloud-amd64\n"), nil
	case strings.HasPrefix(c, "systemctl is-enabled sk-") || strings.HasPrefix(c, "systemctl is-enabled awg-quick@sk-awg-main"):
		return []byte("disabled\n"), errors.New("exit status 1")
	case strings.HasPrefix(c, "systemctl is-active awg-quick@sk-awg-main"):
		return []byte("inactive\n"), errors.New("exit status 3")
	case strings.HasPrefix(c, "systemctl is-enabled awg-quick"):
		return []byte(""), errors.New("exit status 1")
	case strings.HasPrefix(c, "systemctl is-enabled"):
		return []byte("enabled\n"), nil
	case strings.HasPrefix(c, "systemctl is-active"):
		return []byte("active\n"), nil
	case strings.HasPrefix(c, "systemctl show"):
		return []byte("0\n"), nil
	case c == "ip -4 route show type blackhole":
		return []byte("blackhole 10.99.0.0/24 metric 32004 \n"), nil
	case c == "ip -4 rule show": // TUN 旁路（90）：mihomo 的规则加上 moonsaged 的旁路
		return []byte("0:\tfrom all lookup local\n8990:\tfrom all to 203.0.113.2 lookup main\n9000:\tfrom all to 198.18.0.0/30 lookup 2022\n" +
			"9001:\tnot from all dport 53 lookup main suppress_prefixlength 0\n9002:\tnot from all iif lo lookup 2022\n32766:\tfrom all lookup main\n"), nil
	case c == "ip -4 route get 203.0.113.2":
		return []byte("203.0.113.2 via 192.168.0.1 dev eth0 src 192.168.0.111 uid 0 \n    cache \n"), nil
	case c == "ip -4 route get 10.99.0.1":
		return []byte("10.99.0.1 dev moonsage src 10.99.0.2 uid 0 \n    cache \n"), nil
	case strings.HasPrefix(c, "ping "):
		return []byte("2 packets transmitted, 2 received\n"), nil
	}
	return nil, errors.New("没想到的命令 " + c)
}

func TestReportRedactedAndComplete(t *testing.T) {
	out, _ := fullReport(t)
	for _, s := range []string{priv, psk, prefix, token, "moonsage-z4-dev.json?", pub} {
		if strings.Contains(out, s) {
			t.Errorf("报告里有秘密 %q：\n%s", s, out)
		}
	}
	for _, want := range []string{
		"✓ 黑洞路由 10.99.0.0/24 metric 32004 在", "✓ 发往 10.99.0.1 的包走网卡 moonsage", "和档案一致（1 个名字）",
		"✓ AWG 配置和档案是同一个节点", "证书验过：www.moonsage.test", "✓ ping 得通探测口", "✓ on-recovered/10-gitea",
		"awg-quick@sk-awg-main.service 停着", "档案刷新失败 <已抹>", "钥匙 <已抹>", "共 0 处 ✗",
	} {
		if !strings.Contains(out, want) {
			t.Errorf("报告里没有 %q：\n%s", want, out)
		}
	}
}

// fullReport 在假环境里跑一份完整的报告（Linux，什么都正常），连同假环境的根目录。电脑版 App 解析报告的样本也从它出（golden_test.go）。
func fullReport(t *testing.T) (string, string) {
	t.Helper()
	root := t.TempDir()
	p := setup.DefaultPaths().Under(root)
	os.MkdirAll(p.AWGDir, 0o700)
	os.WriteFile(p.Conf(), []byte(conf("127.0.0.1:51900")), 0o600)
	os.WriteFile(filepath.Join(p.AWGDir, "sk-awg-main.conf"), []byte(conf("1.2.3.4:443")), 0o600)
	os.MkdirAll(p.State, 0o700)
	os.WriteFile(p.Profile(), []byte(prof), 0o600)
	os.MkdirAll(p.Etc, 0o755)
	os.WriteFile(p.Config(), []byte(`{"interface":"moonsage","state_dir":"`+p.State+`","hosts_file":"`+p.Hosts+`","hooks_dir":"`+p.HooksDir()+`","wstunnel":"`+filepath.Join(root, "wstunnel")+`"}`), 0o600)
	os.WriteFile(filepath.Join(root, "wstunnel"), []byte("bin"), 0o755)
	os.MkdirAll(filepath.Dir(p.Hosts), 0o755)
	os.WriteFile(p.Hosts, []byte("127.0.0.1 localhost\n"), 0o644)
	lines, _ := hostsfile.Entries(map[string]string{"vps.z4.test": "10.99.0.1"})
	hostsfile.Apply(p.Hosts, lines)
	os.MkdirAll(filepath.Join(p.HooksDir(), "on-recovered"), 0o755)
	os.WriteFile(filepath.Join(p.HooksDir(), "on-recovered", "10-gitea"), []byte("#!/bin/sh\n"), 0o755)

	now := time.Date(2026, 11, 17, 12, 0, 0, 0, time.UTC)
	bundle := filepath.Join(root, "ca-certificates.crt")
	os.WriteFile(bundle, []byte("x"), 0o644)
	boot, mods := kernels(t, root, map[string]bool{"6.1.0-54-cloud-amd64": true, "6.1.0-56-cloud-amd64": true})
	e := &Env{Paths: p, Run: fakeRun, Version: "test", Now: func() time.Time { return now }, CABundle: bundle, Boot: boot, Modules: mods, OS: "linux",
		OSRelease: filepath.Join(root, "no-os-release"), // 金样本写「Linux」：不读跑题机器的 /etc/os-release（106）
		Status: func() (*ctl.Status, error) {
			return &ctl.Status{Version: "test", Node: "z4-dev", Path: "udp", UDPEntry: "主入口", Pin: "auto", Phase: "steady",
				ProbeMode: "ping", Iface: "moonsage", AWGOK: true, Endpoint: "127.0.0.1:51900", Handshake: now.Add(-20 * time.Second),
				TCPAvail: true, Started: now.Add(-time.Hour), ProfileRefreshed: now.Add(-time.Minute)}, nil
		},
		// 日志里故意带上秘密：报告里也不能出现
		Logs: func(int) ([]string, error) {
			return []string{"档案刷新失败 https://www.moonsage.test/" + token + "/moonsage-z4-dev.json", "前缀 " + prefix, "钥匙 " + priv}, nil
		},
		Front: func(ctx context.Context, u, ca string) wst.Front {
			return wst.Front{Addr: "198.18.0.1:443", Names: []string{"www.moonsage.test"}, Issuer: "Test CA", NotAfter: now.Add(90 * 24 * time.Hour), Date: now}
		},
		Resolve: func(ctx context.Context, h string) ([]string, error) { return []string{"203.0.113.2"}, nil },
		Ping:    func(string) bool { return true },
	}
	return Run(context.Background(), e), root
}

// kernels 造几个内核：值是有没有 AWG 模块。
func kernels(t *testing.T, root string, ks map[string]bool) (boot, mods string) {
	boot, mods = filepath.Join(root, "boot"), filepath.Join(root, "modules")
	for v, has := range ks {
		os.MkdirAll(boot, 0o755)
		os.WriteFile(filepath.Join(boot, "vmlinuz-"+v), nil, 0o644)
		d := filepath.Join(mods, v, "kernel")
		if has {
			d = filepath.Join(mods, v, "updates", "dkms")
			os.MkdirAll(d, 0o755)
			os.WriteFile(filepath.Join(d, "amneziawg.ko"), nil, 0o644)
		}
		os.MkdirAll(d, 0o755)
	}
	return boot, mods
}

// 测试机上碰到过：升级装上的新内核没有 AWG 模块，重启后应使用内嵌驱动。
func TestKernelMissingModule(t *testing.T) {
	root := t.TempDir()
	boot, mods := kernels(t, root, map[string]bool{"6.1.0-9-cloud-amd64": true, "6.1.0-54-cloud-amd64": true, "6.1.0-56-cloud-amd64": false})
	r := &report{}
	(&Env{Boot: boot, Modules: mods, Run: fakeRun}).kernels(context.Background(), r, nil)
	out := r.b.String()
	if !strings.Contains(out, "! 内核 6.1.0-56-cloud-amd64（正在跑，版本最新，下次开机多半进它）：没有 AWG 模块，启动后使用内嵌驱动") || r.bad != 0 ||
		!strings.Contains(out, "✓ 内核 6.1.0-9-cloud-amd64：有 AWG 模块") {
		t.Fatalf("%s", out)
	}
	if !versionLess("6.1.0-9-cloud", "6.1.0-56-cloud") || versionLess("6.1.0-56", "6.1.0-9") {
		t.Fatal("版本比较不对")
	}
}

func TestScrub(t *testing.T) {
	got := Scrub("a "+priv+" b "+token+" c "+prefix+" d deadbeef", []string{"supersecretvalue"})
	if strings.Contains(got, priv) || strings.Contains(got, token) || strings.Contains(got, prefix) || !strings.Contains(got, "deadbeef") {
		t.Error(got)
	}
	if Scrub("x supersecretvalue y", []string{"supersecretvalue"}) != "x <已抹> y" {
		t.Error("原文没抹")
	}
}

// 106：Linux 上报告第一行的系统名从 OSRelease 读 PRETTY_NAME，读不到写「Linux」（金样本靠后一种，在哪台机器上出都一样）。
func TestHostOSReleaseHook(t *testing.T) {
	dir := t.TempDir()
	rel := filepath.Join(dir, "os-release")
	os.WriteFile(rel, []byte("NAME=\"Debian GNU/Linux\"\nPRETTY_NAME=\"Debian GNU/Linux 13 (trixie)\"\nID=debian\n"), 0o644)
	for path, want := range map[string]string{rel: "Debian GNU/Linux 13 (trixie)，", filepath.Join(dir, "none"): "  · Linux，"} {
		e := &Env{Paths: setup.DefaultPaths().Under(dir), Run: fakeRun, Version: "test", OS: "linux", OSRelease: path}
		var r report
		e.host(context.Background(), &r)
		if !strings.Contains(r.b.String(), want) {
			t.Errorf("%s：要有 %q：\n%s", path, want, r.b.String())
		}
	}
}

// 诊断和 moonsaged 用同一个判法：签过名的 wstunnel 对得上档案里的上游值；两个值都不是照旧报 ✗。
func TestProfileCheckSignedWstunnel(t *testing.T) {
	defer func(m map[string]string) { profile.SignedWstunnel = m }(profile.SignedWstunnel)
	bin := filepath.Join(t.TempDir(), "wstunnel")
	os.WriteFile(bin, []byte("signed"), 0o755)
	signed, err := profile.FileSHA256(bin)
	if err != nil {
		t.Fatal(err)
	}
	upstream := strings.Repeat("a1", 32)
	p, err := profile.Parse([]byte(strings.Replace(prof, `"sha256":{}`, `"sha256":{"`+runtime.GOOS+"-"+runtime.GOARCH+`":"`+upstream+`"}`, 1)))
	if err != nil {
		t.Fatal(err)
	}
	for _, c := range []struct {
		table map[string]string
		want  string
		bad   int
	}{
		{map[string]string{signed: upstream}, "✓ wstunnel 11.0.0 的 sha256 和档案对得上", 0},
		{nil, "✗ wstunnel 二进制 " + bin + " 的 sha256 和档案里的不一样", 1},
	} {
		profile.SignedWstunnel = c.table
		r := &report{}
		(&Env{}).profileCheck(r, daemon.Config{Wstunnel: bin}, p, time.Now())
		if out := r.b.String(); !strings.Contains(out, c.want) || r.bad != c.bad {
			t.Errorf("要 %q、✗ %d 处，得 %d 处：\n%s", c.want, c.bad, r.bad, out)
		}
	}
}
