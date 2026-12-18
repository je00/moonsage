package setup

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"

	"moonsage/client/internal/hostsfile"
)

// macWorld：DarwinPaths 挪到临时目录，面板下载的两份配置放在「下载目录」，命令换成假的。
type macWorld struct {
	root, dl    string
	p           Paths
	cmds        []string
	ifconfig    string // 假 ifconfig 的输出
	oldThrottle bool
	exitTimeout string
	loaded      bool   // launchd 里有没有 moonsaged
	linger      int    // bootout 以后 launchd 里还挂着几次（launchctl print 还答 running），这时 bootstrap 报错
	failRoute   bool   // route delete 报错
	routeGet    string // route -n get -net 那一段的回话；默认是 moonsaged 加的黑洞（Z8b 方案 D12：卸载先核是不是自己的）
	left        int
	stuck       bool // bootout 以后 moonsaged 一直不退（pgrep 一直答得出）
	out         bytes.Buffer
	files       map[string][]byte
}

func newMacWorld(t *testing.T) *macWorld {
	w := &macWorld{root: t.TempDir(), exitTimeout: "5", files: map[string][]byte{},
		ifconfig: "lo0: flags=8049<UP,LOOPBACK,RUNNING,MULTICAST> mtu 16384\n\tinet 127.0.0.1 netmask 0xff000000\n" +
			"utun1024: flags=8051<UP,POINTOPOINT,RUNNING,MULTICAST> mtu 1500\n\tinet 198.18.0.1 --> 198.18.0.1 netmask 0xffff0000\n"}
	w.p = DarwinPaths().Under(w.root)
	w.dl = filepath.Join(w.root, "Downloads")
	os.MkdirAll(w.dl, 0o755)
	for _, op := range []string{"main", "backup1"} {
		ep := map[string]string{"main": "198.18.0.2:51820", "backup1": "198.18.0.2:51821"}[op]
		path := filepath.Join(w.dl, "macbook-"+op+".conf")
		os.WriteFile(path, []byte(conf(ep)), 0o600)
		w.files[path], _ = os.ReadFile(path)
	}
	os.MkdirAll(filepath.Dir(w.p.Hosts), 0o755)
	os.WriteFile(w.p.Hosts, []byte("127.0.0.1 localhost\n"), 0o644)
	for _, b := range []string{w.p.Bin, w.p.Sbin, w.p.Wstunnel()} {
		os.MkdirAll(filepath.Dir(b), 0o755)
		os.WriteFile(b, []byte("bin"), 0o755)
	}
	return w
}

func (w *macWorld) run(_ context.Context, name string, args ...string) ([]byte, error) {
	w.cmds = append(w.cmds, name+" "+strings.Join(args, " "))
	switch {
	case name == "ifconfig":
		return []byte(w.ifconfig), nil
	case name == "route" && w.failRoute && strings.Contains(strings.Join(args, " "), "delete"):
		return nil, errors.New("route delete：exit status 1（route: writing to routing socket: Operation not permitted）")
	case name == "route" && len(args) > 2 && args[1] == "get":
		if w.routeGet != "" {
			return []byte(w.routeGet), nil
		}
		return []byte("destination: 10.99.0.0\n       mask: 255.255.255.0\n    gateway: 127.0.0.1\n  interface: lo0\n      flags: <UP,GATEWAY,DONE,STATIC,BLACKHOLE,PRCLONING>\n"), nil
	case name == "launchctl" && args[0] == "bootstrap":
		if w.left > 0 {
			return nil, errors.New("Bootstrap failed: 5: Input/output error")
		}
		w.loaded = true
	case name == "launchctl" && args[0] == "bootout":
		w.loaded, w.left = false, w.linger
	case name == "pgrep" && w.stuck:
		return []byte("4321\n"), nil
	case name == "launchctl" && args[0] == "print":
		if w.left > 0 {
			w.left--
			return []byte("state = running\n"), nil
		}
		if !w.loaded {
			return nil, os.ErrNotExist
		}
		minimum := "2"
		if w.oldThrottle {
			minimum = "10"
		}
		return []byte("exit timeout = " + w.exitTimeout + "\nstate = running\n\tpid = " + strconv.Itoa(os.Getpid()) +
			"\npath = " + w.p.Plist() + "\nprogram = " + w.p.Sbin + "\nminimum runtime = " + minimum +
			"\nspawn type = interactive (4)\nstdout path = /dev/null\nstderr path = " + filepath.Join(w.p.State, "stderr.log") +
			"\nproperties = keepalive | runatload | inferred program\n"), nil
	}
	return nil, nil
}

func (w *macWorld) env(connect bool) *Env {
	return &Env{Paths: w.p, Run: w.run, Out: &w.out,
		Connected: func(ctx context.Context, d time.Duration) (bool, string) {
			if !connect {
				return false, "还没握手"
			}
			lines, _ := hostsfile.Entries(map[string]string{"vps.z4.test": "10.99.0.1"})
			hostsfile.Apply(w.p.Hosts, lines) // 装好的 moonsaged 会写 hosts 那一段
			return true, "UDP 主入口"
		},
		Logs: func() []string { return []string{"一行日志"} }}
}

func (w *macWorld) opts(t *testing.T) ImportOpts {
	p := filepath.Join(w.root, "profile.json")
	os.WriteFile(p, signedProfileFile(profileJSON(pub)), 0o600)
	return ImportOpts{ProfileFile: p, SearchDirs: []string{w.dl}, Version: "test"}
}

func TestMacImportThenUninstall(t *testing.T) {
	w := newMacWorld(t)
	ctx := context.Background()
	if err := MacImport(ctx, w.env(true), w.opts(t)); err != nil {
		t.Fatalf("%v\n%s", err, w.out.String())
	}
	merged, _ := os.ReadFile(w.p.Conf())
	if !strings.Contains(string(merged), "Endpoint = 127.0.0.1:51900") || !strings.HasPrefix(w.p.Conf(), w.p.AWGDir) {
		t.Errorf("合成的配置 %s：\n%s", w.p.Conf(), merged)
	}
	if fi, _ := os.Stat(w.p.AWGDir); fi.Mode().Perm() != 0o700 {
		t.Errorf("放私钥的目录权限 %v", fi.Mode().Perm())
	}
	if fi, _ := os.Stat(w.p.Etc); fi.Mode().Perm() != 0o755 {
		t.Errorf("/etc/moonsage 权限 %v（不该跟着收成 0700）", fi.Mode().Perm())
	}
	var cfg map[string]any
	b, _ := os.ReadFile(w.p.Config())
	json.Unmarshal(b, &cfg)
	if cfg["interface"] != MacIface || cfg["awg_conf"] != w.p.Conf() || cfg["state_dir"] != w.p.State || cfg["socket"] != w.p.Socket() {
		t.Errorf("moonsaged.json：%s", b)
	}
	if b, _ := os.ReadFile(w.p.Plist()); !strings.Contains(string(b), w.p.Sbin) {
		t.Errorf("launchd 配置：%s", b)
	}
	if !w.loaded {
		t.Errorf("没 launchctl bootstrap：%q", w.cmds)
	}
	if err := MacImport(ctx, w.env(true), w.opts(t)); err == nil || !strings.Contains(err.Error(), "已经装过") {
		t.Errorf("装两遍：%v", err)
	}

	// 装好的 moonsaged 跑起来会建控制口的目录、留下套接字（被 kill -9 时）
	os.MkdirAll(w.p.Run, 0o755)
	os.WriteFile(w.p.Socket(), nil, 0o660)
	w.out.Reset()
	if err := MacUninstall(ctx, w.env(true), UninstallOpts{}); err != nil {
		t.Fatalf("%v\n%s", err, w.out.String())
	}
	if w.loaded {
		t.Error("卸载后 launchd 里还有")
	}
	if !strings.Contains(strings.Join(w.cmds, "\n"), "route -q -n delete -inet 10.99.0.0/24 127.0.0.1") {
		t.Errorf("卸载没撤黑洞路由：%q", w.cmds)
	}
	for path, want := range w.files {
		if got, _ := os.ReadFile(path); !bytes.Equal(got, want) {
			t.Errorf("%s 变了", path)
		}
	}
	if got, _ := os.ReadFile(w.p.Hosts); string(got) != "127.0.0.1 localhost\n" {
		t.Errorf("hosts：%q", got)
	}
	for _, f := range []string{w.p.Conf(), w.p.Config(), w.p.Plist(), w.p.State, w.p.Etc, w.p.Sbin, w.p.Run} {
		if exists(f) {
			t.Errorf("%s 还在", f)
		}
	}
}

// 卸载时 AWG 配置已经没了：照清单里记的网段撤黑洞；撤不掉照实报（审查低 5）
func TestMacUninstallUnguardsWithoutConf(t *testing.T) {
	w := newMacWorld(t)
	ctx := context.Background()
	if err := MacImport(ctx, w.env(true), w.opts(t)); err != nil {
		t.Fatalf("%v\n%s", err, w.out.String())
	}
	os.Remove(w.p.Conf())
	w.cmds = nil
	if err := MacUninstall(ctx, w.env(true), UninstallOpts{}); err != nil {
		t.Fatalf("%v\n%s", err, w.out.String())
	}
	if !strings.Contains(strings.Join(w.cmds, "\n"), "route -q -n delete -inet 10.99.0.0/24 127.0.0.1") ||
		!strings.Contains(w.out.String(), "安装清单") {
		t.Fatalf("没照清单撤黑洞：%q\n%s", w.cmds, w.out.String())
	}

	w = newMacWorld(t)
	if err := MacImport(ctx, w.env(true), w.opts(t)); err != nil {
		t.Fatal(err)
	}
	w.failRoute = true
	w.out.Reset()
	err := MacUninstall(ctx, w.env(true), UninstallOpts{})
	if err == nil || !strings.Contains(w.out.String(), "撤不掉黑洞路由 10.99.0.0/24") || strings.Contains(w.out.String(), "撤了内网网段") {
		t.Fatalf("撤不掉要照实说：%v\n%s", err, w.out.String())
	}
}

// AmneziaWG App 的隧道开着（同一个节点的地址已经在别的 utun 上）：不装，什么都不写
func TestMacImportRefusesWhenAppTunnelUp(t *testing.T) {
	w := newMacWorld(t)
	w.ifconfig += "utun6: flags=8051<UP,POINTOPOINT,RUNNING,MULTICAST> mtu 1280\n\tinet 10.99.0.2 --> 10.99.0.2 netmask 0xffffffff\n"
	err := MacImport(context.Background(), w.env(true), w.opts(t))
	if err == nil || !strings.Contains(err.Error(), "AmneziaWG App") || !strings.Contains(err.Error(), "utun6") {
		t.Fatalf("应当拒装：%v", err)
	}
	if exists(w.p.Manifest()) || exists(w.p.Config()) || w.loaded {
		t.Fatal("拒装时不该写任何东西")
	}
}

// 没连上：退回原样（二进制留着，好再试）
func TestMacImportRollsBackWhenNotConnected(t *testing.T) {
	w := newMacWorld(t)
	err := MacImport(context.Background(), w.env(false), w.opts(t))
	if err == nil {
		t.Fatal("没连上应当报错")
	}
	if w.loaded || exists(w.p.Conf()) || exists(w.p.Plist()) || exists(w.p.State) {
		t.Fatalf("没退回干净：loaded=%v\n%s", w.loaded, w.out.String())
	}
	if !exists(w.p.Sbin) {
		t.Fatal("二进制不该删（好再试）")
	}
}

func TestAddressOn(t *testing.T) {
	out := "en0: flags=8863<UP> mtu 1500\n\tinet 192.168.0.110 netmask 0xffffff00 broadcast 192.168.0.255\n" +
		"utun6: flags=8051<UP> mtu 1280\n\tinet 10.20.0.111 --> 10.20.0.111 netmask 0xffffffff\n" +
		"utun4: flags=8051<UP> mtu 1280\n\tinet 10.20.0.111 --> 10.20.0.111 netmask 0xffffffff\n"
	if got := AddressOn([]byte(out), "10.20.0.111", "utun4"); len(got) != 1 || got[0] != "utun6" {
		t.Fatalf("%q（自己那张 utun4 不算）", got)
	}
}

// 升级：只换程序才 kickstart -k；变了（旧版本写的）重写、bootout 再 bootstrap。没装过不动。
func TestMacRefresh(t *testing.T) {
	old := launchdPoll
	launchdPoll = time.Millisecond
	t.Cleanup(func() { launchdPoll = old })
	w := newMacWorld(t)
	ctx := context.Background()
	if err := MacRefresh(ctx, w.env(true)); err == nil || !strings.Contains(err.Error(), "没装过") {
		t.Fatalf("没装过：%v", err)
	}
	if err := MacImport(ctx, w.env(true), w.opts(t)); err != nil {
		t.Fatalf("%v\n%s", err, w.out.String())
	}
	recordLaunch(t, w.p, w.p.Plist())
	w.cmds = nil
	if err := MacRefresh(ctx, w.env(true)); err != nil || strings.Join(w.cmds, "|") != "launchctl print system/"+LaunchdLabel {
		t.Fatalf("重复升级不应重启：%v %v", err, w.cmds)
	}
	os.WriteFile(w.p.Sbin, []byte("new"), 0o755)
	w.cmds = nil
	if err := MacRefresh(ctx, w.env(true)); err != nil {
		t.Fatal(err)
	}
	if !strings.HasSuffix(strings.Join(w.cmds, "|"), "|launchctl kickstart -k system/"+LaunchdLabel) {
		t.Errorf("配置没变：%q", w.cmds)
	}
	os.WriteFile(w.p.Plist(), []byte("<plist>旧的</plist>"), 0o644)
	w.cmds = nil
	if err := MacRefresh(ctx, w.env(true)); err != nil {
		t.Fatal(err)
	}
	if b, _ := os.ReadFile(w.p.Plist()); string(b) != LaunchdPlist(w.p) {
		t.Errorf("launchd 配置没重写：%s", b)
	}
	if !strings.HasPrefix(strings.Join(w.cmds, "|"), "launchctl bootout system/"+LaunchdLabel+"|launchctl print") ||
		w.cmds[len(w.cmds)-1] != "launchctl bootstrap system "+w.p.Plist() || !w.loaded {
		t.Errorf("配置变了：%q", w.cmds)
	}
	// 审查中 1：bootout 返回时旧服务还挂着，要等它没了再 bootstrap，不然报「5: Input/output error」、服务没载上
	os.WriteFile(w.p.Plist(), []byte("<plist>旧的</plist>"), 0o644)
	w.cmds, w.linger = nil, 3
	if err := MacRefresh(ctx, w.env(true)); err != nil {
		t.Fatalf("旧服务退得慢时升级失败：%v（%q）", err, w.cmds)
	}
	if !w.loaded || strings.Count(strings.Join(w.cmds, "|"), "launchctl bootstrap") != 1 {
		t.Errorf("应当等旧的退了再 bootstrap 一次：%q", w.cmds)
	}
}

// K9（Z8b）：卸载撤断网保护留下的：anchor 里的规则、自己拿的 pf 令牌、手写例外表；
// 内网那一段是别人的路由时（方案 D12）不撤，照实说留下了。
func TestMacUninstallKillswitch(t *testing.T) {
	w := newMacWorld(t)
	ctx := context.Background()
	if err := MacImport(ctx, w.env(true), w.opts(t)); err != nil {
		t.Fatalf("%v\n%s", err, w.out.String())
	}
	os.WriteFile(filepath.Join(w.p.State, "killswitch.json"), []byte(`{"enabled":true,"pf_tokens":["tokA","tokB"]}`), 0o600)
	os.WriteFile(w.p.KillswitchAllow(), []byte("www.moonsage.test 2222 203.0.113.10\n"), 0o644)
	w.routeGet = "destination: 10.99.0.0\n       mask: 255.255.255.0\n  interface: utun7\n      flags: <UP,DONE,STATIC,PRCLONING>\n"
	w.cmds = nil
	if err := MacUninstall(ctx, w.env(true), UninstallOpts{}); err == nil {
		t.Fatalf("留下了别人的路由要照实报：\n%s", w.out.String())
	}
	cmds := strings.Join(w.cmds, "\n")
	// 只清自己 anchor 里的规则和表：-F all 带 -a 也会清全局的状态表，掐掉这台机器所有连接
	for _, want := range []string{"pfctl -q -a com.apple/100.moonsage -F rules", "pfctl -q -a com.apple/100.moonsage -F Tables", "pfctl -q -X tokA", "pfctl -q -X tokB"} {
		if !strings.Contains(cmds, want) {
			t.Errorf("卸载要跑 %s：%q", want, w.cmds)
		}
	}
	if strings.Contains(cmds, "route -q -n delete -inet 10.99.0.0/24") || !strings.Contains(w.out.String(), "utun7") {
		t.Errorf("别人的路由不撤、要说清：%q\n%s", w.cmds, w.out.String())
	}
	if exists(w.p.KillswitchAllow()) || exists(w.p.Etc) {
		t.Errorf("手写例外表、/etc/moonsage 要删掉")
	}
}

// Z8b 审查待核5：bootout 等了 15 秒 moonsaged 还没退，卸载停下、什么都不删（它还在跑：撤了的它又加回来），照实说；
// 升级也不接着 bootstrap（两个一起跑抢同一张网卡）。
func TestMacUninstallStopsWhenDaemonStuck(t *testing.T) {
	old := launchdPoll
	launchdPoll = time.Millisecond
	t.Cleanup(func() { launchdPoll = old })
	w := newMacWorld(t)
	ctx := context.Background()
	if err := MacImport(ctx, w.env(true), w.opts(t)); err != nil {
		t.Fatalf("%v\n%s", err, w.out.String())
	}
	w.stuck, w.cmds = true, nil
	err := MacUninstall(ctx, w.env(true), UninstallOpts{})
	if err == nil || !strings.Contains(err.Error(), "还没退") || !strings.Contains(err.Error(), "什么都没删") {
		t.Fatalf("要停下、照实说：%v", err)
	}
	for _, c := range w.cmds {
		if strings.HasPrefix(c, "route") || strings.HasPrefix(c, "pfctl") {
			t.Errorf("它还在跑，不该动路由、pf：%s", c)
		}
	}
	for _, f := range []string{w.p.Conf(), w.p.Manifest(), w.p.Plist(), w.p.Etc} {
		if !exists(f) {
			t.Errorf("什么都不删：%s 没了", f)
		}
	}
	os.WriteFile(w.p.Plist(), []byte("旧的"), 0o644) // launchd 配置变了：升级走 bootout 再 bootstrap
	w.cmds = nil
	if err := MacRefresh(ctx, w.env(true)); err == nil || !strings.Contains(err.Error(), "还没退") || strings.Contains(strings.Join(w.cmds, "|"), "bootstrap") {
		t.Fatalf("升级时旧的没退，不接着载入：%v %q", err, w.cmds)
	}
}
