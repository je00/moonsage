package daemon

import (
	"net"
	"net/netip"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"moonsage/client/internal/awgemb"
	"moonsage/client/internal/direct/punch"
)

// TestAwg1ConfPath：awg1 的私钥、混淆参数、地址、MTU 都取 awg0 的配置（D10），这里定从哪个文件取。
func TestAwg1ConfPath(t *testing.T) {
	cases := []struct {
		c    Config
		goos string
		want string
	}{
		{Config{AWGConf: "/Library/Application Support/MoonSage/awg0.conf"}, "darwin", "/Library/Application Support/MoonSage/awg0.conf"},
		{Config{Interface: "awg0", AWGQuick: "/root/z13c4/a/awg0.conf"}, "linux", "/root/z13c4/a/awg0.conf"},
		{Config{Interface: "moonsage"}, "linux", "/etc/amnezia/amneziawg/moonsage.conf"},
		{Config{Interface: "moonsage", AWGQuick: "moonsage"}, "linux", "/etc/amnezia/amneziawg/moonsage.conf"},
		{Config{Interface: "awg0"}, "linux", "/etc/amnezia/amneziawg/awg0.conf"},
		{Config{}, "linux", "/etc/amnezia/amneziawg/awg0.conf"},
	}
	for i, x := range cases {
		got, err := awg1ConfPath(x.c, x.goos)
		if err != nil || got != x.want {
			t.Errorf("%d：%q %v，要 %q", i, got, err, x.want)
		}
	}
	if _, err := awg1ConfPath(Config{}, "darwin"); err == nil {
		t.Error("macOS 上没有 awg_conf 该说建不了")
	}
}

// TestLooseKeeper（I3，主线 11-18）：awg1 建着时 awg0 的 rp_filter 设成 2，拆了改回原来的；awg0 重建（值回默认、网卡号变了）以后
// 照新网卡补上；本来就是 2 的不动；读不到（awg0 不在）不报错。标记（0600）带原值、开机号、网卡号：被 kill -9 以后重启照它改回；
// 重启过、awg0 换了网卡的不照它改回；读不懂的记一行、删掉、不碰值；没有标记的不碰。
func TestLooseKeeper(t *testing.T) {
	dir := t.TempDir()
	p, orig := filepath.Join(dir, "rp_filter"), filepath.Join(dir, "awg0-rp_filter.orig")
	get := func() string { b, _ := os.ReadFile(p); return strings.TrimSpace(string(b)) }
	boot, idx := "boot-1", "7"
	ident := func() (string, string) { return boot, idx }
	var logs []string
	k := looseKeeper(p, orig, "awg0", ident, func(s string) { logs = append(logs, s) })
	k(true) // 文件不在：不出错
	os.WriteFile(p, []byte("1\n"), 0o644)
	k(false)
	if get() != "1" {
		t.Fatal("没有 awg1：不碰")
	}
	k(true)
	if get() != "2" {
		t.Fatal("有 awg1：设成 2")
	}
	if fi, err := os.Stat(orig); err != nil || fi.Mode().Perm() != 0o600 {
		t.Fatalf("标记 0600：%v %v", fi, err)
	}
	if b, _ := os.ReadFile(orig); strings.TrimSpace(string(b)) != "orig=1 boot=boot-1 ifindex=7" {
		t.Fatalf("标记带原值、开机号、网卡号：%q", b)
	}
	if left, _ := filepath.Glob(filepath.Join(dir, ".*.tmp")); len(left) != 0 {
		t.Fatalf("先写临时文件再改名，不留临时文件：%v", left)
	}
	// awg0 被 awg-quick 重建：新网卡号、值回默认 0：照新网卡补上，标记换成新的原值
	idx = "9"
	os.WriteFile(p, []byte("0\n"), 0o644)
	k(true)
	k(true)
	if b, _ := os.ReadFile(orig); get() != "2" || strings.TrimSpace(string(b)) != "orig=0 boot=boot-1 ifindex=9" {
		t.Fatalf("重建以后补上、标记跟着换：%s %q", get(), b)
	}
	if n := len(logs); n != 2 || !strings.Contains(logs[1], "补回 2") {
		t.Fatalf("设一次、补一次，各记一行，不刷屏：%q", logs)
	}
	k(false)
	if _, err := os.Stat(orig); get() != "0" || err == nil {
		t.Fatalf("拆了改回、删标记：%s %v", get(), err)
	}
	// 本来就是 2：拆了也不改
	k(true)
	k(false)
	if get() != "0" {
		t.Fatal("上一段改回的是 0")
	}
	os.WriteFile(p, []byte("2\n"), 0o644)
	k(true)
	k(false)
	if get() != "2" {
		t.Fatal("本来就是 2：拆了也不改")
	}
	// 被 kill -9：设成 2 以后进程没了，重启的进程（新的 keeper）照标记改回
	os.WriteFile(p, []byte("1\n"), 0o644)
	k(true)
	looseKeeper(p, orig, "awg0", ident, func(string) {})(false)
	if get() != "1" {
		t.Fatalf("重启以后照标记改回：%s", get())
	}
	// 重启过（开机号变了）：awg0 是新的，值是它自己的（这里故意留成 2），不照标记改回，删标记
	k(true)
	boot = "boot-2"
	looseKeeper(p, orig, "awg0", ident, func(string) {})(false)
	if _, err := os.Stat(orig); get() != "2" || err == nil {
		t.Fatalf("重启过：不碰值、删标记：%s %v", get(), err)
	}
	// awg0 换了网卡（网卡号变了）：同上
	os.WriteFile(p, []byte("1\n"), 0o644)
	k(true)
	idx = "11"
	os.WriteFile(p, []byte("2\n"), 0o644)
	looseKeeper(p, orig, "awg0", ident, func(string) {})(false)
	if _, err := os.Stat(orig); get() != "2" || err == nil {
		t.Fatalf("换了网卡：不碰值、删标记：%s %v", get(), err)
	}
	// 标记读不懂：记一行、删掉、不碰值
	for _, bad := range []string{"orig=7 boot=boot-2 ifindex=11", "1", "garbage"} {
		os.WriteFile(orig, []byte(bad+"\n"), 0o600)
		var l []string
		looseKeeper(p, orig, "awg0", ident, func(s string) { l = append(l, s) })(false)
		if _, err := os.Stat(orig); get() != "2" || err == nil || len(l) != 1 {
			t.Fatalf("%q 读不懂：记一行、删标记、不碰值：%s %v %q", bad, get(), err, l)
		}
	}
	// 没有标记、值是 2（别人设的）：拆了也不碰
	looseKeeper(p, orig, "awg0", ident, func(string) {})(false)
	if get() != "2" {
		t.Fatal("不是自己改的不碰")
	}
}

// TestAwg1DevCloseShutsPunch（Z13d 审查第 9 问）：拆 awg1 一定关掉收发层的打洞套接字。漏了的话对端还在回探测、awg1 已经没了，
// 那个方向就一直不通（最严重那一类）。
func TestAwg1DevCloseShutsPunch(t *testing.T) {
	b := punch.New(punch.Config{})
	o, err := b.Start(netip.MustParseAddr("10.20.0.103"), []netip.Addr{netip.MustParseAddr("127.0.0.1")}, nil)
	if err != nil {
		t.Fatal(err)
	}
	a := &awg1Dev{p: &awgemb.Peers{}, b: b}
	a.Close()
	l, err := net.ListenUDP("udp4", net.UDPAddrFromAddrPort(o.Cands[0]))
	if err != nil {
		t.Fatalf("拆了 awg1，打洞套接字还占着 %v：%v", o.Cands[0], err)
	}
	l.Close()
	if _, err := b.Start(netip.MustParseAddr("10.20.0.103"), []netip.Addr{netip.MustParseAddr("127.0.0.1")}, nil); err == nil {
		t.Fatal("拆了以后不该再开")
	}
}
