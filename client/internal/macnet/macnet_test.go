package macnet

import (
	"context"
	"errors"
	"fmt"
	"net/netip"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
)

type fake struct {
	calls []string
	fail  map[string]error // 命令行（空格连起来）→ 返回的错误
	out   map[string]string
}

func (f *fake) run(_ context.Context, name string, args ...string) ([]byte, error) {
	line := strings.Join(append([]string{name}, args...), " ")
	f.calls = append(f.calls, line)
	return []byte(f.out[line]), f.fail[line]
}

func TestConfigure(t *testing.T) {
	f := &fake{}
	n := &Net{Run: f.run}
	err := n.Configure(context.Background(), "utun9", netip.MustParsePrefix("10.20.0.111/32"), 1280,
		[]netip.Prefix{netip.MustParsePrefix("10.20.0.5/24")})
	if err != nil {
		t.Fatal(err)
	}
	want := []string{
		"ifconfig utun9 inet 10.20.0.111 10.20.0.111 netmask 255.255.255.255 mtu 1280 up",
		"route -q -n add -inet 10.20.0.0/25 -interface utun9", // 网段规范成网络地址、拆成两半（盖过整段的黑洞）
		"route -q -n add -inet 10.20.0.128/25 -interface utun9",
	}
	if !reflect.DeepEqual(f.calls, want) {
		t.Fatalf("命令\n%q\n要\n%q", f.calls, want)
	}
}

// 同一网段已有路由（上次的 utun 号不同、没撤干净）：改成指向这张网卡
func TestConfigureRouteExists(t *testing.T) {
	add := "route -q -n add -inet 10.20.0.128/25 -interface utun9"
	f := &fake{fail: map[string]error{add: errors.New("route: writing to routing socket: File exists")}}
	n := &Net{Run: f.run}
	if err := n.Configure(context.Background(), "utun9", netip.MustParsePrefix("10.20.0.111/32"), 0,
		[]netip.Prefix{netip.MustParsePrefix("10.20.0.0/24")}); err != nil {
		t.Fatal(err)
	}
	last := f.calls[len(f.calls)-1]
	if last != "route -q -n change -inet 10.20.0.128/25 -interface utun9" {
		t.Fatalf("最后一条是 %q", last)
	}
	if strings.Contains(f.calls[0], "mtu") {
		t.Fatalf("没给 MTU 不该带 mtu：%q", f.calls[0])
	}
}

func TestConfigureRejectsIPv6(t *testing.T) {
	f := &fake{}
	n := &Net{Run: f.run}
	if err := n.Configure(context.Background(), "utun9", netip.MustParsePrefix("fd00::1/128"), 1280, nil); err == nil {
		t.Fatal("IPv6 地址应当报错")
	}
	if len(f.calls) != 0 {
		t.Fatalf("报错前不该跑命令：%q", f.calls)
	}
}

func TestParseRouteGet(t *testing.T) {
	// macOS 26 上 `route -n get default` 的样子（缩进、多余的行照原样）
	out := `   route to: default
destination: default
       mask: default
    gateway: 192.168.0.1
  interface: en0
      flags: <UP,GATEWAY,DONE,STATIC,PRCLONING,GLOBAL>
 recvpipe  sendpipe  ssthresh  rtt,msec    rttvar  hopcount      mtu     expire
       0         0         0         0         0         0      1500         0
`
	r := ParseRouteGet([]byte(out))
	if r.Iface != "en0" || r.Gateway != "192.168.0.1" {
		t.Fatalf("%+v", r)
	}
	// 直连到 utun 的网段：没有 gateway 那一行
	r = ParseRouteGet([]byte("   route to: 10.20.0.1\ndestination: 10.20.0.0\n       mask: 255.255.255.0\n  interface: utun9\n"))
	if r.Iface != "utun9" || r.Gateway != "" {
		t.Fatalf("%+v", r)
	}
}

func TestHalves(t *testing.T) {
	for in, want := range map[string]string{
		"10.20.0.0/24": "[10.20.0.0/25 10.20.0.128/25]",
		"10.20.0.5/24": "[10.20.0.0/25 10.20.0.128/25]",
		"10.0.0.0/8":   "[10.0.0.0/9 10.128.0.0/9]",
		"10.20.0.7/31": "[10.20.0.6/32 10.20.0.7/32]",
		"10.20.0.9/32": "[10.20.0.9/32]",
	} {
		if got := fmt.Sprint(halves(netip.MustParsePrefix(in))); got != want {
			t.Errorf("%s → %s，要 %s", in, got, want)
		}
	}
}

// route -n get -net 的几种回话（照 11-17 macOS 15.6.1 虚拟机里的样子）
const (
	getHole  = "destination: 10.20.0.0\n       mask: 255.255.255.0\n    gateway: 127.0.0.1\n  interface: lo0\n      flags: <UP,GATEWAY,DONE,STATIC,BLACKHOLE,PRCLONING>\n"
	getOther = "destination: 10.20.0.0\n       mask: 255.255.255.0\n  interface: utun7\n      flags: <UP,DONE,STATIC,PRCLONING>\n"
	getDef   = "   route to: 10.20.0.0\ndestination: default\n       mask: default\n    gateway: 192.168.104.2\n  interface: en0\n      flags: <UP,GATEWAY,DONE,STATIC,PRCLONING,GLOBAL>\n"
)

// Guard：这一段没有路由就加黑洞；已经是黑洞（自己的）不动；/32 不加（盖不过）。
func TestGuard(t *testing.T) {
	get, add := "route -n get -net 10.20.0.0/24", "route -q -n add -inet 10.20.0.0/24 127.0.0.1 -blackhole"
	f := &fake{out: map[string]string{get: getDef}}
	n := &Net{Run: f.run}
	if err := n.Guard(context.Background(), []netip.Prefix{netip.MustParsePrefix("10.20.0.1/24"), netip.MustParsePrefix("10.20.0.9/32")}); err != nil {
		t.Fatal(err)
	}
	if !reflect.DeepEqual(f.calls, []string{get, add}) {
		t.Fatalf("%q", f.calls)
	}
	f = &fake{out: map[string]string{get: getHole}}
	if err := (&Net{Run: f.run}).Guard(context.Background(), []netip.Prefix{netip.MustParsePrefix("10.20.0.0/24")}); err != nil || !reflect.DeepEqual(f.calls, []string{get}) {
		t.Fatalf("已经是黑洞不动：%v %q", err, f.calls)
	}
}

// 加的时候报 File exists（这一段已有路由，route get 没给出整段）：不算失败、不改它，网卡照起（升级时黑洞已经在）。
func TestGuardFileExists(t *testing.T) {
	get, add := "route -n get -net 10.20.0.0/24", "route -q -n add -inet 10.20.0.0/24 127.0.0.1 -blackhole"
	f := &fake{out: map[string]string{get: getDef}, fail: map[string]error{add: errors.New("route: writing to routing socket: File exists")}}
	if err := (&Net{Run: f.run}).Guard(context.Background(), []netip.Prefix{netip.MustParsePrefix("10.20.0.0/24")}); err != nil {
		t.Fatal(err)
	}
	if !reflect.DeepEqual(f.calls, []string{get, add}) {
		t.Fatalf("不改已有的：%q", f.calls)
	}
}

// K10（Z8b 方案 D12）：这一段被别人的路由占着（比如 AmneziaWG App 指向它的 utun），不改它、报出来是哪张网卡；
// 卸载时只撤黑洞（自己的），别人的照留。
func TestGuardTaken(t *testing.T) {
	get := "route -n get -net 10.20.0.0/24"
	f := &fake{out: map[string]string{get: getOther}}
	n := &Net{Run: f.run}
	err := n.Guard(context.Background(), []netip.Prefix{netip.MustParsePrefix("10.20.0.0/24")})
	var tk *Taken
	if !errors.As(err, &tk) || tk.Iface != "utun7" || !strings.Contains(err.Error(), "10.20.0.0/24 被 utun7 上的路由占着") {
		t.Fatalf("要报被占着：%v", err)
	}
	if !reflect.DeepEqual(f.calls, []string{get}) {
		t.Fatalf("别人的路由不能改：%q", f.calls)
	}
	f.calls = nil
	done, failed := n.Unguard(context.Background(), []netip.Prefix{netip.MustParsePrefix("10.20.0.0/24")})
	if len(done) != 0 || !errors.As(failed[netip.MustParsePrefix("10.20.0.0/24")], &tk) || !reflect.DeepEqual(f.calls, []string{get}) {
		t.Fatalf("卸载时别人的不撤：%v %v %q", done, failed, f.calls)
	}
}

// Unguard：是黑洞才删；本来就没有的算撤掉了；撤不掉照实报。
func TestUnguard(t *testing.T) {
	get := func(c string) string { return "route -n get -net " + c }
	del := func(c string) string { return "route -q -n delete -inet " + c + " 127.0.0.1" }
	hole30 := strings.ReplaceAll(getHole, "10.20.0.0", "10.30.0.0")
	f := &fake{out: map[string]string{get("10.20.0.0/24"): getHole, get("10.30.0.0/24"): hole30, get("10.40.0.0/24"): getDef},
		fail: map[string]error{del("10.30.0.0/24"): errors.New("route delete：exit status 1（route: writing to routing socket: Operation not permitted）")}}
	done, failed := (&Net{Run: f.run}).Unguard(context.Background(),
		[]netip.Prefix{netip.MustParsePrefix("10.20.0.0/24"), netip.MustParsePrefix("10.30.0.0/24"), netip.MustParsePrefix("10.40.0.0/24")})
	if fmt.Sprint(done) != "[10.20.0.0/24 10.40.0.0/24]" || len(failed) != 1 || failed[netip.MustParsePrefix("10.30.0.0/24")] == nil {
		t.Fatalf("撤掉的 %v，撤不掉的 %v", done, failed)
	}
	if strings.Contains(strings.Join(f.calls, "|"), del("10.40.0.0/24")) {
		t.Fatalf("没有的不删：%q", f.calls)
	}
}

// Guarded：照 11-17 在 macOS 15.6.1 虚拟机里 `route -n get -net` 的输出。这一段没有黑洞时它给的是默认路由，要认得出来。
func TestGuarded(t *testing.T) {
	hole := "destination: 10.99.0.0\n       mask: 255.255.255.0\n    gateway: 127.0.0.1\n  interface: lo0\n      flags: <UP,GATEWAY,DONE,STATIC,BLACKHOLE,PRCLONING>\n"
	half := "destination: 10.99.0.0\n       mask: 255.255.255.128\n  interface: utun4\n      flags: <UP,DONE,STATIC,PRCLONING>\n"
	def := "   route to: 10.99.0.0\ndestination: default\n       mask: default\n    gateway: 192.168.104.2\n  interface: en0\n      flags: <UP,GATEWAY,DONE,STATIC,PRCLONING,GLOBAL>\n"
	cmd := "route -n get -net 10.99.0.0/24"
	for _, c := range []struct {
		name, out string
		want      bool
	}{{"黑洞在", hole, true}, {"只有半段", half, false}, {"给的是默认路由", def, false},
		{"掩码是 IPv6 的写法（不该 panic）", strings.Replace(hole, "255.255.255.0", "ffff:ffff::", 1), false}} {
		f := &fake{out: map[string]string{cmd: c.out}}
		got, err := (&Net{Run: f.run}).Guarded(context.Background(), netip.MustParsePrefix("10.99.0.5/24"))
		if err != nil || got != c.want {
			t.Errorf("%s：%v %v", c.name, got, err)
		}
	}
}

// 审查低：黑洞台账。Guard 记下自己加的（已经在的不记）；卸载只撤网关是 127.0.0.1、台账里记着的，撤完台账空了就删掉；
// 没记的黑洞（别人加的）照留；没有台账（旧版本装的）退回老判法。撤到一半台账空了，后面的照样按台账判。
func TestGuardLedger(t *testing.T) {
	get := func(c string) string { return "route -n get -net " + c }
	del := func(c string) string { return "route -q -n delete -inet " + c + " 127.0.0.1" }
	hole := func(c string) string { return strings.ReplaceAll(getHole, "10.20.0.0", strings.TrimSuffix(c, "/24")) }
	led := filepath.Join(t.TempDir(), "run", LedgerName) // 控制口目录还没建
	f := &fake{out: map[string]string{get("10.20.0.0/24"): getDef, get("10.30.0.0/24"): hole("10.30.0.0/24")}}
	n := &Net{Run: f.run, Ledger: led}
	if err := n.Guard(context.Background(), []netip.Prefix{netip.MustParsePrefix("10.20.0.0/24"), netip.MustParsePrefix("10.30.0.0/24")}); err != nil {
		t.Fatal(err)
	}
	if b, _ := os.ReadFile(led); string(b) != "10.20.0.0/24\n" {
		t.Fatalf("只记自己加的：%q", b)
	}
	// 卸载：10.20 是自己的；10.30 的黑洞不是自己加的；10.40 的黑洞网关不是 127.0.0.1
	f = &fake{out: map[string]string{get("10.20.0.0/24"): getHole, get("10.30.0.0/24"): hole("10.30.0.0/24"),
		get("10.40.0.0/24"): strings.ReplaceAll(hole("10.40.0.0/24"), "127.0.0.1", "10.0.0.1")}}
	n.Run = f.run
	done, failed := n.Unguard(context.Background(), []netip.Prefix{netip.MustParsePrefix("10.20.0.0/24"),
		netip.MustParsePrefix("10.30.0.0/24"), netip.MustParsePrefix("10.40.0.0/24")})
	var tk *Taken
	if fmt.Sprint(done) != "[10.20.0.0/24]" || !errors.As(failed[netip.MustParsePrefix("10.30.0.0/24")], &tk) ||
		!errors.As(failed[netip.MustParsePrefix("10.40.0.0/24")], &tk) {
		t.Fatalf("撤掉的 %v，没撤的 %v", done, failed)
	}
	calls := strings.Join(f.calls, "|")
	if !strings.Contains(calls, del("10.20.0.0/24")) || strings.Contains(calls, del("10.30.0.0/24")) || strings.Contains(calls, del("10.40.0.0/24")) {
		t.Fatalf("%q", f.calls)
	}
	if _, err := os.Stat(led); !os.IsNotExist(err) {
		t.Fatalf("台账空了要删掉：%v", err)
	}
	// 没有台账：退回老判法，网关是 127.0.0.1 的黑洞就撤
	f = &fake{out: map[string]string{get("10.30.0.0/24"): hole("10.30.0.0/24")}}
	n.Run = f.run
	if done, _ := n.Unguard(context.Background(), []netip.Prefix{netip.MustParsePrefix("10.30.0.0/24")}); fmt.Sprint(done) != "[10.30.0.0/24]" {
		t.Fatalf("没有台账退回老判法：%v %q", done, f.calls)
	}
}
