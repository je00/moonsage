package daemon

// 真世界（RealWorld）接的是真东西：这里用假的 awg、awg-quick（同 v9 测试的假 docker，按命令改状态、记下调用）、
// 本机回环上真的中转、测试二进制自己当的假 wstunnel，核两种做法下每个动作发出去的命令和顺序
// （v9 测试里断言的那几条：重拉后先重启 wstunnel 再把 endpoint 设成 TCP、设 TCP 后马上发包、换端口和改对端地址一条命令……）。

import (
	"context"
	"encoding/json"
	"fmt"
	"net"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"moonsage/client/internal/asadmin"
	"moonsage/client/internal/awgext"
	"moonsage/client/internal/ctl"
	"moonsage/client/internal/homelan"
	"moonsage/client/internal/machine"
	"moonsage/client/internal/profile"
	"moonsage/client/internal/relay"
	"moonsage/client/internal/wst"
)

// 测试二进制自己当假的 wstunnel（参数第一个是 client 时）：在 -L 的本地口上听 UDP，一直等着。
func TestMain(m *testing.M) {
	if len(os.Args) > 1 && os.Args[1] == "client" {
		for i, a := range os.Args {
			if a == "-L" && i+1 < len(os.Args) {
				f := strings.SplitN(strings.TrimPrefix(os.Args[i+1], "udp://"), ":", 3)
				c, err := net.ListenPacket("udp4", f[0]+":"+f[1])
				if err != nil {
					os.Exit(2)
				}
				defer c.Close()
			}
		}
		time.Sleep(time.Hour)
		return
	}
	os.Exit(m.Run())
}

const vpsPK = "VPSPUBKEY0000000000000000000000000000000000="

// fakeAWG 是假的 awg、awg-quick：一张网卡、一个 peer；awg-quick up 读回配置文件里的 Endpoint。
type fakeAWG struct {
	mu     sync.Mutex
	confEP string // 配置文件里的 Endpoint
	ep     string
	port   int
	hs     int64
	calls  []string
	pidAt  []int // 每次调用时在跑的 wstunnel 进程号
	w      *RealWorld
}

func (f *fakeAWG) run(_ context.Context, name string, args ...string) ([]byte, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	c := name + " " + strings.Join(args, " ")
	f.calls = append(f.calls, c)
	pid := 0
	if f.w != nil && f.w.WST != nil {
		pid = f.w.WST.Pid()
	}
	f.pidAt = append(f.pidAt, pid)
	switch {
	case c == "awg-quick down /tmp/z3/z3a.conf":
		f.ep = ""
	case c == "awg-quick up /tmp/z3/z3a.conf":
		f.ep, f.port = f.confEP, 40001
	case c == "awg show z3a latest-handshakes":
		return []byte(fmt.Sprintf("%s\t%d\n", vpsPK, f.hs)), nil
	case c == "awg show z3a transfer":
		return []byte(vpsPK + "\t5000\t7000\n"), nil
	case c == "awg show z3a endpoints":
		return []byte(vpsPK + "\t" + f.ep + "\n"), nil
	case c == "awg show z3a peers":
		return []byte(vpsPK + "\n"), nil
	case strings.HasPrefix(c, "awg set z3a "):
		a := args[2:]
		for i := 0; i < len(a); i++ {
			switch a[i] {
			case "listen-port":
				f.port++
				i++
			case "endpoint":
				f.ep = a[i+1]
				i++
			}
		}
	default:
		return nil, fmt.Errorf("假 awg 不认识：%s", c)
	}
	return nil, nil
}

func (f *fakeAWG) since(n int) []string {
	f.mu.Lock()
	defer f.mu.Unlock()
	return append([]string(nil), f.calls[n:]...)
}

func (f *fakeAWG) mark() int {
	f.mu.Lock()
	defer f.mu.Unlock()
	return len(f.calls)
}

func freeUDP(t *testing.T) string {
	c, err := net.ListenPacket("udp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	return c.LocalAddr().String()
}

// newWorld 搭一个真世界：exe 的 sha256 写进档案；tcp 为 false 时档案里 tcp 是 null。
func newWorld(t *testing.T, ex machine.Exec, tcp bool, sha string) (*RealWorld, *fakeAWG) {
	t.Helper()
	exe, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	if sha == "" {
		if sha, err = profile.FileSHA256(exe); err != nil {
			t.Fatal(err)
		}
	}
	d := t.TempDir()
	vps := freeUDP(t)
	host, port, _ := net.SplitHostPort(vps)
	p := map[string]any{"schema": 1, "node": "z3-dev",
		"awg":   map[string]any{"endpoints": []map[string]any{{"profile": "main", "host": host, "port": atoi(port)}}},
		"probe": map[string]any{"target": "10.99.0.1"}, "profile_url": "https://127.0.0.1:9/x/moonsage-z3-dev.json"}
	if tcp {
		p["tcp"] = map[string]any{"url": "wss://www.moonsage.test:443", "path_prefix": strings.Repeat("ab", 16), "remote": "127.0.0.1:51820",
			"wstunnel": map[string]any{"version": "11.0.0", "sha256": map[string]string{runtime.GOOS + "-" + runtime.GOARCH: sha}}}
	}
	b, _ := json.Marshal(p)
	pp := filepath.Join(d, "profile.json")
	profile.Save(pp, b)
	var logs []string
	var lmu sync.Mutex
	log := func(s string) { lmu.Lock(); logs = append(logs, s); lmu.Unlock() }
	store, err := profile.Open(pp, log)
	if err != nil {
		t.Fatal(err)
	}
	f := &fakeAWG{confEP: "127.0.0.1:51900", ep: "127.0.0.1:51900", port: 40001, hs: time.Now().Unix() - 5}
	wl := freeUDP(t)
	c := Config{Wstunnel: exe, WSTListen: wl, StateDir: d}
	w := &RealWorld{Exec: ex, Driver: &awgext.Driver{Iface: "z3a", Quick: "/tmp/z3/z3a.conf", Run: f.run}, Store: store,
		WSTBin: exe, WSTAddr: wl, Log: log, Ctx: context.Background()}
	w.WST = wst.New(wstConfig(c, store.Get()), log)
	t.Cleanup(w.WST.Stop)
	if ex == machine.ExecRelay {
		r, err := relay.Listen("127.0.0.1:0")
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(r.Close)
		w.Relay = r
		f.confEP, f.ep = r.Addr(), r.Addr()
	} else {
		f.confEP, f.ep = vps, vps
	}
	f.w = w
	return w, f
}

func atoi(s string) int {
	var n int
	fmt.Sscan(s, &n)
	return n
}

func do(t *testing.T, w *RealWorld, a machine.Action) {
	t.Helper()
	if err := w.Do(context.Background(), a); err != nil {
		t.Fatalf("%s：%v", a, err)
	}
}

func TestWorldEnv(t *testing.T) {
	w, _ := newWorld(t, machine.ExecRelay, true, "")
	if ok, eps := w.Env(); !ok || strings.Join(eps, ",") != "主入口" {
		t.Fatal("二进制在、sha256 对得上时有 TCP 线路")
	}
	w2, _ := newWorld(t, machine.ExecRelay, true, strings.Repeat("0", 64))
	if ok, _ := w2.Env(); ok {
		t.Fatal("sha256 对不上不该用 TCP 线路")
	}
	w3, _ := newWorld(t, machine.ExecRelay, false, "")
	if ok, _ := w3.Env(); ok {
		t.Fatal("档案里 tcp 是 null 时没有 TCP 线路")
	}
	w4, _ := newWorld(t, machine.ExecRelay, true, "")
	w4.WSTBin = filepath.Join(t.TempDir(), "没有")
	if ok, _ := w4.Env(); ok {
		t.Fatal("二进制不在时没有 TCP 线路")
	}
}

// 新包里的 wstunnel 签过名，旧服务端、新服务端的档案都给上游值：TCP 线路照用；档案给别的值照旧不用。
func TestWorldEnvSignedWstunnel(t *testing.T) {
	defer func(m map[string]string) { profile.SignedWstunnel = m }(profile.SignedWstunnel)
	exe, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	signed, err := profile.FileSHA256(exe)
	if err != nil {
		t.Fatal(err)
	}
	upstream := strings.Repeat("a1", 32)
	profile.SignedWstunnel = map[string]string{signed: upstream}
	w, _ := newWorld(t, machine.ExecRelay, true, upstream)
	if ok, _ := w.Env(); !ok {
		t.Fatal("二进制是由档案那份上游签出来的，该有 TCP 线路")
	}
	w2, _ := newWorld(t, machine.ExecRelay, true, strings.Repeat("c3", 32))
	if ok, _ := w2.Env(); ok {
		t.Fatal("两个值都对不上，不该用 TCP 线路")
	}
	profile.SignedWstunnel = nil // 首版客户端没有对照表
	w3, _ := newWorld(t, machine.ExecRelay, true, upstream)
	if ok, _ := w3.Env(); ok {
		t.Fatal("没有对照表时不该认签过的")
	}
}

func TestWorldMeasure(t *testing.T) {
	w, f := newWorld(t, machine.ExecRelay, true, "")
	r := w.Measure(context.Background(), machine.Sched{})
	if !r.DriverOK || r.Rx != 5000 || r.Endpoint != w.Relay.Addr() || r.HSAge < 4*time.Second || r.HSAge > time.Minute || r.PingAvail {
		t.Fatalf("读数不对：%+v", r)
	}
	f.hs = 0
	if r := w.Measure(context.Background(), machine.Sched{}); r.HSAge != machine.NeverHS {
		t.Fatal("没握过手是 NeverHS")
	}
	start := time.Now()
	w.Measure(context.Background(), machine.Sched{Ping: true, Wait: 200 * time.Millisecond})
	if time.Since(start) < 150*time.Millisecond {
		t.Fatal("没有 ping 也要等满 Wait（不然窗口里会空转）")
	}
}

func TestWorldRelay(t *testing.T) {
	w, f := newWorld(t, machine.ExecRelay, true, "")
	do(t, w, machine.Action{Kind: machine.ActUDP})
	if w.Relay.Upstream() != "udp" || w.WST.Running() {
		t.Fatal("走 UDP：中转上游 UDP，wstunnel 不跑")
	}
	do(t, w, machine.Action{Kind: machine.ActEnterTCP})
	if w.Relay.Upstream() != "tcp" || !w.WST.Running() || w.Relay.Stats().UDP != nil {
		t.Fatal("进 TCP：起 wstunnel、上游换成它、关掉 UDP 套接字")
	}
	pid, tcpLocal := w.WST.Pid(), w.Relay.Stats().TCP.Local
	do(t, w, machine.Action{Kind: machine.ActTryUDP})
	do(t, w, machine.Action{Kind: machine.ActBackTCP})
	if w.WST.Pid() != pid || w.Relay.Stats().TCP.Local != tcpLocal {
		t.Fatal("试切、退回都不换 wstunnel、不换往它发包的端口")
	}
	do(t, w, machine.Action{Kind: machine.ActRestartWST})
	if w.WST.Pid() == pid || w.WST.Pid() == 0 {
		t.Fatal("重启 wstunnel 要换进程")
	}
	do(t, w, machine.Action{Kind: machine.ActTryUDP})
	do(t, w, machine.Action{Kind: machine.ActStopTCP})
	if w.WST.Running() || w.Relay.Stats().TCP != nil || w.Relay.Upstream() != "udp" {
		t.Fatal("观察期满：停 wstunnel、关掉往它发包的套接字")
	}
	// 重拉网卡：配置文件里不是中转口时改回中转口
	f.confEP = "1.2.3.4:443"
	n := f.mark()
	do(t, w, machine.Action{Kind: machine.ActPull})
	got := strings.Join(f.since(n), ";")
	want := "awg-quick down /tmp/z3/z3a.conf;awg-quick up /tmp/z3/z3a.conf;awg show z3a latest-handshakes;awg show z3a transfer;awg show z3a endpoints;awg show z3a peers;awg set z3a peer " + vpsPK + " endpoint " + w.Relay.Addr()
	if got != want {
		t.Fatalf("重拉后的命令：\n%s\n要：\n%s", got, want)
	}
	// 配置文件里本来就是中转口：只读不改
	f.confEP = w.Relay.Addr()
	n = f.mark()
	do(t, w, machine.Action{Kind: machine.ActRestart, TCP: true})
	if strings.Contains(strings.Join(f.since(n), ";"), "awg set") || w.WST.Running() {
		t.Fatal("中转做法：重启 AWG 不碰 wstunnel，对端地址是中转口就不改")
	}
	n = f.mark()
	do(t, w, machine.Action{Kind: machine.ActFixRelay})
	if len(f.since(n)) != 3 {
		t.Fatalf("对端地址已是中转口时只读：%v", f.since(n))
	}
}

func TestWorldEndpoint(t *testing.T) {
	w, f := newWorld(t, machine.ExecEndpoint, true, "")
	udp := f.confEP
	set := "awg set z3a "
	n := f.mark()
	do(t, w, machine.Action{Kind: machine.ActEnterTCP})
	calls := f.since(n)
	if !w.WST.Running() || calls[len(calls)-1] != set+"listen-port 0 peer "+vpsPK+" endpoint "+w.WSTAddr || f.pidAt[n] == 0 {
		t.Fatalf("进 TCP：先起 wstunnel，再一条命令换端口、改 endpoint：%v", calls)
	}
	n = f.mark()
	do(t, w, machine.Action{Kind: machine.ActTryUDP})
	if c := f.since(n); c[len(c)-1] != set+"peer "+vpsPK+" endpoint "+udp {
		t.Fatalf("试切不换端口（wstunnel 还开着，换了就多一条隧道）：%v", c)
	}
	n = f.mark()
	do(t, w, machine.Action{Kind: machine.ActBackTCP})
	if c := f.since(n); c[len(c)-1] != set+"peer "+vpsPK+" endpoint "+w.WSTAddr {
		t.Fatalf("退回 TCP：%v", c)
	}
	n = f.mark()
	do(t, w, machine.Action{Kind: machine.ActSetTCP, NewPort: true})
	if c := f.since(n); c[len(c)-1] != set+"listen-port 0 peer "+vpsPK+" endpoint "+w.WSTAddr {
		t.Fatalf("被拉回 2 次：连端口一起换：%v", c)
	}
	// 重拉（走 TCP）：先 down、up，再重启 wstunnel（旧端口的隧道丢掉），再把 endpoint 设成 TCP（v9 的 reapply）
	pid := w.WST.Pid()
	n = f.mark()
	do(t, w, machine.Action{Kind: machine.ActPull, TCP: true})
	c := f.since(n)
	if c[0] != "awg-quick down /tmp/z3/z3a.conf" || c[1] != "awg-quick up /tmp/z3/z3a.conf" || c[len(c)-1] != set+"peer "+vpsPK+" endpoint "+w.WSTAddr {
		t.Fatalf("重拉的顺序：%v", c)
	}
	if f.pidAt[n+1] != pid || f.pidAt[len(f.pidAt)-1] == pid || f.pidAt[len(f.pidAt)-1] == 0 {
		t.Fatalf("要在 up 之后、设 TCP 之前重启 wstunnel：%v", f.pidAt[n:])
	}
	if f.ep != w.WSTAddr {
		t.Fatal("重拉后该接着走 TCP")
	}
	// 走 UDP 时换端口：listen-port 0 加 endpoint 设成档案里的 UDP 入口，wstunnel 不动
	do(t, w, machine.Action{Kind: machine.ActStopTCP})
	n = f.mark()
	do(t, w, machine.Action{Kind: machine.ActUDP})
	if c := f.since(n); c[len(c)-1] != set+"listen-port 0 peer "+vpsPK+" endpoint "+udp || w.WST.Running() {
		t.Fatalf("换端口：%v", c)
	}
	if err := w.Do(context.Background(), machine.Action{Kind: machine.ActFixRelay}); err == nil {
		t.Fatal("改对端地址做法没有中转")
	}
}

// 读 AWG 慢（弱 CPU 上三条 awg show 要几百毫秒）时，探测照样在截止时刻收工：读和等同时做，等的是绝对时刻。
// 每条命令慢 600 毫秒：读一遍 1.8 秒，和 2 秒的等并行；旧写法（等完再读）要 3.8 秒。界线放在中间，两边各留 0.6 秒以上。
func TestWorldMeasureDeadline(t *testing.T) {
	for _, ex := range []machine.Exec{machine.ExecRelay, machine.ExecEndpoint} {
		w, f := newWorld(t, ex, true, "")
		slow := f.run
		w.Driver.(*awgext.Driver).Run = func(ctx context.Context, name string, args ...string) ([]byte, error) {
			time.Sleep(600 * time.Millisecond)
			return slow(ctx, name, args...)
		}
		start := time.Now()
		w.Measure(context.Background(), machine.Sched{Wake: start, Ping: true, Wait: 2 * time.Second})
		took := time.Since(start)
		// 中转：2 秒收工；改对端地址：等完再读一次 endpoint，2.6 秒
		limit := 2900 * time.Millisecond
		if ex == machine.ExecEndpoint {
			limit = 3200 * time.Millisecond
		}
		if took > limit {
			t.Errorf("%v：读 AWG 把探测拖到了 %v（界线 %v）", ex, took, limit)
		}
		// 截止时刻是绝对的：安排的 Wake 已过去 1.5 秒，2 秒的等只剩 0.5 秒（照相对时长等要 2 秒）
		w.Driver.(*awgext.Driver).Run = slow
		start = time.Now()
		w.Measure(context.Background(), machine.Sched{Wake: start.Add(-1500 * time.Millisecond), Wait: 2 * time.Second})
		if took := time.Since(start); took > 1200*time.Millisecond {
			t.Errorf("%v：晚开始就该少等：%v", ex, took)
		}
	}
}

// 改对端地址：等的时候被漫游改了 endpoint，读数里是等完以后的。
func TestWorldMeasureEndpointAfterWait(t *testing.T) {
	w, f := newWorld(t, machine.ExecEndpoint, true, "")
	go func() {
		time.Sleep(100 * time.Millisecond)
		f.mu.Lock()
		f.ep = w.WSTAddr // VPS 经 TCP 回的包让 AWG 漫游回 TCP
		f.mu.Unlock()
	}()
	r := w.Measure(context.Background(), machine.Sched{Wake: time.Now(), Ping: true, Wait: 300 * time.Millisecond})
	if r.Endpoint != w.WSTAddr {
		t.Fatalf("读数该是等完以后的 endpoint：%s", r.Endpoint)
	}
}

// 控制口：status、path、logs 经真的 Unix 套接字走一遍 handle 和 BuildStatus。
func TestControlHandle(t *testing.T) {
	w, _ := newWorld(t, machine.ExecRelay, true, "")
	d, err := os.MkdirTemp("/tmp", "ms") // Unix 套接字路径不能太长
	if err != nil {
		t.Fatal(err)
	}
	defer os.RemoveAll(d)
	sock := filepath.Join(d, "s")
	l, err := net.Listen("unix", sock)
	if err != nil {
		t.Fatal(err)
	}
	defer l.Close()
	mc := machine.Defaults()
	loop := &Loop{Cfg: &mc, World: w, Clock: RealClock{}, Log: func(string) {}}
	logger := NewLogger(nil, "")
	c := Defaults()
	c.Interface = "z3a"
	home := &homelan.Detector{Off: "配置里关了在家直连（home_lan: false），总走 AWG", Home: func() (*profile.Home, string) { return nil, "" }}
	home.Step(context.Background(), time.Now())
	// 测试进程不是 root：照 root 连进来的样子答；asRoot 关掉以后照实答（看改状态的命令要 root）
	var asRoot atomic.Bool
	asRoot.Store(true)
	go ctl.Serve(l, func(req ctl.Request) ctl.Response {
		if asRoot.Load() {
			req.PeerUID = 0
		}
		return handle(req, loop, w, logger, c, &profileRefresher{store: w.Store}, home, nil, nil, nil)
	})

	do(t, w, machine.Action{Kind: machine.ActUDP})
	resp, err := ctl.Call(sock, ctl.Request{Cmd: "status"})
	if err != nil {
		t.Fatal(err)
	}
	st := resp.Status
	if st.Node != "z3-dev" || st.Exec != "relay" || st.Path != "udp" || st.Pin != "auto" || !st.TCPAvail || st.UDPEntry != "主入口" ||
		st.Upstream != "udp" || st.RelayUDP == nil || st.Iface != "z3a" {
		t.Fatalf("status 不对：%+v", st)
	}
	b, _ := json.Marshal(st)
	if strings.Contains(string(b), strings.Repeat("ab", 16)) || strings.Contains(string(b), "moonsage-z3-dev.json") {
		t.Fatal("status 里不该有路径密钥、档案地址")
	}
	if resp, err := ctl.Call(sock, ctl.Request{Cmd: "path", Pin: "tcp"}); err != nil || resp.Pin != "tcp" {
		t.Fatalf("path tcp：%v %+v", err, resp)
	}
	if p, ok := loop.popPin(); !ok || p != machine.PinTCP {
		t.Fatal("path tcp 没交给主循环")
	}
	if _, err := ctl.Call(sock, ctl.Request{Cmd: "path", Pin: "fast"}); err == nil {
		t.Fatal("不认识的线路要报错")
	}
	if resp, err := ctl.Call(sock, ctl.Request{Cmd: "path"}); err != nil || resp.Pin != "auto" {
		t.Fatalf("path 不带参数看现在的：%v %+v", err, resp)
	}
	logger.Log("切到 TCP（经 wstunnel，127.0.0.1:51821）")
	logger.Log("已恢复")
	resp, err = ctl.Call(sock, ctl.Request{Cmd: "logs", N: 1})
	if err != nil || len(resp.Logs) != 1 || resp.Logs[0].Text != "已恢复" {
		t.Fatalf("logs -n 1：%v %+v", err, resp)
	}
	resp, _ = ctl.Call(sock, ctl.Request{Cmd: "logs", After: 1})
	if len(resp.Logs) != 1 || resp.Logs[0].Seq != 2 {
		t.Fatalf("logs -f 接着上次的：%+v", resp)
	}
	if _, err := ctl.Call(sock, ctl.Request{Cmd: "nope"}); err == nil {
		t.Fatal("不认识的命令要报错")
	}
	// 在家直连：status 里带着，home 单看、答
	if resp, err := ctl.Call(sock, ctl.Request{Cmd: "status"}); err != nil || resp.Status.Home == nil || resp.Status.Home.State != ctl.HomeOff {
		t.Fatalf("status 里要有在家直连：%v %+v", err, resp)
	}
	if resp, err := ctl.Call(sock, ctl.Request{Cmd: "home"}); err != nil || resp.Home == nil || resp.Home.State != ctl.HomeOff {
		t.Fatalf("home：%v %+v", err, resp)
	}
	if _, err := ctl.Call(sock, ctl.Request{Cmd: "home", Answer: "yes"}); err == nil || !strings.Contains(err.Error(), "关了") {
		t.Fatalf("关着时答是要说关了：%v", err)
	}
	if _, err := ctl.Call(sock, ctl.Request{Cmd: "home", Answer: "maybe"}); err == nil {
		t.Fatal("只能答 yes、no")
	}
	// 不是 root 连进来：看得了，改不了
	if os.Getuid() != 0 {
		asRoot.Store(false)
		if _, err := ctl.Call(sock, ctl.Request{Cmd: "status"}); err != nil {
			t.Fatalf("不是 root 也该看得了 status：%v", err)
		}
		if resp, err := ctl.Call(sock, ctl.Request{Cmd: "path"}); err != nil || resp.Pin == "" {
			t.Fatalf("不是 root 也该看得了线路：%v", err)
		}
		// 说法按平台：「改线路要 root：sudo moonsage path udp」（Z9c 第二轮审查低 3：比 asadmin 的，改回写死的说法题要红）
		if _, err := ctl.Call(sock, ctl.Request{Cmd: "path", Pin: "udp"}); err == nil || !strings.Contains(err.Error(), "改线路"+asadmin.Need()+"："+asadmin.Cmd("path udp")) {
			t.Fatalf("不是 root 钉线路要拒：%v", err)
		}
		if _, ok := loop.popPin(); ok {
			t.Fatal("拒了还交给了主循环")
		}
		if _, err := ctl.Call(sock, ctl.Request{Cmd: "home", Answer: "no"}); err == nil || !strings.Contains(err.Error(), "回答在不在家"+asadmin.Need()+"："+asadmin.Cmd("home no")) {
			t.Fatalf("不是 root 回答在不在家要拒：%v", err)
		}
	}
}
