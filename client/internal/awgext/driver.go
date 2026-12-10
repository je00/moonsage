// Package awgext 是外挂 AWG 驱动（设计 4.2）：网卡由别人建好（内核模块的 awg-quick），
// moonsaged 只用系统的 awg、awg-quick 读写。网卡只有一个 peer（VPS），主备入口是它的不同对端地址（设计 4.3）。
//
// 不用 `awg show <网卡> dump`：它第一行带网卡私钥，读进来就多了一处要防泄漏的地方。
package awgext

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"os/exec"
	"strconv"
	"strings"
	"time"
)

// Runner 跑一个命令，返回标准输出。测试里换成假的。
type Runner func(ctx context.Context, name string, args ...string) ([]byte, error)

// Exec 是真的 Runner：每个命令最多 15 秒；出错时带上标准错误的头一行。
func Exec(ctx context.Context, name string, args ...string) ([]byte, error) {
	return execTimeout(ctx, 15*time.Second, name, args...)
}

// UpTimeout 是 moonsaged 起来时那一次 awg-quick up 最多等多久（Driver.Up）。
// 11-17 测试机（e2-micro）重启：awg-quick up 在开机 10.2 秒开始，模块 10.27 秒就加载好了，可开机时 polkit、nginx、exim、xray
// 都在起（负载 4），这个要起十几个子进程的 bash 脚本 15 秒没跑完，被杀在半路，网卡起了一半，开机后两分钟才连上。
// 只放长这一次：那时主循环还没开始，多等不拖任何恢复；重拉网卡、重启 AWG 时的 awg-quick 照旧 15 秒，真卡住了状态机不干等。
const UpTimeout = 90 * time.Second

// ExecLong 是最多等 UpTimeout 的 Runner（起来时的 awg-quick up、卸载时的 awg-quick down 用）。
func ExecLong(ctx context.Context, name string, args ...string) ([]byte, error) {
	return execTimeout(ctx, UpTimeout, name, args...)
}

// Within 是最多等 d 的 Runner（docker restart -t 10 这种要等容器停下的，15 秒不够）。
func Within(d time.Duration) Runner {
	return func(ctx context.Context, name string, args ...string) ([]byte, error) {
		return execTimeout(ctx, d, name, args...)
	}
}

func execTimeout(ctx context.Context, d time.Duration, name string, args ...string) ([]byte, error) {
	ctx, cancel := context.WithTimeout(ctx, d)
	defer cancel()
	cmd := exec.CommandContext(ctx, name, args...)
	var stderr bytes.Buffer
	cmd.Stderr = &stderr
	out, err := cmd.Output()
	if err != nil {
		msg := strings.TrimSpace(stderr.String())
		if i := strings.IndexByte(msg, '\n'); i >= 0 {
			msg = msg[:i]
		}
		if msg != "" {
			return out, fmt.Errorf("%s %s：%w（%s）", name, args[0], err, msg)
		}
		return out, fmt.Errorf("%s %s：%w", name, args[0], err)
	}
	return out, nil
}

// Driver 是一张由 awg-quick 管的网卡。
type Driver struct {
	Iface    string // 网卡名
	Quick    string // awg-quick up/down 的参数：网卡名或配置文件路径（默认同 Iface）
	AWG      string // awg 命令（默认 awg）
	AWGQuick string // awg-quick 命令（默认 awg-quick）
	Run      Runner
}

func (d *Driver) awg(ctx context.Context, args ...string) ([]byte, error) {
	name := d.AWG
	if name == "" {
		name = "awg"
	}
	run := d.Run
	if run == nil {
		run = Exec
	}
	return run(ctx, name, args...)
}

func (d *Driver) quick(ctx context.Context, verb string) error {
	return d.quickWith(ctx, Exec, verb)
}

// quickWith 跑 awg-quick <verb>；def 是没设 Run 时用的 Runner（决定超时）。
func (d *Driver) quickWith(ctx context.Context, def Runner, verb string) error {
	name := d.AWGQuick
	if name == "" {
		name = "awg-quick"
	}
	q := d.Quick
	if q == "" {
		q = d.Iface
	}
	run := d.Run
	if run == nil {
		run = def
	}
	_, err := run(ctx, name, verb, q)
	return err
}

// Reading 是一次读数。
type Reading struct {
	Peer      string    // VPS 的公钥（awg show 的 peers）
	Handshake time.Time // 最近一次握手；没握过是零值
	Rx, Tx    int64
	Endpoint  string // 对端地址；没有是空
}

// firstField 取第一行第 n 个（从 0 起）制表符分隔的字段。
func firstField(out []byte, n int) (string, bool) {
	line := strings.TrimSpace(string(out))
	if i := strings.IndexByte(line, '\n'); i >= 0 {
		line = line[:i]
	}
	f := strings.Split(line, "\t")
	if len(f) <= n {
		return "", false
	}
	return strings.TrimSpace(f[n]), true
}

// Read 读握手、收发字节、对端地址（三个命令）。网卡不在、命令跑不通返回错误。
func (d *Driver) Read(ctx context.Context) (Reading, error) {
	var r Reading
	out, err := d.awg(ctx, "show", d.Iface, "latest-handshakes")
	if err != nil {
		return r, err
	}
	pk, ok := firstField(out, 0)
	if !ok || pk == "" {
		return r, errors.New("网卡上没有 peer")
	}
	r.Peer = pk
	if v, ok := firstField(out, 1); ok {
		if n, err := strconv.ParseInt(v, 10, 64); err == nil && n > 0 {
			r.Handshake = time.Unix(n, 0)
		}
	}
	if out, err = d.awg(ctx, "show", d.Iface, "transfer"); err != nil {
		return r, err
	}
	rx, ok1 := firstField(out, 1)
	tx, ok2 := firstField(out, 2)
	if ok1 && ok2 {
		r.Rx, _ = strconv.ParseInt(rx, 10, 64)
		r.Tx, _ = strconv.ParseInt(tx, 10, 64)
	}
	if out, err = d.awg(ctx, "show", d.Iface, "endpoints"); err != nil {
		return r, err
	}
	if ep, ok := firstField(out, 1); ok && ep != "(none)" {
		r.Endpoint = ep
	}
	return r, nil
}

// Endpoint 只读对端地址（一条命令）。
func (d *Driver) Endpoint(ctx context.Context) (string, error) {
	out, err := d.awg(ctx, "show", d.Iface, "endpoints")
	if err != nil {
		return "", err
	}
	ep, _ := firstField(out, 1)
	if ep == "(none)" {
		ep = ""
	}
	return ep, nil
}

// peer 是 VPS 的公钥（网卡上只有这一个 peer）。
func (d *Driver) peer(ctx context.Context) (string, error) {
	out, err := d.awg(ctx, "show", d.Iface, "peers")
	if err != nil {
		return "", err
	}
	pk, _ := firstField(out, 0)
	if pk == "" {
		return "", errors.New("网卡上没有 peer")
	}
	return pk, nil
}

// SetEndpoint 把 VPS 那个 peer 的对端地址改成 ep；newPort 时同一条命令里连 AWG 的监听端口一起换（随机）。
// 一次设置两样和先后两次没差别（附录 B 的 T4）。
func (d *Driver) SetEndpoint(ctx context.Context, ep string, newPort bool) error {
	pk, err := d.peer(ctx)
	if err != nil {
		return err
	}
	args := []string{"set", d.Iface}
	if newPort {
		args = append(args, "listen-port", "0")
	}
	args = append(args, "peer", pk, "endpoint", ep)
	_, err = d.awg(ctx, args...)
	return err
}

// NewPort 只换 AWG 的监听端口（随机）。
func (d *Driver) NewPort(ctx context.Context) error {
	_, err := d.awg(ctx, "set", d.Iface, "listen-port", "0")
	return err
}

// Pull 重拉网卡：awg-quick down 再 up。down 失败（网卡本来就不在）不算错。
// up 以后 Endpoint、端口都回到配置文件里的样子，调用方要按当前线路接上（v9 的 reapply）。
//
// down 和 up 之间网卡不在，发往内网网段（10.20.0.0/24）的包会走默认路由泄到外面：
// 这里不管，由 moonsaged 加的黑洞路由兜住（internal/blackhole：同网段、metric 32004，网卡在时被网卡那条盖过，设计第九节「内网不外泄」）。
func (d *Driver) Pull(ctx context.Context) error {
	d.quick(ctx, "down")
	return d.quick(ctx, "up")
}

// UpDesc 是起网卡做什么（日志里写）。
func (d *Driver) UpDesc() string {
	q := d.Quick
	if q == "" {
		q = d.Iface
	}
	return "awg-quick up " + q
}

// Up 起网卡：awg-quick up（moonsaged 起来时网卡不在就起，开机自启靠它）。最多等 UpTimeout。
func (d *Driver) Up(ctx context.Context) error { return d.quickWith(ctx, ExecLong, "up") }

// Down 拿掉网卡：awg-quick down（卸载时）。
func (d *Driver) Down(ctx context.Context) error { return d.quick(ctx, "down") }

// RestartDesc 是「重启 AWG」在这个驱动上做什么（日志里写）。
// 外挂驱动在 Linux 上能做的最重的就是再重拉一次网卡（同 Pull，也靠黑洞路由兜住空档）；
// 做完后 moonsaged 跑 on-restart 钩子（internal/hooks）。
func (d *Driver) RestartDesc() string {
	q := d.Quick
	if q == "" {
		q = d.Iface
	}
	return "awg-quick down/up " + q
}

// Restart 重启 AWG：同 Pull。
func (d *Driver) Restart(ctx context.Context) error { return d.Pull(ctx) }
