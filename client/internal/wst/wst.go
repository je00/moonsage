// Package wst 掌管 wstunnel 客户端的生死（设计 4.4）：只在走 TCP 时跑，由 moonsaged 起停；
// moonsaged 自己挂了重启时，先杀掉上次留下的 wstunnel 再看要不要起。
//
// 参数（设计 4.4、附录 B 的 T1、T3，Z3 定）：
//   - --connection-retry-max-backoff 10s：断网几分钟后网通了不用干等（默认 5 分钟时要等 79–97 秒）；
//   - --websocket-ping-frequency 10s：同 v9；断 30 秒这一档由 moonsaged 自己发现（TCP 线路连续不通就重启 wstunnel）；
//   - timeout_sec=0：中转往 wstunnel 发包的端口不变，只会有 1 条隧道，不靠超时清；在用的那条靠 AWG 的 keepalive 保着，
//     设了超时反而可能在设备闲着时把它关掉，VPS 再往设备发的包就丢了；
//   - 路径前缀走环境变量 WSTUNNEL_HTTP_UPGRADE_PATH_PREFIX，不出现在进程参数里（ps 看不到）；
//   - 环境变量只给这几个，免得 HTTP_PROXY 之类被带进去。
//
// 验证前门的证书（Z3c，老板 11-17「加上验证」）：一律带 --tls-verify-certificate，不留关掉的开关。
// wstunnel 11.0.0 经 rustls-native-certs 读系统的根证书库（Linux 上是 /etc/ssl/certs 那一套，没有编进去的根证书）；
// 环境变量 SSL_CERT_FILE、SSL_CERT_DIR 设了任何一个，就只认它们指的证书、系统库整个不用——是换掉，不是追加。
// 环境变量照旧是白名单：只有 Config.CAFile（moonsaged 配置的 test_ca_file，只给测试机用）设了才给 SSL_CERT_FILE，
// moonsaged 自己环境里的 SSL_CERT_FILE、SSL_CERT_DIR 不往下传。生产不设，wstunnel 用系统证书库。
// 证书没验过时 wstunnel 11.0.0 自己不说原因（INFO、DEBUG 都只写连接池拿不到连接），所以由 moonsaged 自己连一次前门验证书，
// 每起一次 wstunnel 在 moonsaged 的日志里记一行中文（certcheck.go）。
package wst

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"sync"
	"time"
)

// Config 是起 wstunnel 要的东西。
type Config struct {
	Bin     string // wstunnel 二进制
	URL     string // wss://www.example.com:443（档案 tcp.url）
	Prefix  string // 路径前缀（档案 tcp.path_prefix，秘密）
	Listen  string // 本地 UDP 口，例 127.0.0.1:51821
	Remote  string // VPS 那头的 AWG 口（档案 tcp.remote）
	PidFile string // 记下起的 wstunnel 的进程号，重启后认得
	CAFile  string // 只给测试机用：设了，wstunnel 只信这个文件里的 CA（当 SSL_CERT_FILE 给它，换掉系统证书库）
	LogFile string // wstunnel 自己的输出（前缀抹掉，最多 1 MB）
	// ReadyWait 等它在本地口上听最多多久（默认 15 秒）
	ReadyWait time.Duration
}

// Args 是 wstunnel 的命令行参数（不含前缀）。
func (c Config) Args() []string {
	return []string{"client",
		"--websocket-ping-frequency", "10s",
		"--connection-retry-max-backoff", "10s",
		"--log-lvl", "INFO",
		"--tls-verify-certificate",
		"-L", "udp://" + c.Listen + ":" + c.Remote + "?timeout_sec=0",
		c.URL}
}

// Env 是 wstunnel 的环境变量。
func (c Config) Env() []string {
	path := "/usr/sbin:/usr/bin:/sbin:/bin"
	if runtime.GOOS != "darwin" {
		path = "/usr/local/sbin:/usr/local/bin:" + path
	}
	env := []string{"PATH=" + path,
		"WSTUNNEL_HTTP_UPGRADE_PATH_PREFIX=" + c.Prefix, "NO_COLOR=true"}
	if c.CAFile != "" {
		env = append(env, "SSL_CERT_FILE="+c.CAFile)
	}
	return env
}

// Manager 管一个 wstunnel 子进程。
type Manager struct {
	mu   sync.Mutex
	cfg  Config
	p    *proc
	logw *capped
	log  func(string)

	notes notes // 证书没验过的提示（certcheck.go）；有自己的锁，不用 mu（输出是在 mu 拿着时也会写进来的）
}

// proc 是一个起了的 wstunnel；done 在它退出后关上，那之前 err 已经写好。
type proc struct {
	cmd  *exec.Cmd
	done chan struct{}
	err  error
}

// New 建一个管家；log 记一行一件事。
func New(cfg Config, log func(string)) *Manager {
	if log == nil {
		log = func(string) {}
	}
	return &Manager{cfg: cfg, log: log}
}

// SetConfig 换配置（档案刷新了）；下次起时生效。
func (m *Manager) SetConfig(cfg Config) {
	m.mu.Lock()
	m.cfg = cfg
	m.mu.Unlock()
}

// Running：起了的 wstunnel 还活着。
func (m *Manager) Running() bool {
	m.mu.Lock()
	defer m.mu.Unlock()
	return m.runningLocked()
}

func (m *Manager) runningLocked() bool {
	if m.p == nil {
		return false
	}
	select {
	case <-m.p.done:
		return false
	default:
		return true
	}
}

// Pid 是在跑的 wstunnel 的进程号；没在跑是 0。
func (m *Manager) Pid() int {
	m.mu.Lock()
	defer m.mu.Unlock()
	if !m.runningLocked() {
		return 0
	}
	return m.p.cmd.Process.Pid
}

// Start 起 wstunnel（已在跑就不动），等它在本地口上听。
func (m *Manager) Start(ctx context.Context) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.runningLocked() {
		return nil
	}
	return m.startLocked(ctx)
}

// Restart 停掉再起（没在跑就直接起）。
func (m *Manager) Restart(ctx context.Context) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.stopLocked()
	return m.startLocked(ctx)
}

// Stop 停掉 wstunnel：先 TERM，2 秒不退再 KILL。
func (m *Manager) Stop() {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.stopLocked()
}

func (m *Manager) startLocked(ctx context.Context) error {
	c := m.cfg
	if c.Bin == "" || c.URL == "" || c.Listen == "" || c.Remote == "" {
		return errors.New("没有 TCP 线路的配置")
	}
	if m.logw == nil {
		m.logw = newCapped(c.LogFile, 1<<20, m.onLine)
	}
	m.notes.reset(c.URL, c.CAFile)
	m.logw.reset(c.LogFile, c.Prefix)
	cmd := exec.Command(c.Bin, c.Args()...)
	cmd.Env = c.Env()
	cmd.Dir = procDir
	var out io.Writer = m.logw
	cmd.Stdout, cmd.Stderr = out, out
	cmd.SysProcAttr = sysProcAttr()
	if err := cmd.Start(); err != nil {
		return fmt.Errorf("起不来：%w", err)
	}
	if err := adopt(cmd.Process); err != nil {
		// Windows：放不进「关句柄就杀」的作业对象，moonsaged 被杀时它可能留下；重启时 KillLeftover 照进程号文件杀
		m.log("wstunnel 放不进作业对象（" + err.Error() + "），moonsaged 被杀时它可能留下")
	}
	p := &proc{cmd: cmd, done: make(chan struct{})}
	m.p = p
	go func() {
		p.err = cmd.Wait()
		close(p.done)
	}()
	if c.PidFile != "" {
		os.WriteFile(c.PidFile, []byte(strconv.Itoa(cmd.Process.Pid)+"\n"+c.Bin+"\n"), 0o600)
	}
	wait := c.ReadyWait
	if wait == 0 {
		wait = 15 * time.Second
	}
	_, port, _ := net.SplitHostPort(c.Listen)
	deadline := time.Now().Add(wait)
	for {
		select {
		case <-p.done:
			return fmt.Errorf("起来就退出了（%v），看 %s", p.err, c.LogFile)
		case <-ctx.Done():
			return ctx.Err()
		default:
		}
		ok, supported := udpListening(cmd.Process.Pid, port)
		if !supported {
			time.Sleep(300 * time.Millisecond) // 看不了谁在听（非 Linux）：等一会儿就当起来了
			return nil
		}
		if ok {
			return nil
		}
		if time.Now().After(deadline) {
			return fmt.Errorf("%s 内没在 %s 上听", wait, c.Listen)
		}
		time.Sleep(20 * time.Millisecond)
	}
}

func (m *Manager) stopLocked() {
	if m.p == nil {
		return
	}
	cmd, done := m.p.cmd, m.p.done
	m.p = nil
	select {
	case <-done:
	default:
		terminate(cmd.Process)
		select {
		case <-done:
		case <-time.After(2 * time.Second):
			cmd.Process.Kill()
			<-done
		}
	}
	if m.cfg.PidFile != "" {
		os.Remove(m.cfg.PidFile)
	}
}

// KillLeftover 杀掉上次 moonsaged 留下的 wstunnel（它挂了时子进程可能还活着，附录 B 的 T1）：
// 只杀进程号文件里记的、并且确实是那个 wstunnel 二进制在跑的进程，不按名字杀。返回杀了没有。
func KillLeftover(pidFile string) (int, error) {
	b, err := os.ReadFile(pidFile)
	if errors.Is(err, os.ErrNotExist) {
		return 0, nil
	}
	if err != nil {
		return 0, err
	}
	defer os.Remove(pidFile)
	lines := strings.Split(strings.TrimSpace(string(b)), "\n")
	if len(lines) < 2 {
		return 0, nil
	}
	pid, err := strconv.Atoi(strings.TrimSpace(lines[0]))
	if err != nil || pid <= 1 {
		return 0, nil
	}
	bin := strings.TrimSpace(lines[1])
	if !isOurs(pid, bin) {
		return 0, nil
	}
	p, err := os.FindProcess(pid)
	if err != nil {
		return 0, nil
	}
	terminate(p)
	for i := 0; i < 40; i++ {
		if !alive(pid) {
			return pid, nil
		}
		time.Sleep(50 * time.Millisecond)
	}
	p.Kill()
	return pid, nil
}

// isOurs：pid 这个进程跑的是不是 bin（exePath：Linux 看 /proc/<pid>/exe，macOS 问 ps；别的系统看不了就不杀）。
func isOurs(pid int, bin string) bool {
	exe, err := exePath(pid)
	if err != nil {
		return false
	}
	if r, err := filepath.EvalSymlinks(exe); err == nil { // macOS 上 /var 是 /private/var 的链接
		exe = r
	}
	want, err := filepath.EvalSymlinks(bin)
	if err != nil {
		want = bin
	}
	return samePath(exe, want) || samePath(strings.TrimSuffix(exe, " (deleted)"), want)
}

// capped 是 wstunnel 的输出：按行处理（路径前缀跨两次 Write 也抹得掉），抹掉前缀后写到文件（超过上限就不再写），
// 每一行再交给 onLine 看（在锁外调）。
type capped struct {
	mu      sync.Mutex
	path    string
	limit   int
	n       int
	f       *os.File
	secret  []byte
	pending []byte
	onLine  func(line string)
}

func newCapped(path string, limit int, onLine func(string)) *capped {
	return &capped{path: path, limit: limit, onLine: onLine}
}

// reset：起一个新的 wstunnel 之前调。文件截断重写；path 为空就只看不写。
func (c *capped) reset(path, secret string) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.f != nil {
		c.f.Close()
		c.f = nil
	}
	c.path = path
	if path != "" {
		c.f, _ = os.OpenFile(path, os.O_CREATE|os.O_WRONLY|os.O_TRUNC, 0o600)
	}
	c.n, c.pending = 0, nil
	c.secret = nil
	if secret != "" {
		c.secret = []byte(secret)
	}
}

func (c *capped) Write(p []byte) (int, error) {
	var lines []string
	c.mu.Lock()
	c.pending = append(c.pending, p...)
	for {
		i := bytes.IndexByte(c.pending, '\n')
		if i < 0 {
			if len(c.pending) < 64<<10 {
				break
			}
			i = len(c.pending) - 1 // 一直没有换行：当一整行处理，免得越攒越多
		}
		lines = append(lines, c.line(c.pending[:i+1]))
		c.pending = c.pending[i+1:]
	}
	onLine := c.onLine
	c.mu.Unlock()
	if onLine != nil {
		for _, l := range lines {
			onLine(l)
		}
	}
	return len(p), nil
}

// line 处理一整行（要拿着锁调）：抹掉前缀、写文件，返回抹过的这一行。
func (c *capped) line(b []byte) string {
	if len(c.secret) > 0 {
		b = bytes.ReplaceAll(b, c.secret, []byte("<路径密钥>"))
	}
	if c.f != nil && c.n < c.limit {
		q := b
		if c.n+len(q) > c.limit {
			q = append(q[:c.limit-c.n:c.limit-c.n], []byte("\n……超过 1 MB，后面不记了\n")...)
		}
		n, _ := c.f.Write(q)
		c.n += n
	}
	return strings.TrimSpace(string(b))
}
