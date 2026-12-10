package wst

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"fmt"
	"math/big"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"
)

// 测试二进制自己当假的 wstunnel：参数第一个是 client 时，在 -L 的本地口上听 UDP，把路径前缀打到输出里（看有没有抹掉），
// 然后一直等着；URL 里带 exit 的起来就退出。
func TestMain(m *testing.M) {
	if len(os.Args) > 1 && os.Args[1] == "client" {
		fakeWstunnel(os.Args[2:])
		return
	}
	os.Exit(m.Run())
}

func fakeWstunnel(args []string) {
	var listen, url, remote string
	for i := 0; i < len(args); i++ {
		if args[i] == "-L" && i+1 < len(args) {
			s := strings.TrimPrefix(args[i+1], "udp://")
			f := strings.SplitN(s, ":", 3)
			listen, remote = f[0]+":"+f[1], f[2]
			i++
		} else if strings.HasPrefix(args[i], "wss://") {
			url = args[i]
		}
	}
	if strings.Contains(url, "exit") {
		os.Exit(3)
	}
	// 照 wstunnel 11.0.0 的原话（11-17 测试机上抓的，docs/client/实测/结果.md 的 Z3c 一节）
	switch {
	case strings.HasPrefix(remote, "127.0.0.1:8?"):
		fmt.Println("2026-11-17T04:19:38.823551Z  WARN wstunnel::protocols::dns::resolver: DNS resolver has loaded no system certificates. If you use Dns Over HTTPS, or tls-over-https, it is most likely going to fail. Please install system certificates")
	case strings.HasPrefix(remote, "127.0.0.1:9?"):
		for i := 0; i < 3; i++ {
			fmt.Println(`2026-11-17T04:19:18.936747Z ERROR tunnel{id="01a1e7bb-0946-77bc-ba2f-a2041665107d" remote="127.0.0.1:9999"}: wstunnel::tunnel::client::client: failed to get a connection to the server from the pool: TimedOut`)
		}
	}
	c, err := net.ListenPacket("udp4", listen)
	if err != nil {
		fmt.Println("listen:", err)
		os.Exit(2)
	}
	defer c.Close()
	fmt.Println("INFO path prefix", os.Getenv("WSTUNNEL_HTTP_UPGRADE_PATH_PREFIX"), "proxy=", os.Getenv("HTTP_PROXY"), "ca=", os.Getenv("SSL_CERT_FILE"))
	time.Sleep(time.Hour)
}

func freePort(t *testing.T) string {
	c, err := net.ListenPacket("udp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	return c.LocalAddr().String()
}

const prefix = "0123456789abcdef0123456789abcdef"

func testCfg(t *testing.T) Config {
	exe, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	d := t.TempDir()
	return Config{Bin: exe, URL: "wss://www.moonsage.test:443", Prefix: prefix, Listen: freePort(t), Remote: "127.0.0.1:443",
		PidFile: filepath.Join(d, "wstunnel.pid"), LogFile: filepath.Join(d, "wstunnel.log"), ReadyWait: 5 * time.Second}
}

func TestArgsKeepSecretOut(t *testing.T) {
	c := Config{Bin: "/usr/lib/moonsage/wstunnel", URL: "wss://www.example.com:443", Prefix: prefix, Listen: "127.0.0.1:51821", Remote: "127.0.0.1:443"}
	a := strings.Join(c.Args(), " ")
	if strings.Contains(a, prefix) {
		t.Fatal("路径前缀不该出现在命令行里")
	}
	for _, want := range []string{"--connection-retry-max-backoff 10s", "--websocket-ping-frequency 10s", "--tls-verify-certificate",
		"-L udp://127.0.0.1:51821:127.0.0.1:443?timeout_sec=0", "wss://www.example.com:443"} {
		if !strings.Contains(a, want) {
			t.Errorf("参数里没有 %q：%s", want, a)
		}
	}
	env := strings.Join(c.Env(), "\n")
	if !strings.Contains(env, "WSTUNNEL_HTTP_UPGRADE_PATH_PREFIX="+prefix) || strings.Contains(env, "PROXY") {
		t.Fatalf("环境变量不对：%s", env)
	}
}

func TestStartStopRestart(t *testing.T) {
	t.Setenv("HTTP_PROXY", "http://不该带进去:1")
	c := testCfg(t)
	m := New(c, nil)
	if err := m.Start(context.Background()); err != nil {
		t.Fatal(err)
	}
	defer m.Stop()
	pid := m.Pid()
	if !m.Running() || pid == 0 {
		t.Fatal("没在跑")
	}
	b, _ := os.ReadFile(c.PidFile)
	if !strings.HasPrefix(string(b), strconv.Itoa(pid)+"\n") {
		t.Fatalf("进程号文件不对：%q", b)
	}
	if err := m.Start(context.Background()); err != nil || m.Pid() != pid {
		t.Fatal("已在跑时 Start 不该再起一个")
	}
	if err := m.Restart(context.Background()); err != nil {
		t.Fatal(err)
	}
	if m.Pid() == pid || m.Pid() == 0 {
		t.Fatal("Restart 没换进程")
	}
	if p, _ := os.FindProcess(pid); p.Signal(syscallZero) == nil {
		t.Fatal("旧的 wstunnel 还活着")
	}
	time.Sleep(200 * time.Millisecond)
	m.Stop()
	if m.Running() {
		t.Fatal("停了还在跑")
	}
	if _, err := os.Stat(c.PidFile); !os.IsNotExist(err) {
		t.Fatal("停了以后进程号文件该删")
	}
	log, _ := os.ReadFile(c.LogFile)
	if strings.Contains(string(log), prefix) || !strings.Contains(string(log), "<路径密钥>") {
		t.Fatalf("输出里的路径前缀没抹掉：%q", log)
	}
	if strings.Contains(string(log), "不该带进去") {
		t.Fatal("HTTP_PROXY 被带进 wstunnel 了")
	}
}

func TestStartFails(t *testing.T) {
	c := testCfg(t)
	c.URL = "wss://exit.test:443"
	m := New(c, nil)
	if err := m.Start(context.Background()); err == nil && runtime.GOOS == "linux" {
		t.Fatal("起来就退出应该报错")
	}
	m.Stop()
	if err := New(Config{}, nil).Start(context.Background()); err == nil {
		t.Fatal("没有配置应该报错")
	}
}

func TestKillLeftover(t *testing.T) {
	c := testCfg(t)
	cmd := exec.Command(c.Bin, c.Args()...)
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}
	done := make(chan struct{})
	go func() { cmd.Wait(); close(done) }()
	defer cmd.Process.Kill()
	// 进程号文件记的二进制不是它：不杀
	os.WriteFile(c.PidFile, []byte(fmt.Sprintf("%d\n/usr/bin/别的\n", cmd.Process.Pid)), 0o600)
	if n, _ := KillLeftover(c.PidFile); n != 0 {
		t.Fatal("二进制对不上也杀了")
	}
	os.WriteFile(c.PidFile, []byte(fmt.Sprintf("%d\n%s\n", cmd.Process.Pid, c.Bin)), 0o600)
	n, err := KillLeftover(c.PidFile)
	if err != nil {
		t.Fatal(err)
	}
	if runtime.GOOS != "linux" && runtime.GOOS != "darwin" {
		if n != 0 {
			t.Fatal("看不了进程可执行文件的系统上不该杀")
		}
		return
	}
	if n != cmd.Process.Pid {
		t.Fatal("没杀掉上次留下的 wstunnel")
	}
	select {
	case <-done:
	case <-time.After(3 * time.Second):
		t.Fatal("杀了还活着")
	}
	if _, err := os.Stat(c.PidFile); !os.IsNotExist(err) {
		t.Fatal("进程号文件该删")
	}
	if n, err := KillLeftover(c.PidFile); n != 0 || err != nil {
		t.Fatal("没有进程号文件时什么都不做")
	}
}

func TestCapped(t *testing.T) {
	p := filepath.Join(t.TempDir(), "w.log")
	var got []string
	c := newCapped(p, 64, func(line string) { got = append(got, line) })
	c.reset(p, "SECRET")
	c.Write([]byte("a SEC"))
	c.Write([]byte("RET b\n")) // 前缀跨两次写
	c.Write([]byte(strings.Repeat("x", 100) + "\n"))
	c.Write([]byte("后面的\n"))
	b, _ := os.ReadFile(p)
	if strings.Contains(string(b), "SECRET") || strings.Contains(string(b), "后面的") || !strings.Contains(string(b), "超过 1 MB") ||
		!strings.Contains(string(b), "a <路径密钥> b") {
		t.Fatalf("%q", b)
	}
	if len(got) != 3 || got[0] != "a <路径密钥> b" || got[2] != "后面的" {
		t.Fatalf("每一行（抹过前缀的）交给 onLine：%q", got)
	}
}

// selfSigned 生成一张自签证书（自己当根），写成 PEM 文件；返回 tls 证书和文件路径。
func selfSigned(t *testing.T, dir string, names []string, notBefore, notAfter time.Time) (tls.Certificate, string) {
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	tpl := &x509.Certificate{SerialNumber: big.NewInt(time.Now().UnixNano()), Subject: pkix.Name{CommonName: names[0]},
		NotBefore: notBefore, NotAfter: notAfter, DNSNames: names, IsCA: true, BasicConstraintsValid: true,
		KeyUsage: x509.KeyUsageDigitalSignature | x509.KeyUsageCertSign, ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth}}
	der, err := x509.CreateCertificate(rand.Reader, tpl, tpl, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	f := filepath.Join(dir, names[0]+".pem")
	os.WriteFile(f, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}), 0o644)
	return tls.Certificate{Certificate: [][]byte{der}, PrivateKey: key}, f
}

// tlsServer 在 127.0.0.1 上起一个只握手的 TLS 服务，返回地址。
func tlsServer(t *testing.T, cert tls.Certificate) string {
	l, err := tls.Listen("tcp", "127.0.0.1:0", &tls.Config{Certificates: []tls.Certificate{cert}})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { l.Close() })
	go func() {
		for {
			c, err := l.Accept()
			if err != nil {
				return
			}
			go func() { c.(*tls.Conn).Handshake(); c.Close() }()
		}
	}()
	return l.Addr().String()
}

// CheckTLS 照 wstunnel 一样验前门的证书，按 Go 的 x509 错误说原因（wstunnel 11.0.0 自己不说）。
func TestCheckTLS(t *testing.T) {
	d := t.TempDir()
	now := time.Now()
	good, goodCA := selfSigned(t, d, []string{"localhost"}, now.Add(-time.Hour), now.Add(time.Hour))
	_, otherCA := selfSigned(t, d, []string{"other.test"}, now.Add(-time.Hour), now.Add(time.Hour))
	old, oldCA := selfSigned(t, d, []string{"old.localhost", "localhost"}, now.Add(-48*time.Hour), now.Add(-24*time.Hour))
	addr := tlsServer(t, good)
	_, port, _ := net.SplitHostPort(addr)
	oldAddr := tlsServer(t, old)
	_, oldPort, _ := net.SplitHostPort(oldAddr)
	closed := freePortTCP(t)
	cases := []struct {
		name, url, ca, want string
	}{
		{"证书对", "wss://localhost:" + port, goodCA, ""},
		{"CA 不对", "wss://localhost:" + port, otherCA, WhyUnknownCA},
		{"名字对不上", "wss://127.0.0.1:" + port, goodCA, WhyName},
		{"过期", "wss://localhost:" + oldPort, oldCA, WhyTime},
		{"连不上不算证书的问题", "wss://127.0.0.1:" + closed, goodCA, ""},
		{"网址不对", "%%", goodCA, ""},
	}
	for _, c := range cases {
		why, detail := CheckTLS(context.Background(), c.url, c.ca)
		if why != c.want {
			t.Errorf("%s：得 %q（%s），要 %q", c.name, why, detail, c.want)
		}
	}
}

func freePortTCP(t *testing.T) string {
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	_, p, _ := net.SplitHostPort(l.Addr().String())
	l.Close()
	return p
}

// 管家看到 wstunnel 连接池拿不到连接时自己去验一次，证书的问题在 moonsaged 的日志里记一行（只一行）；
// 读不到根证书库那句原话直接报；连不上前门（不是证书的问题）不记。
func TestCertProblemLogged(t *testing.T) {
	d := t.TempDir()
	now := time.Now()
	good, _ := selfSigned(t, d, []string{"localhost"}, now.Add(-time.Hour), now.Add(time.Hour))
	_, otherCA := selfSigned(t, d, []string{"other.test"}, now.Add(-time.Hour), now.Add(time.Hour))
	addr := tlsServer(t, good)
	_, port, _ := net.SplitHostPort(addr)
	run := func(url, remote, ca string) []string {
		c := testCfg(t)
		c.URL, c.Remote, c.CAFile = url, remote, ca
		var mu sync.Mutex
		var logs []string
		m := New(c, func(s string) { mu.Lock(); logs = append(logs, s); mu.Unlock() })
		if err := m.Start(context.Background()); err != nil {
			t.Fatal(err)
		}
		defer m.Stop()
		time.Sleep(1500 * time.Millisecond)
		mu.Lock()
		defer mu.Unlock()
		return append([]string(nil), logs...)
	}
	logs := run("wss://localhost:"+port, "127.0.0.1:9", otherCA)
	if len(logs) != 1 || !strings.HasPrefix(logs[0], "wstunnel 连前门时证书没验过："+WhyUnknownCA) ||
		!strings.Contains(logs[0], "TCP 线路用不了") || !strings.Contains(logs[0], "moonsaged 自己连前门验证：") {
		t.Fatalf("CA 不对：要在日志里记一行：%q", logs)
	}
	logs = run("wss://localhost:"+port, "127.0.0.1:8", "")
	if len(logs) != 1 || !strings.Contains(logs[0], WhyNoRoots) || !strings.Contains(logs[0], "loaded no system certificates") {
		t.Fatalf("读不到根证书库：%q", logs)
	}
	logs = run("wss://127.0.0.1:"+freePortTCP(t), "127.0.0.1:9", otherCA)
	if len(logs) != 0 {
		t.Fatalf("连不上前门不是证书的问题，不该记：%q", logs)
	}
}

func TestCAFileOnly(t *testing.T) {
	t.Setenv("SSL_CERT_FILE", "/etc/从环境来的.pem")
	t.Setenv("SSL_CERT_DIR", "/etc/从环境来的")
	if env := strings.Join(Config{Prefix: "p"}.Env(), "\n"); strings.Contains(env, "SSL_CERT") {
		t.Fatalf("没配 test_ca_file 时不给，环境里的也不传：%s", env)
	}
	env := strings.Join(Config{Prefix: "p", CAFile: "/etc/server-kit/frontdoor-test/ca.pem"}.Env(), "\n")
	if !strings.Contains(env, "SSL_CERT_FILE=/etc/server-kit/frontdoor-test/ca.pem") || strings.Contains(env, "SSL_CERT_DIR") || strings.Contains(env, "从环境来的") {
		t.Fatalf("配了就只给它：%s", env)
	}
	// 经真的子进程核一遍：假的 wstunnel 把它看到的打出来
	tc := testCfg(t)
	tc.CAFile = "/etc/server-kit/frontdoor-test/ca.pem"
	m := New(tc, nil)
	if err := m.Start(context.Background()); err != nil {
		t.Fatal(err)
	}
	time.Sleep(300 * time.Millisecond)
	m.Stop()
	b, _ := os.ReadFile(tc.LogFile)
	if !strings.Contains(string(b), "ca= /etc/server-kit/frontdoor-test/ca.pem") {
		t.Fatalf("wstunnel 没拿到 SSL_CERT_FILE：%q", b)
	}
}

var syscallZero = syscall0()
