package wst

// 证书没验过时，日志要写明是证书的问题（Z3c）。
//
// wstunnel 11.0.0 自己不说为什么连不上：11-17 在测试机上实测（docs/client/实测/结果.md 的 Z3c 一节），CA 不对、名字对不上、
// 证书过期三种，客户端的输出（INFO、DEBUG 都一样）只有连接池的「failed to get a connection to the server from the pool: TimedOut」，
// rustls 的报错被连接池吞了，只有服务端那头记着对方发来的 BadCertificate、CertificateExpired。唯一有原文的是本机读不到
// 根证书库：起来时打一句「DNS resolver has loaded no system certificates」。
// 所以：认出那一句就直接报；看到连接池拿不到连接时，moonsaged 自己用 Go 连一次前门（同一个主机、端口，信同一套根证书：
// 系统证书库，或 test_ca_file），握手验证书，按 Go 的 x509 错误说出原因。握手成功、或者根本连不上（网断、前门停了），
// 就不是证书的问题，这里不记（moonsaged 照常记 TCP 线路不通）。每起一次 wstunnel 最多记一行。

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"net"
	"net/url"
	"os"
	"strings"
	"sync"
	"time"
)

const (
	poolFailure = "failed to get a connection to the server from the pool" // wstunnel 连不上服务端时连接池打的那句
	noRoots     = "loaded no system certificates"                          // wstunnel 读不到系统根证书库时打的那句
)

// notes 是这次起的 wstunnel 的提示状态。
type notes struct {
	mu       sync.Mutex
	gen      int    // 起一次 wstunnel 加一，后台的检查回来时核对还是不是同一个
	url      string // 这次的前门
	caFile   string // 这次信的 CA（空是系统证书库）
	noted    bool   // 已经记过一行了
	checking bool   // 已经在自己连前门验证书了
}

func (n *notes) reset(url, caFile string) {
	n.mu.Lock()
	n.gen++
	n.url, n.caFile, n.noted, n.checking = url, caFile, false, false
	n.mu.Unlock()
}

// onLine 看 wstunnel 的每一行输出（已抹掉路径前缀）。
func (m *Manager) onLine(line string) {
	n := &m.notes
	n.mu.Lock()
	if n.noted {
		n.mu.Unlock()
		return
	}
	if strings.Contains(line, noRoots) {
		n.noted = true
		n.mu.Unlock()
		m.log(certMsg(WhyNoRoots, "wstunnel 原文："+clip(line)))
		return
	}
	if strings.Contains(line, poolFailure) && !n.checking {
		n.checking = true
		gen, u, ca := n.gen, n.url, n.caFile
		n.mu.Unlock()
		go m.diagnose(gen, u, ca)
		return
	}
	n.mu.Unlock()
}

func (m *Manager) diagnose(gen int, u, caFile string) {
	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()
	why, detail := CheckTLS(ctx, u, caFile)
	if why == "" {
		return
	}
	n := &m.notes
	n.mu.Lock()
	if n.gen != gen || n.noted {
		n.mu.Unlock()
		return
	}
	n.noted = true
	n.mu.Unlock()
	m.log(certMsg(why, "moonsaged 自己连前门验证："+clip(detail)))
}

func certMsg(why, detail string) string {
	return "wstunnel 连前门时证书没验过：" + why + "。TCP 线路用不了，查前门的证书或本机的根证书库（" + detail + "）"
}

func clip(s string) string {
	if len(s) > 300 {
		return s[:300] + "…"
	}
	return s
}

// 证书没验过的几种原因（给人看的话）。
const (
	WhyUnknownCA = "签发证书的 CA 不在本机信任的根证书里"
	WhyName      = "证书上的名字和前门的域名对不上"
	WhyTime      = "证书过期了或还没到生效时间（也可能是本机时钟不对）"
	WhyNoRoots   = "读不到本机的根证书库（Linux 上要装 ca-certificates）"
	WhyOther     = "证书不对"
)

// CheckTLS 连一次 wstunnel 的前门（u 是 wss://主机:端口），照 wstunnel 一样验证书：caFile 为空信系统证书库，
// 不空就只信这个文件里的 CA。证书没验过返回原因和 Go 的原话；握手成功、连不上、u 不对都返回空（不是证书的问题）。
func CheckTLS(ctx context.Context, u, caFile string) (why, detail string) {
	pu, err := url.Parse(u)
	if err != nil || pu.Hostname() == "" {
		return "", ""
	}
	port := pu.Port()
	if port == "" {
		port = "443"
	}
	conf := &tls.Config{ServerName: pu.Hostname(), MinVersion: tls.VersionTLS12}
	if caFile != "" {
		b, err := os.ReadFile(caFile)
		if err != nil {
			return "", ""
		}
		pool := x509.NewCertPool()
		if !pool.AppendCertsFromPEM(b) {
			return "", ""
		}
		conf.RootCAs = pool
	}
	d := tls.Dialer{NetDialer: &net.Dialer{Timeout: 10 * time.Second}, Config: conf}
	c, err := d.DialContext(ctx, "tcp", net.JoinHostPort(pu.Hostname(), port))
	if err == nil {
		c.Close()
		return "", ""
	}
	return Classify(err), err.Error()
}

// Classify 按 Go 的 x509 错误说证书没验过的原因；不是证书的问题返回空（在家直连核锚点也用它）。
func Classify(err error) string {
	var ua x509.UnknownAuthorityError
	var he x509.HostnameError
	var ci x509.CertificateInvalidError
	var sr x509.SystemRootsError
	var cv *tls.CertificateVerificationError
	switch {
	case errors.As(err, &sr):
		return WhyNoRoots
	case errors.As(err, &ua):
		return WhyUnknownCA
	case errors.As(err, &he):
		return WhyName
	case errors.As(err, &ci):
		if ci.Reason == x509.Expired {
			return WhyTime
		}
		return WhyOther
	case errors.As(err, &cv):
		return WhyOther
	}
	return ""
}
