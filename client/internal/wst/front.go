package wst

import (
	"bufio"
	"context"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"net"
	"net/http"
	"net/url"
	"os"
	"time"
)

// Front 是连一次前门的结果（moonsage doctor 用）：证书验没验过、证书上的名字和到期、前门的钟。
type Front struct {
	Addr     string    // 连的是哪个 IP:端口
	Err      error     // 连不上或握手没过
	Why      string    // 握手没过时，是证书的哪种问题（空：不是证书的问题，是连不上）
	Names    []string  // 证书上的名字
	Issuer   string    // 签发者
	NotAfter time.Time // 到期
	Date     time.Time // 前门 HTTP 回应的 Date（零值：没拿到）
}

// ProbeFront 照 wstunnel 一样验证书（caFile 为空信系统证书库，不空只信它）连一次前门，再发一个 HEAD / 看前门的钟。
func ProbeFront(ctx context.Context, u, caFile string) Front {
	var f Front
	pu, err := url.Parse(u)
	if err != nil || pu.Hostname() == "" {
		f.Err = errors.New("前门地址无效")
		return f
	}
	port := pu.Port()
	if port == "" {
		port = "443"
	}
	conf := &tls.Config{ServerName: pu.Hostname(), MinVersion: tls.VersionTLS12}
	if caFile != "" {
		b, err := os.ReadFile(caFile)
		if err != nil {
			f.Err = err
			return f
		}
		pool := x509.NewCertPool()
		if !pool.AppendCertsFromPEM(b) {
			f.Err = errors.New("test_ca_file 里没有 PEM 格式的证书")
			return f
		}
		conf.RootCAs = pool
	}
	d := tls.Dialer{NetDialer: &net.Dialer{Timeout: 10 * time.Second}, Config: conf}
	c, err := d.DialContext(ctx, "tcp", net.JoinHostPort(pu.Hostname(), port))
	if err != nil {
		f.Err, f.Why = err, Classify(err)
		return f
	}
	defer c.Close()
	tc := c.(*tls.Conn)
	f.Addr = tc.RemoteAddr().String()
	if cs := tc.ConnectionState(); len(cs.PeerCertificates) > 0 {
		leaf := cs.PeerCertificates[0]
		f.Names, f.Issuer, f.NotAfter = leaf.DNSNames, leaf.Issuer.CommonName, leaf.NotAfter
	}
	tc.SetDeadline(time.Now().Add(10 * time.Second))
	req, _ := http.NewRequest(http.MethodHead, "https://"+pu.Host+"/", nil)
	req.Header.Set("User-Agent", "moonsage-doctor")
	req.Close = true
	if req.Write(tc) == nil {
		if resp, err := http.ReadResponse(bufio.NewReader(tc), req); err == nil {
			resp.Body.Close()
			if t, err := http.ParseTime(resp.Header.Get("Date")); err == nil {
				f.Date = t
			}
		}
	}
	return f
}
