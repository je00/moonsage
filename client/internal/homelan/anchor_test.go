package homelan

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"errors"
	"math/big"
	"net"
	"strconv"
	"strings"
	"testing"
	"time"

	"moonsage/client/internal/profile"
)

// testCA 生成一个 CA 和它签的、名字是 names 的服务器证书。
func testCA(t *testing.T, names ...string) (*x509.CertPool, tls.Certificate) {
	t.Helper()
	caKey, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	ca := &x509.Certificate{SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "测试 CA"}, IsCA: true,
		NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour), KeyUsage: x509.KeyUsageCertSign,
		BasicConstraintsValid: true}
	caDER, err := x509.CreateCertificate(rand.Reader, ca, ca, &caKey.PublicKey, caKey)
	if err != nil {
		t.Fatal(err)
	}
	caCert, _ := x509.ParseCertificate(caDER)
	key, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	leaf := &x509.Certificate{SerialNumber: big.NewInt(2), Subject: pkix.Name{CommonName: names[0]}, DNSNames: names,
		NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour), ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth}}
	der, err := x509.CreateCertificate(rand.Reader, leaf, caCert, &key.PublicKey, caKey)
	if err != nil {
		t.Fatal(err)
	}
	pool := x509.NewCertPool()
	pool.AddCert(caCert)
	return pool, tls.Certificate{Certificate: [][]byte{der}, PrivateKey: key}
}

// anchorServer 在 127.0.0.1 上开一个 TLS 口，回它的地址和端口。
func anchorServer(t *testing.T, cert tls.Certificate) (string, int) {
	t.Helper()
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
	host, port, _ := net.SplitHostPort(l.Addr().String())
	p, _ := strconv.Atoi(port)
	return host, p
}

func TestVerifyAnchor(t *testing.T) {
	pool, cert := testCA(t, "git.example.net")
	addr, port := anchorServer(t, cert)
	ctx := context.Background()
	a := profile.HomeAnchor{Host: "git.example.net", Address: addr, Port: port}
	if err := VerifyAnchor(ctx, a, pool, time.Second); err != nil {
		t.Fatalf("证书对、名字对应该核过：%v", err)
	}
	other, _ := testCA(t, "git.example.net")
	// 临时回环口模拟连接拒绝、握手没回应、握手中途断开。
	listen := func() net.Listener {
		l, err := net.Listen("tcp", "127.0.0.1:0")
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { l.Close() })
		return l
	}
	silent, reset, closed := listen(), listen(), listen()
	go func() {
		if c, err := reset.Accept(); err == nil {
			c.Read(make([]byte, 1)) // 等客户端开始发握手消息再断开
			c.Close()
		}
	}()
	closed.Close()
	for _, c := range []struct {
		name, host string
		port       int
		roots      *x509.CertPool
		timeout    time.Duration
		cert       bool
		want       string
	}{
		{"名字不对", "hub.example.net", port, pool, time.Second, true, "名字"},
		{"CA 不对", a.Host, port, other, time.Second, true, "CA"},
		{"没人听", a.Host, closed.Addr().(*net.TCPAddr).Port, pool, time.Second, false, "连不上"},
		{"握手没人回", a.Host, silent.Addr().(*net.TCPAddr).Port, pool, 100 * time.Millisecond, false, "连不上"},
		{"握手中途断了", a.Host, reset.Addr().(*net.TCPAddr).Port, pool, time.Second, false, "握手没成"},
	} {
		err := VerifyAnchor(ctx, profile.HomeAnchor{Host: c.host, Address: addr, Port: c.port}, c.roots, c.timeout)
		var ae *AnchorError
		if !errors.As(err, &ae) || ae.Cert != c.cert || !strings.Contains(ae.Why, c.want) {
			t.Errorf("%s：要 Cert=%v、原因含 %q，得到 %#v", c.name, c.cert, c.want, err)
		}
	}
}
