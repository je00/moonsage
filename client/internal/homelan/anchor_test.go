package homelan

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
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
	// 名字对不上（SNI 用档案里锚点的名字，证书不是它的）
	if err := VerifyAnchor(ctx, profile.HomeAnchor{Host: "hub.example.net", Address: addr, Port: port}, pool, time.Second); err == nil ||
		!strings.Contains(err.Error(), "名字") {
		t.Fatalf("名字对不上不该核过：%v", err)
	}
	// 别的 CA 签的（比如同网段别人的机器上一张自签的同名证书）
	other, _ := testCA(t, "git.example.net")
	if err := VerifyAnchor(ctx, a, other, time.Second); err == nil || !strings.Contains(err.Error(), "CA") {
		t.Fatalf("CA 不对不该核过：%v", err)
	}
	// 连不上
	l, _ := net.Listen("tcp", "127.0.0.1:0")
	_, closed, _ := net.SplitHostPort(l.Addr().String())
	l.Close()
	cp, _ := strconv.Atoi(closed)
	if err := VerifyAnchor(ctx, profile.HomeAnchor{Host: "git.example.net", Address: "127.0.0.1", Port: cp}, pool, time.Second); err == nil ||
		!strings.Contains(err.Error(), "连不上") {
		t.Fatalf("连不上应该说连不上：%v", err)
	}
}
