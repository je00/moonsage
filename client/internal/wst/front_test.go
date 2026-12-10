package wst

import (
	"bufio"
	"context"
	"crypto/tls"
	"net/http"
	"testing"
	"time"
)

// httpsServer 在 127.0.0.1 上起一个回 HEAD 的 HTTPS 服务（带 Date），返回地址。
func httpsServer(t *testing.T, cert tls.Certificate) string {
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
			go func() {
				defer c.Close()
				if _, err := http.ReadRequest(bufio.NewReader(c)); err != nil {
					return
				}
				c.Write([]byte("HTTP/1.1 200 OK\r\nDate: " + time.Now().UTC().Format(http.TimeFormat) + "\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"))
			}()
		}
	}()
	return l.Addr().String()
}

func TestProbeFront(t *testing.T) {
	d := t.TempDir()
	now := time.Now()
	good, goodCA := selfSigned(t, d, []string{"localhost"}, now.Add(-time.Hour), now.Add(48*time.Hour))
	_, otherCA := selfSigned(t, d, []string{"other.test"}, now.Add(-time.Hour), now.Add(time.Hour))
	addr := httpsServer(t, good)
	port := addr[len("127.0.0.1:"):]
	f := ProbeFront(context.Background(), "wss://localhost:"+port, goodCA)
	if f.Err != nil {
		t.Fatalf("验不过：%v（%s）", f.Err, f.Why)
	}
	if f.Date.IsZero() || time.Since(f.Date) > time.Minute || f.NotAfter.Sub(now) < 47*time.Hour || len(f.Names) != 1 || f.Names[0] != "localhost" {
		t.Errorf("没拿到钟或证书：%+v", f)
	}
	f = ProbeFront(context.Background(), "wss://localhost:"+port, otherCA)
	if f.Err == nil || f.Why != WhyUnknownCA {
		t.Errorf("CA 不对：%+v", f)
	}
	f = ProbeFront(context.Background(), "wss://127.0.0.1:1", goodCA)
	if f.Err == nil || f.Why != "" {
		t.Errorf("连不上不该算证书问题：%+v", f)
	}
}
