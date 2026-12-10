package profile

import (
	"context"
	"errors"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

// 91（设计 7.1「上报回应带摘要」）：刷新的结果分两类。「取失败」（连不上、超时、5xx、429、读到一半断了、等前一次刷新等到放弃）下一分钟
// 可以再取；别的（404 等 4xx、档案不合法、节点不对、存不下）是「取到了」，再取也一样。
// 两类都照旧回原来那句错误（日志、moonsage profile refresh 的回话不变）。
func TestRefreshResultIsClassified(t *testing.T) {
	type reply func(w http.ResponseWriter, r *http.Request)
	status := func(code int) reply {
		return func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(code) }
	}
	body := func(b []byte) reply { return func(w http.ResponseWriter, _ *http.Request) { writeSigned(w, b) } }
	cut := func(w http.ResponseWriter, _ *http.Request) { // 说好 1000 字节，写一点就断
		w.Header().Set("Content-Length", "1000")
		w.WriteHeader(http.StatusOK)
		w.Write([]byte(`{"schema":1`))
		conn, _, err := w.(http.Hijacker).Hijack()
		if err == nil {
			conn.Close()
		}
	}
	slow := func(w http.ResponseWriter, r *http.Request) { <-r.Context().Done() }

	cases := []struct {
		name  string
		reply reply
		setup func(t *testing.T, s *Store, url string, served *[]byte) context.Context
		fetch bool   // 要是「取失败」
		nf    bool   // 要是前门回 404（NotFound）
		text  string // 错误里要有的（原来那句）
	}{
		{name: "500", reply: status(500), fetch: true, text: "前门回 500"},
		{name: "502", reply: status(502), fetch: true, text: "前门回 502"},
		{name: "503", reply: status(503), fetch: true, text: "前门回 503"},
		{name: "429", reply: status(429), fetch: true, text: "前门回 429"},
		{name: "408", reply: status(408), fetch: true, text: "前门回 408"},
		{name: "读到一半断了", reply: cut, fetch: true},
		{name: "超时", reply: slow, fetch: true, setup: func(t *testing.T, _ *Store, _ string, _ *[]byte) context.Context {
			ctx, cancel := context.WithTimeout(context.Background(), 50*time.Millisecond)
			t.Cleanup(cancel)
			return ctx
		}},
		{name: "连不上", fetch: true, setup: func(t *testing.T, s *Store, _ string, _ *[]byte) context.Context {
			l, err := net.Listen("tcp", "127.0.0.1:0")
			if err != nil {
				t.Fatal(err)
			}
			addr := l.Addr().String()
			l.Close()
			s.cur.ProfileURL = "https://" + addr + "/" + token + "/moonsage-z3-dev.json"
			return context.Background()
		}},
		{name: "等前一次刷新等到放弃", reply: body(nil), fetch: true, setup: func(t *testing.T, s *Store, _ string, _ *[]byte) context.Context {
			s.rsem = make(chan struct{}, 1)
			s.rsem <- struct{}{} // 前一次占着
			ctx, cancel := context.WithTimeout(context.Background(), 20*time.Millisecond)
			t.Cleanup(cancel)
			return ctx
		}},
		{name: "404", reply: status(404), nf: true, text: "前门回 404"},
		{name: "403", reply: status(403), text: "前门回 403"},
		{name: "410", reply: status(410), text: "前门回 410"},
		{name: "不是档案", reply: body([]byte("<html>")), text: "档案不是 JSON"},
		{name: "节点不对", text: "不是 z3-dev", setup: func(t *testing.T, s *Store, url string, served *[]byte) context.Context {
			other := strings.Replace(string(sample(url, 443)), `"z3-dev"`, `"other"`, 1)
			*served = []byte(other)
			return context.Background()
		}},
		{name: "存不下", text: "存不下", setup: func(t *testing.T, s *Store, url string, served *[]byte) context.Context {
			*served = sample(url, 8443)
			s.Path = filepath.Join(t.TempDir(), "gone", "profile.json")
			return context.Background()
		}},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			var served []byte
			srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				if served != nil {
					writeSigned(w, served)
					return
				}
				c.reply(w, r)
			}))
			defer srv.Close()
			url := srv.URL + "/" + token + "/moonsage-z3-dev.json"
			path := filepath.Join(t.TempDir(), "profile.json")
			if err := Save(path, sample(url, 443)); err != nil {
				t.Fatal(err)
			}
			s, err := Open(path, nil)
			if err != nil {
				t.Fatal(err)
			}
			s.Client = srv.Client()
			s.PSK = testKey
			ctx := context.Background()
			if c.setup != nil {
				ctx = c.setup(t, s, url, &served)
			}
			_, err = s.RefreshNow(ctx)
			if err == nil {
				t.Fatal("该出错")
			}
			if FetchFailed(err) != c.fetch {
				t.Fatalf("「取失败」= %v，要 %v：%v", FetchFailed(err), c.fetch, err)
			}
			if NotFound(err) != c.nf {
				t.Fatalf("NotFound = %v，要 %v：%v", NotFound(err), c.nf, err)
			}
			if !strings.Contains(err.Error(), c.text) {
				t.Fatalf("错误说的是 %q，要有 %q", err, c.text)
			}
			if strings.Contains(err.Error(), token) {
				t.Fatalf("错误里带了令牌：%v", err)
			}
		})
	}
	if FetchFailed(nil) || FetchFailed(errors.New("x")) || FetchFailed(os.ErrNotExist) {
		t.Fatal("别的错不是「取失败」")
	}
	if NotFound(nil) || NotFound(errors.New("前门回 404")) || NotFound(&FetchError{&StatusError{503}}) {
		t.Fatal("只有前门真回了 404 才是 NotFound")
	}
}

// 取到了、和本机一样或换上了新的：不出错。
func TestRefreshResultOK(t *testing.T) {
	var b []byte
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { writeSigned(w, b) }))
	defer srv.Close()
	url := srv.URL + "/" + token + "/moonsage-z3-dev.json"
	path := filepath.Join(t.TempDir(), "profile.json")
	Save(path, sample(url, 443))
	s, err := Open(path, nil)
	if err != nil {
		t.Fatal(err)
	}
	s.Client = srv.Client()
	s.PSK = testKey
	for _, port := range []int{443, 8443} {
		b = sample(url, port)
		if _, err := s.RefreshNow(context.Background()); err != nil {
			t.Fatalf("端口 %d：%v", port, err)
		}
	}
}
