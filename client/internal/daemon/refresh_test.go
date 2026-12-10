package daemon

import (
	"context"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strconv"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"moonsage/client/internal/ctl"
	"moonsage/client/internal/profile"
)

func TestRefreshReadsAWGPresharedKey(t *testing.T) {
	var body []byte
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		stampProfile(w, body)
		w.Write(body)
	}))
	defer srv.Close()
	b := func(port string) []byte {
		return []byte(`{"schema":1,"node":"nas","awg":{"endpoints":[{"profile":"main","host":"192.0.2.1","port":` +
			port + `}]},"probe":{"target":"10.99.0.1"},"profile_url":"` + srv.URL + `/moonsage-nas.json"}`)
	}
	path := filepath.Join(t.TempDir(), "profile.json")
	if err := profile.Save(path, b("443")); err != nil {
		t.Fatal(err)
	}
	s, err := profile.Open(path, nil)
	if err != nil {
		t.Fatal(err)
	}
	c := Config{AWGQuick: "awg0"}
	s.Client = srv.Client()
	s.PSK = profilePSK(c, "linux", func(path string) ([]byte, error) {
		if path != "/etc/amnezia/amneziawg/awg0.conf" {
			t.Fatalf("主隧道配置路径：%s", path)
		}
		other := strings.Repeat("A", 43) + "="
		return []byte("[Interface]\nPrivateKey = " + other + "\nAddress = 10.99.0.4/24\n" +
			"[Peer]\nPublicKey = " + other + "\nPresharedKey = " + fixturePSK +
			"\nEndpoint = 192.0.2.1:443\nAllowedIPs = 10.99.0.0/24\n"), nil
	})
	body = b("51821")
	if err := s.Refresh(context.Background()); err != nil || s.Get().AWG.Endpoints[0].Port != 51821 {
		t.Fatalf("应采用按主隧道密钥认证的档案：%v", err)
	}
}

const fixturePSK = "AAECAwQFBgcICQoLDA0ODxAREhMUFRYXGBkaGxwdHh8="

func profileTestKey(context.Context) (string, error) { return fixturePSK, nil }

func stampProfile(w http.ResponseWriter, b []byte) {
	mac, _ := profile.MAC(b, fixturePSK)
	w.Header().Set(profile.MACHeader, mac)
}

// refresh-profile（89）：不是 root 也答（App 的刷新按钮）；取到新的说哪里变了，没变也说；RefreshGap 内连点回上一次的，
// 不再去前门；刷不到照实报，也进节流（Z9e 独立审查低 6）。
func TestRefreshProfileHandler(t *testing.T) {
	var hits atomic.Int32
	var body atomic.Value
	status := atomic.Int32{}
	status.Store(http.StatusOK)
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		hits.Add(1)
		b := body.Load().([]byte)
		stampProfile(w, b)
		w.WriteHeader(int(status.Load()))
		w.Write(b)
	}))
	defer srv.Close()
	url := srv.URL + "/t/moonsage-z3-dev.json"
	mk := func(port int) []byte {
		return []byte(`{"schema":1,"node":"z3-dev","awg":{"endpoints":[{"profile":"main","host":"127.0.0.1","port":` +
			strconv.Itoa(port) + `}]},"probe":{"target":"10.99.0.1"},"profile_url":"` + url + `"}`)
	}
	pp := filepath.Join(t.TempDir(), "profile.json")
	profile.Save(pp, mk(443))
	store, err := profile.Open(pp, nil)
	if err != nil {
		t.Fatal(err)
	}
	store.Client = srv.Client()
	store.PSK = profileTestKey
	pr := &profileRefresher{store: store}
	now := time.Now().Add(time.Hour) // 头一问经 handle 用真时钟；之后拨的都在它一小时以后
	clock := func() time.Time { return now }
	ask := func() ctl.Response {
		// 不是 root（PeerUID -1）：refresh-profile 照答
		return handle(ctl.Request{Cmd: "refresh-profile", PeerUID: -1}, nil, nil, nil, Config{}, pr, nil, nil, nil, nil)
	}

	body.Store(mk(443))
	if r := ask(); r.Err != "" || !r.ProfileVerified || r.Msg != "档案取到了，和本机那份一样" {
		t.Fatalf("没变：%+v", r)
	}
	body.Store(mk(8443))
	now = now.Add(RefreshGap)
	if r := pr.handle(clock); r.Err != "" || !strings.Contains(r.Msg, "档案已更新") || !strings.Contains(r.Msg, "UDP 入口") {
		t.Fatalf("变了：%+v", r)
	}
	n := hits.Load()
	now = now.Add(time.Second)
	if r := pr.handle(clock); !strings.Contains(r.Msg, "档案已更新") || hits.Load() != n {
		t.Fatalf("%s 内连点要回上一次的、不去前门：%+v，前门 %d → %d", RefreshGap, r, n, hits.Load())
	}
	now = now.Add(RefreshGap)
	status.Store(http.StatusNotFound)
	if r := pr.handle(clock); r.ProfileVerified || !strings.Contains(r.Err, "档案刷新失败") || !strings.Contains(r.Err, "前门回 404") || strings.Contains(r.Err, "/t/") {
		t.Fatalf("刷不到要照实报、不带令牌路径：%+v", r)
	}
	// 刷不到的也进节流（Z9e 独立审查低 6，主线 11-20 定；原来这里是「刷不到的不进节流」）：RefreshGap 内回上一次的错、不去前门
	n = hits.Load()
	if r := pr.handle(clock); !strings.Contains(r.Err, "前门回 404") || hits.Load() != n {
		t.Fatalf("刷不到的 %s 内也回上一次的错、不去前门：%+v，前门 %d → %d", RefreshGap, r, n, hits.Load())
	}
	now = now.Add(RefreshGap)
	if r := pr.handle(clock); r.Err == "" || hits.Load() != n+1 {
		t.Fatalf("过了 %s 再去取：%+v", RefreshGap, r)
	}
	status.Store(http.StatusOK)
	now = now.Add(RefreshGap)
	if r := pr.handle(clock); r.Err != "" || r.Msg == "" {
		t.Fatalf("前门好了照常：%+v", r)
	}
}

func TestOfflineRefreshReplyDoesNotConfirmVerification(t *testing.T) {
	p := mustProfile(t, strings.Replace(appProfile, `"profile_url":`, `"old_profile_url":`, 1))
	path := filepath.Join(t.TempDir(), "profile.json")
	if err := profile.Save(path, p.Raw()); err != nil {
		t.Fatal(err)
	}
	s, err := profile.Open(path, nil)
	if err != nil {
		t.Fatal(err)
	}
	r := (&profileRefresher{store: s}).handle(time.Now)
	if r.Err != "" || r.ProfileVerified || r.Msg != profile.OfflineRefresh {
		t.Fatal("跳过离线档案刷新时，不能回认证成功")
	}
}
