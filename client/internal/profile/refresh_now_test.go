package profile

import (
	"context"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

const fixturePSK = "AAECAwQFBgcICQoLDA0ODxAREhMUFRYXGBkaGxwdHh8="

func testKey(context.Context) (string, error) { return fixturePSK, nil }

func stamp(w http.ResponseWriter, b []byte) {
	mac, _ := MAC(b, fixturePSK)
	w.Header().Set(MACHeader, mac)
}

func writeSigned(w http.ResponseWriter, b []byte) {
	stamp(w, b)
	w.Write(b)
}

// RefreshNow（89）：回给人看的一句；后台那次和手动那次串着来，同一份新档案 OnChange 只调一次。
func TestRefreshNow(t *testing.T) {
	var body atomic.Value
	var inflight, most atomic.Int32
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		n := inflight.Add(1)
		defer inflight.Add(-1)
		if n > most.Load() {
			most.Store(n)
		}
		time.Sleep(30 * time.Millisecond) // 让两次撞上
		writeSigned(w, body.Load().([]byte))
	}))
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
	var changed atomic.Int32
	s.OnChange = func(_, _ *Profile) { changed.Add(1) }

	body.Store(sample(url, 443))
	if msg, err := s.RefreshNow(context.Background()); err != nil || msg != "" {
		t.Fatalf("没变：%q %v", msg, err)
	}
	body.Store(sample(url, 8443))
	var wg sync.WaitGroup
	msgs := make([]string, 3)
	for i := range msgs {
		wg.Add(1)
		go func(i int) {
			defer wg.Done()
			if i == 0 {
				s.RefreshAsync(context.Background())
				return
			}
			msgs[i], _ = s.RefreshNow(context.Background())
		}(i)
	}
	wg.Wait()
	for deadline := time.Now().Add(3 * time.Second); s.Get().AWG.Endpoints[0].Port != 8443 && time.Now().Before(deadline); {
		time.Sleep(10 * time.Millisecond)
	}
	time.Sleep(100 * time.Millisecond) // 后台那次刷完
	if most.Load() != 1 {
		t.Fatalf("同时去前门取了 %d 份", most.Load())
	}
	if changed.Load() != 1 {
		t.Fatalf("同一份新档案 OnChange 调了 %d 次", changed.Load())
	}
	if !strings.Contains(msgs[1]+msgs[2], "档案已更新（变了：UDP 入口") && changed.Load() == 1 && s.Get().AWG.Endpoints[0].Port == 8443 {
		// 后台那次先换上的话，两次手动的都回空（取到的和本机一样）：这也对
		if msgs[1] != "" || msgs[2] != "" {
			t.Fatalf("回话：%q", msgs)
		}
	}
}

// 89：只改了内网域名时，moonsage profile refresh 回的那句不能说「没变」（hosts 那一段马上就重写了）。
func TestDiffHosts(t *testing.T) {
	a, _ := Parse(sample("https://x/y", 443))
	b, _ := Parse(sample("https://x/y", 443))
	b.Hosts = map[string]string{"new.example.test": "10.99.0.9"}
	if d := Diff(a, b); d != "（变了：内网域名，马上更新 hosts）" {
		t.Fatal(d)
	}
	c, _ := Parse(sample("https://x/y", 8443))
	c.Hosts = b.Hosts
	if d := Diff(a, c); d != "（变了：UDP 入口；下次切换线路时用上。也变了：内网域名，马上更新 hosts）" {
		t.Fatal(d)
	}
	e, _ := Parse(sample("https://x/y", 443))
	e.Hosts = map[string]string{}
	if a.Hosts == nil && Diff(a, e) == "（moonsaged 用到的部分没变）" {
		t.Fatal("没有 hosts 和空表意思不同（空表要清掉那一段），算变了")
	}
}

// 后台那次卡在前门上时，手动那次等到自己的 ctx 到点就回「上一次档案更新还没完」，不干等到控制口超时（89 交审前）。
func TestRefreshNowWaitsWithCtx(t *testing.T) {
	release := make(chan struct{})
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		<-release
		writeSigned(w, sample("https://x/y", 443))
	}))
	defer srv.Close()
	path := filepath.Join(t.TempDir(), "profile.json")
	Save(path, sample(srv.URL+"/"+token+"/moonsage-z3-dev.json", 443))
	s, err := Open(path, nil)
	if err != nil {
		t.Fatal(err)
	}
	s.Client = srv.Client()
	s.PSK = testKey
	s.RefreshAsync(context.Background())
	time.Sleep(50 * time.Millisecond) // 后台那次拿到了、卡在前门上
	ctx, cancel := context.WithTimeout(context.Background(), 200*time.Millisecond)
	defer cancel()
	t0 := time.Now()
	_, err = s.RefreshNow(ctx)
	if err == nil || !strings.Contains(err.Error(), "上一次档案更新还没完") || time.Since(t0) > 2*time.Second {
		t.Fatalf("要按 ctx 回还没完：%v，等了 %v", err, time.Since(t0))
	}
	close(release)
	s.RefreshNow(context.Background()) // 等后台那次写完盘再收临时目录
}
