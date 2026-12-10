package profile

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"testing"
)

func TestProfileMACVector(t *testing.T) {
	// 用 Python 标准库 hmac 独立计算，和服务端一样对原文（含换行）求值。
	const want = "38e6f72348440c47509658c72191b27e6be26e9b3068551cabea0c18c0b366bd"
	b := []byte("{\"schema\":1,\"note\":\"fixture\"}\n")
	if mac, err := MAC(b, fixturePSK); err != nil || mac != want {
		t.Fatal("认证码与协议向量不一致")
	}
	if err := Verify(b, strings.ToUpper(want), fixturePSK); !errors.Is(err, ErrMAC) {
		t.Fatal("认证码应使用小写十六进制")
	}
}

func TestRefreshRejectsUnverifiedIdenticalBytes(t *testing.T) {
	var b []byte
	var code string
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		if code != "" {
			w.Header().Set(MACHeader, code)
		}
		w.Write(b)
	}))
	defer srv.Close()
	path := filepath.Join(t.TempDir(), "profile.json")
	b = sample(srv.URL+"/moonsage-z3-dev.json", 443)
	if err := Save(path, b); err != nil {
		t.Fatal(err)
	}
	s, err := Open(path, nil)
	if err != nil {
		t.Fatal(err)
	}
	s.Client, s.PSK = srv.Client(), testKey
	for _, code = range []string{"", strings.Repeat("0", 64)} {
		if err := s.Refresh(context.Background()); !errors.Is(err, ErrMAC) {
			t.Fatalf("相同字节也必须通过认证：%v", err)
		}
		p, ok, failed, _, badMAC := s.UpdateInfo()
		if !ok.IsZero() || failed.IsZero() || !badMAC || string(p.Raw()) != string(b) {
			t.Fatal("拒绝的档案不应推进成功时间或替换缓存")
		}
	}
	s.PSK = func(context.Context) (string, error) { return "", errors.New("container unavailable") }
	if err := s.Refresh(context.Background()); !FetchFailed(err) || errors.Is(err, ErrMAC) {
		t.Fatalf("读取 AWG 配置失败属于取失败：%v", err)
	}
	if _, _, _, _, badMAC := s.UpdateInfo(); !badMAC {
		t.Fatal("随后遇到取失败仍应保留档案认证码告警")
	}
	s.PSK = testKey
	code, _ = MAC(b, fixturePSK)
	if err := s.Refresh(context.Background()); err != nil {
		t.Fatal(err)
	}
	if _, _, _, _, badMAC := s.UpdateInfo(); badMAC {
		t.Fatal("成功认证后应清掉档案认证码告警")
	}
}

func TestOfflineProfilePendingUntilMatchingImport(t *testing.T) {
	path := filepath.Join(t.TempDir(), "profile.json")
	if err := Save(path, sample("", 443)); err != nil {
		t.Fatal(err)
	}
	s, err := Open(path, nil)
	if err != nil {
		t.Fatal(err)
	}
	s.PSK = testKey
	if msg, err := s.RefreshNow(context.Background()); msg != OfflineRefresh || err != nil {
		t.Fatalf("离线刷新应跳过：%s %v", msg, err)
	}
	newBody := sample("", 8443)
	p, err := Parse(newBody)
	if err != nil {
		t.Fatal(err)
	}
	if s.ObserveDigest(p.Digest()) {
		t.Fatal("离线档案不安排联网刷新")
	}
	if _, ok, failed, pending, _ := s.UpdateInfo(); !pending || !ok.IsZero() || !failed.IsZero() {
		t.Fatal("应提示更新，跳过的刷新不计成败")
	}
	mac, _ := MAC(newBody, fixturePSK)
	file, _ := json.Marshal(map[string]string{"format": FileFormat, "profile": string(newBody), "mac": mac})
	if _, err := s.Import(context.Background(), file); err != nil {
		t.Fatal(err)
	}
	if got, _, _, pending, _ := s.UpdateInfo(); pending || got.Digest() != p.Digest() {
		t.Fatal("导入相符档案后应清提示")
	}
}
