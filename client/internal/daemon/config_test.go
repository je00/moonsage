package daemon

import (
	"bytes"
	"encoding/pem"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"moonsage/client/internal/machine"
	"moonsage/client/internal/profile"
)

func TestLoadConfig(t *testing.T) {
	d := t.TempDir()
	c, err := LoadConfig(filepath.Join(d, "没有.json"))
	if err != nil || c.Interface != "awg0" || c.Mode != "relay" || c.Relay != "127.0.0.1:51900" {
		t.Fatalf("没有配置文件时用默认：%+v %v", c, err)
	}
	p := filepath.Join(d, "c.json")
	os.WriteFile(p, []byte(`{"interface":"z3a","awg_quick":"/tmp/z3/z3a.conf","mode":"endpoint","timers":{"Retry":"20s,1m","TryWin":"4s","FlapMax":"5"}}`), 0o600)
	c, err = LoadConfig(p)
	if err != nil {
		t.Fatal(err)
	}
	os.WriteFile(p, []byte(`{"killswitch":{"allow_file":"/etc/moonsage/killswitch-allow.conf"}}`), 0o600)
	if c, err := LoadConfig(p); err != nil || c.KSAllowFile() != "/etc/moonsage/killswitch-allow.conf" {
		t.Fatalf("%+v %v", c.Killswitch, err)
	}
	os.WriteFile(p, []byte(`{"interface":"z3a","awg_quick":"/tmp/z3/z3a.conf","mode":"endpoint","timers":{"Retry":"20s,1m","TryWin":"4s","FlapMax":"5"}}`), 0o600)
	c, _ = LoadConfig(p)
	m, _ := c.Machine()
	if m.Exec != machine.ExecEndpoint || m.Iface != "z3a" || len(m.Retry) != 2 || m.Retry[0] != 20*time.Second || m.TryWin != 4*time.Second || m.FlapMax != 5 {
		t.Fatalf("配置没用上：%+v", m)
	}
	os.WriteFile(p, []byte(`{"Direct":false,"home-lan":false,"未来键":1,"docker":{"container":"awg","new_flag":true},"killswitch":{"alow_file":"x"}}`), 0o600)
	c, err = LoadConfig(p)
	if err != nil || c.DirectOn() || !c.HomeOn() || len(c.Warnings) != 4 {
		t.Fatalf("未知键应忽略，大小写不同的已知键仍生效：%v %v", c.Warnings, err)
	}
	for _, s := range []string{`"未来键"`, `"docker"`, `像是 "home_lan" 写错了`, `像是 "killswitch.allow_file" 写错了`} {
		if !strings.Contains(strings.Join(c.Warnings, "\n"), s) {
			t.Errorf("少了 %s：%v", s, c.Warnings)
		}
	}
	for _, bad := range []string{`{"mode":"fast"}`, `{"direct":"no"}`, `{"timers":{"Nope":"1s"}}`, `{"timers":{"TryWin":"快"}}`, `{"timers":{"Exec":"1"}}`,
		// 手写直连例外表只许在 /etc/moonsage 下（Z8b 审查低）
		`{"killswitch":{"allow_file":"/tmp/allow.conf"}}`, `{"killswitch":{"allow_file":"/etc/moonsage/../allow.conf"}}`,
		`{"killswitch":{"allow_file":"allow.conf"}}`} {
		os.WriteFile(p, []byte(bad), 0o600)
		if _, err := LoadConfig(p); err == nil {
			t.Errorf("%s 应该报错", bad)
		}
	}
}

func TestSaveLoadState(t *testing.T) {
	p := filepath.Join(t.TempDir(), "state.json")
	if r := LoadState(p); r.Pin != machine.PinAuto || r.Mode != machine.ModeUnknown {
		t.Fatal("没有状态文件时从头来")
	}
	lock := time.Date(2026, 11, 16, 9, 0, 0, 0, time.UTC)
	ports := []time.Time{lock.Add(-time.Minute), lock} // 1 小时内换端口的时刻（Z5b 的上限），重启以后照算
	if err := SaveState(p, machine.Restore{Pin: machine.PinTCP, LockUntil: lock, Drops: []time.Time{lock}, Mode: machine.ModeRx, PortTimes: ports}); err != nil {
		t.Fatal(err)
	}
	r := LoadState(p)
	if r.Pin != machine.PinTCP || !r.LockUntil.Equal(lock) || len(r.Drops) != 1 || r.Mode != machine.ModeRx ||
		len(r.PortTimes) != 2 || !r.PortTimes[1].Equal(lock) {
		t.Fatalf("读回来不对：%+v", r)
	}
	if fi, _ := os.Stat(p); fi.Mode().Perm() != 0o600 {
		t.Fatal("状态文件要 0600")
	}
}

func TestLogger(t *testing.T) {
	p := filepath.Join(t.TempDir(), "m.log")
	var out bytes.Buffer
	l := NewLogger(&out, p)
	l.limit = 200
	l.now = func() time.Time { return time.Date(2026, 11, 16, 15, 20, 1, 0, time.Local) }
	for i := 0; i < 10; i++ {
		l.Logf("第 %d 行：切到 TCP", i)
	}
	if !strings.HasPrefix(out.String(), "2026-11-16 15:20:01 第 0 行：切到 TCP\n") {
		t.Fatalf("格式不对：%q", out.String())
	}
	if got := l.After(7, 0); len(got) != 3 || got[0].Seq != 8 {
		t.Fatalf("After 不对：%v", got)
	}
	if got := l.After(0, 2); len(got) != 2 || got[1].Seq != 10 {
		t.Fatalf("最多 n 行取最后的：%v", got)
	}
	if _, err := os.Stat(p + ".1"); err != nil {
		t.Fatal("超过上限没轮换")
	}
	l.Close()
}

// test_ca_file：只给测试机用。设了，刷档案的 HTTPS 只信这个 CA（换掉系统证书库）；没设用系统证书库。
func TestTestCAFile(t *testing.T) {
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { w.Write([]byte("ok")) }))
	defer srv.Close()
	d := t.TempDir()
	ca := filepath.Join(d, "ca.pem")
	os.WriteFile(ca, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: srv.Certificate().Raw}), 0o644)

	p := filepath.Join(d, "c.json")
	os.WriteFile(p, []byte(`{"test_ca_file":"`+ca+`"}`), 0o600)
	c, err := LoadConfig(p)
	if err != nil {
		t.Fatal(err)
	}
	hc, err := c.HTTPClient()
	if err != nil {
		t.Fatal(err)
	}
	if resp, err := hc.Get(srv.URL); err != nil {
		t.Fatalf("配了测试 CA 该验得过：%v", err)
	} else {
		resp.Body.Close()
	}
	if got := wstConfig(c, &profile.Profile{}).CAFile; got != ca {
		t.Fatalf("wstunnel 也要拿到同一个 CA：%q", got)
	}

	plain, _ := Defaults().HTTPClient()
	if _, err := plain.Get(srv.URL); err == nil {
		t.Fatal("没配 test_ca_file 时用系统证书库，自签证书验不过")
	}

	for _, bad := range []string{filepath.Join(d, "没有.pem"), p} {
		os.WriteFile(filepath.Join(d, "bad.json"), []byte(`{"test_ca_file":"`+bad+`"}`), 0o600)
		if _, err := LoadConfig(filepath.Join(d, "bad.json")); err == nil {
			t.Errorf("test_ca_file %s 不是证书，要报错", bad)
		}
	}
}
