package report

import (
	"context"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"

	"moonsage/client/internal/ctl"
)

func TestFromStatusKeepsOnlyTheReportedFields(t *testing.T) {
	sw := time.Date(2026, 11, 17, 11, 40, 5, 123456789, time.FixedZone("CST", 8*3600))
	rtt := 38250 * time.Microsecond
	r := FromStatus(&ctl.Status{Version: "0.3.0", Node: "desk", Path: "tcp", Switches24h: 3, LastSwitch: sw,
		LastSwitchWhy: "UDP 不通", Endpoint: "203.0.113.7:443", Target: "10.20.0.1"}, &rtt)
	b, _ := json.Marshal(r)
	var got map[string]any
	json.Unmarshal(b, &got)
	want := map[string]any{"version": "0.3.0", "platform": Platform, "path": "tcp", "switches_24h": 3.0,
		"last_switch": "2026-11-17T11:40:05.123456789+08:00", "last_switch_why": "UDP 不通", "probe_rtt_ms": 38.3}
	if len(got) != len(want) {
		t.Fatalf("字段不对：%s", b)
	}
	for k, v := range want {
		if got[k] != v {
			t.Errorf("%s = %v，要 %v", k, got[k], v)
		}
	}
	// 没切过、没有往返时间：零值时刻（服务端当没有）和 null
	b, _ = json.Marshal(FromStatus(&ctl.Status{Version: "dev", Path: "udp"}, nil))
	if !strings.Contains(string(b), `"last_switch":"0001-01-01T00:00:00Z"`) || !strings.Contains(string(b), `"probe_rtt_ms":null`) {
		t.Errorf("零值写法不对：%s", b)
	}
	if !strings.Contains(Platform, "-") {
		t.Errorf("平台写法不对：%s", Platform)
	}
}

func TestCheckURL(t *testing.T) {
	for _, ok := range []string{"http://10.20.0.1:9081/client/v1/report", "https://x.example/r"} {
		if CheckURL(ok) != nil {
			t.Errorf("%s 应该认", ok)
		}
	}
	for _, bad := range []string{"ftp://10.20.0.1/r", "10.20.0.1:9081", "http:///r", "http://u:p@10.20.0.1/r", "://"} {
		if CheckURL(bad) == nil {
			t.Errorf("%s 不该认", bad)
		}
	}
}

// vps 是假的上报口：记下收到的请求，按 reply 回。
type vps struct {
	mu    sync.Mutex
	got   []map[string]any
	heads []http.Header
	reply func(w http.ResponseWriter)
}

func (v *vps) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	b, _ := io.ReadAll(r.Body)
	var m map[string]any
	json.Unmarshal(b, &m)
	v.mu.Lock()
	v.got, v.heads = append(v.got, m), append(v.heads, r.Header.Clone())
	reply := v.reply
	v.mu.Unlock()
	if r.Method != http.MethodPost {
		w.WriteHeader(http.StatusMethodNotAllowed)
		return
	}
	if reply != nil {
		reply(w)
		return
	}
	w.WriteHeader(http.StatusNoContent)
}

func (v *vps) count() int {
	v.mu.Lock()
	defer v.mu.Unlock()
	return len(v.got)
}

type rig struct {
	t       *testing.T
	v       *vps
	s       *Sender
	t0      time.Time
	switch_ time.Time
	logs    []string
}

func newRig(t *testing.T) *rig {
	g := &rig{t: t, v: &vps{}, t0: time.Date(2026, 11, 17, 4, 0, 0, 0, time.UTC)}
	srv := httptest.NewServer(g.v)
	t.Cleanup(srv.Close)
	g.s = &Sender{
		URL:      func() string { return srv.URL + "/client/v1/report" },
		Collect:  func() Report { return Report{Version: "0.3.0", Platform: Platform, Path: "udp", LastSwitch: g.switch_} },
		Switched: func() time.Time { return g.switch_ },
		Log:      func(s string) { g.logs = append(g.logs, s) },
		Client:   srv.Client(),
	}
	return g
}

// at 在 t0 之后 sec 秒走一步，核这次报没报。
func (g *rig) at(sec float64, wantSent bool) {
	g.t.Helper()
	before := g.v.count()
	sent := g.s.Step(context.Background(), g.t0.Add(time.Duration(sec*float64(time.Second))))
	if sent != wantSent || (g.v.count() > before) != wantSent {
		g.t.Fatalf("第 %.0f 秒：报了=%v（VPS 收到 %d→%d），要 %v", sec, sent, before, g.v.count(), wantSent)
	}
}

func TestFirstReportThenEveryMinute(t *testing.T) {
	g := newRig(t)
	g.at(0, false)
	g.at(4, false)
	g.at(5, true)
	g.at(30, false)
	g.at(64, false)
	g.at(65, true)
	g.at(125, true)
	h := g.v.heads[0]
	if h.Get("Content-Type") != "application/json" || h.Get("Origin") != "" {
		t.Errorf("请求头不对：%v", h)
	}
	if g.v.got[0]["version"] != "0.3.0" || g.v.got[0]["platform"] != Platform {
		t.Errorf("内容不对：%v", g.v.got[0])
	}
	if len(g.logs) != 1 || !strings.Contains(g.logs[0], "报给") {
		t.Errorf("成功只在第一次记一行：%q", g.logs)
	}
}

func TestSwitchIsReportedRightAway(t *testing.T) {
	g := newRig(t)
	g.at(0, false)
	g.at(5, true)
	g.switch_ = g.t0.Add(20 * time.Second)
	g.at(20.5, true) // 不等定时的那份
	g.at(21.5, false)
	g.at(80.5, true) // 定时的从切换那份算起
	g.switch_ = g.t0.Add(90 * time.Second)
	g.at(90.4, true)
}

func TestFailedSwitchReportIsRetriedThreeTimesThenWaitsForTheSchedule(t *testing.T) {
	g := newRig(t)
	g.at(0, false)
	g.at(5, true)
	g.v.reply = func(w http.ResponseWriter) { w.WriteHeader(http.StatusBadGateway) }
	g.switch_ = g.t0.Add(30 * time.Second)
	g.at(30, true)  // 刚切过去，没报上
	g.at(31, false) //
	g.at(32, true)  // 隔 2 秒
	g.at(35, false)
	g.at(36, true) // 再隔 4 秒
	g.at(44, true) // 再隔 8 秒
	g.at(60, false)
	g.at(104, true) // 之后只剩定时的
	fails := 0
	for _, l := range g.logs {
		if strings.Contains(l, "没报上") {
			fails++
		}
	}
	if fails != 1 {
		t.Errorf("一样的失败只记一行，记了 %d 行：%q", fails, g.logs)
	}
	g.v.reply = nil
	g.at(164, true)
	if last := g.logs[len(g.logs)-1]; !strings.Contains(last, "报给") {
		t.Errorf("恢复要记一行：%q", g.logs)
	}
}

func TestTooManyRequestsWaitsForRetryAfterThenSendsThePendingSwitch(t *testing.T) {
	g := newRig(t)
	g.at(0, false)
	g.at(5, true)
	g.v.reply = func(w http.ResponseWriter) {
		w.Header().Set("Retry-After", "6")
		w.WriteHeader(http.StatusTooManyRequests)
	}
	g.switch_ = g.t0.Add(10 * time.Second)
	g.at(10, true) // 429，让等 6 秒
	g.v.reply = nil
	g.switch_ = g.t0.Add(12 * time.Second) // 等的时候又切了一次
	g.at(12, false)
	g.at(15.9, false)
	g.at(16, true) // 等完补上
	if g.v.got[len(g.v.got)-1]["last_switch"] != "2026-11-17T04:00:12Z" {
		t.Errorf("补上的应该是最新的现状：%v", g.v.got[len(g.v.got)-1])
	}
	g.at(17, false)
	for v, want := range map[string]time.Duration{"": Every, "x": Every, "0": Every, "30": 30 * time.Second, "99999": MaxRetryAfter} {
		if got := retryAfter(v); got != want {
			t.Errorf("Retry-After %q → %v，要 %v", v, got, want)
		}
	}
}

func TestNoURLMeansNoReportAndABadURLIsLoggedOnce(t *testing.T) {
	g := newRig(t)
	g.s.URL = func() string { return "" }
	g.at(5, false)
	g.switch_ = g.t0.Add(6 * time.Second)
	g.at(6, false)
	if len(g.logs) != 0 {
		t.Errorf("档案里没有上报口时不记日志：%q", g.logs)
	}
	g.s.URL = func() string { return "ftp://10.20.0.1/r" }
	g.at(70, false)
	g.at(130, false)
	if len(g.logs) != 1 || !strings.Contains(g.logs[0], "上报地址无效") {
		t.Errorf("地址无效记一行：%q", g.logs)
	}
}

func TestDefaultClientIgnoresProxyEnvironment(t *testing.T) {
	t.Setenv("HTTP_PROXY", "http://127.0.0.1:1")
	if NewClient().Transport.(*http.Transport).Proxy != nil {
		t.Fatal("上报要经隧道直连，不能走代理")
	}
}

// TestDefaultClientDoesNotFollowRedirect（Z13c 审查中 3）：上报口回 3xx 不跟着走（POST 碰上 307 会原样再发一遍）。
func TestDefaultClientDoesNotFollowRedirect(t *testing.T) {
	hit := false
	other := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { hit = true }))
	defer other.Close()
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, other.URL+"/client/v1/report", http.StatusTemporaryRedirect)
	}))
	defer srv.Close()
	resp, err := NewClient().Post(srv.URL+"/client/v1/report", "application/json", strings.NewReader("{}"))
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	if resp.StatusCode != http.StatusTemporaryRedirect || hit {
		t.Fatalf("3xx 不跟：%d，跟过去了 %v", resp.StatusCode, hit)
	}
}

// 91（设计 7.1「上报回应带摘要」）：上报口回 2xx 时带的 X-MoonSage-Profile 交给 Profile（连同这一步的 now）；
// 只认 64 位小写十六进制，别的状态码带了也不交，没有这个头不交。
func TestProfileDigestIsHandedOverOnlyFromA2xx(t *testing.T) {
	digest := strings.Repeat("a1", 32)
	cases := []struct {
		name   string
		status int
		header string
		want   string
	}{
		{"204 带头", http.StatusNoContent, digest, digest},
		{"200 带头", http.StatusOK, digest, digest},
		{"204 没有头", http.StatusNoContent, "", ""},
		{"204 大写", http.StatusNoContent, strings.ToUpper(digest), ""},
		{"204 短一位", http.StatusNoContent, digest[:63], ""},
		{"204 多一位", http.StatusNoContent, digest + "a", ""},
		{"204 不是十六进制", http.StatusNoContent, strings.Repeat("zz", 32), ""},
		{"204 带了两个", http.StatusNoContent, digest + "\n" + strings.Repeat("b2", 32), ""},
		{"429 带头", http.StatusTooManyRequests, digest, ""},
		{"403 带头", http.StatusForbidden, digest, ""},
		{"503 带头", http.StatusServiceUnavailable, digest, ""},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			g := newRig(t)
			g.v.reply = func(w http.ResponseWriter) {
				if c.header != "" {
					w.Header()["X-Moonsage-Profile"] = strings.Split(c.header, "\n")
				}
				w.WriteHeader(c.status)
			}
			var got []string
			var at []time.Time
			g.s.Profile = func(now time.Time, d string) { got, at = append(got, d), append(at, now) }
			g.at(0, false)
			g.at(FirstDelay.Seconds(), true)
			if c.want == "" {
				if len(got) != 0 {
					t.Fatalf("不该交：%q", got)
				}
				return
			}
			if len(got) != 1 || got[0] != c.want || !at[0].Equal(g.t0.Add(FirstDelay)) {
				t.Fatalf("交了 %q（%v），要 %q（%v）", got, at, c.want, g.t0.Add(FirstDelay))
			}
		})
	}
	// 没接 Profile（旧接法、测试）：照常报，不出错
	g := newRig(t)
	g.v.reply = func(w http.ResponseWriter) {
		w.Header().Set("X-MoonSage-Profile", digest)
		w.WriteHeader(http.StatusNoContent)
	}
	g.at(0, false)
	g.at(FirstDelay.Seconds(), true)
}

// 96 C2 收成回归题（91 T7）：VPS 回 204 多一个头、回 200 带一段 JSON 正文，都算报上了（不记失败、不重试）。
// 新客户端碰上旧服务端（没有这个头）：照常报，什么都不交。
func TestExtraReplyHeaderOrBodyStillCountsAsReported(t *testing.T) {
	for name, reply := range map[string]func(http.ResponseWriter){
		"204 多一个头": func(w http.ResponseWriter) {
			w.Header().Set("X-MoonSage-Profile", strings.Repeat("ab", 32))
			w.WriteHeader(http.StatusNoContent)
		},
		"200 带 JSON 正文": func(w http.ResponseWriter) {
			w.Header().Set("Content-Type", "application/json")
			w.WriteHeader(http.StatusOK)
			w.Write([]byte(`{"profile":{"sha256":"` + strings.Repeat("ab", 32) + `"}}`))
		},
		"204 旧服务端": func(w http.ResponseWriter) { w.WriteHeader(http.StatusNoContent) },
	} {
		g := newRig(t)
		g.v.reply = reply
		g.at(0, false)
		g.at(FirstDelay.Seconds(), true)
		if g.s.state != "ok" {
			t.Fatalf("%s：上报状态是 %q，日志 %v", name, g.s.state, g.logs)
		}
		for _, l := range g.logs {
			if strings.Contains(l, "没报上") {
				t.Fatalf("%s：记了失败：%v", name, g.logs)
			}
		}
		g.at(FirstDelay.Seconds()+1, false) // 不重试
	}
}
