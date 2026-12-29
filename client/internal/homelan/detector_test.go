package homelan

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"moonsage/client/internal/asadmin"
	"moonsage/client/internal/ctl"
	"moonsage/client/internal/profile"
)

const (
	homeMAC  = "00:00:5e:00:53:01" // 登记的家里路由器（文档保留段）
	otherMAC = "00:00:5e:00:53:2a" // 同网段别的路由器
)

// homeSection 拼一份 home 段，过 profile.Parse（网段、网关这些解析好的字段只有它填）。
func homeSection(t *testing.T, mac any, register string) *profile.Home {
	t.Helper()
	p := map[string]any{
		"schema": 1, "node": "laptop",
		"awg":   map[string]any{"endpoints": []any{map[string]any{"profile": "main", "host": "vps.example.net", "port": 443}}},
		"probe": map[string]any{"target": "10.99.0.1", "mode": "auto"},
		"home": map[string]any{
			"networks": []any{map[string]any{
				"name": "家里", "cidr": "192.168.0.0/24", "gateway": "192.168.0.1", "gateway_mac": mac,
				"anchor": map[string]any{"host": "git.example.net", "address": "192.168.0.101", "port": 443},
				"names":  map[string]any{"git.example.net": "192.168.0.101", "hub.example.net": "192.168.0.105"},
			}},
			"register": register,
		},
	}
	b, _ := json.Marshal(p)
	pr, err := profile.Parse(b)
	if err != nil || pr.Home == nil {
		t.Fatalf("拼的档案不对：%v %s", err, pr.HomeErr)
	}
	return pr.Home
}

// fake 是假的这台机器：网络、锚点、hosts、时钟。
type fake struct {
	home     *profile.Home
	obs      Obs
	obsErr   error
	anchor   error // 锚点核对的结果
	dials    int
	applied  []map[string]string
	refresh  int
	now      time.Time
	logs     []string
	detector *Detector
}

func atHome(mac string) Obs {
	return Obs{Iface: "wlan0", Gateway: netip.MustParseAddr("192.168.0.1"), Local: []netip.Addr{netip.MustParseAddr("192.168.0.23")}, MAC: mac}
}

func newFake(t *testing.T, home *profile.Home) *fake {
	f := &fake{home: home, obs: atHome(homeMAC), now: time.Date(2026, 11, 17, 20, 0, 0, 0, time.UTC)}
	f.detector = &Detector{
		Home: func() (*profile.Home, string) { return f.home, "" },
		Observe: func() (Obs, error) {
			if f.obsErr != nil {
				return Obs{}, f.obsErr
			}
			return f.obs, nil
		},
		Verify: func(_ context.Context, a profile.HomeAnchor, _ time.Duration) error {
			f.dials++
			if a.Host != "git.example.net" || a.Address != "192.168.0.101" {
				t.Errorf("锚点不对：%+v", a)
			}
			return f.anchor
		},
		Apply:     func(m map[string]string) error { f.applied = append(f.applied, m); return nil },
		Refresh:   func() { f.refresh++ },
		StatePath: filepath.Join(t.TempDir(), "home.json"),
		Log:       func(s string) { f.logs = append(f.logs, s) },
		Now:       func() time.Time { return f.now },
	}
	return f
}

// step 判一次，把假时钟拨到它说的下次。
func (f *fake) step() (*ctl.HomeStatus, time.Duration) {
	next := f.detector.Step(context.Background(), f.now)
	d := next.Sub(f.now)
	f.now = next
	return f.detector.Status(), d
}

func TestHomeNeedsTwoAgreeingChecksAndLeavesAtOnce(t *testing.T) {
	f := newFake(t, homeSection(t, homeMAC, "http://10.99.0.1:9081/client/v1/home/gateway"))
	st, wait := f.step()
	if st.State != ctl.HomeAway || !st.Confirming || wait != Confirm || len(f.applied) != 0 {
		t.Fatalf("第一次判成在家先不切、%v 后再核：%+v %v %v", Confirm, st, wait, f.applied)
	}
	st, wait = f.step()
	if st.State != ctl.HomeIn || st.Names != 2 || wait != Every || len(f.applied) != 1 ||
		f.applied[0]["git.example.net"] != "192.168.0.101" || f.applied[0]["hub.example.net"] != "192.168.0.105" {
		t.Fatalf("连续两次一致才切：%+v %v %v", st, wait, f.applied)
	}
	// 在家时每分钟复核锚点；没变就不重写 hosts
	dials := f.dials
	if st, _ = f.step(); st.State != ctl.HomeIn || f.dials != dials+1 || len(f.applied) != 1 {
		t.Fatalf("复核：%+v dials=%d applied=%d", st, f.dials, len(f.applied))
	}
	// 出门（换了网络）：立刻切，交 nil
	f.obs = Obs{Iface: "wlan0", Gateway: netip.MustParseAddr("172.20.10.1"), Local: []netip.Addr{netip.MustParseAddr("172.20.10.3")}, MAC: otherMAC}
	if st, _ = f.step(); st.State != ctl.HomeAway || len(f.applied) != 2 || f.applied[1] != nil || !strings.Contains(st.Why, "不是家里网络的网关") {
		t.Fatalf("出门要立刻切：%+v %v", st, f.applied)
	}
	if !strings.Contains(strings.Join(f.logs, "\n"), "判成在外") {
		t.Fatal(f.logs)
	}
	// 回家：又要两次
	f.obs = atHome(homeMAC)
	if st, _ = f.step(); st.State != ctl.HomeAway || !st.Confirming {
		t.Fatalf("%+v", st)
	}
	// 锚点在第二次没核过：不切，从头数
	f.anchor = &AnchorError{Why: "证书没验过：签发证书的 CA 不在本机信任的根证书里", Err: errors.New("x509"), Cert: true}
	if st, _ = f.step(); st.State != ctl.HomeAway || st.Confirming || len(f.applied) != 2 || !strings.Contains(st.Why, "证书没验过") {
		t.Fatalf("锚点不对不判在家：%+v", st)
	}
}

// 同网段、同网关地址，换一个 MAC（咖啡馆、酒店的 192.168.0.1）：不判在家；锚点只在到这个网络时核一次。
func TestOtherRouterSameSubnet(t *testing.T) {
	f := newFake(t, homeSection(t, homeMAC, "http://10.99.0.1:9081/client/v1/home/gateway"))
	f.obs = atHome(otherMAC)
	f.anchor = &AnchorError{Why: "连不上", Err: errors.New("timeout")}
	for i := 0; i < 3; i++ {
		st, wait := f.step()
		if st.State != ctl.HomeAway || wait != Every || !strings.Contains(st.Why, "和登记的 "+homeMAC+" 不同") {
			t.Fatalf("%+v", st)
		}
	}
	if f.dials != 1 || len(f.applied) != 0 {
		t.Fatalf("MAC 不同时只核一次锚点：dials=%d applied=%v", f.dials, f.applied)
	}
	// 本机地址不在家里网段（网关地址碰巧一样）
	f.obs.Local = []netip.Addr{netip.MustParseAddr("10.1.0.5")}
	if st, _ := f.step(); st.State != ctl.HomeAway || !strings.Contains(st.Why, "本机地址不在家里网段") {
		t.Fatalf("%+v", st)
	}
	// 邻居表里还没有网关：过几秒再看，不当成 MAC 不同
	f.obs = atHome("")
	if st, wait := f.step(); st.State != ctl.HomeAway || wait != RetryMAC || !strings.Contains(st.Why, "邻居表里还没有") {
		t.Fatalf("%+v %v", st, wait)
	}
}

func TestOffAndNone(t *testing.T) {
	f := newFake(t, nil)
	if st, _ := f.step(); st.State != ctl.HomeNone || f.dials != 0 {
		t.Fatalf("%+v", st)
	}
	f.home = homeSection(t, homeMAC, "http://x/y")
	f.detector.Off = "配置里关了在家直连"
	if st, _ := f.step(); st.State != ctl.HomeOff || f.dials != 0 || len(f.applied) != 0 {
		t.Fatalf("%+v", st)
	}
}

// 89：起来以后还没刷成过档案时，「档案里没有在家直连」要看得出是按本机缓存判的；刷成过以后照原来的说法，日志各记一行。
func TestNoneFromStaleCache(t *testing.T) {
	f := newFake(t, nil)
	fresh := false
	f.detector.Fresh = func() bool { return fresh }
	if st, _ := f.step(); st.State != ctl.HomeNone || !strings.Contains(st.Why, "本机缓存的档案") || strings.Contains(st.Why, "没登记家里网络") {
		t.Fatalf("没刷成过：%+v", st)
	}
	fresh = true
	if st, _ := f.step(); st.State != ctl.HomeNone || !strings.Contains(st.Why, "没登记家里网络") {
		t.Fatalf("刷成过：%+v", st)
	}
	all := strings.Join(f.logs, "\n")
	if !strings.Contains(all, "在家直连：本机缓存的档案里没有在家直连") || !strings.Contains(all, "在家直连：档案里没有在家直连（面板") {
		t.Fatalf("日志：%v", f.logs)
	}
}

// registerServer 是假的 9081：记下收到的，回 code。
func registerServer(t *testing.T, code int, body string) (*httptest.Server, *[]Gateway) {
	var got []Gateway
	s := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodPost || r.Header.Get("Content-Type") != "application/json" || r.Header.Get("Origin") != "" ||
			r.URL.Path != "/client/v1/home/gateway" {
			t.Errorf("请求不对：%s %s %v", r.Method, r.URL.Path, r.Header)
		}
		var g Gateway
		json.NewDecoder(r.Body).Decode(&g)
		got = append(got, g)
		if code == http.StatusTooManyRequests {
			w.Header().Set("Retry-After", "60")
		}
		w.WriteHeader(code)
		w.Write([]byte(body))
	}))
	t.Cleanup(s.Close)
	return s, &got
}

// 第一次在家：网关、网段对上、锚点核过，MAC 没登记 → 问；答是 → 报给面板（202）→ 等确认，多刷档案；
// 管理员确认后档案里有了这个 MAC → 两次一致后在家。
func TestFirstTimeAtHomeYes(t *testing.T) {
	srv, got := registerServer(t, http.StatusAccepted, `{"state":"pending"}`)
	f := newFake(t, homeSection(t, nil, srv.URL+"/client/v1/home/gateway"))
	f.obs = atHome(otherMAC)
	st, _ := f.step()
	if st.State != ctl.HomeAsk || st.MAC != otherMAC || st.Network != "家里" || !strings.Contains(st.Why, "还没登记") {
		t.Fatalf("应该问：%+v", st)
	}
	if !strings.Contains(strings.Join(f.logs, "\n"), asadmin.Cmd("home yes")) {
		t.Fatalf("日志里要说怎么答：%v", f.logs)
	}
	// 看 status 和回答之间网络换了：不动
	if _, err := f.detector.Answer(context.Background(), true, homeMAC); err == nil || !strings.Contains(err.Error(), "网络变了") {
		t.Fatalf("%v", err)
	}
	// macOS 那样省掉前导零的写法也认
	msg, err := f.detector.Answer(context.Background(), true, "0:0:5e:0:53:2a")
	if err != nil || !strings.Contains(msg, "已报给面板") {
		t.Fatalf("%q %v", msg, err)
	}
	if len(*got) != 1 || (*got)[0] != (Gateway{Network: "家里", Gateway: "192.168.0.1", GatewayMAC: otherMAC, AnchorVerified: true}) {
		t.Fatalf("报的不对：%+v", *got)
	}
	st, wait := f.step()
	if st.State != ctl.HomePending || st.Reported.IsZero() || len(f.applied) != 0 {
		t.Fatalf("报完等确认，不判在家：%+v", st)
	}
	// 重启后（新的 Detector 读同一个 home.json）不再问
	o := f.detector
	again := &Detector{Home: o.Home, Observe: o.Observe, Verify: o.Verify, Apply: o.Apply, Refresh: o.Refresh, StatePath: o.StatePath, Log: o.Log, Now: o.Now}
	if s := again.Step(context.Background(), f.now); again.Status().State != ctl.HomePending {
		t.Fatalf("重启后应该还是等确认：%+v %v", again.Status(), s)
	}
	// 报完多刷档案：每 BoostEvery 一次
	if wait > BoostEvery {
		t.Fatalf("多刷档案的时候下次判不能晚于 %v：%v", BoostEvery, wait)
	}
	refresh := f.refresh
	f.now = f.now.Add(BoostEvery)
	f.step()
	if f.refresh != refresh+1 {
		t.Fatalf("到点要刷档案：%d → %d", refresh, f.refresh)
	}
	// 管理员确认了，档案里有了这个 MAC
	f.home = homeSection(t, otherMAC, srv.URL+"/client/v1/home/gateway")
	f.step()
	if st, _ = f.step(); st.State != ctl.HomeIn || len(f.applied) != 1 {
		t.Fatalf("确认后在家：%+v", st)
	}
	if l := LoadLocal(f.detector.StatePath); len(l.Reported) != 0 {
		t.Fatalf("确认后「已报」那份不用再记：%+v", l)
	}
	refresh = f.refresh
	f.now = f.now.Add(BoostEvery)
	f.step()
	if f.refresh != refresh {
		t.Fatal("确认后不用再多刷档案")
	}
}

// 答否：本机记下这个 MAC，以后不判在家、不再问、不再拨锚点；答是撤掉标记。
func TestAnswerNoAndUndo(t *testing.T) {
	f := newFake(t, homeSection(t, homeMAC, "http://x/y"))
	f.step()
	f.step()
	if f.detector.Status().State != ctl.HomeIn {
		t.Fatal("先在家")
	}
	// 在家时也能把这个网络标成不是家里：立刻撤
	msg, err := f.detector.Answer(context.Background(), false, homeMAC)
	if err != nil || !strings.Contains(msg, "不是家里") {
		t.Fatalf("%q %v", msg, err)
	}
	dials := f.dials
	st, _ := f.step()
	if st.State != ctl.HomeAway || !strings.Contains(st.Why, "标过") || f.applied[len(f.applied)-1] != nil {
		t.Fatalf("%+v", st)
	}
	f.step()
	if f.dials != dials {
		t.Fatal("标过不是家里的网络不再拨锚点")
	}
	if l := LoadLocal(f.detector.StatePath); l.NotHome[homeMAC].IsZero() {
		t.Fatalf("要记在本机：%+v", l)
	}
	msg, err = f.detector.Answer(context.Background(), true, "")
	if err != nil || !strings.Contains(msg, "撤掉了") {
		t.Fatalf("%q %v", msg, err)
	}
	f.step()
	if st, _ = f.step(); st.State != ctl.HomeIn {
		t.Fatalf("撤掉标记后照常判在家：%+v", st)
	}
	// 不在登记的网络上：没什么可答
	f.obs = Obs{Iface: "eth0", Gateway: netip.MustParseAddr("10.0.2.2"), Local: []netip.Addr{netip.MustParseAddr("10.0.2.15")}, MAC: otherMAC}
	f.step()
	if _, err := f.detector.Answer(context.Background(), false, ""); err == nil {
		t.Fatal("不在家里网络上不该收回答")
	}
}

func TestLeaveOnExit(t *testing.T) {
	f := newFake(t, homeSection(t, homeMAC, "http://x/y"))
	f.step()
	f.step()
	f.detector.leave()
	if len(f.applied) != 2 || f.applied[1] != nil {
		t.Fatalf("退出时撤掉家里那层：%v", f.applied)
	}
}

func TestRegisterAnswers(t *testing.T) {
	g := Gateway{Network: "家里", Gateway: "192.168.0.1", GatewayMAC: otherMAC, AnchorVerified: true}
	for _, c := range []struct {
		code    int
		body    string
		pending bool
		want    string
	}{
		{202, `{"state":"pending"}`, true, ""},
		{200, `{"state":"registered"}`, false, ""},
		{400, `{"error":"invalid","field":"gateway"}`, false, "不是面板登记的网关"},
		{400, `{"error":"invalid","field":"network"}`, false, "对不上"},
		{429, `{"error":"rate_limited"}`, false, "60 秒后再试"},
		{403, `{"error":"unknown_source"}`, false, "不认这台设备"},
		{503, `{"error":"home_lan"}`, false, "登记读不了"},
		{500, `oops`, false, "VPS 回 500"},
	} {
		srv, _ := registerServer(t, c.code, c.body)
		r, err := Register(context.Background(), nil, srv.URL+"/client/v1/home/gateway", g)
		if c.want == "" && (err != nil || r.Pending != c.pending) || c.want != "" && (err == nil || !strings.Contains(err.Error(), c.want)) {
			t.Errorf("%d：%+v %v", c.code, r, err)
		}
	}
}

// 到这个网络时锚点没核过（NAS 刚好停着）：不问；NAS 回来后用户答「是」，现核一次过了就报，之后显示等确认，不再说锚点没核过。
func TestAnswerYesAfterAnchorCameBack(t *testing.T) {
	srv, got := registerServer(t, http.StatusAccepted, `{"state":"pending"}`)
	f := newFake(t, homeSection(t, nil, srv.URL+"/client/v1/home/gateway"))
	f.anchor = &AnchorError{Why: "连不上", Err: errors.New("timeout")}
	if st, _ := f.step(); st.State != ctl.HomeAway || !strings.Contains(st.Why, "也没核过") {
		t.Fatalf("%+v", st)
	}
	f.anchor = nil
	if msg, err := f.detector.Answer(context.Background(), true, ""); err != nil || !strings.Contains(msg, "已报给面板") || len(*got) != 1 {
		t.Fatalf("%q %v %d", msg, err, len(*got))
	}
	if st, _ := f.step(); st.State != ctl.HomePending {
		t.Fatalf("现核过了就不该再说锚点没核过：%+v", st)
	}
}

// status 说不在家时 hosts 已经撤了：先改 hosts 再交出现状（实测里答完 44 毫秒就看 status，曾经看到「在外」而 hosts 还没撤）。
func TestStatusAfterHosts(t *testing.T) {
	f := newFake(t, homeSection(t, homeMAC, "http://x/y"))
	var seen []string
	f.detector.Apply = func(m map[string]string) error {
		seen = append(seen, f.detector.Status().State)
		f.applied = append(f.applied, m)
		return nil
	}
	f.step()
	f.step()
	f.obs = atHome(otherMAC)
	f.step()
	if len(seen) != 2 || seen[0] != ctl.HomeAway || seen[1] != ctl.HomeIn {
		t.Fatalf("改 hosts 的时候 status 还该是上一个状态：%v", seen)
	}
	if f.detector.Status().State != ctl.HomeAsk { // 换了 MAC、锚点核过：等你确认，不在家
		t.Fatal("改完以后才交出新状态")
	}
}

// 两次判至少隔 Confirm：中间来了 Kick（路由事件、档案换了）提前判的那次不算第二次。
func TestSecondCheckWaitsFullConfirm(t *testing.T) {
	f := newFake(t, homeSection(t, homeMAC, "http://x/y"))
	start := f.now
	f.detector.Step(context.Background(), start)
	next := f.detector.Step(context.Background(), start.Add(time.Second)) // 1 秒后来了一个 Kick
	if st := f.detector.Status(); st.State != ctl.HomeAway || !st.Confirming || len(f.applied) != 0 || !next.Equal(start.Add(Confirm)) {
		t.Fatalf("提前的那次不算第二次：%+v next=%v", st, next.Sub(start))
	}
	f.detector.Step(context.Background(), start.Add(Confirm))
	if st := f.detector.Status(); st.State != ctl.HomeIn || len(f.applied) != 1 {
		t.Fatalf("满 %v 再判一致才切：%+v", Confirm, st)
	}
}
