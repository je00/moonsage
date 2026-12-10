package enroll

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"moonsage/client/internal/awgconf"
	"moonsage/client/internal/ctl"
	"moonsage/client/internal/profile"
)

var t0 = time.Date(2026, 11, 17, 10, 0, 0, 0, time.UTC)

const subToken = "5ab5ab5ab5ab5ab5ab5ab5ab5ab5ab5ab5ab5ab5ab5ab5ab5ab5ab5ab5ab5ab5"

// testProfile 是服务端 lib/server_kit_client_profile.py 出的那种档案（测试值）；节点名是面板批准时定的。
func testProfile(node string, obfuscation bool) string {
	obf := ""
	if obfuscation {
		obf = `"obfuscation":{"jc":4,"jmin":40,"jmax":70,"s1":0,"s2":0,"s3":0,"s4":0,"h1":"1","h2":"2","h3":"3","h4":"4","i1":"<r 64>"},`
	}
	return `{"schema":1,"node":"` + node + `","awg":{"address":"10.99.0.7/32","server_public_key":"sErverPubKeyCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCC=",` +
		`"allowed_ips":["10.99.0.0/24"],"mtu":1280,` + obf +
		`"endpoints":[{"profile":"main","host":"www.moonsage.test","port":51820},{"profile":"backup1","host":"www.moonsage.test","port":51821}]},` +
		`"tcp":{"url":"wss://www.moonsage.test:443","path_prefix":"0123456789abcdef0123456789abcdef","remote":"127.0.0.1:51820",` +
		`"wstunnel":{"version":"11.0.0","sha256":{}}},"probe":{"target":"10.99.0.1","mode":"auto"},` +
		`"tun":{"enable":true},"clash_subscription":"https://www.moonsage.test/` + subToken + `/clash-` + node + `.yaml",` +
		`"profile_url":"https://www.moonsage.test/` + subToken + `/moonsage-` + node + `.json","report":"http://10.99.0.1:9081/client/v1/report","hosts":{}}`
}

// front 是假前门，照真的订阅服务回（lib/server_kit_profile_tokens.py、设计 7.4）：
// 错令牌、还没批准都回 404；HEAD 回 404；批准以后第一次 GET 回 200，取过一次就一直 404。
type front struct {
	srv       *httptest.Server
	mu        sync.Mutex
	approved  map[string]string
	macs      map[string]string
	taken     map[string]bool
	gets      int
	lastToken string
	paths     []string
}

func newFront(t *testing.T) *front {
	f := &front{approved: map[string]string{}, taken: map[string]bool{}, macs: map[string]string{}}
	f.srv = httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		f.mu.Lock()
		defer f.mu.Unlock()
		f.paths = append(f.paths, r.URL.Path)
		parts := strings.Split(strings.TrimPrefix(r.URL.Path, "/"), "/")
		if len(parts) != 2 || parts[1] != "moonsage-enroll.json" {
			http.NotFound(w, r)
			return
		}
		if r.Method != http.MethodGet {
			http.NotFound(w, r)
			return
		}
		f.gets++
		f.lastToken = parts[0]
		body, ok := f.approved[parts[0]]
		if !ok || f.taken[parts[0]] {
			http.NotFound(w, r)
			return
		}
		f.taken[parts[0]] = true
		if mac := f.macs[parts[0]]; mac != "" {
			w.Header().Set(profile.MACHeader, mac)
		}
		w.Write([]byte(body))
	}))
	t.Cleanup(f.srv.Close)
	return f
}

func (f *front) host() string { return f.srv.Listener.Addr().String() }

func (f *front) approve(st *State, body string) {
	f.mu.Lock()
	f.approved[st.Token] = body
	f.macs[st.Token], _ = profile.MAC([]byte(body), st.PresharedKey)
	f.mu.Unlock()
}

func (f *front) count() int {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.gets
}

type bench struct {
	f        *front
	d        *Daemon
	st       *State
	dir      string
	conf     string
	now      time.Time
	logs     []string
	doneNode string
}

func newBench(t *testing.T) *bench {
	b := &bench{f: newFront(t), dir: t.TempDir(), now: t0}
	b.conf = filepath.Join(b.dir, "etc", "awg", "moonsage.conf")
	var s seq
	st, err := NewState(&s, "new-mac", b.f.host(), testPanel, b.conf, t0)
	if err != nil {
		t.Fatal(err)
	}
	b.st = st
	if err := Save(b.statePath(), st); err != nil {
		t.Fatal(err)
	}
	b.d = &Daemon{StatePath: b.statePath(), ProfilePath: filepath.Join(b.dir, "state", "profile.json"), HTTP: b.f.srv.Client(),
		Now: func() time.Time { return b.now }, Version: "test", Started: t0,
		Log:    func(s string) { b.logs = append(b.logs, s) },
		Logs:   func(after uint64, n int) []ctl.LogLine { return []ctl.LogLine{{Seq: 1, Time: t0, Text: "一行"}} },
		OnDone: func(node string) { b.doneNode = node }}
	return b
}

func (b *bench) statePath() string { return filepath.Join(b.dir, "state", StateFile) }

func (b *bench) step(t *testing.T, at time.Duration) bool {
	t.Helper()
	b.now = t0.Add(at)
	done, err := b.d.Step(context.Background())
	if err != nil {
		t.Logf("Step(%v)：%v", at, err)
	}
	return done
}

func (b *bench) disk(t *testing.T) *State {
	t.Helper()
	st, err := Load(b.statePath())
	if err != nil {
		t.Fatal(err)
	}
	return st
}

func TestEnrollmentRejectsMissingOrWrongMAC(t *testing.T) {
	for _, mac := range []string{"", strings.Repeat("0", 64)} {
		b := newBench(t)
		b.f.approve(b.st, testProfile("new-mac", true))
		b.f.mu.Lock()
		b.f.macs[b.st.Token] = mac
		b.f.mu.Unlock()
		if b.step(t, time.Second) || exists(b.d.ProfilePath) {
			t.Fatal("未经认证的在线档案不应落盘")
		}
		if state := b.disk(t); state.Phase != BadReply || state.PresharedKey != "" {
			t.Fatal("不可信的在线档案应令此次登记作废")
		}
	}
}

func TestOfflineEnrollmentImport(t *testing.T) {
	b := newBench(t)
	b.st.Front, b.st.Panel = "", ""
	if err := Save(b.statePath(), b.st); err != nil {
		t.Fatal(err)
	}
	if b.step(t, 29*time.Minute) || b.f.count() != 0 {
		t.Fatal("离线登记只等档案文件")
	}
	code := b.d.Handle(ctl.Request{Cmd: "enroll"})
	if code.Code == nil || code.Code.URL != "" || code.Enroll.GiveUp.Sub(code.Enroll.Created) != OfflineTTL {
		t.Fatal("应回离线登记码和 30 分钟期限，不带批准页地址")
	}
	var fields map[string]json.RawMessage
	json.Unmarshal([]byte(testProfile("new-mac", true)), &fields)
	delete(fields, "profile_url")
	delete(fields, "clash_subscription")
	raw, _ := json.Marshal(fields)
	auth, _ := profile.MAC(raw, b.st.PresharedKey)
	file := func(body []byte, mac string) []byte {
		out, _ := json.Marshal(map[string]string{"format": profile.FileFormat, "profile": string(body), "mac": mac})
		return out
	}
	req := ctl.Request{Cmd: "import-enrollment-profile", PeerUID: 501, ProfileFile: file(raw, auth)}
	if b.d.Handle(req).Err == "" {
		t.Fatal("导入只能由已提权管理员发起")
	}
	req.PeerUID = 0
	other := seq(100)
	keys, _ := NewKeys(&other)
	wrong, _ := profile.MAC(raw, keys.PSK)
	for _, invalid := range [][]byte{file(raw, wrong), file(append(bytes.Clone(raw), ' '), auth)} {
		req.ProfileFile = invalid
		if resp := b.d.Handle(req); resp.Err == "" || exists(b.d.ProfilePath) || b.disk(t).Phase != Waiting {
			t.Fatal("拒绝被改过或不属于本机的档案，保留等待状态")
		}
	}
	req.ProfileFile = file(raw, auth)
	if resp := b.d.Handle(req); resp.Err != "" || !b.step(t, 29*time.Minute) || !exists(b.conf) {
		t.Fatalf("应能换对的文件后完成登记：%s", resp.Err)
	}

	expired := newBench(t)
	expired.st.Front, expired.st.Panel = "", ""
	if err := Save(expired.statePath(), expired.st); err != nil {
		t.Fatal(err)
	}
	expired.step(t, OfflineTTL)
	if state := expired.disk(t); state.Phase != Expired || state.PrivateKey != "" || expired.f.count() != 0 {
		t.Fatal("30 分钟后未导入应作废并清钥匙")
	}
}

// wantConf 是面板浏览器生成器（web/static/awg.js 的 renderConfig）那种写法，Endpoint 换成本地中转口：
// 和 import 由面板两份配置合成的只差开头的注释（题 5）。
func wantConf(st *State) string {
	return "[Interface]\nPrivateKey = " + st.PrivateKey + "\nAddress = 10.99.0.7/24\nMTU = 1280\nJc = 4\nJmin = 40\nJmax = 70\n" +
		"S1 = 0\nS2 = 0\nS3 = 0\nS4 = 0\nH1 = 1\nH2 = 2\nH3 = 3\nH4 = 4\nI1 = <r 64>\n\n" +
		"[Peer]\nPublicKey = sErverPubKeyCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCC=\nPresharedKey = " + st.PresharedKey +
		"\nEndpoint = " + awgconf.LocalRelay + "\nAllowedIPs = 10.99.0.0/24\nPersistentKeepalive = 25\n"
}

func stripComments(s string) string {
	var out []string
	for _, l := range strings.SplitAfter(s, "\n") {
		if !strings.HasPrefix(l, "#") {
			out = append(out, l)
		}
	}
	return strings.Join(out, "")
}

// 题 6：一直 404 就一直问；批准了取到档案，先落盘档案，再拼配置，删登记状态；节点名以档案为准。
func TestApproveThenDone(t *testing.T) {
	b := newBench(t)
	if b.step(t, 3*time.Second) || b.f.count() != 1 || b.f.lastToken != b.st.Token {
		t.Fatalf("第一次问：gets %d", b.f.count())
	}
	r := b.d.Handle(ctl.Request{Cmd: "status"})
	if r.Status == nil || r.Status.Enroll == nil || r.Status.Enroll.Phase != "waiting" || !r.Status.Enroll.Polled.Equal(t0.Add(3*time.Second)) ||
		r.Status.Enroll.PollErr != "" || r.Status.Phase != "enroll" || !r.Status.Down {
		t.Fatalf("status：%+v", r.Status)
	}
	b.f.approve(b.st, testProfile("new-mac-2", true))
	if !b.step(t, 6*time.Second) {
		t.Fatalf("批准了还没完：%q", b.logs)
	}
	got, err := os.ReadFile(b.d.ProfilePath)
	if err != nil || string(got) != testProfile("new-mac-2", true) {
		t.Fatalf("档案：%s %v", got, err)
	}
	if fi, _ := os.Stat(b.d.ProfilePath); fi.Mode().Perm() != 0o600 {
		t.Errorf("档案权限 %v", fi.Mode().Perm())
	}
	conf, err := os.ReadFile(b.conf)
	if err != nil {
		t.Fatal(err)
	}
	if stripComments(string(conf)) != wantConf(b.st) {
		t.Fatalf("拼出的配置：\n%s", conf)
	}
	if _, err := awgconf.Parse(conf); err != nil {
		t.Fatal("配置读不回：", err)
	}
	if fi, _ := os.Stat(b.conf); fi.Mode().Perm() != 0o600 {
		t.Errorf("配置权限 %v", fi.Mode().Perm())
	}
	if fi, _ := os.Stat(filepath.Dir(b.conf)); fi.Mode().Perm() != 0o700 {
		t.Errorf("配置目录权限 %v", fi.Mode().Perm())
	}
	if _, err := os.Stat(b.statePath()); !os.IsNotExist(err) {
		t.Error("登记状态还在（令牌、登记码还在盘上）")
	}
	if b.doneNode != "new-mac-2" {
		t.Errorf("节点名 %q（要以档案为准）", b.doneNode)
	}
}

// 题 6、决定 4：5 分钟收起二维码（enroll 不再回码），还接着问；第 9 分 50 秒才批准也接得住。
func TestLateApproval(t *testing.T) {
	b := newBench(t)
	if r := b.d.Handle(ctl.Request{Cmd: "enroll"}); r.Code == nil || r.Code.Code != b.st.Code() || r.Code.URL != b.st.URL() {
		t.Fatalf("5 分钟内要回码：%+v", r)
	}
	b.step(t, 5*time.Minute+time.Second)
	if r := b.d.Handle(ctl.Request{Cmd: "enroll"}); r.Code != nil || r.Enroll == nil || r.Enroll.Phase != "waiting" {
		t.Fatalf("5 分钟后不回码、还在等：%+v", r)
	}
	n := b.f.count()
	b.step(t, 7*time.Minute)
	if b.f.count() != n+1 {
		t.Fatal("5 分钟后不问了")
	}
	b.f.approve(b.st, testProfile("new-mac", true))
	if !b.step(t, 9*time.Minute+50*time.Second) {
		t.Fatalf("晚批准没接住：%q", b.logs)
	}
}

// 题 6、决定 4：10 分钟停问、删钥匙；以后不再问前门，enroll 只回状态。
func TestGiveUp(t *testing.T) {
	b := newBench(t)
	b.step(t, 3*time.Second)
	if b.step(t, 10*time.Minute) {
		t.Fatal("作废了怎么还完成了")
	}
	st := b.disk(t)
	if st.Phase != Expired || st.PrivateKey != "" || st.PresharedKey != "" || st.Token != "" {
		t.Fatalf("10 分钟后：%+v", st)
	}
	n := b.f.count()
	b.f.approve(b.st, testProfile("new-mac", true)) // 停问以后才批准：本机不再去取
	b.step(t, 11*time.Minute)
	b.step(t, 20*time.Minute)
	if b.f.count() != n {
		t.Fatal("作废了还在问前门")
	}
	if r := b.d.Handle(ctl.Request{Cmd: "enroll"}); r.Code != nil || r.Enroll.Phase != "expired" {
		t.Fatalf("%+v", r)
	}
	if !strings.Contains(strings.Join(b.logs, "\n"), "作废") {
		t.Errorf("日志没写作废：%q", b.logs)
	}
}

// 题 6：取到的档案不对：不写配置，状态写原因、删钥匙，只能重来。解不开的（多半前门填错、对着别的网站）说「前门回的
// 不是登记档案」，没人批准过；解得开、这台用不了的（服务端太旧没有混淆参数）说「批准了，但……」（独立审查 11-17 分开）。
func TestBadProfile(t *testing.T) {
	want := map[string]Phase{"不是档案": BadReply, "没有混淆参数": Failed}
	for name, body := range map[string]string{"不是档案": "<html>伪装站</html>", "没有混淆参数": testProfile("new-mac", false)} {
		t.Run(name, func(t *testing.T) {
			b := newBench(t)
			b.f.approve(b.st, body)
			if b.step(t, 3*time.Second) {
				t.Fatal("坏档案也完成了")
			}
			st := b.disk(t)
			if st.Phase != want[name] || st.Why == "" || st.PrivateKey != "" || st.Token != "" {
				t.Fatalf("%+v", st)
			}
			if name == "没有混淆参数" && !strings.Contains(st.Why, "服务端太旧") {
				t.Errorf("原因：%s", st.Why)
			}
			if !strings.Contains(strings.Join(b.logs, "\n"), VoidText(want[name])) {
				t.Errorf("日志：%q", b.logs)
			}
			for _, f := range []string{b.conf, b.d.ProfilePath} {
				if _, err := os.Stat(f); !os.IsNotExist(err) {
					t.Errorf("%s 写了", f)
				}
			}
		})
	}
}

// 题 6：前门连不上、证书不对：状态里写前门主机和原因，接着问。
func TestFrontTrouble(t *testing.T) {
	b := newBench(t)
	b.d.HTTP = &http.Client{Timeout: 2 * time.Second} // 不认假前门的证书
	b.step(t, 3*time.Second)
	es := b.d.Handle(ctl.Request{Cmd: "status"}).Status.Enroll
	if !strings.Contains(es.PollErr, b.f.host()) || !strings.Contains(es.PollErr, "证书") {
		t.Errorf("证书不对：%q", es.PollErr)
	}
	b.d.HTTP = b.f.srv.Client()
	b.f.srv.Close()
	b.step(t, 6*time.Second)
	es = b.d.Handle(ctl.Request{Cmd: "status"}).Status.Enroll
	if es.PollErr == "" || !strings.Contains(es.PollErr, b.f.host()) || es.Phase != "waiting" {
		t.Errorf("连不上：%+v", es)
	}
	if strings.Contains(es.PollErr, b.st.Token) {
		t.Error("原因里带了令牌")
	}
}

// 题 6：档案已落盘、配置还没写时重启：从拼配置接着做，不再问前门（一次性地址只给一次）。
func TestResumeAfterProfileSaved(t *testing.T) {
	b := newBench(t)
	os.WriteFile(b.d.ProfilePath, []byte(testProfile("new-mac", true)), 0o600)
	if !b.step(t, time.Second) || b.f.count() != 0 {
		t.Fatalf("没接着做或又问了前门：gets %d，%q", b.f.count(), b.logs)
	}
	if conf, _ := os.ReadFile(b.conf); stripComments(string(conf)) != wantConf(b.st) {
		t.Fatalf("%s", conf)
	}
}

// 题 6：写盘次序。档案先落盘；配置写不进去时档案还在、登记状态还在，下一拍接着拼，不再问前门。
func TestConfWriteFailsKeepsProfile(t *testing.T) {
	b := newBench(t)
	os.MkdirAll(filepath.Dir(filepath.Dir(b.conf)), 0o755)
	os.WriteFile(filepath.Dir(b.conf), []byte("挡路的文件"), 0o644)
	b.f.approve(b.st, testProfile("new-mac", true))
	if b.step(t, 3*time.Second) {
		t.Fatal("配置写不进去也完成了")
	}
	if _, err := os.Stat(b.d.ProfilePath); err != nil {
		t.Fatal("档案没先落盘")
	}
	if _, err := os.Stat(b.statePath()); err != nil {
		t.Fatal("登记状态先删了")
	}
	os.Remove(filepath.Dir(b.conf))
	n := b.f.count()
	if !b.step(t, 6*time.Second) || b.f.count() != n {
		t.Fatalf("没接着拼，或又问了前门：%q", b.logs)
	}
}

// 命令改了盘上的登记状态（--new 换了钥匙令牌），下一拍照新的问。
func TestStateChangedOnDisk(t *testing.T) {
	b := newBench(t)
	b.step(t, 3*time.Second)
	s := seq(100)
	st2, _ := NewState(&s, "new-mac", b.f.host(), testPanel, b.conf, t0.Add(time.Minute))
	Save(b.statePath(), st2)
	b.step(t, time.Minute+3*time.Second)
	if b.f.lastToken != st2.Token {
		t.Fatal("还在问旧令牌")
	}
	if r := b.d.Handle(ctl.Request{Cmd: "enroll"}); r.Code == nil || r.Code.Code != st2.Code() {
		t.Fatal("enroll 回的还是旧码")
	}
}

// 审查前自查：拼配置的时候盘上的登记换了（用户重来或撤销）：刚写的档案、配置是旧钥匙的，删掉，下一拍照新的问前门，
// 不拿旧档案配新私钥；撤销的话私钥不留在盘上。
func TestStateChangedWhileFinishing(t *testing.T) {
	for _, cancel := range []bool{false, true} {
		b := newBench(t)
		old := *b.st
		if cancel {
			Update(b.statePath(), func(s *State) error { s.Wipe(Cancelled, "用户撤销"); return nil })
		} else {
			s := seq(100)
			st2, _ := NewState(&s, "new-mac", b.f.host(), testPanel, b.conf, t0)
			Save(b.statePath(), st2)
		}
		done, err := b.d.finish(&old, []byte(testProfile("new-mac", true)), true, false)
		if done || !errors.Is(err, errChanged) {
			t.Fatalf("cancel=%v：%v %v", cancel, done, err)
		}
		for _, f := range []string{b.d.ProfilePath, b.conf} {
			if _, err := os.Stat(f); !os.IsNotExist(err) {
				t.Errorf("cancel=%v：%s 还在", cancel, f)
			}
		}
		n := b.f.count()
		if b.step(t, 3*time.Second) {
			t.Fatalf("cancel=%v：拿旧档案配了新钥匙", cancel)
		}
		if !cancel && b.f.count() != n+1 {
			t.Error("没照新登记问前门")
		}
	}
}

// 题 8：登记模式下 status 带 enroll 段、没有码；enroll 只在等批准、5 分钟内回码；别的命令回「还没登记」。
func TestHandle(t *testing.T) {
	b := newBench(t)
	r := b.d.Handle(ctl.Request{Cmd: "status"})
	if r.Code != nil || r.Status.Version != "test" || !r.Status.Started.Equal(t0) {
		t.Fatalf("%+v", r)
	}
	if r := b.d.Handle(ctl.Request{Cmd: "logs", N: 5}); len(r.Logs) != 1 {
		t.Fatalf("logs：%+v", r)
	}
	for _, cmd := range []string{"path", "link", "home", "app"} {
		if r := b.d.Handle(ctl.Request{Cmd: cmd}); !strings.Contains(r.Err, "还没登记") {
			t.Errorf("%s：%+v", cmd, r)
		}
	}
	Update(b.statePath(), func(s *State) error { s.Wipe(Cancelled, "用户撤销"); return nil })
	if r := b.d.Handle(ctl.Request{Cmd: "enroll"}); r.Code != nil || r.Enroll.Phase != "cancelled" {
		t.Fatalf("撤销以后：%+v", r)
	}
}

// Run 开着控制口、照节拍问，取到档案就关口返回，交给平常的守护进程。
func TestRunServesAndReturns(t *testing.T) {
	b := newBench(t)
	b.d.Now, b.d.Every = time.Now, 20*time.Millisecond
	s := seq(50) // 用真时钟：登记得是现在生成的
	st, _ := NewState(&s, "new-mac", b.f.host(), testPanel, b.conf, time.Now())
	Save(b.statePath(), st)
	b.st = st
	sock := filepath.Join(t.TempDir(), "s.sock")
	l, err := net.Listen("unix", sock)
	if err != nil {
		t.Fatal(err)
	}
	errc := make(chan error, 1)
	go func() { errc <- b.d.Run(context.Background(), l) }()
	resp, err := ctl.Call(sock, ctl.Request{Cmd: "status"})
	if err != nil || resp.Status.Enroll == nil {
		t.Fatalf("%+v %v", resp, err)
	}
	b.f.approve(b.st, testProfile("new-mac", true))
	select {
	case err := <-errc:
		if err != nil {
			t.Fatal(err)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("批准了 Run 没返回")
	}
	if _, err := ctl.Call(sock, ctl.Request{Cmd: "status"}); err == nil {
		t.Error("Run 返回了控制口还开着")
	}
}

// 题 12、决定 1：跑一整遍登记，控制口 enroll 回码那一问之外的地方（日志、logs、status、作废后的 enroll）都搜不到秘密。
func TestNoSecretsOutside(t *testing.T) {
	b := newBench(t)
	var seen []string
	grab := func(r ctl.Response) {
		x, _ := json.Marshal(r)
		seen = append(seen, string(x))
	}
	b.step(t, 3*time.Second)
	grab(b.d.Handle(ctl.Request{Cmd: "status"}))
	grab(b.d.Handle(ctl.Request{Cmd: "logs"}))
	b.step(t, 5*time.Minute+time.Second)
	grab(b.d.Handle(ctl.Request{Cmd: "enroll"}))
	b.f.approve(b.st, testProfile("new-mac", true))
	b.step(t, 6*time.Minute)
	seen = append(seen, b.logs...)

	raw := func(s string) []byte { x, _ := base64.StdEncoding.DecodeString(s); return x }
	secrets := map[string]string{
		"私钥": b.st.PrivateKey, "预共享密钥": b.st.PresharedKey, "令牌": b.st.Token, "登记码": b.st.Code(), "二维码": b.st.URL(),
		"私钥十六进制": hex.EncodeToString(raw(b.st.PrivateKey)), "私钥 base64url": base64.RawURLEncoding.EncodeToString(raw(b.st.PrivateKey)),
		"预共享密钥十六进制": hex.EncodeToString(raw(b.st.PresharedKey)), "订阅令牌": subToken,
	}
	all := strings.Join(seen, "\n")
	for what, s := range secrets {
		if s != "" && strings.Contains(all, s) {
			t.Errorf("%s出现在控制口回话或日志里", what)
		}
	}
	if len(b.logs) == 0 {
		t.Error("一行日志都没有")
	}
}

// 审查 11-17 中 1：档案解析得了、却拼不成这台的配置（本机地址不在网段里、服务端公钥形状不对）：照「拼不成」作废——
// 删档案、删钥匙，状态写清原因；不再每 3 秒重拼、记日志，也不再回登记码。
func TestComposeFailsVoids(t *testing.T) {
	good := testProfile("new-mac", true)
	for name, body := range map[string]string{
		"地址不在网段": strings.Replace(good, `"address":"10.99.0.7/32"`, `"address":"10.98.0.7/32"`, 1),
		"公钥形状不对": strings.Replace(good, "sErverPubKeyCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCC=", "c2hvcnQ=", 1),
	} {
		t.Run(name, func(t *testing.T) {
			b := newBench(t)
			b.f.approve(b.st, body)
			if b.step(t, 3*time.Second) {
				t.Fatal("拼不成也完成了")
			}
			st := b.disk(t)
			if st.Phase != Failed || st.PrivateKey != "" || st.PresharedKey != "" || st.Token != "" || st.Why == "" {
				t.Fatalf("拼不成以后：%+v", st)
			}
			for _, f := range []string{b.conf, b.d.ProfilePath} {
				if _, err := os.Stat(f); !os.IsNotExist(err) {
					t.Errorf("%s 还在", f)
				}
			}
			if !strings.Contains(strings.Join(b.logs, "\n"), "批准了，但这台电脑用不了这份配置") {
				t.Errorf("日志没说清：%q", b.logs)
			}
			n, logs := b.f.count(), len(b.logs)
			b.step(t, 6*time.Second)
			b.step(t, 9*time.Second)
			if b.f.count() != n || len(b.logs) != logs {
				t.Errorf("作废了还在重拼或问前门：%q", b.logs[logs:])
			}
			r := b.d.Handle(ctl.Request{Cmd: "enroll"})
			if r.Code != nil || r.Enroll.Phase != "failed" {
				t.Fatalf("%+v", r)
			}
			// 原因现在经 Why 进 status、控制口、doctor、App：里面不能有秘密
			reply, _ := json.Marshal(r)
			out := st.Why + "\n" + strings.Join(b.logs, "\n") + "\n" + string(reply)
			for what, s := range map[string]string{"私钥": b.st.PrivateKey, "预共享密钥": b.st.PresharedKey, "令牌": b.st.Token, "登记码": b.st.Code()} {
				if strings.Contains(out, s) {
					t.Errorf("原因、日志或回话里有%s", what)
				}
			}
		})
	}
}

// 审查 11-17 中 1：档案落了盘（令牌已经用掉）以后不再回登记码；到点判断排在最前：配置一直写不进，
// 到 10 分钟照样删钥匙、删档案。
func TestGiveUpWithProfileOnDisk(t *testing.T) {
	b := newBench(t)
	os.MkdirAll(filepath.Dir(filepath.Dir(b.conf)), 0o755)
	os.WriteFile(filepath.Dir(b.conf), []byte("挡路的文件"), 0o644)
	b.f.approve(b.st, testProfile("new-mac", true))
	b.step(t, 3*time.Second)
	if _, err := os.Stat(b.d.ProfilePath); err != nil {
		t.Fatal("档案没落盘")
	}
	if r := b.d.Handle(ctl.Request{Cmd: "enroll"}); r.Code != nil {
		t.Error("档案落了盘（令牌用掉了）还回登记码")
	}
	b.step(t, 5*time.Minute)
	if b.step(t, 10*time.Minute) {
		t.Fatal("到点了还完成了")
	}
	st := b.disk(t)
	if st.Phase != Expired || st.PrivateKey != "" || st.PresharedKey != "" || st.Token != "" {
		t.Fatalf("10 分钟后：%+v", st)
	}
	if _, err := os.Stat(b.d.ProfilePath); !os.IsNotExist(err) {
		t.Error("到点了档案还在")
	}
}

// 审查 11-17 低：拼配置途中被撤销：不把旧私钥写进 AWG 配置（先核没被换，再写）。
func TestNoConfWrittenAfterCancel(t *testing.T) {
	b := newBench(t)
	old := *b.st
	Update(b.statePath(), func(s *State) error { s.Wipe(Cancelled, "用户撤销"); return nil })
	if done, _ := b.d.finish(&old, []byte(testProfile("new-mac", true)), true, false); done {
		t.Fatal("撤销了还完成了")
	}
	// 写配置会先建它的目录：目录都没有，就是没写过（旧的写法是写了再删，目录留着）
	if _, err := os.Stat(filepath.Dir(b.conf)); !os.IsNotExist(err) {
		t.Error("撤销以后还把旧私钥写进了 AWG 配置（再删）")
	}
}

// 审查 11-17 中 2：登记成了不删锁文件（删了的话，拿着旧锁的命令和新建锁的命令各拿各的，锁不住）。
func TestDoneKeepsLockFile(t *testing.T) {
	b := newBench(t)
	b.f.approve(b.st, testProfile("new-mac", true))
	if !b.step(t, 3*time.Second) {
		t.Fatalf("没完成：%q", b.logs)
	}
	if _, err := os.Stat(b.statePath() + ".lock"); err != nil {
		t.Error("登记成了把锁文件删了")
	}
}
