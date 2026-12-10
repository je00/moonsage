package daemon

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"moonsage/client/internal/profile"
	"moonsage/client/internal/report"
)

// 91（设计 7.1「上报回应带摘要」）：上报回应带的档案摘要和本机那份比，不一样就去取；取失败下一分钟再取、连着失败退避，
// 取到了还对不上 30 分钟内不再为它取；前门回 404 第一次当取失败、连着第二次才压；两次取至少隔 10 秒，几次并成一次。

var (
	sigLocal = strings.Repeat("11", 32)
	sigA     = strings.Repeat("a1", 32)
	sigB     = strings.Repeat("b2", 32)
	sigC     = strings.Repeat("c3", 32)
)

var sigT0 = time.Date(2026, 11, 20, 4, 0, 0, 0, time.UTC)

func sigAt(s float64) time.Time { return sigT0.Add(time.Duration(s * float64(time.Second))) }

// 判断那一层：给 now、VPS 说的、本机的，回要不要现在取、要不要过一会儿再看。
func TestWatchSameDigestDoesNothing(t *testing.T) {
	var w profileWatch
	for s := 0.0; s < 600; s += 60 {
		if fetch, wait := w.offer(sigAt(s), sigLocal, sigLocal); fetch || wait != 0 {
			t.Fatalf("第 %.0f 秒：一样也去取了（%v %v）", s, fetch, wait)
		}
	}
}

func TestWatchFirstSightFetchesAtOnceAndMergesWhileRunning(t *testing.T) {
	var w profileWatch
	if fetch, _ := w.offer(sigAt(0), sigA, sigLocal); !fetch {
		t.Fatal("第一次见要马上取")
	}
	// 还在取：切换后马上又报了一份，同一个摘要，并成一次
	for _, s := range []float64{1, 3, 9} {
		if fetch, wait := w.offer(sigAt(s), sigA, sigLocal); fetch || wait != 0 {
			t.Fatalf("第 %.0f 秒：还在取就又取（%v %v）", s, fetch, wait)
		}
	}
	w.done(sigA, outcomeMatched)
	if fetch, _ := w.offer(sigAt(60), sigA, sigA); fetch {
		t.Fatal("取到了、对上了，不再取")
	}
}

func TestWatchFetchFailureRetriesNextReportThenBacksOff(t *testing.T) {
	var w profileWatch
	if fetch, _ := w.offer(sigAt(0), sigA, sigLocal); !fetch {
		t.Fatal("第一次见要马上取")
	}
	w.done(sigA, outcomeFailed)
	// 每分钟一份上报（定时那份在 1 秒的格子上，可能比整分钟晚一点）。取失败后：下一分钟、再隔 2、5、10 分钟，之后一直 10 分钟
	want := []float64{60, 180, 480, 1080, 1680, 2280}
	var got []float64
	for s := 60.0; s <= 2300; s += 60 {
		at := s + 0.7
		if fetch, _ := w.offer(sigAt(at), sigA, sigLocal); fetch {
			got = append(got, s)
			w.done(sigA, outcomeFailed)
		}
	}
	if len(got) != len(want) {
		t.Fatalf("取的时刻 %v，要 %v", got, want)
	}
	for i := range want {
		if got[i] != want[i] {
			t.Fatalf("取的时刻 %v，要 %v", got, want)
		}
	}
	// 退避的起点是那次开始取的时刻，不是取完的时刻：前门 30 秒才超时，也不会把「下一分钟」拖成两分钟
	var v profileWatch
	v.offer(sigAt(0), sigA, sigLocal)
	v.done(sigA, outcomeFailed)
	if fetch, _ := v.offer(sigAt(60), sigA, sigLocal); !fetch {
		t.Fatal("取了 30 秒才超时：下一分钟那份上报要再取")
	}
	// 到点那次（离上一份上报不到 10 秒，满 10 秒才取的）取失败：下一份定时上报照样再取
	var u profileWatch
	u.offer(sigAt(0), sigA, sigLocal)
	u.done(sigA, outcomeFailed)
	u.offer(sigAt(3), sigB, sigLocal)
	if fetch, _ := u.fire(sigAt(10), sigLocal); !fetch {
		t.Fatal("满 10 秒该取 B")
	}
	u.done(sigB, outcomeFailed)
	if fetch, _ := u.offer(sigAt(60), sigB, sigLocal); !fetch {
		t.Fatal("B 取失败后，下一份定时上报（离开始取 50 秒）要再取")
	}
}

func TestWatchGotButStillDifferentWaitsHalfAnHour(t *testing.T) {
	for _, o := range []fetchOutcome{outcomeGot, outcomeMismatch} {
		var w profileWatch
		w.offer(sigAt(0), sigA, sigLocal)
		w.done(sigA, o)
		for s := 60.0; s < 1800; s += 60 {
			if fetch, wait := w.offer(sigAt(s), sigA, sigLocal); fetch || wait != 0 {
				t.Fatalf("结果 %v：第 %.0f 秒又取了", o, s)
			}
		}
		if fetch, _ := w.offer(sigAt(1800), sigA, sigLocal); !fetch {
			t.Fatalf("结果 %v：满 30 分钟再取一次", o)
		}
	}
}

func TestWatchNewDigestFetchesAtOnceButTenSecondsApart(t *testing.T) {
	var w profileWatch
	w.offer(sigAt(0), sigA, sigLocal)
	w.done(sigA, outcomeGot) // A 30 分钟内不再取
	// 换了新摘要：不管 A 的 30 分钟，马上取；但离上一次开始取不到 10 秒，等到满 10 秒
	fetch, wait := w.offer(sigAt(4), sigB, sigLocal)
	if fetch || wait != 6*time.Second {
		t.Fatalf("要等 6 秒再取：%v %v", fetch, wait)
	}
	// 等着的时候又换了一份：不另排，到点取最新的那份
	if fetch, wait := w.offer(sigAt(7), sigC, sigLocal); fetch || wait != 0 {
		t.Fatalf("已经排着了：%v %v", fetch, wait)
	}
	if fetch, _ := w.fire(sigAt(10), sigLocal); !fetch {
		t.Fatal("满 10 秒该取了")
	}
	if w.digest != sigC {
		t.Fatalf("取的是 %s…，要最新的那份", w.digest[:4])
	}
	w.done(sigC, outcomeMatched)
	// 新摘要在上一次 10 秒以后来：马上取
	if fetch, _ := w.offer(sigAt(60), sigA, sigC); !fetch {
		t.Fatal("隔了 10 秒以上的新摘要要马上取")
	}
}

func TestWatchFiresForNothingWhenTheDigestCaughtUp(t *testing.T) {
	var w profileWatch
	w.offer(sigAt(0), sigA, sigLocal)
	w.done(sigA, outcomeFailed)
	w.offer(sigAt(5), sigB, sigLocal) // 排到第 10 秒
	if fetch, _ := w.fire(sigAt(10), sigB); fetch {
		t.Fatal("到点时本机已经是这份了（6 小时那次、手动那次刷到了）：不取")
	}
}

func TestWatchResultOfAnOldDigestDoesNotTouchTheNewOne(t *testing.T) {
	var w profileWatch
	w.offer(sigAt(0), sigA, sigLocal)
	w.offer(sigAt(20), sigB, sigLocal) // A 还在取（前门慢）：B 先记下
	w.done(sigA, outcomeGot)           // A 取到了还对不上：不能把 B 也压 30 分钟
	if fetch, wait := w.recheck(sigAt(25), sigLocal); !fetch || wait != 0 {
		t.Fatalf("A 取完了，B 该马上取：%v %v", fetch, wait)
	}
	if w.digest != sigB {
		t.Fatal("要取的是 B")
	}
}

// 审查中 1：经前门时，订阅服务重启那一下的 502、前门限连接的 503 都被改成 404。同一个摘要第一次 404 按取失败走，
// 下一份上报再取；连着第二次 404 才当真没有（换了令牌），压 30 分钟。
func TestWatchFirstNotFoundRetriesNextReportSecondHolds(t *testing.T) {
	var w profileWatch
	w.offer(sigAt(0), sigA, sigLocal)
	w.done(sigA, outcomeNotFound)
	if fetch, _ := w.offer(sigAt(60), sigA, sigLocal); !fetch {
		t.Fatal("第一次 404：下一份上报要再取")
	}
	w.done(sigA, outcomeNotFound)
	for s := 120.0; s < 1860; s += 60 {
		if fetch, _ := w.offer(sigAt(s), sigA, sigLocal); fetch {
			t.Fatalf("连着两次 404：第 %.0f 秒又取了", s)
		}
	}
	if fetch, _ := w.offer(sigAt(1860), sigA, sigLocal); !fetch {
		t.Fatal("满 30 分钟再取一次")
	}
	w.done(sigA, outcomeNotFound) // 还是 404：直接再压 30 分钟，不再先试一分钟
	if fetch, _ := w.offer(sigAt(1920), sigA, sigLocal); fetch {
		t.Fatal("压过一轮以后还是 404，不该一分钟后又取")
	}

	// 404 一次、下一份取成了：照常
	var v profileWatch
	v.offer(sigAt(0), sigA, sigLocal)
	v.done(sigA, outcomeNotFound)
	if fetch, _ := v.offer(sigAt(60), sigA, sigLocal); !fetch {
		t.Fatal("第一次 404 后下一份要再取")
	}
	v.done(sigA, outcomeMatched)

	// 中间夹一次取失败就不算「连着」：404、5xx、404，第三次照取失败退避（连着失败第 3 次，5 分钟）
	var u profileWatch
	u.offer(sigAt(0), sigA, sigLocal)
	u.done(sigA, outcomeNotFound)
	u.offer(sigAt(60), sigA, sigLocal)
	u.done(sigA, outcomeFailed)
	if fetch, _ := u.offer(sigAt(180), sigA, sigLocal); !fetch {
		t.Fatal("连着失败第 2 次：2 分钟后再取")
	}
	u.done(sigA, outcomeNotFound)
	if fetch, _ := u.offer(sigAt(480), sigA, sigLocal); !fetch {
		t.Fatal("404 前面隔着一次取失败，不算连着两次 404：照退避 5 分钟后再取，不压 30 分钟")
	}
}

// 换了新摘要，404 的记数从头算。
func TestWatchNotFoundStreakIsPerDigest(t *testing.T) {
	var w profileWatch
	w.offer(sigAt(0), sigA, sigLocal)
	w.done(sigA, outcomeNotFound)
	if fetch, _ := w.offer(sigAt(60), sigB, sigLocal); !fetch {
		t.Fatal("新摘要马上取")
	}
	w.done(sigB, outcomeNotFound)
	if fetch, _ := w.offer(sigAt(120), sigB, sigLocal); !fetch {
		t.Fatal("B 第一次 404：下一份上报要再取")
	}
}

// 接线那一层：真比本机档案的 sha256，取的时候不挡上报那条线，取完照结果记。
type fakeRefresh struct {
	calls  int
	errs   []error
	after  []string // 每次取完本机变成哪份（空是不变）
	localD string
}

func (f *fakeRefresh) refresh(context.Context) error {
	i := f.calls
	f.calls++
	if i < len(f.after) && f.after[i] != "" {
		f.localD = f.after[i]
	}
	if i < len(f.errs) {
		return f.errs[i]
	}
	return nil
}

type timers struct {
	waits []time.Duration
	fns   []func()
}

func (tm *timers) after(d time.Duration, f func()) {
	tm.waits, tm.fns = append(tm.waits, d), append(tm.fns, f)
}

func newSignal(f *fakeRefresh, now *time.Time, tm *timers, logs *[]string) *profileSignal {
	return &profileSignal{
		ctx:     context.Background(),
		local:   func() string { return f.localD },
		refresh: f.refresh,
		now:     func() time.Time { return *now },
		after:   tm.after,
		spawn:   func(fn func()) { fn() }, // 测试里同步跑完
		paused:  func() bool { return false },
		log:     func(s string) { *logs = append(*logs, s) },
	}
}

func TestSignalFetchesWhenTheVPSHasANewerProfile(t *testing.T) {
	f := &fakeRefresh{localD: sigLocal, after: []string{sigA}}
	now, tm, logs := sigAt(0), &timers{}, []string{}
	s := newSignal(f, &now, tm, &logs)
	s.Offer(now, sigLocal)
	if f.calls != 0 {
		t.Fatal("一样也去取了")
	}
	s.Offer(now, sigA)
	if f.calls != 1 {
		t.Fatalf("取了 %d 次，要 1 次", f.calls)
	}
	now = sigAt(60)
	s.Offer(now, sigA)
	if f.calls != 1 {
		t.Fatal("已经对上了还取")
	}
	if len(logs) != 1 || !strings.Contains(logs[0], "档案变了") {
		t.Fatalf("去取时记一行：%q", logs)
	}
}

func TestSignalRetriesAFailedFetchAndStopsOnAMismatch(t *testing.T) {
	fail := &profile.FetchError{Err: errors.New("前门回 503")}
	f := &fakeRefresh{localD: sigLocal, errs: []error{fail, nil}, after: []string{"", sigC}}
	now, tm, logs := sigAt(0), &timers{}, []string{}
	s := newSignal(f, &now, tm, &logs)
	s.Offer(now, sigA)
	now = sigAt(60.5)
	s.Offer(now, sigA) // 取失败：下一分钟再取
	if f.calls != 2 {
		t.Fatalf("取失败后下一分钟要再取：取了 %d 次", f.calls)
	}
	// 第二次取到了，可本机换上的是 C，不是 VPS 说的 A：30 分钟内不再为 A 取
	for m := 2.0; m < 30; m++ {
		now = sigAt(m*60 + 0.5)
		s.Offer(now, sigA)
	}
	if f.calls != 2 {
		t.Fatalf("取到了还对不上，30 分钟内又取了：%d 次", f.calls)
	}
	mismatch := 0
	for _, l := range logs {
		if strings.Contains(l, "对不上") {
			mismatch++
		}
	}
	if mismatch != 1 {
		t.Fatalf("对不上记一行：%q", logs)
	}
	// 取到了的那类错（404、节点不对）：同样 30 分钟
	g := &fakeRefresh{localD: sigLocal, errs: []error{errors.New("前门回 404")}}
	now = sigAt(0)
	s = newSignal(g, &now, tm, &logs)
	s.Offer(now, sigB)
	now = sigAt(60)
	s.Offer(now, sigB)
	if g.calls != 1 {
		t.Fatalf("404 下一分钟又取了：%d 次", g.calls)
	}
}

func TestSignalWaitsTenSecondsBetweenFetchesWithOneTimer(t *testing.T) {
	f := &fakeRefresh{localD: sigLocal, errs: []error{&profile.FetchError{Err: errors.New("x")}}}
	now, tm, logs := sigAt(0), &timers{}, []string{}
	s := newSignal(f, &now, tm, &logs)
	s.Offer(now, sigA)
	now = sigAt(3)
	s.Offer(now, sigB)
	now = sigAt(5)
	s.Offer(now, sigC)
	if f.calls != 1 || len(tm.waits) != 1 || tm.waits[0] != 7*time.Second {
		t.Fatalf("10 秒内来了两份新的：取 %d 次、排了 %v，要取 1 次、排一个 7 秒的", f.calls, tm.waits)
	}
	now = sigAt(10)
	tm.fns[0]()
	if f.calls != 2 {
		t.Fatalf("到点要取最新的那份：取了 %d 次", f.calls)
	}
}

// 整条接上：假 VPS 的上报口回 204 带「前门上那份」的 sha256，真 report.Sender、真 profile.Store。档案在前门换了，
// 下一份上报后本机就换上；之后两边一样，不再去前门。
func TestSignalEndToEndWithTheRealStoreAndSender(t *testing.T) {
	var served atomic.Value
	var fronts atomic.Int32
	front := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		fronts.Add(1)
		b := served.Load().([]byte)
		stampProfile(w, b)
		w.Write(b)
	}))
	defer front.Close()
	url := front.URL + "/t/moonsage-z3-dev.json"
	mk := func(port int) []byte {
		return []byte(`{"schema":1,"node":"z3-dev","awg":{"endpoints":[{"profile":"main","host":"127.0.0.1","port":` +
			strconv.Itoa(port) + `}]},"probe":{"target":"10.99.0.1"},"profile_url":"` + url + `"}`)
	}
	vps := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		sum := sha256.Sum256(served.Load().([]byte))
		w.Header().Set(report.ProfileHeader, hex.EncodeToString(sum[:]))
		w.WriteHeader(http.StatusNoContent)
	}))
	defer vps.Close()
	pp := filepath.Join(t.TempDir(), "profile.json")
	profile.Save(pp, mk(443))
	var logs []string
	store, err := profile.Open(pp, nil)
	if err != nil {
		t.Fatal(err)
	}
	store.Client = front.Client()
	store.PSK = profileTestKey
	var mu sync.Mutex
	logf := func(s string) { mu.Lock(); logs = append(logs, s); mu.Unlock() }
	store.Log = logf
	sig := newProfileSignal(context.Background(), store, func() bool { return false }, logf) // 真的在后台取（spawn 照原样），-race 跑得到
	sig.after = func(time.Duration, func()) { t.Error("这里不该排定时器") }
	settle := func() { // 等后台那次取完
		for deadline := time.Now().Add(5 * time.Second); time.Now().Before(deadline); time.Sleep(5 * time.Millisecond) {
			sig.mu.Lock()
			running := sig.w.running
			sig.mu.Unlock()
			if !running {
				return
			}
		}
		t.Fatal("后台那次 5 秒还没取完")
	}
	s := &report.Sender{
		URL:      func() string { return vps.URL + "/client/v1/report" },
		Collect:  func() report.Report { return report.Report{Version: "dev"} },
		Switched: func() time.Time { return time.Time{} },
		Log:      func(string) {},
		Client:   vps.Client(),
		Profile:  sig.Offer,
	}
	t0 := time.Now()
	step := func(sec int) { s.Step(context.Background(), t0.Add(time.Duration(sec)*time.Second)); settle() }

	served.Store(mk(443))
	step(0)
	step(5) // 第一份：一样，不去前门
	if fronts.Load() != 0 {
		t.Fatalf("一样也去前门取了 %d 次", fronts.Load())
	}
	served.Store(mk(8443)) // 发布换了一份
	step(65)
	if fronts.Load() != 1 || store.Get().AWG.Endpoints[0].Port != 8443 {
		mu.Lock()
		defer mu.Unlock()
		t.Fatalf("下一份上报后要换上：前门 %d 次，端口 %d；日志 %q", fronts.Load(), store.Get().AWG.Endpoints[0].Port, logs)
	}
	step(125)
	step(185)
	if fronts.Load() != 1 {
		t.Fatalf("已经一样了又去前门：%d 次", fronts.Load())
	}
}

// 审查低 1：取的时候又来了新的一份，取完以后马上接着取（或者排到满 10 秒），不等下一份上报。
func TestSignalPicksUpADigestThatArrivedWhileFetching(t *testing.T) {
	for _, c := range []struct {
		took     time.Duration // A 取了多久
		calls    int           // 取完马上又取了几次（含 A）
		timerFor time.Duration // 要不要排一个定时器、排多久
	}{
		{12 * time.Second, 2, 0},
		{3 * time.Second, 1, 7 * time.Second},
	} {
		f := &fakeRefresh{localD: sigLocal, errs: []error{&profile.FetchError{Err: errors.New("x")}}}
		now, tm, logs := sigAt(0), &timers{}, []string{}
		s := newSignal(f, &now, tm, &logs)
		inner := f.refresh
		s.refresh = func(ctx context.Context) error {
			if f.calls == 0 {
				now = now.Add(c.took)
				s.Offer(now, sigB) // A 还在取，B 来了：先记下
			}
			return inner(ctx)
		}
		s.Offer(now, sigA)
		if f.calls != c.calls {
			t.Fatalf("A 取了 %v：取完后一共取了 %d 次，要 %d 次", c.took, f.calls, c.calls)
		}
		if c.timerFor == 0 && len(tm.waits) != 0 || c.timerFor != 0 && (len(tm.waits) != 1 || tm.waits[0] != c.timerFor) {
			t.Fatalf("A 取了 %v：排的定时器 %v，要 %v", c.took, tm.waits, c.timerFor)
		}
	}
}

// 审查低 7：手动断开前排好的「满 10 秒再看」，到点时断开着就不取；连上以后下一份上报照常。
func TestSignalTimerDoesNothingWhileTheLinkIsDown(t *testing.T) {
	f := &fakeRefresh{localD: sigLocal, errs: []error{&profile.FetchError{Err: errors.New("x")}}}
	now, tm, logs := sigAt(0), &timers{}, []string{}
	s := newSignal(f, &now, tm, &logs)
	down := false
	s.paused = func() bool { return down }
	s.Offer(now, sigA)
	now = sigAt(3)
	s.Offer(now, sigB) // 排到第 10 秒
	if len(tm.fns) != 1 {
		t.Fatalf("该排一个定时器：%v", tm.waits)
	}
	down = true
	now = sigAt(10)
	tm.fns[0]()
	if f.calls != 1 {
		t.Fatalf("断开着到点也取了：%d 次", f.calls)
	}
	down = false
	now = sigAt(60)
	s.Offer(now, sigB)
	if f.calls != 2 {
		t.Fatalf("连上以后下一份上报要取：%d 次", f.calls)
	}
}

// 审查中 1 整条接上：前门回 404 一次（订阅服务正重启），第二份上报再取一次、取成；一直 404（换了令牌）时
// 连着两次以后压 30 分钟。
func TestSignalEndToEndRetriesOneNotFound(t *testing.T) {
	for _, always := range []bool{false, true} {
		var served atomic.Value
		var fronts, notFound atomic.Int32
		front := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
			fronts.Add(1)
			if notFound.Load() > 0 {
				if !always {
					notFound.Add(-1)
				}
				w.WriteHeader(http.StatusNotFound)
				return
			}
			b := served.Load().([]byte)
			stampProfile(w, b)
			w.Write(b)
		}))
		url := front.URL + "/t/moonsage-z3-dev.json"
		mk := func(port int) []byte {
			return []byte(`{"schema":1,"node":"z3-dev","awg":{"endpoints":[{"profile":"main","host":"127.0.0.1","port":` +
				strconv.Itoa(port) + `}]},"probe":{"target":"10.99.0.1"},"profile_url":"` + url + `"}`)
		}
		vps := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
			sum := sha256.Sum256(served.Load().([]byte))
			w.Header().Set(report.ProfileHeader, hex.EncodeToString(sum[:]))
			w.WriteHeader(http.StatusNoContent)
		}))
		pp := filepath.Join(t.TempDir(), "profile.json")
		profile.Save(pp, mk(443))
		store, err := profile.Open(pp, nil)
		if err != nil {
			t.Fatal(err)
		}
		store.Client = front.Client()
		store.PSK = profileTestKey
		sig := newProfileSignal(context.Background(), store, func() bool { return false }, func(string) {})
		sig.spawn = func(f func()) { f() }
		sig.after = func(time.Duration, func()) { t.Error("这里不该排定时器") }
		s := &report.Sender{
			URL:      func() string { return vps.URL + "/client/v1/report" },
			Collect:  func() report.Report { return report.Report{Version: "dev"} },
			Switched: func() time.Time { return time.Time{} },
			Log:      func(string) {},
			Client:   vps.Client(),
			Profile:  sig.Offer,
		}
		t0 := time.Now()
		step := func(sec int) { s.Step(context.Background(), t0.Add(time.Duration(sec)*time.Second)) }
		served.Store(mk(443))
		step(0)
		step(5)
		served.Store(mk(8443))
		notFound.Store(1)
		step(65) // 前门回 404
		if fronts.Load() != 1 {
			t.Fatalf("always=%v：该去前门取一次：%d", always, fronts.Load())
		}
		step(125) // 第二份上报再取
		if !always {
			if fronts.Load() != 2 || store.Get().AWG.Endpoints[0].Port != 8443 {
				t.Fatalf("404 一次以后下一份上报要再取、取成：前门 %d 次，端口 %d", fronts.Load(), store.Get().AWG.Endpoints[0].Port)
			}
		} else {
			for sec := 185; sec < 125+1800; sec += 60 {
				step(sec)
			}
			if fronts.Load() != 2 {
				t.Fatalf("连着两次 404：30 分钟内又去了前门，共 %d 次", fronts.Load())
			}
			step(125 + 1800)
			if fronts.Load() != 3 {
				t.Fatalf("满 30 分钟再取一次：共 %d 次", fronts.Load())
			}
		}
		front.Close()
		vps.Close()
	}
}
