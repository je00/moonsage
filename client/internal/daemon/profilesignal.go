package daemon

import (
	"context"
	"sync"
	"time"

	"moonsage/client/internal/profile"
)

// 档案变了让设备马上取（91，设计 7.1）：线路上报的回应带着 VPS 上这台已发布档案的 sha256（report.Sender 交过来），
// 和本机那份档案原文的 sha256 比，不一样就去 profile_url 取一份。每分钟一份上报，所以从发布到取到最长约一分钟。
//
// 怎么节流（设计 7.1「上报回应带摘要」）：
//   - 第一次见这个摘要：马上取；两次取至少隔 SignalGap，这期间来的几份并成一次，到点取最新的那份。
//   - 上次为它取失败（连不上、超时、5xx、429）：下一份上报再取，连着失败照 signalBackoff 退避，最长 10 分钟一次。
//   - 前门回 404：经前门时，订阅服务的 5xx（发布是先换配置、再重启订阅服务，赶上重启那一下就是 502）和前门限连接的 503
//     都被改成 404（lib/server_kit_frontdoor.py 的 error_page），所以同一个摘要第一次碰到 404 也按取失败走；连着第二次
//     404 才当真没有（例：换了令牌，旧的 profile_url 取不到），按下一条压着。
//   - 上次为它取到了（连着两次 404、别的 4xx、节点不对、档案不合法、取到了还和 VPS 说的对不上）：SignalHold 内不再为它取，
//     免得每分钟打一次前门。
//   - 退避、30 分钟都从那次开始取的时刻算，再减 signalSlack：到点那次（满 SignalGap 才取的）开始时离上一份上报最多
//     SignalGap，下一份定时上报离它可能只有 50 秒，不能让「下一分钟」变成「下下分钟」。
//   - 只记最近一份摘要：两份交替来时（只有 VPS 那头出 bug 或被攻破才做得出来），30 分钟那条不起作用，上限是每份上报取一次、
//     两次至少隔 SignalGap，取的仍是档案里本来的 profile_url。
// 手动断开期间不上报，也就不比；断开前排好的那个「满 SignalGap 再看」到点时也不取（取到一半的那次照样取完）。

const (
	SignalGap   = 10 * time.Second // 两次取至少隔多久
	SignalHold  = 30 * time.Minute // 取到了还对不上，多久内不再为这个摘要取
	signalSlack = SignalGap + 5*time.Second
)

// 取失败后多久再取（依次，之后一直用最后一个）。
var signalBackoff = []time.Duration{time.Minute, 2 * time.Minute, 5 * time.Minute, 10 * time.Minute}

type fetchOutcome int

const (
	outcomeMatched  fetchOutcome = iota // 取到了，本机这份就是 VPS 说的
	outcomeFailed                       // 取失败（profile.FetchFailed）
	outcomeGot                          // 取到了别的回答（404、档案不合法、节点不对、存不下）
	outcomeMismatch                     // 取到了，可本机这份还不是 VPS 说的
	outcomeNotFound                     // 前门回 404（可能是重启那一下的 5xx 被前门改的）
)

func (o fetchOutcome) String() string {
	return [...]string{"对上了", "取失败", "取到了别的", "取到了还对不上", "前门回 404"}[o]
}

// profileWatch 是判断那一层：给时刻和两边的摘要，说现在取不取、要不要过一会儿再看。不碰网络和钟，调的人加锁。
type profileWatch struct {
	digest    string    // VPS 最近说的、和本机不一样的那份；下面几项都是为它记的
	next      time.Time // 为它最早什么时候再取
	fails     int       // 为它连着取失败了几次（第一次 404 也算）
	notFound  bool      // 为它上一次取是前门回 404
	running   bool      // 正在取（取的是 runFor）
	runFor    string
	lastStart time.Time // 上一次开始取的时刻（不管为哪份）
	timer     bool      // 已经排了一个「满 SignalGap 再看」
}

// offer：上报回应带来一个摘要。fetch 是现在就取；wait > 0 是离上次取不到 SignalGap，过 wait 再调 fire。
func (w *profileWatch) offer(now time.Time, digest, local string) (fetch bool, wait time.Duration) {
	if digest == local {
		return false, 0
	}
	if digest != w.digest {
		w.digest, w.next, w.fails, w.notFound = digest, time.Time{}, 0, false
	}
	return w.recheck(now, local)
}

// fire：排着的那个到点了，按最新的摘要再看一次。
func (w *profileWatch) fire(now time.Time, local string) (bool, time.Duration) {
	w.timer = false
	return w.recheck(now, local)
}

// recheck：按记着的摘要再看一次（取完以后、到点以后）。
func (w *profileWatch) recheck(now time.Time, local string) (bool, time.Duration) {
	if w.digest == "" || w.digest == local || w.running || now.Before(w.next) {
		return false, 0
	}
	if at := w.lastStart.Add(SignalGap); !w.lastStart.IsZero() && now.Before(at) {
		if w.timer {
			return false, 0
		}
		w.timer = true
		return false, at.Sub(now)
	}
	w.running, w.runFor, w.lastStart = true, w.digest, now
	return true, 0
}

// done：为 digest 取完了。摘要在取的时候已经换了的话，结果不算到新的那份头上。
func (w *profileWatch) done(digest string, o fetchOutcome) {
	w.running = false
	if digest != w.digest {
		return
	}
	if o == outcomeNotFound && !w.notFound {
		o = outcomeFailed // 第一次 404：可能是重启那一下，下一份上报再取
		w.notFound = true
	} else {
		w.notFound = o == outcomeNotFound
	}
	switch o {
	case outcomeFailed:
		w.fails++
		w.next = w.lastStart.Add(signalBackoff[min(w.fails, len(signalBackoff))-1] - signalSlack)
	case outcomeGot, outcomeMismatch, outcomeNotFound:
		w.fails = 0
		w.next = w.lastStart.Add(SignalHold - signalSlack)
	default:
		w.fails, w.next = 0, time.Time{}
	}
}

// profileSignal 是接线那一层：本机摘要、取、钟、定时器、后台跑都可以换（测试）。
type profileSignal struct {
	ctx     context.Context
	local   func() string               // 本机档案原文的 sha256
	refresh func(context.Context) error // 取一份（profile.Store.RefreshNow）
	paused  func() bool                 // 手动断开着（link down）
	now     func() time.Time
	after   func(time.Duration, func())
	spawn   func(func())
	log     func(string)

	mu     sync.Mutex
	w      profileWatch
	logged string // 已经为哪份记过「去取」，一份只记一行
}

func newProfileSignal(ctx context.Context, store *profile.Store, paused func() bool, log func(string)) *profileSignal {
	return &profileSignal{
		ctx:     ctx,
		paused:  paused,
		local:   func() string { return store.Get().Digest() },
		refresh: func(ctx context.Context) error { _, err := store.RefreshNow(ctx); return err },
		now:     time.Now,
		after:   func(d time.Duration, f func()) { time.AfterFunc(d, f) },
		spawn:   func(f func()) { go f() },
		log:     log,
	}
}

// Offer 接 report.Sender 交来的摘要（Sender.Profile）。在上报那条线上调：取放到后台，不卡上报。
func (s *profileSignal) Offer(now time.Time, digest string) {
	local := s.local()
	s.mu.Lock()
	fetch, wait := s.w.offer(now, digest, local)
	s.mu.Unlock()
	s.act(fetch, wait)
}

func (s *profileSignal) fire() {
	if s.paused() { // 排的时候还连着，到点时断开了：不取，连上以后下一份上报再看
		s.mu.Lock()
		s.w.timer = false
		s.mu.Unlock()
		return
	}
	local := s.local()
	s.mu.Lock()
	fetch, wait := s.w.fire(s.now(), local)
	s.mu.Unlock()
	s.act(fetch, wait)
}

func (s *profileSignal) act(fetch bool, wait time.Duration) {
	if wait > 0 {
		s.after(wait, s.fire)
	}
	if fetch {
		s.spawn(s.run)
	}
}

func (s *profileSignal) run() {
	s.mu.Lock()
	digest := s.w.runFor
	first := s.logged != digest
	s.logged = digest
	s.mu.Unlock()
	if first {
		s.log("VPS 说档案变了（上报回应带的摘要和本机那份不一样），去取一份")
	}
	err := s.refresh(s.ctx)
	local := s.local()
	o := outcomeMatched
	switch {
	case err != nil && profile.FetchFailed(err):
		o = outcomeFailed
	case err != nil && profile.NotFound(err):
		o = outcomeNotFound
	case err != nil:
		o = outcomeGot // 原因 Store 已经记了一行
	case local != digest:
		o = outcomeMismatch
		s.log("档案取到了，可和 VPS 说的还对不上，30 分钟内不再为这一份去取")
	}
	paused := s.paused()
	s.mu.Lock()
	s.w.done(digest, o)
	var fetch bool
	var wait time.Duration
	if !paused {
		fetch, wait = s.w.recheck(s.now(), local) // 取的时候又来了新的一份
	}
	s.mu.Unlock()
	s.act(fetch, wait)
}
