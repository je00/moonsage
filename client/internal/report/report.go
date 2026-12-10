// Package report 把线路状态报给 VPS 的上报口（docs/client/客户端设计.md 7.2）。
//
// 起来 5 秒后报第一份，之后每 60 秒一份；看到新的切换马上报一份，这一份没报上（刚切过去的线路可能
// 还没通）就隔 2、4、8 秒再试三次。VPS 回 429 时照 Retry-After 等，等完把欠着的切换那份补上。
// 别的失败等下一份，日志只在「报得上 ↔ 报不上」变化时各记一行。
//
// 只发 7.2 那几个字段，名字和 ctl.Status 一样；地址、计数这些现状不往外发。
//
// 报上了（2xx）时 VPS 可能在回应头 X-MoonSage-Profile 里带上这台已发布档案的 sha256（91，7.1）：交给 Profile，
// 由 daemon 和本机那份比。只认 64 位小写十六进制，别的状态码带了也不交。
package report

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"math"
	"net"
	"net/http"
	"net/url"
	"regexp"
	"runtime"
	"strconv"
	"strings"
	"time"

	"moonsage/client/internal/ctl"
)

const (
	Every         = 60 * time.Second // 平时多久报一次
	FirstDelay    = 5 * time.Second  // 起来后等隧道一会儿再报第一份
	Timeout       = 5 * time.Second  // 一次上报最多等多久
	Tick          = time.Second      // 多久看一眼有没有新的切换
	MaxRetryAfter = 5 * time.Minute  // VPS 让等的时间再长也只等这么久
)

// ProfileHeader 是 VPS 回 204 时带档案摘要的头（服务端 lib/server_kit_client_report.py 的 PROFILE_HEADER）。
const ProfileHeader = "X-MoonSage-Profile"

var digestRE = regexp.MustCompile(`^[0-9a-f]{64}$`)

// 切换那份没报上时，隔多久再试（依次）。
var switchRetries = []time.Duration{2 * time.Second, 4 * time.Second, 8 * time.Second}

// Platform 是 <GOOS>-<GOARCH>，和档案里 wstunnel sha256 的键同一写法。
var Platform = runtime.GOOS + "-" + runtime.GOARCH

// Report 是发出去的那份（设计 7.2 的字段表）。
type Report struct {
	Version       string    `json:"version"`
	Platform      string    `json:"platform"`
	Path          string    `json:"path"`
	Switches24h   int       `json:"switches_24h"`
	LastSwitch    time.Time `json:"last_switch"` // 零值 0001-01-01T00:00:00Z 是没切过，服务端认
	LastSwitchWhy string    `json:"last_switch_why"`
	ProbeRTTMs    *float64  `json:"probe_rtt_ms"` // 最近一分钟没有 ping 回包（没回、在看字节）时是 null
}

// FromStatus 从现状取上报要的几项；rtt 是最近一次探测往返，没有给 nil。
func FromStatus(s *ctl.Status, rtt *time.Duration) Report {
	r := Report{Version: s.Version, Platform: Platform, Path: s.Path, Switches24h: s.Switches24h,
		LastSwitch: s.LastSwitch, LastSwitchWhy: s.LastSwitchWhy}
	if rtt != nil {
		ms := math.Round(float64(*rtt)/float64(time.Millisecond)*10) / 10
		r.ProbeRTTMs = &ms
	}
	return r
}

// CheckURL 核上报地址：只认 http、https 加主机名，别的不报（档案里这一项错了不该让整份档案作废）。
func CheckURL(raw string) error {
	u, err := url.Parse(raw)
	if err != nil || (u.Scheme != "http" && u.Scheme != "https") || u.Host == "" || u.User != nil {
		return fmt.Errorf("上报地址无效：%q", raw)
	}
	return nil
}

// Sender 照时间表上报。字段在 Run 之前填好，之后只由 Run（或测试里的 Step）用。
type Sender struct {
	URL      func() string    // 档案的 report；空就不报
	Collect  func() Report    // 发的时候取现状
	Switched func() time.Time // 最后一次切换的时刻；变了就是又切了一次
	Log      func(string)
	Client   *http.Client // 测试换；nil 用 NewClient()
	// Profile 收 VPS 带回来的档案摘要（91）：报上了、回应里有合规矩的 X-MoonSage-Profile 时调，now 是这一步的时刻。
	// 在 Run 那条线上调，不能卡；nil 不交。
	Profile func(now time.Time, digest string)

	started bool
	next    time.Time // 下一份定时的
	hold    time.Time // 429 让等到这时
	seen    time.Time // 见过的最后一次切换
	urgent  bool      // 有切换还没报上
	tries   int       // 切换那份已经补试了几次
	retryAt time.Time
	state   string // ok、failing；空是还没报过
	lastErr string
}

// NewClient 是上报用的 HTTP 客户端：不走环境变量里的代理（要经 AWG 隧道直连 VPS 内网地址），不留长连接；
// 3xx 不跟着走，原样交回来（Z13c 审查中 3：POST 碰上 307 会原样发到 Location 去）。
func NewClient() *http.Client {
	return &http.Client{Timeout: Timeout, Transport: &http.Transport{
		Proxy:             nil,
		DialContext:       (&net.Dialer{Timeout: Timeout}).DialContext,
		DisableKeepAlives: true,
	}, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
}

// Run 每秒看一眼，到点就报，直到 ctx 取消。
func (s *Sender) Run(ctx context.Context) {
	t := time.NewTicker(Tick)
	defer t.Stop()
	for {
		s.Step(ctx, time.Now())
		select {
		case <-ctx.Done():
			return
		case <-t.C:
		}
	}
}

// Step 看现在该不该报，该就报一次；返回这次报了没有。
func (s *Sender) Step(ctx context.Context, now time.Time) bool {
	if !s.started {
		s.started = true
		s.seen = s.Switched()
		s.next = now.Add(FirstDelay)
	}
	if sw := s.Switched(); !sw.Equal(s.seen) {
		s.seen, s.urgent, s.tries, s.retryAt = sw, true, 0, now
	}
	due := !now.Before(s.next) || (s.urgent && !now.Before(s.retryAt))
	if !due || now.Before(s.hold) {
		return false
	}
	s.next = now.Add(Every)
	raw := s.URL()
	if raw == "" {
		s.urgent = false
		return false
	}
	if err := CheckURL(raw); err != nil {
		s.urgent = false
		s.fail(err.Error())
		return false
	}
	wait, digest, err := s.post(ctx, raw, s.Collect())
	switch {
	case err == nil:
		s.urgent = false
		if digest != "" && s.Profile != nil {
			s.Profile(now, digest)
		}
		if s.state != "ok" {
			s.Log("线路上报：报给 " + hostOf(raw) + " 了，之后每分钟、每次切换后各报一次")
		}
		s.state, s.lastErr = "ok", ""
	case wait > 0:
		s.hold = now.Add(wait)
		if s.next.Before(s.hold) {
			s.next = s.hold
		}
		s.fail(err.Error())
	default:
		if s.urgent {
			if s.tries < len(switchRetries) {
				s.retryAt = now.Add(switchRetries[s.tries])
				s.tries++
			} else {
				s.urgent = false
			}
		}
		s.fail(err.Error())
	}
	return true
}

func (s *Sender) fail(msg string) {
	if s.state != "failing" || s.lastErr != msg {
		s.Log("线路上报没报上（" + msg + "），照常到点再报")
	}
	s.state, s.lastErr = "failing", msg
}

// post 发一份。VPS 回 429 时返回要等多久；报上了时返回回应带的档案摘要（没有、不合规矩是空）。
func (s *Sender) post(ctx context.Context, raw string, r Report) (time.Duration, string, error) {
	body, err := json.Marshal(r)
	if err != nil {
		return 0, "", err
	}
	ctx, cancel := context.WithTimeout(ctx, Timeout)
	defer cancel()
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, raw, bytes.NewReader(body))
	if err != nil {
		return 0, "", err
	}
	req.Header.Set("Content-Type", "application/json")
	c := s.Client
	if c == nil {
		c = NewClient()
	}
	resp, err := c.Do(req)
	if err != nil {
		var ue *url.Error
		if errors.As(err, &ue) {
			err = ue.Err // 只留底层原因（超时、拒绝连接），只进本机日志，不发给 VPS
		}
		return 0, "", fmt.Errorf("连不上 %s：%v", hostOf(raw), err)
	}
	defer resp.Body.Close()
	msg, _ := io.ReadAll(io.LimitReader(resp.Body, 512))
	switch {
	case resp.StatusCode >= 200 && resp.StatusCode < 300:
		var digest string
		if v := resp.Header.Values(ProfileHeader); len(v) == 1 && digestRE.MatchString(v[0]) {
			digest = v[0]
		}
		return 0, digest, nil
	case resp.StatusCode == http.StatusTooManyRequests:
		return retryAfter(resp.Header.Get("Retry-After")), "", fmt.Errorf("VPS 说太频（429）")
	}
	return 0, "", fmt.Errorf("VPS 回 %d %s", resp.StatusCode, strings.TrimSpace(string(msg)))
}

// retryAfter 是 Retry-After 的秒数；没给、看不懂按一分钟，最多 MaxRetryAfter。
func retryAfter(v string) time.Duration {
	n, err := strconv.Atoi(strings.TrimSpace(v))
	if err != nil || n <= 0 {
		return Every
	}
	if d := time.Duration(n) * time.Second; d < MaxRetryAfter {
		return d
	}
	return MaxRetryAfter
}

func hostOf(raw string) string {
	if u, err := url.Parse(raw); err == nil {
		return u.Host
	}
	return "上报口"
}
