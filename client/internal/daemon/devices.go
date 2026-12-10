package daemon

import (
	"cmp"
	"context"
	"encoding/json"
	"fmt"
	"path/filepath"
	"regexp"
	"sync"
	"sync/atomic"
	"time"

	"moonsage/client/internal/ctl"
	"moonsage/client/internal/devices"
	"moonsage/client/internal/profile"
)

// 控制口 devices（Z8f，设计 6.6、7.5，主线 11-18 定）：电脑版 App 的「设备」页签经它取设备。
// 判断全在 devices 包（和 moonsage devices 同一套）：这里只定探谁、限频、记上次的实测、改置顶。
// admin 组能问（回话里有本机相关的授权，主线 11-18 定的放宽）；改置顶也不要 root：它只管排序和那颗星。
const (
	devicesBudget  = 8 * time.Second         // 一轮的期限（主线 11-18 定），拿到 sem 以后才开（独立审查中 2）
	devicesWait    = 1500 * time.Millisecond // 排队最多等多久：加上一轮的 8 秒不过控制口每个连接的 10 秒（ctl.Serve），App 也等 10 秒
	maxWaiting     = 4                       // 排着队的最多几个，再多直接回忙（独立审查低 6）
	devicesFetch   = 5 * time.Second         // 取设备视图最多等多久（X7 以后上报口读现成的文件，平常不到 0.1 秒）
	devicesViewTTL = 5 * time.Second         // 取到的视图留多久：App 和命令行连着问时不再去问 VPS（那只桶连着 6 次、之后 10 秒 1 次）
	probeBurst     = 3                       // 探测连着几轮（主线 11-18 定，devices_test.go 钉住）
	probeEvery     = 10 * time.Second        // 之后每隔多久回一轮
	maxPins        = 64                      // 置顶最多存几台：admin 组的程序不能把文件写大
)

// nodeName 是节点名的规矩（服务端 NAME_PATTERN，同 enroll.CheckName）。
var nodeName = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9_.-]{0,63}$`)

// Devices 是控制口 devices 的那一头。
type Devices struct {
	Env      func() devices.Env // 每问一次拼一份：现状、档案、经隧道的 HTTP、ping、连接表
	PinsPath string
	Memory   *devices.Memory
	Log      func(string)
	Now      func() time.Time // 测试换掉；nil 用 time.Now
	Budget   time.Duration    // 一轮的期限，0 是 devicesBudget（测试换短）
	Wait     time.Duration    // 排队最多等多久，0 是 devicesWait

	once    sync.Once
	waiting atomic.Int32  // 排着队等 sem 的
	sem     chan struct{} // 同一时间只跑一轮：后到的等前一轮跑完
	mu      sync.Mutex
	view    *devices.View
	viewAt  time.Time
	tokens  float64 // 探测的令牌：最多 probeBurst 个，每 probeEvery 回一个
	tokAt   time.Time
}

func (d *Devices) now() time.Time {
	if d.Now != nil {
		return d.Now()
	}
	return time.Now()
}

func (d *Devices) init() {
	d.once.Do(func() {
		d.sem = make(chan struct{}, 1)
		d.tokens, d.tokAt = probeBurst, d.now()
		if d.Memory == nil {
			d.Memory = &devices.Memory{}
		}
	})
}

// allowProbe 拿一个探测令牌；没有了这一轮就不探。
func (d *Devices) allowProbe() bool {
	d.mu.Lock()
	defer d.mu.Unlock()
	now := d.now()
	d.tokens = min(probeBurst, d.tokens+now.Sub(d.tokAt).Seconds()/probeEvery.Seconds())
	d.tokAt = now
	if d.tokens < 1 {
		return false
	}
	d.tokens--
	return true
}

// fetch 包一层：视图留 devicesViewTTL，取一次最多等 devicesFetch。
func (d *Devices) fetch(real func(context.Context, string) (*devices.View, error)) func(context.Context, string) (*devices.View, error) {
	return func(ctx context.Context, url string) (*devices.View, error) {
		d.mu.Lock()
		if d.view != nil && d.now().Sub(d.viewAt) < devicesViewTTL {
			v := d.view
			d.mu.Unlock()
			return v, nil
		}
		d.mu.Unlock()
		ctx, cancel := context.WithTimeout(ctx, devicesFetch)
		defer cancel()
		v, err := real(ctx, url)
		if err == nil {
			d.mu.Lock()
			d.view, d.viewAt = v, d.now()
			d.mu.Unlock()
		}
		return v, err
	}
}

// Handle 答一问。
func (d *Devices) Handle(req ctl.Request) ctl.Response {
	if d == nil {
		return ctl.Response{Err: "这个 moonsaged 没开设备视图"}
	}
	d.init()
	if req.Star != "" {
		return d.star(req)
	}
	probe, ok := devices.ParseProbe(req.Probe)
	if !ok {
		return ctl.Response{Err: "probe 只能是 none、open、all、one"}
	}
	if probe == devices.ProbeOne && req.Name == "" {
		return ctl.Response{Err: "probe one 要带设备名"}
	}
	busy := ctl.Response{Err: "moonsaged 正在取设备，过一会儿再问"}
	if d.waiting.Add(1) > maxWaiting {
		d.waiting.Add(-1)
		return busy
	}
	wait := cmp.Or(d.Wait, devicesWait)
	timer := time.NewTimer(wait)
	select {
	case d.sem <- struct{}{}:
		timer.Stop()
		d.waiting.Add(-1)
	case <-timer.C:
		d.waiting.Add(-1)
		return busy
	}
	defer func() { <-d.sem }()
	// 期限从拿到 sem 才开：排队的时间不算进这一轮，不然后一轮剩的时间太少，拨号被期限掐掉记成端口不通
	ctx, cancel := context.WithTimeout(context.Background(), cmp.Or(d.Budget, devicesBudget))
	defer cancel()

	env := d.Env()
	env.Fetch = d.fetch(env.Fetch)
	env.PinsPath = d.PinsPath
	if d.Log != nil {
		env.Warn = func(s string) { d.Log("设备视图：" + s) }
	}
	// 令牌只在这一轮真有要探的时候扣：打开页签、没有正在连的、置顶的、选中的，不算一轮探测
	r, err := devices.CollectWith(ctx, env, devices.Options{Probe: probe, Name: req.Name, Memory: d.Memory, Allow: d.allowProbe})
	if err != nil || r.Line.Down || r.Stale { // 断着、取不到时留下的视图也不再用
		d.mu.Lock()
		d.view = nil
		d.mu.Unlock()
	}
	if err != nil {
		return ctl.Response{Err: "读不到设备：" + err.Error()}
	}
	b, err := json.Marshal(r.JSON(""))
	if err != nil {
		return ctl.Response{Err: "设备视图拼不成 JSON：" + err.Error()}
	}
	return ctl.Response{Devices: b}
}

// star 改置顶：和 moonsage devices -pin、-unpin 同一个文件。
func (d *Devices) star(req ctl.Request) ctl.Response {
	if req.Star != "pin" && req.Star != "unpin" {
		return ctl.Response{Err: "star 只能是 pin、unpin"}
	}
	if !nodeName.MatchString(req.Name) {
		return ctl.Response{Err: "设备名不对：只许字母、数字、_ . -，最长 64 个字符"}
	}
	d.mu.Lock()
	defer d.mu.Unlock()
	pins, err := devices.LoadPins(d.PinsPath)
	if err != nil { // 坏了就从空的重写：里面只有排序用的名字（同命令行）
		if d.Log != nil {
			d.Log("设备视图：" + err.Error() + "，从空的重写")
		}
		pins = devices.Pins{}
	}
	if req.Star == "pin" {
		if !pins[req.Name] && len(pins) >= maxPins {
			return ctl.Response{Err: fmt.Sprintf("置顶最多 %d 台，先取消几台", maxPins)}
		}
		pins[req.Name] = true
	} else {
		delete(pins, req.Name)
	}
	if err := devices.SavePins(d.PinsPath, pins); err != nil {
		return ctl.Response{Err: "置顶存不下：" + err.Error()}
	}
	if req.Star == "pin" {
		return ctl.Response{Msg: "已置顶：" + req.Name}
	}
	return ctl.Response{Msg: "已取消置顶：" + req.Name}
}

// newDevices 拼真的：现状照 status，档案照内存里那份，经隧道取设备视图，第 1 段的延迟用探测口最近一次的往返，
// ping 用自己的一个原始套接字（不和探测口共用：共用的话这里收的回包会算进探测的回包数）。
func newDevices(loop *Loop, w *RealWorld, c Config, store *profile.Store, log func(string)) *Devices {
	icmp := devices.ICMP() // 一直用这一个原始套接字
	return &Devices{
		PinsPath: filepath.Join(c.StateDir, "pinned-devices.json"),
		Log:      log,
		Env: func() devices.Env {
			st := BuildStatus(loop.Snapshot(), w, c, store)
			p := store.Get()
			return devices.Env{
				Status: func() (*ctl.Status, error) { return st, nil },
				// 第 1 段：探测口 10 秒内回过的往返；没有就现 ping（devices 包里），探出没应答的还会再现 ping 一次核线路
				LineRTT: func() (time.Duration, bool) {
					if rtt := w.RecentRTT(10 * time.Second); rtt != nil {
						return *rtt, true
					}
					return 0, false
				},
				Profile: func() (devices.ProfileFacts, error) {
					return devices.ProfileFacts{Report: p.Report, Networks: p.AWG.AllowedIPs}, nil
				},
				Fetch: func(ctx context.Context, url string) (*devices.View, error) {
					return devices.Fetch(ctx, devices.Client(), url)
				},
				Ping:      icmp,
				Dial:      devices.DialTCP,
				Conns:     devices.SystemConnections,
				CachePath: filepath.Join(c.StateDir, "devices-cache.json"),
			}
		},
	}
}
