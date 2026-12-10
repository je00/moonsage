package daemon

import (
	"context"
	"encoding/json"
	"fmt"
	"net"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"moonsage/client/internal/ctl"
	"moonsage/client/internal/devices"
)

// 控制口 devices（Z8f）：判断在 devices 包里测；这里测 moonsaged 这一层：探谁照参数、限频、视图留 5 秒、
// 同一时间只跑一轮、改置顶（admin 组能改，名字照节点名规则、最多 64 个）。
type devStub struct {
	fetches  atomic.Int32
	dials    atomic.Int32
	slow     time.Duration
	dialTime time.Duration // 拨一个端口要多久；期限先到就照真拨号回期限的错（被掐掉）
}

func (s *devStub) env() devices.Env {
	hs := int64(1_800_000_000 - 10)
	view := &devices.View{Schema: 1, Node: "desk", Address: "10.20.0.10", Now: 1_800_000_000, OnlineAvailable: true,
		Outbound: []devices.Grant{{Name: "nas", Kind: "awg", Address: "10.20.0.12", Relation: "one_way", Access: "partial",
			Scopes: []devices.Scope{{Protocol: "tcp", Ports: [][2]int{{22, 22}}, Text: "TCP · 22"}},
			Online: devices.Online{State: "recent", LastHandshake: &hs}}}}
	return devices.Env{
		Status: func() (*ctl.Status, error) { return &ctl.Status{Node: "desk", Path: "udp", Target: "10.20.0.1"}, nil },
		Profile: func() (devices.ProfileFacts, error) {
			return devices.ProfileFacts{Report: "http://10.20.0.1:9081/client/v1/report", Networks: []string{"10.20.0.0/24"}}, nil
		},
		Fetch: func(ctx context.Context, _ string) (*devices.View, error) {
			s.fetches.Add(1)
			select {
			case <-time.After(s.slow):
			case <-ctx.Done():
				return nil, ctx.Err()
			}
			return view, nil
		},
		Ping: func(context.Context, net.IP) (time.Duration, error) { return time.Millisecond, nil },
		Dial: func(ctx context.Context, _ string) error {
			s.dials.Add(1)
			select {
			case <-time.After(s.dialTime):
				return nil
			case <-ctx.Done():
				return ctx.Err()
			}
		},
		Conns: func(context.Context) (map[string][]devices.Conn, error) { return nil, nil },
	}
}

func decode(t *testing.T, r ctl.Response) map[string]any {
	t.Helper()
	if r.Err != "" {
		t.Fatalf("出错：%s", r.Err)
	}
	var m map[string]any
	if err := json.Unmarshal(r.Devices, &m); err != nil {
		t.Fatalf("回话不是 JSON：%v %s", err, r.Devices)
	}
	return m
}

// 主线 11-18 定的几个数：探测连着 3 轮、之后每 10 秒 1 轮，整轮 8 秒内（控制口每个连接 10 秒）。
func TestDevicesLimitsAreWhatWasDecided(t *testing.T) {
	if probeBurst != 3 || probeEvery != 10*time.Second || devicesBudget != 8*time.Second || maxPins != 64 {
		t.Fatalf("连着 %d 轮、每 %v 一轮、整轮 %v、置顶最多 %d", probeBurst, probeEvery, devicesBudget, maxPins)
	}
	if devicesFetch+devices.DialTimeout >= devicesBudget {
		t.Fatalf("取视图 %v 加探端口 %v 压不进 %v", devicesFetch, devices.DialTimeout, devicesBudget)
	}
}

// 回话里本机相关的授权、各设备地址不进 moonsaged 的日志（主线 11-18，同 Z8d、Z8e 的口径）：
// 取设备、坏的置顶文件、改置顶都只记不带这些的一句。
func TestDevicesKeepGrantsOutOfTheLog(t *testing.T) {
	path := filepath.Join(t.TempDir(), "pinned-devices.json")
	os.WriteFile(path, []byte("{坏了"), 0o644)
	var logs []string
	d := &Devices{Env: (&devStub{}).env, PinsPath: path, Log: func(s string) { logs = append(logs, s) }}
	decode(t, d.Handle(ctl.Request{Cmd: "devices", Probe: "all"}))
	if r := d.Handle(ctl.Request{Cmd: "devices", Star: "pin", Name: "nas"}); r.Err != "" {
		t.Fatal(r.Err)
	}
	decode(t, d.Handle(ctl.Request{Cmd: "devices", Probe: "one", Name: "nas"}))
	if len(logs) == 0 {
		t.Fatal("坏的置顶文件该记一行")
	}
	for _, l := range logs {
		for _, secret := range []string{"10.20.0.", "TCP ·", "nas"} {
			if strings.Contains(l, secret) {
				t.Errorf("日志里有 %q：%s", secret, l)
			}
		}
	}
}

func TestDevicesProbeLimitAndViewCache(t *testing.T) {
	s := &devStub{}
	clock := time.Date(2026, 11, 18, 9, 0, 0, 0, time.UTC)
	d := &Devices{Env: s.env, PinsPath: filepath.Join(t.TempDir(), "pins.json"), Now: func() time.Time { return clock }}

	// 连着 probeBurst 轮探测都探；下一轮不探、标 probe_limited，但照样回设备
	for i := 1; i <= probeBurst+1; i++ {
		m := decode(t, d.Handle(ctl.Request{Cmd: "devices", Probe: "one", Name: "nas"}))
		limited := m["probe_limited"] == true
		if want := i == probeBurst+1; limited != want {
			t.Fatalf("第 %d 轮 probe_limited=%v", i, limited)
		}
	}
	if s.dials.Load() != probeBurst {
		t.Fatalf("探了 %d 次，要 %d", s.dials.Load(), probeBurst)
	}
	// 5 秒内都用同一份视图，只问了 VPS 一次
	if s.fetches.Load() != 1 {
		t.Fatalf("问了 VPS %d 次", s.fetches.Load())
	}
	// 不探的那几轮，上次测的照旧给（moonsaged 记着）
	m := decode(t, d.Handle(ctl.Request{Cmd: "devices"}))
	dev := m["devices"].([]any)[0].(map[string]any)
	if dev["measured"] == nil || dev["state"] != "ok" {
		t.Fatalf("上次的实测没给：%v", dev)
	}
	// 过了 probeEvery 回一个令牌、过了 5 秒视图要重取
	clock = clock.Add(probeEvery + time.Second)
	if m := decode(t, d.Handle(ctl.Request{Cmd: "devices", Probe: "all"})); m["probe_limited"] != nil || s.dials.Load() != 4 || s.fetches.Load() != 2 {
		t.Fatalf("11 秒后：%v 探 %d 问 %d", m["probe_limited"], s.dials.Load(), s.fetches.Load())
	}
	// 只看不探不占令牌
	for range 5 {
		decode(t, d.Handle(ctl.Request{Cmd: "devices", Probe: "none"}))
	}
	if s.dials.Load() != 4 {
		t.Fatalf("none 也探了")
	}
}

func TestDevicesOneRoundAtATime(t *testing.T) {
	s := &devStub{slow: 300 * time.Millisecond}
	d := &Devices{Env: s.env, PinsPath: filepath.Join(t.TempDir(), "pins.json")}
	var wg sync.WaitGroup
	var errs atomic.Int32
	start := time.Now()
	for range 2 {
		wg.Add(1)
		go func() {
			defer wg.Done()
			if r := d.Handle(ctl.Request{Cmd: "devices", Probe: "open"}); r.Err != "" {
				errs.Add(1)
			}
		}()
	}
	wg.Wait()
	// 后到的等前一轮跑完，用留下的视图：VPS 只问一次，两问都答上
	if errs.Load() != 0 || s.fetches.Load() != 1 || time.Since(start) < 300*time.Millisecond {
		t.Fatalf("错 %d，问了 VPS %d 次，用了 %v", errs.Load(), s.fetches.Load(), time.Since(start))
	}
}

func TestDevicesRejectsBadAsks(t *testing.T) {
	d := &Devices{Env: (&devStub{}).env, PinsPath: filepath.Join(t.TempDir(), "pins.json")}
	for _, req := range []ctl.Request{
		{Cmd: "devices", Probe: "everything"},
		{Cmd: "devices", Probe: "one"},
		{Cmd: "devices", Star: "toggle", Name: "nas"},
		{Cmd: "devices", Star: "pin", Name: "../etc/passwd"},
		{Cmd: "devices", Star: "pin", Name: ""},
		{Cmd: "devices", Star: "pin", Name: strings.Repeat("a", 65)},
	} {
		if r := d.Handle(req); r.Err == "" {
			t.Errorf("%+v 该拒", req)
		}
	}
	var nilDev *Devices
	if r := nilDev.Handle(ctl.Request{Cmd: "devices"}); r.Err == "" {
		t.Error("没开设备视图要说")
	}
}

func TestDevicesStar(t *testing.T) {
	path := filepath.Join(t.TempDir(), "state", "pinned-devices.json")
	d := &Devices{Env: (&devStub{}).env, PinsPath: path}
	if r := d.Handle(ctl.Request{Cmd: "devices", Star: "pin", Name: "nas"}); r.Err != "" || r.Msg != "已置顶：nas" {
		t.Fatalf("%+v", r)
	}
	if p, _ := devices.LoadPins(path); !p["nas"] {
		t.Fatalf("没存上：%v", p)
	}
	// 置顶以后列表里是 ★（和 moonsage devices 读同一个文件）
	m := decode(t, d.Handle(ctl.Request{Cmd: "devices"}))
	if m["devices"].([]any)[0].(map[string]any)["pinned"] != true {
		t.Fatalf("列表里没置顶：%v", m)
	}
	if r := d.Handle(ctl.Request{Cmd: "devices", Star: "unpin", Name: "nas"}); r.Err != "" || r.Msg != "已取消置顶：nas" {
		t.Fatalf("%+v", r)
	}
	if p, _ := devices.LoadPins(path); len(p) != 0 {
		t.Fatalf("没取消：%v", p)
	}
	// 最多 64 个；已经置顶的再点一次不算新的
	for i := range maxPins {
		if r := d.Handle(ctl.Request{Cmd: "devices", Star: "pin", Name: fmt.Sprintf("n%d", i)}); r.Err != "" {
			t.Fatal(r.Err)
		}
	}
	if r := d.Handle(ctl.Request{Cmd: "devices", Star: "pin", Name: "one-more"}); !strings.Contains(r.Err, "最多 64 台") {
		t.Fatalf("第 65 个：%+v", r)
	}
	if r := d.Handle(ctl.Request{Cmd: "devices", Star: "pin", Name: "n3"}); r.Err != "" {
		t.Fatalf("已置顶的再点：%+v", r)
	}
	// 文件坏了从空的重写
	os.WriteFile(path, []byte("{坏了"), 0o644)
	if r := d.Handle(ctl.Request{Cmd: "devices", Star: "pin", Name: "nas"}); r.Err != "" {
		t.Fatalf("坏文件：%+v", r)
	}
	if p, _ := devices.LoadPins(path); len(p) != 1 || !p["nas"] {
		t.Fatalf("没从空的重写：%v", p)
	}
}

// 独立审查中 2：期限要在拿到 sem 以后才开。两轮前后脚排队（打开页签的 open 紧跟着点「重测」），后一轮要有整轮的时间，
// 不能因为排队吃掉了时间、拨号被期限掐掉，把设备记成端口不通。
func TestDevicesQueuedRoundGetsItsWholeBudget(t *testing.T) {
	s := &devStub{slow: 700 * time.Millisecond, dialTime: 250 * time.Millisecond}
	d := &Devices{Env: s.env, PinsPath: filepath.Join(t.TempDir(), "pins.json"), Budget: time.Second, Wait: 2 * time.Second}
	first := make(chan ctl.Response, 1)
	go func() { first <- d.Handle(ctl.Request{Cmd: "devices", Probe: "one", Name: "nas"}) }()
	time.Sleep(50 * time.Millisecond) // 前一轮已拿到 sem、在取视图
	second := d.Handle(ctl.Request{Cmd: "devices", Probe: "one", Name: "nas"})
	for i, r := range []ctl.Response{<-first, second} {
		m := decode(t, r)
		dev := m["devices"].([]any)[0].(map[string]any)
		// 两轮都探完了：后一轮没有因为排队被期限掐掉（掐掉的那一轮虽不标红，但这一轮就白探了）
		if dev["state"] != "ok" || m["probe_cut"] == true || dev["measured"] == nil {
			t.Errorf("第 %d 轮：cut=%v %v", i+1, m["probe_cut"], dev)
		}
	}
	// 记着的也只有通的那份
	r := decode(t, d.Handle(ctl.Request{Cmd: "devices", Probe: "none"}))
	if dev := r["devices"].([]any)[0].(map[string]any); dev["state"] != "ok" || dev["measured"] == nil {
		t.Fatalf("记着的不对：%v", dev)
	}
}

// 期限真到了还没探完：这一轮不算、不记，照记着的上次给，回话标 probe_cut（不标红）。
func TestDevicesCutRoundIsNotRecordedAsDown(t *testing.T) {
	s := &devStub{}
	d := &Devices{Env: s.env, PinsPath: filepath.Join(t.TempDir(), "pins.json"), Budget: 300 * time.Millisecond}
	decode(t, d.Handle(ctl.Request{Cmd: "devices", Probe: "one", Name: "nas"})) // 先通一次
	s.dialTime = time.Second
	m := decode(t, d.Handle(ctl.Request{Cmd: "devices", Probe: "one", Name: "nas"}))
	dev := m["devices"].([]any)[0].(map[string]any)
	if m["probe_cut"] != true || dev["state"] != "ok" {
		t.Fatalf("掐掉的不算：cut=%v %v", m["probe_cut"], dev)
	}
}

// 独立审查低 6：排着队的最多 maxWaiting 个，再多直接回忙；排队等不到 sem 也回忙，不挂满控制口的 10 秒。
func TestDevicesQueueIsCapped(t *testing.T) {
	s := &devStub{slow: 400 * time.Millisecond}
	d := &Devices{Env: s.env, PinsPath: filepath.Join(t.TempDir(), "pins.json"), Wait: 150 * time.Millisecond}
	var wg sync.WaitGroup
	var busy, ok atomic.Int32
	for range maxWaiting + 4 {
		wg.Add(1)
		go func() {
			defer wg.Done()
			if r := d.Handle(ctl.Request{Cmd: "devices"}); strings.Contains(r.Err, "正在取设备") {
				busy.Add(1)
			} else if r.Err == "" {
				ok.Add(1)
			}
		}()
	}
	wg.Wait()
	// 头一个拿到 sem 跑 400 毫秒；别的最多排 150 毫秒就回忙（排满了的不等）
	if ok.Load() != 1 || busy.Load() != maxWaiting+3 {
		t.Fatalf("成了 %d，回忙 %d", ok.Load(), busy.Load())
	}
	if d.waiting.Load() != 0 {
		t.Fatalf("排队数没归零：%d", d.waiting.Load())
	}
}
