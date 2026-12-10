package main

import (
	"bytes"
	"context"
	"errors"
	"strings"
	"sync"
	"testing"
	"time"

	"moonsage/client/internal/ctl"
	"moonsage/client/internal/enroll"
	"moonsage/client/internal/setup"
)

type enrollRand byte

func (s *enrollRand) Read(p []byte) (int, error) {
	for i := range p {
		p[i] = byte(*s)
		*s++
	}
	return len(p), nil
}

var enrollNow = time.Date(2026, 11, 17, 10, 0, 0, 0, time.UTC)

// fakeEnroll 记下装的参数，照参数生成一份登记状态（测试值）。
type fakeEnroll struct {
	got       []setup.EnrollOpts
	st        *enroll.State
	cancelled bool
}

func (f *fakeEnroll) env(sock string) enrollEnv {
	return enrollEnv{
		install: func(_ context.Context, o setup.EnrollOpts) (*enroll.State, error) {
			f.got = append(f.got, o)
			r := enrollRand(5)
			st, err := enroll.NewState(&r, o.Name, o.Front, o.Panel, "/etc/moonsage/awg/moonsage.conf", enrollNow)
			f.st = st
			return st, err
		},
		cancel: func() (*enroll.State, error) {
			if f.st == nil {
				return nil, errors.New("没在登记")
			}
			f.cancelled = true
			f.st.Wipe(enroll.Cancelled, "用户撤销")
			return f.st, nil
		},
		socket: sock, hostname: "Alice's MacBook", every: 5 * time.Millisecond, now: func() time.Time { return enrollNow },
	}
}

// 题 9：参数不对的拒，不装；前门没给、又不在终端里时说清楚要 --front。
func TestEnrollRefusesBadArgs(t *testing.T) {
	f := &fakeEnroll{}
	for _, args := range [][]string{
		{"--name", "a'b", "--front", "www.moonsage.test", "--no-wait"},
		{"--name", "mac", "--front", "https://www.moonsage.test", "--no-wait"},
		{"--name", "mac", "--front", "www.moonsage.test", "--panel", "http://10.20.0.1:9080/x", "--no-wait"},
		{"--name", "mac", "--no-wait"},
		{"extra"},
	} {
		var out, errw bytes.Buffer
		if rc := runEnroll(args, &out, &errw, f.env("")); rc == 0 {
			t.Errorf("%q 该拒：%s", args, out.String())
		}
	}
	if len(f.got) != 0 {
		t.Errorf("拒了还装了：%+v", f.got)
	}
	var out, errw bytes.Buffer
	runEnroll([]string{"--no-wait"}, &out, &errw, f.env(""))
	if !strings.Contains(errw.String(), "--front") {
		t.Errorf("没说要 --front：%q", errw.String())
	}
}

// 题 9：--no-wait（App 用）装好就返回：印设备名、指纹，不印登记码、二维码（审查 11-17 低：这段输出经 osascript
// 进了 App，App 的码从控制口取）；设备名默认取主机名；不印私钥。
func TestEnrollNoWait(t *testing.T) {
	f := &fakeEnroll{}
	var out, errw bytes.Buffer
	if rc := runEnroll([]string{"--front", "www.moonsage.test", "--no-wait"}, &out, &errw, f.env("")); rc != 0 {
		t.Fatalf("rc=%d %s", rc, errw.String())
	}
	if len(f.got) != 1 || f.got[0].Name != "Alice-s-MacBook" || f.got[0].Panel != "" {
		t.Fatalf("%+v", f.got)
	}
	s := out.String()
	for _, want := range []string{f.st.Fingerprint(), "Alice-s-MacBook"} {
		if !strings.Contains(s, want) {
			t.Errorf("没印 %q", want)
		}
	}
	for _, bad := range []string{f.st.Code(), f.st.Token, f.st.PrivateKey, "/network/devices/approve/", "█"} {
		if strings.Contains(s, bad) {
			t.Errorf("--no-wait 印了 %q", bad)
		}
	}
}

// 题 9：等着的时候跟着控制口：登记成了说节点名；作废了说怎么重来。
func TestEnrollFollow(t *testing.T) {
	for _, tc := range []struct {
		end  ctl.Response
		rc   int
		want string
	}{
		{ctl.Response{Status: &ctl.Status{Node: "new-mac-2", Address: "10.99.0.7", AWGOK: true, Path: "udp", UDPEntry: "主入口"}}, 0, "new-mac-2"},
		{ctl.Response{Status: &ctl.Status{Phase: "enroll", Down: true, Enroll: &ctl.EnrollStatus{Phase: "expired", Why: "10 分钟没批准"}}}, 1, "--new"},
		// 审查 11-17 中 1：批准了、档案拼不成这台的配置
		{ctl.Response{Status: &ctl.Status{Phase: "enroll", Down: true, Enroll: &ctl.EnrollStatus{Phase: "failed", Why: "档案里的本机地址不在内网网段里"}}}, 1,
			"批准了，但这台电脑用不了这份配置：档案里的本机地址不在内网网段里"},
		{ctl.Response{Status: &ctl.Status{Phase: "enroll", Down: true, Enroll: &ctl.EnrollStatus{Phase: "bad_reply", Why: "不是 JSON；核对前门域名"}}}, 1,
			"前门回的不是登记档案：不是 JSON"},
	} {
		f := &fakeEnroll{}
		var mu sync.Mutex
		calls := 0
		sock := serve(t, func(r ctl.Request) ctl.Response {
			mu.Lock()
			defer mu.Unlock()
			calls++
			if calls < 3 {
				return ctl.Response{Status: &ctl.Status{Phase: "enroll", Down: true, Enroll: f.st.Status(enrollNow, "")}}
			}
			return tc.end
		})
		var out, errw bytes.Buffer
		rc := runEnroll([]string{"--name", "new-mac", "--front", "www.moonsage.test", "--panel", "http://10.99.0.1:19080"}, &out, &errw, f.env(sock))
		if rc != tc.rc || !strings.Contains(out.String()+errw.String(), tc.want) {
			t.Errorf("rc=%d 要 %d，没有 %q：\n%s%s", rc, tc.rc, tc.want, out.String(), errw.String())
		}
		// 终端里等着的（不加 --no-wait）照样印二维码、登记码、面板地址
		for _, want := range []string{f.st.Code(), "http://10.99.0.1:19080/network/devices/approve/", "█"} {
			if !strings.Contains(out.String(), want) {
				t.Errorf("终端里没印 %q", want)
			}
		}
	}
}

func TestEnrollCancel(t *testing.T) {
	f := &fakeEnroll{}
	var out, errw bytes.Buffer
	if rc := runEnroll([]string{"cancel"}, &out, &errw, f.env("")); rc == 0 {
		t.Error("没在登记也撤销成了")
	}
	runEnroll([]string{"--name", "mac", "--front", "www.moonsage.test", "--no-wait"}, &out, &errw, f.env(""))
	out.Reset()
	if rc := runEnroll([]string{"cancel"}, &out, &errw, f.env("")); rc != 0 || !f.cancelled || !strings.Contains(out.String(), "撤销") {
		t.Errorf("rc=%d %q", rc, out.String())
	}
}

// moonsage status 在待登记时说清楚：等批准、作废了怎么办；不出登记码。
func TestFormatStatusEnroll(t *testing.T) {
	r := enrollRand(9)
	st, _ := enroll.NewState(&r, "new-mac", "www.moonsage.test", "http://10.99.0.1:19080", "/x.conf", enrollNow)
	got := FormatStatus(&ctl.Status{Phase: "enroll", Down: true, Enroll: st.Status(enrollNow, "")}, enrollNow.Add(time.Minute))
	if !strings.Contains(got, "待登记") || !strings.Contains(got, st.Fingerprint()) || strings.Contains(got, st.Code()) || strings.Contains(got, "已连接") {
		t.Errorf("%q", got)
	}
	st.Wipe(enroll.Expired, "10 分钟没批准")
	got = FormatStatus(&ctl.Status{Phase: "enroll", Down: true, Enroll: st.Status(enrollNow, "")}, enrollNow.Add(11*time.Minute))
	if !strings.Contains(got, "作废") || !strings.Contains(got, "moonsage enroll") {
		t.Errorf("%q", got)
	}
}

// 审查 11-17 中 1：moonsage status 在「批准了、拼不成」时照实说，不说成「登记码作废」。
func TestEnrollStatusTextFailed(t *testing.T) {
	got := enrollStatusText(&ctl.EnrollStatus{Phase: "failed", Name: "new-mac", Why: "档案里的本机地址不在内网网段里"}, enrollNow)
	if !strings.Contains(got, "批准了，但这台电脑用不了这份配置：档案里的本机地址不在内网网段里") || !strings.Contains(got, "--new") {
		t.Errorf("%q", got)
	}
}
