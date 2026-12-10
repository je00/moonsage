package main

import (
	"bytes"
	"strings"
	"testing"
	"time"

	"moonsage/client/internal/asadmin"
	"moonsage/client/internal/ctl"
)

func TestHomeCommand(t *testing.T) {
	now := time.Now()
	ask := &ctl.HomeStatus{State: ctl.HomeAsk, Why: "网关 MAC 00:00:5e:00:53:2a 还没登记，锚点 git.example.net 证书核过：等你确认这是不是家里的网络",
		Network: "家里", Iface: "wlan0", Gateway: "192.168.0.1", MAC: "00:00:5e:00:53:2a", Checked: now, Since: now.Add(-time.Minute)}
	var answers []ctl.Request
	sock := serve(t, func(r ctl.Request) ctl.Response {
		if r.Cmd != "home" {
			return ctl.Response{Err: "不认识"}
		}
		if r.Answer == "" {
			return ctl.Response{Home: ask}
		}
		answers = append(answers, r)
		if r.Answer == "no" {
			return ctl.Response{Err: "记不下来：只读"}
		}
		return ctl.Response{Msg: "已报给面板", Home: ask}
	})
	var out, errw bytes.Buffer
	if rc := run([]string{"home", "-socket", sock}, &out, &errw); rc != 0 {
		t.Fatalf("rc=%d %s", rc, errw.String())
	}
	for _, want := range []string{"在家直连：等你确认", "默认网关 192.168.0.1（wlan0），MAC 00:00:5e:00:53:2a", "登记的网关 MAC：还没登记", asadmin.Cmd("home yes")} {
		if !strings.Contains(out.String(), want) {
			t.Errorf("没有 %q：\n%s", want, out.String())
		}
	}
	out.Reset()
	if rc := run([]string{"home", "-socket", sock, "yes"}, &out, &errw); rc != 0 || strings.TrimSpace(out.String()) != "已报给面板" {
		t.Fatalf("yes：%d %q %s", rc, out.String(), errw.String())
	}
	// 答的时候带上刚看到的那个 MAC
	if len(answers) != 1 || answers[0].Answer != "yes" || answers[0].MAC != "00:00:5e:00:53:2a" {
		t.Fatalf("%+v", answers)
	}
	errw.Reset()
	if rc := run([]string{"home", "-socket", sock, "no"}, &out, &errw); rc != 1 || !strings.Contains(errw.String(), "记不下来") {
		t.Fatalf("no 出错要说：%d %s", rc, errw.String())
	}
	if rc := run([]string{"home", "-socket", sock, "maybe"}, &out, &errw); rc != 2 {
		t.Fatal("只认 yes、no")
	}
}

func TestHomeLineInStatus(t *testing.T) {
	now := time.Now()
	s := FormatStatus(&ctl.Status{Path: "udp", Pin: "auto", ProbeMode: "ping", Home: &ctl.HomeStatus{State: ctl.HomeIn, Network: "家里",
		Gateway: "192.168.0.1", Names: 2}}, now)
	if !strings.Contains(s, "在家直连：在家 · 「家里」（网关 192.168.0.1），2 个名字走家里地址") {
		t.Fatal(s)
	}
	s = FormatStatus(&ctl.Status{Path: "udp", Pin: "auto", Home: &ctl.HomeStatus{State: ctl.HomeAsk, Why: "网关 MAC 还没登记"}}, now)
	if !strings.Contains(s, "在家直连：等你确认 · 网关 MAC 还没登记") || !strings.Contains(s, asadmin.Cmd("home no")) {
		t.Fatal(s)
	}
	// 旧的 moonsaged 没有这一项：不显示
	if s = FormatStatus(&ctl.Status{Path: "udp", Pin: "auto"}, now); strings.Contains(s, "在家直连") {
		t.Fatal(s)
	}
}
