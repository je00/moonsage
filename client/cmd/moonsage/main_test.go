package main

import (
	"bytes"
	"net"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"moonsage/client/internal/ctl"
)

func serve(t *testing.T, h ctl.Handler) string {
	d, err := os.MkdirTemp("/tmp", "ms") // Unix 套接字路径不能太长
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { os.RemoveAll(d) })
	sock := filepath.Join(d, "s")
	l, err := net.Listen("unix", sock)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { l.Close() })
	go ctl.Serve(l, h)
	return sock
}

func TestCommands(t *testing.T) {
	now := time.Now()
	var pins []string
	sock := serve(t, func(r ctl.Request) ctl.Response {
		switch r.Cmd {
		case "status":
			return ctl.Response{Status: &ctl.Status{Version: "z3", Node: "z3-dev", Exec: "relay", Path: "tcp", Phase: "tcp", Pin: "auto",
				ProbeMode: "ping", Target: "10.99.0.1", TCPAvail: true, TCPSince: now.Add(-3 * time.Minute), NextTry: now.Add(2 * time.Minute),
				LastSwitch: now.Add(-3 * time.Minute), LastSwitchWhy: "UDP 不通", Switches24h: 1, Iface: "z3a", AWGOK: true,
				Endpoint: "127.0.0.1:51900", Handshake: now.Add(-8 * time.Second), RxBytes: 3 << 20, TxBytes: 1500,
				Upstream: "tcp", RelayTCP: &ctl.Socket{Local: "127.0.0.1:40001", Remote: "127.0.0.1:51821", LastRx: now}, WstunnelPid: 1234,
				ProfileRefreshed: now.Add(-time.Hour), Started: now.Add(-time.Hour)}}
		case "path":
			if r.Pin != "" {
				pins = append(pins, r.Pin)
				return ctl.Response{Pin: r.Pin}
			}
			return ctl.Response{Pin: "auto"}
		case "logs":
			if r.After > 0 {
				return ctl.Response{}
			}
			return ctl.Response{Logs: []ctl.LogLine{{Seq: 1, Time: now, Text: "切到 TCP（经 wstunnel，127.0.0.1:51821）"}}}
		}
		return ctl.Response{Err: "不认识"}
	})
	var out, errw bytes.Buffer
	if rc := run([]string{"status", "-socket", sock}, &out, &errw); rc != 0 {
		t.Fatalf("rc=%d %s", rc, errw.String())
	}
	s := out.String()
	for _, want := range []string{"内网：已连接 · TCP 备用线路", "走 TCP 已 3 分", "再试切回 UDP", "AWG：z3a · 对端 127.0.0.1:51900（本地中转）",
		"收 3.0 MB", "wstunnel：在跑（进程 1234）", "档案：z3-dev，上次刷新 1 小时前", "判断通不通：ping 10.99.0.1"} {
		if !strings.Contains(s, want) {
			t.Errorf("status 里没有 %q：\n%s", want, s)
		}
	}
	out.Reset()
	run([]string{"status", "--json", "-socket", sock}, &out, &errw)
	if !strings.Contains(out.String(), `"path": "tcp"`) {
		t.Fatal(out.String())
	}
	out.Reset()
	if rc := run([]string{"path", "-socket", sock, "udp"}, &out, &errw); rc != 0 || len(pins) != 1 || pins[0] != "udp" {
		t.Fatalf("path udp 没传过去：%d %v %s", rc, pins, errw.String())
	}
	if !strings.Contains(out.String(), "已改成：钉在 UDP") {
		t.Fatal(out.String())
	}
	if rc := run([]string{"path", "-socket", sock, "fast"}, &out, &errw); rc != 2 {
		t.Fatal("不认识的线路要报用法")
	}
	out.Reset()
	run([]string{"path", "-socket", sock}, &out, &errw)
	if strings.TrimSpace(out.String()) != "自动" {
		t.Fatal(out.String())
	}
	out.Reset()
	run([]string{"logs", "-socket", sock}, &out, &errw)
	if !strings.Contains(out.String(), "切到 TCP") {
		t.Fatal(out.String())
	}
	errw.Reset()
	if rc := run([]string{"status", "-socket", "/tmp/没有这个.sock"}, &out, &errw); rc != 1 || !strings.Contains(errw.String(), "没在跑") {
		t.Fatal(errw.String())
	}
}

func TestFormatStatusDownLocked(t *testing.T) {
	now := time.Now()
	s := FormatStatus(&ctl.Status{Path: "tcp", Phase: "tcp-restart", Down: true, DownSince: now.Add(-40 * time.Second), Pin: "auto",
		TCPSince: now.Add(-time.Minute), LockUntil: now.Add(time.Hour), NextTry: now.Add(time.Minute), ProbeMode: "rx", ProfileFailed: now}, now)
	for _, want := range []string{"断了（40 秒前起），正在抢救", "TCP 线路不通，刚重启了 wstunnel", "UDP 不稳，锁定到", "没有 TCP 备用线路", "刷新失败", "AWG：", "读不到"} {
		if !strings.Contains(s, want) {
			t.Errorf("没有 %q：\n%s", want, s)
		}
	}
}
