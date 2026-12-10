package main

import (
	"bytes"
	"context"
	"encoding/json"
	"net"
	"os"
	"strings"
	"testing"
	"time"

	"moonsage/client/internal/asadmin"
	"moonsage/client/internal/ctl"
	"moonsage/client/internal/daemon"
	"moonsage/client/internal/devices"
	"moonsage/client/internal/setup"
)

func TestDevicesCommand(t *testing.T) {
	paths := setup.DefaultPaths().Under(t.TempDir())
	os.MkdirAll(paths.Etc, 0o755)
	os.WriteFile(paths.Config(), []byte(`{"state_dir": "`+paths.State+`"}`), 0o644) // 置顶写进临时的状态目录
	v := &devices.View{Schema: 1, Node: "desk", Now: 100, OnlineAvailable: true, Outbound: []devices.Grant{
		{Name: "nas", Kind: "awg", Address: "10.20.0.12", Relation: "one_way", Access: "partial",
			Scopes: []devices.Scope{{Protocol: "tcp", Ports: [][2]int{{22, 22}}, Text: "TCP · 22"}}, Online: devices.Online{State: "recent"}}}}
	cache := t.TempDir() + "/devices-cache.json" // 不用 cfg.StateDir：默认是真的 /var/lib/moonsage
	env := func(string, daemon.Config) devices.Env {
		return devices.Env{
			Status: func() (*ctl.Status, error) { return &ctl.Status{Node: "desk", Path: "tcp", Target: "10.20.0.1"}, nil },
			Profile: func() (devices.ProfileFacts, error) {
				return devices.ProfileFacts{Report: "http://10.20.0.1:9081/client/v1/report", Networks: []string{"10.20.0.0/24"}}, nil
			},
			Fetch:     func(context.Context, string) (*devices.View, error) { return v, nil },
			Ping:      func(context.Context, net.IP) (time.Duration, error) { return 0, devices.ErrNoPermission },
			Dial:      func(context.Context, string) error { return nil },
			Conns:     func(context.Context) (map[string][]devices.Conn, error) { return nil, devices.ErrNoConnTable },
			CachePath: cache,
		}
	}
	run := func(args ...string) (int, string, string) {
		var out, errw bytes.Buffer
		rc := runDevices(args, &out, &errw, paths, env)
		return rc, out.String(), errw.String()
	}
	os.MkdirAll(paths.State, 0o700)
	os.WriteFile(paths.State+"/pinned-devices.json", []byte("坏了"), 0o644)
	if rc, out, errs := run("-pin", "nas"); rc != 0 || out != "已置顶：nas\n" || !strings.Contains(errs, "从空的重写") {
		t.Fatalf("%d %q %q", rc, out, errs)
	}
	rc, out, _ := run()
	for _, want := range []string{"本机 desk → VPS：TCP 备用线路 · 延迟没测到（ping " + asadmin.Need() + "）", "nas ★", "22 通", "这台系统上读不到连接表"} {
		if rc != 0 || !strings.Contains(out, want) {
			t.Errorf("列表里没有 %q：\n%s", want, out)
		}
	}
	rc, out, _ = run("nas", "--json") // 名字后面再写选项也认
	var got map[string]any
	if rc != 0 || json.Unmarshal([]byte(out), &got) != nil || len(got["devices"].([]any)) != 1 {
		t.Fatalf("%d %s", rc, out)
	}
	if rc, out, _ = run("NAS"); rc != 0 || !strings.Contains(out, "结论：三段都通。") {
		t.Errorf("%d\n%s", rc, out)
	}
	if rc, _, errs := run("ghost"); rc != 1 || !strings.Contains(errs, "没有叫 ghost 的设备") {
		t.Errorf("%d %s", rc, errs)
	}
	if rc, _, errs := run("-config", paths.Config()+".none", "nas"); rc != 0 || errs != "" { // 配置不在就用默认的
		t.Errorf("%d %s", rc, errs)
	}
	if rc, _, _ := run("a", "b"); rc != 2 {
		t.Errorf("两个名字 rc=%d", rc)
	}
}
