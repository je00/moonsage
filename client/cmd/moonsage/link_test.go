package main

import (
	"bytes"
	"strings"
	"testing"
	"time"

	"moonsage/client/internal/asadmin"
	"moonsage/client/internal/ctl"
)

// moonsage link [up|down]（Z8c）：看连着没有，或手动连上、断开。
func TestLinkCommand(t *testing.T) {
	var got []ctl.Request
	state := "up"
	sock := serve(t, func(r ctl.Request) ctl.Response {
		got = append(got, r)
		if r.Cmd != "link" {
			return ctl.Response{Err: "不认识"}
		}
		if r.Link != "" {
			state = r.Link
			return ctl.Response{Link: state, Msg: "已手动断开内网"}
		}
		return ctl.Response{Link: state}
	})
	var out, errw bytes.Buffer
	if rc := run([]string{"link", "-socket", sock}, &out, &errw); rc != 0 || strings.TrimSpace(out.String()) != "内网：连着" {
		t.Fatalf("只看：rc=%d out=%q err=%q", rc, out.String(), errw.String())
	}
	out.Reset()
	if rc := run([]string{"link", "-socket", sock, "down"}, &out, &errw); rc != 0 || strings.TrimSpace(out.String()) != "已手动断开内网" {
		t.Fatalf("断开：rc=%d out=%q", rc, out.String())
	}
	if got[len(got)-1].Link != "down" {
		t.Errorf("发出去的：%+v", got[len(got)-1])
	}
	out.Reset()
	if rc := run([]string{"link", "-socket", sock}, &out, &errw); rc != 0 || strings.TrimSpace(out.String()) != "内网：手动断开了（"+asadmin.Cmd("link up")+" 连上）" {
		t.Errorf("断开后只看：%q", out.String())
	}
	errw.Reset()
	if rc := run([]string{"link", "-socket", sock, "sideways"}, &out, &errw); rc != 2 {
		t.Errorf("乱写的该返回 2：%d", rc)
	}
}

func TestStatusWhenLinkDown(t *testing.T) {
	now := time.Date(2026, 11, 17, 9, 31, 0, 0, time.UTC)
	got := FormatStatus(&ctl.Status{LinkDown: true, LinkSince: now.Add(-5 * time.Minute), Path: "udp", UDPEntry: "主入口"}, now)
	if !strings.HasPrefix(got, "内网：手动断开了（") || strings.Contains(got, "已连接") {
		t.Errorf("手动断开时：%q", got)
	}
}
