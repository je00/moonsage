package main

import (
	"bytes"
	"strings"
	"testing"

	"moonsage/client/internal/ctl"
)

// moonsage profile refresh（89）：问控制口 refresh-profile，照回话说；旧 moonsaged 不认时说怎么重启。
func TestProfileRefresh(t *testing.T) {
	var asked []string
	reply := ctl.Response{Msg: "档案已更新（变了：在家直连）"}
	sock := serve(t, func(r ctl.Request) ctl.Response {
		asked = append(asked, r.Cmd)
		return reply
	})
	var out, errw bytes.Buffer
	if rc := run([]string{"profile", "refresh", "-socket", sock}, &out, &errw); rc != 0 || out.String() != "档案已更新（变了：在家直连）\n" {
		t.Fatalf("rc=%d out=%q err=%q", rc, out.String(), errw.String())
	}
	if len(asked) != 1 || asked[0] != "refresh-profile" {
		t.Fatalf("问的是 %v", asked)
	}
	reply = ctl.Response{Err: "不认识的命令 refresh-profile"}
	out.Reset()
	errw.Reset()
	if rc := run([]string{"profile", "refresh", "-socket", sock}, &out, &errw); rc != 1 || !strings.Contains(errw.String(), "旧版本") || !strings.Contains(errw.String(), restartHint()) {
		t.Fatalf("旧 moonsaged：rc=%d err=%q", rc, errw.String())
	}
	reply = ctl.Response{Err: "档案刷新失败（www.example.com），照用本机那份：前门回 404"}
	errw.Reset()
	if rc := run([]string{"profile", "refresh", "-socket", sock}, &out, &errw); rc != 1 || !strings.Contains(errw.String(), "前门回 404") {
		t.Fatalf("刷不到：rc=%d err=%q", rc, errw.String())
	}
	for _, a := range [][]string{{"profile"}, {"profile", "show"}, {"profile", "refresh", "x"}} {
		if rc := run(a, &out, &errw); rc != 2 {
			t.Fatalf("%v 要报用法：rc=%d", a, rc)
		}
	}
}
