package profile

import (
	"encoding/json"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
)

// 首版 Mac 带上游原样的 wstunnel，新版带我们签过名的；档案里 darwin 一直是上游那个值
// （docs/oss-ci-release-方案.md 第三节「macOS 客户端二进制的签名」）。这里的值都是测试值。
func TestWstunnelListed(t *testing.T) {
	defer func(m map[string]string) { SignedWstunnel = m }(SignedWstunnel)
	upstream, signed, other := strings.Repeat("a1", 32), strings.Repeat("b2", 32), strings.Repeat("c3", 32)
	for _, c := range []struct {
		name      string
		table     map[string]string
		want, sum string
		ok        bool
	}{
		{"首版客户端（没有对照表）、上游原样的二进制", nil, upstream, upstream, true},
		{"首版客户端不认签过的", nil, upstream, signed, false},
		{"新客户端带签过的，档案给上游值", map[string]string{signed: upstream}, upstream, signed, true},
		{"新客户端手里还是上游原样的", map[string]string{signed: upstream}, upstream, upstream, true},
		{"档案直接给签过的值", map[string]string{signed: upstream}, signed, signed, true},
		{"两个值都不是", map[string]string{signed: upstream}, upstream, other, false},
		{"档案给的是别的上游（升了版本）：签过的旧版不认", map[string]string{signed: upstream}, other, signed, false},
		{"对照只有一个方向：档案给签过的值时不认上游原样的", map[string]string{signed: upstream}, signed, upstream, false},
		{"档案没给值：不在这里放行", map[string]string{signed: upstream}, "", other, false},
		{"没算出 sha256：不放行", map[string]string{signed: upstream}, "", "", false},
	} {
		SignedWstunnel = c.table
		if got := WstunnelListed(c.want, c.sum); got != c.ok {
			t.Errorf("%s：得 %v，要 %v", c.name, got, c.ok)
		}
	}
}

// 对照表和服务端清单一致：清单换成签过的值（upstream_binary_sha256 留着上游值）时，这里不跟着加一行就红，
// 不然新包里签过的 wstunnel 自己的客户端都不认。
func TestSignedWstunnelMatchesManifests(t *testing.T) {
	files, err := filepath.Glob("../../../management/binaries/wstunnel-*.json")
	if err != nil || len(files) == 0 {
		t.Fatalf("没找到 wstunnel 清单：%v", err)
	}
	want := map[string]string{}
	for _, f := range files {
		b, err := os.ReadFile(f)
		if err != nil {
			t.Fatal(err)
		}
		var m struct {
			Binary   string `json:"binary_sha256"`
			Upstream string `json:"upstream_binary_sha256"`
		}
		if err := json.Unmarshal(b, &m); err != nil {
			t.Fatalf("%s：%v", f, err)
		}
		if m.Upstream != "" {
			want[m.Binary] = m.Upstream
		}
	}
	if !reflect.DeepEqual(SignedWstunnel, want) {
		t.Fatalf("SignedWstunnel 是 %v，清单里是 %v", SignedWstunnel, want)
	}
	for s, u := range SignedWstunnel {
		if !shaRE.MatchString(s) || !shaRE.MatchString(u) || s == u {
			t.Errorf("对照表这一行无效：%q → %q", s, u)
		}
	}
}
