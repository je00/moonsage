package killswitch

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

// 102 A9 的离线那半：5 秒那次的 Present 核内容（审查二轮中 3）。nft -j list table inet moonsage 的样子照 nft 1.0.9
// 在 Lima 上打出来的（docs/client/实测/z102/）。

const presentHead = `{"nftables": [{"metainfo": {"version": "1.0.9", "release_name": "Old Doc Yak #3", "json_schema_version": 1}}, ` +
	`{"table": {"family": "inet", "name": "moonsage", "handle": 11, "comment": "moonsage sha256:aaaa"}}, `

func chainJSON(name, hook string) string {
	return `{"chain": {"family": "inet", "table": "moonsage", "name": "` + name + `", "handle": 1, "type": "filter", "hook": "` + hook + `", "prio": 0, "policy": "accept"}}`
}

func ruleJSON(chain, expr string) string {
	return `{"rule": {"family": "inet", "table": "moonsage", "chain": "` + chain + `", "handle": 9, "expr": [` + expr + `]}}`
}

const (
	rejectExpr = `{"reject": {"type": "icmpx", "expr": "port-unreachable"}}`
	acceptLo   = `{"match": {"op": "==", "left": {"meta": {"key": "oif"}}, "right": "lo"}}, {"accept": null}`
)

func presentJSON(parts ...string) []byte {
	return []byte(presentHead + strings.Join(parts, ", ") + "]}")
}

func TestPresentNFT(t *testing.T) {
	good := presentJSON(chainJSON("out", "output"), chainJSON("forward", "forward"),
		ruleJSON("out", acceptLo), ruleJSON("out", rejectExpr), ruleJSON("forward", acceptLo), ruleJSON("forward", rejectExpr))
	if !PresentNFT(good, "aaaa") {
		t.Fatal("完整的要认")
	}
	cases := map[string][]byte{
		"hash 对不上（别人拿第一档盖掉）": good,
		"flush chain（链在、空了）": presentJSON(chainJSON("out", "output"), chainJSON("forward", "forward"), ruleJSON("forward", rejectExpr)),
		"flush table（链都空了）":  presentJSON(chainJSON("out", "output"), chainJSON("forward", "forward")),
		"少了 forward 链":       presentJSON(chainJSON("out", "output"), ruleJSON("out", rejectExpr)),
		"钩子不对":               presentJSON(chainJSON("out", "input"), chainJSON("forward", "forward"), ruleJSON("out", rejectExpr), ruleJSON("forward", rejectExpr)),
		"最后一条不是其余拦":          presentJSON(chainJSON("out", "output"), chainJSON("forward", "forward"), ruleJSON("out", rejectExpr), ruleJSON("out", acceptLo), ruleJSON("forward", rejectExpr)),
		"最后一条带条件的拦":          presentJSON(chainJSON("out", "output"), chainJSON("forward", "forward"), ruleJSON("out", `{"match": {"op": "==", "left": {"meta": {"key": "l4proto"}}, "right": "tcp"}}, `+rejectExpr), ruleJSON("forward", rejectExpr)),
		"读不懂":                []byte("Error: No such file or directory"),
	}
	for name, js := range cases {
		want := "aaaa"
		if name == "hash 对不上（别人拿第一档盖掉）" {
			want = "bbbb"
		}
		if PresentNFT(js, want) {
			t.Errorf("%s：不该认", name)
		}
	}
	prio := strings.Replace(string(good), `"prio": 0`, `"prio": 10`, 1)
	if PresentNFT([]byte(prio), "aaaa") {
		t.Error("优先级不对不该认")
	}
}

// 撤：表在就删（output、forward 两条链一起）；不在不算错；删不掉照实回。
func TestTeardownNFT(t *testing.T) {
	var calls []string
	table := true
	run := func(_ context.Context, name string, args ...string) ([]byte, error) {
		calls = append(calls, name+" "+strings.Join(args, " "))
		switch strings.Join(args, " ") {
		case "list table inet moonsage":
			if table {
				return []byte("table inet moonsage {\n}\n"), nil
			}
			return []byte("Error: No such file or directory"), errors.New("exit status 1")
		case "delete table inet moonsage":
			table = false
			return nil, nil
		}
		return nil, nil
	}
	if p := TeardownNFT(context.Background(), run); len(p) != 0 || table {
		t.Fatalf("%v %v", p, calls)
	}
	calls = nil
	if p := TeardownNFT(context.Background(), run); len(p) != 0 || len(calls) != 1 {
		t.Fatalf("没表时只看一眼：%v %v", p, calls)
	}
	table = true
	bad := func(ctx context.Context, name string, args ...string) ([]byte, error) {
		if args[0] == "delete" {
			return []byte("Error: Could not process rule: Device or resource busy"), errors.New("exit status 1")
		}
		return run(ctx, name, args...)
	}
	if p := TeardownNFT(context.Background(), bad); len(p) != 1 || !strings.Contains(p[0], "busy") {
		t.Fatalf("删不掉要照实回：%v", p)
	}
	// 没装 nft（服务器、NAS）：等于没表
	none := func(context.Context, string, ...string) ([]byte, error) {
		return nil, errors.New(`exec: "nft": executable file not found in $PATH`)
	}
	if p := TeardownNFT(context.Background(), none); len(p) != 0 {
		t.Fatalf("%v", p)
	}
	if HasNFTTable(context.Background(), none) {
		t.Fatal("没装 nft 就没有表")
	}
	// 说不清（不是「没这张表」、也不是没装 nft）：回错，撤表那头照实报
	hang := func(context.Context, string, ...string) ([]byte, error) {
		return []byte("Error: Could not process rule: Resource temporarily unavailable"), errors.New("exit status 1")
	}
	if _, err := NFTTablePresent(context.Background(), hang); err == nil {
		t.Fatal("说不清要回错")
	}
	if p := TeardownNFT(context.Background(), hang); len(p) != 1 {
		t.Fatalf("%v", p)
	}
}

// --offline 写状态文件：照 off 写的样子（开关关、临时直连清掉），解析的缓存留着；读不懂的整份换成关；原子写、0600。
func TestWriteOff(t *testing.T) {
	d := t.TempDir()
	p := filepath.Join(d, "killswitch.json")
	saveDisk(p, Disk{Enabled: true, PausedUntil: k0.Add(time.Minute), Cache: map[string]Cached{"a.example.com": {Addrs: []string{"203.0.113.5"}, At: k0}}})
	if err := WriteOff(p); err != nil {
		t.Fatal(err)
	}
	got, corrupt := loadDisk(p)
	if corrupt || got.Enabled || !got.PausedUntil.IsZero() || len(got.Cache) != 1 {
		t.Fatalf("%+v", got)
	}
	if fi, _ := os.Stat(p); fi.Mode().Perm() != 0o600 {
		t.Fatalf("%v", fi.Mode())
	}
	os.WriteFile(p, []byte("{坏的"), 0o600)
	if err := WriteOff(p); err != nil {
		t.Fatal(err)
	}
	if got, corrupt := loadDisk(p); corrupt || got.Enabled {
		t.Fatalf("读不懂的要换成关：%+v", got)
	}
	// 状态是开吗（--offline 第 0 步）：没文件是关、读不懂当开
	os.Remove(p)
	if StateOn(p) {
		t.Fatal("没文件是关")
	}
	os.WriteFile(p, []byte("{坏的"), 0o600)
	if !StateOn(p) {
		t.Fatal("读不懂当开")
	}
}
