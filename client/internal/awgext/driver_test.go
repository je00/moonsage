package awgext

import (
	"context"
	"errors"
	"strings"
	"testing"
	"time"
)

// fake 是假的 awg、awg-quick：按命令回预先写好的输出，并记下调用（同 v9 测试里的假 docker）。
type fake struct {
	calls []string
	out   map[string]string
	fail  map[string]bool
}

const pub = "VPSPUBKEY0000000000000000000000000000000000="

func newFake() *fake {
	return &fake{out: map[string]string{
		"awg show awg0 latest-handshakes": pub + "\t1700000000\n",
		"awg show awg0 transfer":          pub + "\t5000\t7000\n",
		"awg show awg0 endpoints":         pub + "\t127.0.0.1:51900\n",
		"awg show awg0 peers":             pub + "\n",
	}, fail: map[string]bool{}}
}

func (f *fake) run(_ context.Context, name string, args ...string) ([]byte, error) {
	c := name + " " + strings.Join(args, " ")
	f.calls = append(f.calls, c)
	if f.fail[c] {
		return nil, errors.New("exit status 1")
	}
	return []byte(f.out[c]), nil
}

func TestRead(t *testing.T) {
	f := newFake()
	d := &Driver{Iface: "awg0", Run: f.run}
	r, err := d.Read(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	if r.Peer != pub || !r.Handshake.Equal(time.Unix(1700000000, 0)) || r.Rx != 5000 || r.Tx != 7000 || r.Endpoint != "127.0.0.1:51900" {
		t.Fatalf("读错了：%+v", r)
	}
	f.out["awg show awg0 latest-handshakes"] = pub + "\t0\n"
	f.out["awg show awg0 endpoints"] = pub + "\t(none)\n"
	r, _ = d.Read(context.Background())
	if !r.Handshake.IsZero() || r.Endpoint != "" {
		t.Fatalf("没握过手、没有对端时读错了：%+v", r)
	}
	f.out["awg show awg0 latest-handshakes"] = ""
	if _, err := d.Read(context.Background()); err == nil {
		t.Fatal("没有 peer 应该报错")
	}
	f.fail["awg show awg0 latest-handshakes"] = true
	if _, err := d.Read(context.Background()); err == nil {
		t.Fatal("网卡不在应该报错")
	}
}

func TestSetEndpoint(t *testing.T) {
	f := newFake()
	d := &Driver{Iface: "awg0", Run: f.run}
	if err := d.SetEndpoint(context.Background(), "127.0.0.1:51821", true); err != nil {
		t.Fatal(err)
	}
	want := "awg set awg0 listen-port 0 peer " + pub + " endpoint 127.0.0.1:51821"
	if f.calls[len(f.calls)-1] != want {
		t.Fatalf("命令不对：%q", f.calls[len(f.calls)-1])
	}
	d.SetEndpoint(context.Background(), "www.example.com:443", false)
	if f.calls[len(f.calls)-1] != "awg set awg0 peer "+pub+" endpoint www.example.com:443" {
		t.Fatalf("不换端口时命令不对：%q", f.calls[len(f.calls)-1])
	}
}

func TestPull(t *testing.T) {
	f := newFake()
	f.fail["awg-quick down /tmp/z3/z3a.conf"] = true // 网卡本来就不在
	d := &Driver{Iface: "z3a", Quick: "/tmp/z3/z3a.conf", Run: f.run}
	if err := d.Pull(context.Background()); err != nil {
		t.Fatalf("down 失败不算错：%v", err)
	}
	if strings.Join(f.calls, ";") != "awg-quick down /tmp/z3/z3a.conf;awg-quick up /tmp/z3/z3a.conf" {
		t.Fatalf("先 down 后 up：%v", f.calls)
	}
	if d.RestartDesc() != "awg-quick down/up /tmp/z3/z3a.conf" {
		t.Fatal(d.RestartDesc())
	}
	f.fail["awg-quick up /tmp/z3/z3a.conf"] = true
	if err := d.Restart(context.Background()); err == nil {
		t.Fatal("up 失败要报错")
	}
}

func TestNewPort(t *testing.T) {
	f := newFake()
	d := &Driver{Iface: "awg0", Run: f.run}
	d.NewPort(context.Background())
	if f.calls[0] != "awg set awg0 listen-port 0" {
		t.Fatal(f.calls)
	}
}
