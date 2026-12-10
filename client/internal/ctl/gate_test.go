package ctl

import (
	"bufio"
	"encoding/json"
	"net"
	"testing"

	"moonsage/client/internal/winsec"
)

// WK3 落到控制口上：Windows 按令牌认出的三档身份，在 Serve 里怎么分（假的 peerOf，换掉读令牌那一步）。
// 认不出的连接任何命令都不交给 handler（只看的也不行，登记模式回登记码的 handler 也一样）。
func TestServeGate(t *testing.T) {
	defer func(old func(net.Conn) (int, string)) { peerOf = old }(peerOf)
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer l.Close()
	var role winsec.Role
	peerOf = func(net.Conn) (int, string) { return winsec.Gate(role) }
	got := make(chan Request, 1)
	go Serve(l, func(r Request) Response { got <- r; return Response{Msg: "ok"} })
	ask := func(cmd string) Response {
		c, err := net.Dial("tcp", l.Addr().String())
		if err != nil {
			t.Fatal(err)
		}
		defer c.Close()
		json.NewEncoder(c).Encode(Request{Cmd: cmd, PeerUID: 0}) // PeerUID 不从 JSON 读：写 0 也不算 root
		var resp Response
		sc := bufio.NewScanner(c)
		sc.Scan()
		json.Unmarshal(sc.Bytes(), &resp)
		return resp
	}
	for _, c := range []struct {
		role    winsec.Role
		handled bool
		root    bool
	}{{winsec.RoleNone, false, false}, {winsec.RoleRead, true, false}, {winsec.RoleAdmin, true, true}} {
		role = c.role
		for _, cmd := range []string{"status", "enroll", "killswitch"} {
			resp := ask(cmd)
			select {
			case r := <-got:
				if !c.handled {
					t.Fatalf("身份 %d 的 %s 交给了 handler", c.role, cmd)
				}
				if r.FromRoot() != c.root {
					t.Fatalf("身份 %d：FromRoot=%v", c.role, r.FromRoot())
				}
			default:
				if c.handled {
					t.Fatalf("身份 %d 的 %s 没交给 handler：%+v", c.role, cmd, resp)
				}
				if resp.Err != winsec.DenyNone {
					t.Fatalf("身份 %d 的 %s 回 %q", c.role, cmd, resp.Err)
				}
			}
		}
	}
}
