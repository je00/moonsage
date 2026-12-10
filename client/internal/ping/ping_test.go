package ping

import (
	"net"
	"os"
	"testing"
	"time"
)

func TestEchoChecksum(t *testing.T) {
	b := Echo(0x1234, 7, []byte("moonsaged-probe!"))
	if b[0] != 8 || b[1] != 0 {
		t.Fatalf("不是 echo 请求：%x", b[:2])
	}
	if Checksum(b) != 0 {
		t.Fatalf("带上校验和后整包校验应为 0，得 %x", Checksum(b))
	}
	odd := Echo(1, 1, []byte("abc"))
	if Checksum(odd) != 0 {
		t.Fatal("奇数长度的校验和不对")
	}
}

func TestParseReply(t *testing.T) {
	b := Echo(0xbeef, 42, []byte("x"))
	if _, _, ok := ParseReply(b); ok {
		t.Fatal("请求不是回包")
	}
	b[0] = 0
	id, seq, ok := ParseReply(b)
	if !ok || id != 0xbeef || seq != 42 {
		t.Fatalf("回包认错了：%x %d %v", id, seq, ok)
	}
	ip := append([]byte{0x45, 0, 0, 0, 0, 0, 0, 0, 64, 1, 0, 0, 10, 20, 0, 1, 10, 20, 0, 103}, b...)
	if id, _, ok := ParseReply(stripIP(ip)); !ok || id != 0xbeef {
		t.Fatal("带 IP 头的回包没去掉头")
	}
	if _, _, ok := ParseReply([]byte{0, 0, 0}); ok {
		t.Fatal("太短的包不该认")
	}
}

// 有 root 时 ping 一下本机回环（CI、Mac 上没 root 就跳过）。
func TestPingLoopback(t *testing.T) {
	if os.Geteuid() != 0 {
		t.Skip("没有 root，开不了原始套接字")
	}
	p, err := Open()
	if err != nil {
		t.Skip(err)
	}
	defer p.Close()
	if _, at := p.LastRTT(); !at.IsZero() {
		t.Fatal("还没回包就有往返时间")
	}
	if !p.Ping(net.IPv4(127, 0, 0, 1), time.Second, nil, true) {
		t.Fatal("ping 不通本机回环")
	}
	// 上报的 probe_rtt_ms 用它（设计 7.2）
	if rtt, at := p.LastRTT(); at.IsZero() || rtt <= 0 || rtt > time.Second {
		t.Fatalf("往返时间不对：%v（%v）", rtt, at)
	}
}
