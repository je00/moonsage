//go:build !race

// 接真 amneziawg-go、运行中还要配对端的题不在 -race 下跑（Z13d 复审第 8 条，主线 11-18）：amneziawg-go 运行中 IpcSet 把混淆头的指针
// 原样写回一遍，和它自己的收包协程读同一处，-race 一定报（值不变，产品里无害，见 peers.go 的 SetPeers）。pg check 不带 -race，照跑。

package awgemb

import (
	"context"
	"strings"
	"testing"
)

func TestUpReadAndHandshake(t *testing.T) {
	ctx := context.Background()
	d, v, tuns, fn := setup(t)
	if _, err := d.Read(ctx); err == nil {
		t.Fatal("没起来时 Read 应当报错（守护进程靠它判断要不要 Up）")
	}
	if err := d.Up(ctx); err != nil {
		t.Fatal(err)
	}
	if got := strings.Join(fn.logs, "；"); got != "guard [10.99.0.0/24]；configure "+d.Name()+" 10.99.0.2/32 1280 [10.99.0.0/24]" {
		t.Fatalf("先守住内网、再配地址和路由：%s", got)
	}
	pingThrough(t, (*tuns)[0], v)
	r, err := d.Read(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if r.Peer != b64(v.key.pub) || r.Endpoint != "127.0.0.1:"+v.port || r.Handshake.IsZero() || r.Tx == 0 || r.Rx == 0 {
		t.Fatalf("读数不对：%+v", r)
	}
	if err := d.Up(ctx); err != nil || len(*tuns) != 1 {
		t.Fatalf("已经起了再 Up 不该另建网卡：%v，建了 %d 张", err, len(*tuns))
	}
}

func TestSetEndpointPullRestart(t *testing.T) {
	ctx := context.Background()
	d, v, tuns, fn := setup(t)
	if err := d.Up(ctx); err != nil {
		t.Fatal(err)
	}
	// 走 TCP：对端改成 wstunnel 的本地口，顺带换端口
	if err := d.SetEndpoint(ctx, "127.0.0.1:51821", true); err != nil {
		t.Fatal(err)
	}
	if ep, _ := d.Endpoint(ctx); ep != "127.0.0.1:51821" {
		t.Fatalf("对端地址 %s", ep)
	}
	// 重拉：回到配置里的对端地址，utun 不拆，路由再核一遍
	settle()
	if err := d.Pull(ctx); err != nil {
		t.Fatal(err)
	}
	if ep, _ := d.Endpoint(ctx); ep != "127.0.0.1:"+v.port {
		t.Fatalf("重拉后对端地址 %s，应当回到配置里的", ep)
	}
	if len(*tuns) != 1 || len(fn.logs) != 4 || fn.logs[2] != "guard [10.99.0.0/24]" {
		t.Fatalf("重拉不该拆网卡、黑洞再核一遍：建了 %d 张，%q", len(*tuns), fn.logs)
	}
	pingThrough(t, (*tuns)[0], v)
	// 重启：拆掉重建
	settle()
	if err := d.Restart(ctx); err != nil {
		t.Fatal(err)
	}
	if len(*tuns) != 2 || !strings.HasPrefix(fn.logs[4], "remove ") || fn.logs[5] != "guard [10.99.0.0/24]" {
		t.Fatalf("重启应当拆掉重建：建了 %d 张，%q", len(*tuns), fn.logs)
	}
	pingThrough(t, (*tuns)[1], v)
	if err := d.Down(ctx); err != nil {
		t.Fatal(err)
	}
	if _, err := d.Read(ctx); err == nil {
		t.Fatal("拿掉以后 Read 应当报错")
	}
}
