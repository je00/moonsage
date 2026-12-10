package ctl

import (
	"net"
	"os"
	"path/filepath"
	"runtime"
	"testing"
)

// 控制口读得出对端的 uid：同一个进程连自己，对端就是自己的 uid（不用 root 也测得了）。
func TestServeFillsPeerUID(t *testing.T) {
	if runtime.GOOS != "linux" && runtime.GOOS != "darwin" {
		t.Skip("只在 Linux、macOS 上读对端")
	}
	dir, err := os.MkdirTemp("/tmp", "ctl") // macOS 上 t.TempDir() 太长，超过 Unix 套接字路径的上限
	if err != nil {
		t.Fatal(err)
	}
	defer os.RemoveAll(dir)
	sock := filepath.Join(dir, "s")
	l, err := net.Listen("unix", sock)
	if err != nil {
		t.Fatal(err)
	}
	defer l.Close()
	got := make(chan Request, 1)
	go Serve(l, func(r Request) Response { got <- r; return Response{} })
	// 问的人在 JSON 里自称 root 也没用：PeerUID 不从 JSON 读
	if _, err := Call(sock, Request{Cmd: "status", PeerUID: 0}); err != nil {
		t.Fatal(err)
	}
	r := <-got
	if r.PeerUID != os.Getuid() {
		t.Fatalf("PeerUID = %d，应该是 %d", r.PeerUID, os.Getuid())
	}
	if r.FromRoot() != (os.Getuid() == 0) {
		t.Fatalf("FromRoot = %v", r.FromRoot())
	}
}

func TestFromRootUnknownPeer(t *testing.T) {
	if (Request{PeerUID: -1}).FromRoot() {
		t.Fatal("读不出对端时不能当 root")
	}
}
