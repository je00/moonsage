//go:build unix

package ctl

import (
	"net"
	"os"
	"path/filepath"
	"time"
)

// listen：建目录、清掉上次留下的套接字、开 Unix 套接字、设权限。
func listen(path string) (net.Listener, error, error) {
	os.MkdirAll(filepath.Dir(path), 0o755)
	os.Remove(path)
	l, err := net.Listen("unix", path)
	if err != nil {
		return nil, err, nil
	}
	return l, nil, SetSocketPerms(path)
}

func dial(path string, timeout time.Duration) (net.Conn, error) {
	return net.DialTimeout("unix", path, timeout)
}

// peerCheck：unix 上谁连得上由套接字文件的权限挡，这里只读对端 uid。
func peerCheck(c net.Conn) (int, string) { return peerUID(c), "" }
