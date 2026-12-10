package punch

import (
	"encoding/binary"
	"fmt"
	"net"
	"os"
	"syscall"
	"testing"
)

// TestPortBusy：开打洞套接字时哪些错换个端口再试（Z9d，D11）。Windows 的那份用错误码的数值写（mac 上没有 windows 包）。
func TestPortBusy(t *testing.T) {
	unixCodes := []syscall.Errno{syscall.EADDRINUSE}
	winCodes := []syscall.Errno{10048, 10013} // WSAEADDRINUSE、WSAEACCES（保留端口段）
	wrap := func(e error) error {
		return &net.OpError{Op: "listen", Net: "udp4", Err: os.NewSyscallError("bind", e)}
	}
	cases := []struct {
		name  string
		err   error
		codes []syscall.Errno
		want  bool
	}{
		{"unix 占用", wrap(syscall.EADDRINUSE), unixCodes, true},
		{"unix 别的错", wrap(syscall.EACCES), unixCodes, false},
		{"Windows 占用", wrap(syscall.Errno(10048)), winCodes, true},
		{"Windows 保留段", wrap(syscall.Errno(10013)), winCodes, true},
		{"Windows 地址不在本机（10049）不换端口", wrap(syscall.Errno(10049)), winCodes, false},
		{"Windows 上 Go 自编的 EADDRINUSE 不是 WSA 的码", wrap(syscall.Errno(10048)), unixCodes, syscall.EADDRINUSE == 10048},
		{"不是系统调用的错", fmt.Errorf("别的"), winCodes, false},
	}
	for _, c := range cases {
		if got := portBusy(c.err, c.codes); got != c.want {
			t.Errorf("%s：得 %v，要 %v", c.name, got, c.want)
		}
	}
}

// TestUnicastIfV4：IP_UNICAST_IF 要网络字节序：按本机字节序把这个 int 写出来，内存里是大端的网卡号。
func TestUnicastIfV4(t *testing.T) {
	for _, idx := range []int{1, 7, 300, 0x01020304} {
		var b [4]byte
		binary.NativeEndian.PutUint32(b[:], uint32(unicastIfV4(idx)))
		if got := binary.BigEndian.Uint32(b[:]); got != uint32(idx) {
			t.Errorf("网卡号 %d：内存里读出 %d", idx, got)
		}
	}
}
