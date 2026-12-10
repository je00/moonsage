//go:build lab

// 连通性探针：connect、connect-if、ping、listen、hammer、hold，加 job（作业对象）。结果一行一件事，抄进结果.md。

package main

import (
	"bufio"
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"net"
	"os"
	"os/exec"
	"strconv"
	"syscall"
	"time"
	"unsafe"

	"golang.org/x/sys/windows"

	"moonsage/client/internal/ping"
)

func connect(addr, local string) error {
	d := net.Dialer{Timeout: 5 * time.Second}
	if local != "" {
		d.LocalAddr = &net.TCPAddr{IP: net.ParseIP(local)}
	}
	c, err := d.Dial("tcp", addr)
	if err != nil {
		var se *os.SyscallError
		var errno windows.Errno
		if errors.As(err, &se) && errors.As(se.Err, &errno) {
			fmt.Printf("连不上：错误码 %d（%v）\n", uint32(errno), err)
			return nil
		}
		fmt.Printf("连不上：%v\n", err)
		return nil
	}
	c.Close()
	fmt.Println("连上了")
	return nil
}

func pingIt(addr string) error {
	ip := net.ParseIP(addr).To4()
	if ip == nil {
		return errors.New("要 IPv4 地址")
	}
	pg, err := ping.Open()
	if err != nil {
		return fmt.Errorf("开不了 ICMP 套接字：%w", err)
	}
	defer pg.Close()
	ok := 0
	for i := 0; i < 3; i++ {
		if pg.Ping(ip, 2*time.Second, nil, true) {
			ok++
		}
	}
	fmt.Printf("3 次回了 %d 次\n", ok)
	return nil
}

// job：起一个子进程（ping -t 127.0.0.1，一直跑），照 wst 的写法放进「关句柄就杀」的作业对象，然后自己睡。
func job(secs string) error {
	n, err := strconv.Atoi(secs)
	if err != nil {
		return err
	}
	h, err := windows.CreateJobObject(nil, nil)
	if err != nil {
		return err
	}
	info := windows.JOBOBJECT_EXTENDED_LIMIT_INFORMATION{}
	info.BasicLimitInformation.LimitFlags = windows.JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE
	if _, err := windows.SetInformationJobObject(h, windows.JobObjectExtendedLimitInformation,
		uintptr(unsafe.Pointer(&info)), uint32(unsafe.Sizeof(info))); err != nil {
		return err
	}
	cmd := exec.CommandContext(context.Background(), "ping", "-t", "127.0.0.1")
	if err := cmd.Start(); err != nil {
		return err
	}
	ph, err := windows.OpenProcess(windows.PROCESS_SET_QUOTA|windows.PROCESS_TERMINATE, false, uint32(cmd.Process.Pid))
	if err != nil {
		return err
	}
	if err := windows.AssignProcessToJobObject(h, ph); err != nil {
		return err
	}
	fmt.Printf("子进程 %d 进了作业对象，我（%d）睡 %d 秒\n", cmd.Process.Pid, os.Getpid(), n)
	time.Sleep(time.Duration(n) * time.Second)
	return nil
}

func listen(port, secs string) error {
	n, err := strconv.Atoi(secs)
	if err != nil {
		return err
	}
	l, err := net.Listen("tcp", "0.0.0.0:"+port)
	if err != nil {
		return err
	}
	fmt.Printf("%s 在听 %s，%d 秒\n", time.Now().Format("15:04:05"), l.Addr(), n)
	go func() {
		time.Sleep(time.Duration(n) * time.Second)
		l.Close()
	}()
	for {
		c, err := l.Accept()
		if err != nil {
			return nil
		}
		fmt.Printf("%s 进来了：%s\n", time.Now().Format("15:04:05"), c.RemoteAddr())
		c.Write([]byte("z9lab\n"))
		c.Close()
	}
}

// boundDial 绑在网卡 iface 上拨 TCP（IP_UNICAST_IF，IPv4 的值是网卡编号的网络字节序）。
func boundDial(iface, addr string, timeout time.Duration) (net.Conn, error) {
	var ifi *net.Interface
	var err error
	if n, e := strconv.Atoi(iface); e == nil { // 给的是网卡编号（命令行传中文网卡名会乱码）
		ifi, err = net.InterfaceByIndex(n)
	} else {
		ifi, err = net.InterfaceByName(iface)
	}
	if err != nil {
		return nil, err
	}
	var be [4]byte
	binary.BigEndian.PutUint32(be[:], uint32(ifi.Index))
	d := net.Dialer{Timeout: timeout, Control: func(network, address string, c syscall.RawConn) error {
		var serr error
		c.Control(func(fd uintptr) {
			serr = windows.SetsockoptInt(windows.Handle(fd), windows.IPPROTO_IP, 31, int(binary.LittleEndian.Uint32(be[:])))
		})
		return serr
	}}
	return d.Dial("tcp4", addr)
}

func connectIf(iface, addr string) error {
	c, err := boundDial(iface, addr, 5*time.Second)
	if err != nil {
		fmt.Printf("连不上：%s（%v）\n", errCode(err), err)
		return nil
	}
	c.Close()
	fmt.Println("连上了")
	return nil
}

func hammer(iface, addr, secs string) error {
	n, err := strconv.Atoi(secs)
	if err != nil {
		return err
	}
	end := time.Now().Add(time.Duration(n) * time.Second)
	tries, ok := 0, 0
	codes := map[string]int{}
	for time.Now().Before(end) {
		tries++
		c, err := boundDial(iface, addr, 300*time.Millisecond)
		if err == nil {
			ok++
			fmt.Printf("%s 连上了\n", time.Now().Format("15:04:05.000"))
			c.Close()
		} else {
			codes[errCode(err)]++
		}
		time.Sleep(50 * time.Millisecond)
	}
	fmt.Printf("试了 %d 次，连上 %d 次；失败的 %v\n", tries, ok, codes)
	return nil
}

func hold(iface, addr, secs string) error {
	n, err := strconv.Atoi(secs)
	if err != nil {
		return err
	}
	c, err := boundDial(iface, addr, 5*time.Second)
	if err != nil {
		fmt.Printf("一开始就连不上：%s\n", errCode(err))
		return nil
	}
	defer c.Close()
	host, _, _ := net.SplitHostPort(addr)
	fmt.Printf("%s 连上了 %s；每秒在这条连接上发一次 HEAD（HTTP/1.1 长连接）\n", time.Now().Format("15:04:05"), c.RemoteAddr())
	r := bufio.NewReader(c)
	for i := 1; i <= n; i++ {
		c.SetDeadline(time.Now().Add(3 * time.Second))
		_, err := fmt.Fprintf(c, "HEAD / HTTP/1.1\r\nHost: %s\r\nConnection: keep-alive\r\n\r\n", host)
		var line string
		if err == nil {
			line, err = r.ReadString('\n')
			for err == nil { // 读完这一份回话的头
				var l string
				if l, err = r.ReadString('\n'); l == "\r\n" {
					break
				}
			}
		}
		if err != nil {
			fmt.Printf("%s 第 %d 次没回：%s（%v）\n", time.Now().Format("15:04:05"), i, errCode(err), err)
			return nil
		}
		if i == 1 {
			fmt.Printf("  回话：%s", line)
		}
		time.Sleep(time.Second)
	}
	fmt.Printf("%s %d 次都回了\n", time.Now().Format("15:04:05"), n)
	return nil
}
