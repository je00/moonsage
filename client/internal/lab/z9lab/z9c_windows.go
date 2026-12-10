//go:build lab

package main

// Z9c 第一轮审查（App 报告「只能上机」5、6）的探针：
//
//	z9lab z9c-image <进程名>   照 App 的 image_path：OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION) 加 QueryFullProcessImageName，
//	                          看没提权、标准用户读不读得到 SYSTEM 跑的内核的路径
//	z9lab z9c-pipe             照 App 的 ctl_win：FILE_GENERIC_READ|FILE_GENERIC_WRITE、SECURITY_IDENTIFICATION 打开 moonsaged 的管道，
//	                          报 CreateFile 的错；打开了就问一次 status，印回话

import (
	"bufio"
	"fmt"
	"os"
	"strings"
	"time"
	"unsafe"

	"golang.org/x/sys/windows"
)

func z9cImage(name string) error {
	snap, err := windows.CreateToolhelp32Snapshot(windows.TH32CS_SNAPPROCESS, 0)
	if err != nil {
		return err
	}
	defer windows.CloseHandle(snap)
	var e windows.ProcessEntry32
	e.Size = uint32(unsafe.Sizeof(e))
	n := 0
	for err = windows.Process32First(snap, &e); err == nil; err = windows.Process32Next(snap, &e) {
		exe := windows.UTF16ToString(e.ExeFile[:])
		if !strings.EqualFold(exe, name) {
			continue
		}
		n++
		h, oerr := windows.OpenProcess(windows.PROCESS_QUERY_LIMITED_INFORMATION, false, e.ProcessID)
		if oerr != nil {
			fmt.Printf("pid %d：OpenProcess 不成：%v\n", e.ProcessID, oerr)
			continue
		}
		buf := make([]uint16, windows.MAX_LONG_PATH)
		size := uint32(len(buf))
		qerr := windows.QueryFullProcessImageName(h, 0, &buf[0], &size)
		windows.CloseHandle(h)
		if qerr != nil {
			fmt.Printf("pid %d：QueryFullProcessImageName 不成：%v\n", e.ProcessID, qerr)
			continue
		}
		fmt.Printf("pid %d：%s\n", e.ProcessID, windows.UTF16ToString(buf[:size]))
	}
	if n == 0 {
		fmt.Printf("没有叫 %s 的进程\n", name)
	}
	return nil
}

func z9cPipe() error {
	name, _ := windows.UTF16PtrFromString(`\\.\pipe\ProtectedPrefix\Administrators\MoonSage\moonsaged`)
	const genericRead, genericWrite = 0x120089, 0x120116 // FILE_GENERIC_READ、FILE_GENERIC_WRITE（同 App）
	h, err := windows.CreateFile(name, genericRead|genericWrite, 0, nil, windows.OPEN_EXISTING,
		windows.SECURITY_SQOS_PRESENT|windows.SECURITY_IDENTIFICATION, 0)
	if err != nil {
		fmt.Printf("CreateFile 不成：%v（%d）\n", err, err.(windows.Errno))
		return nil
	}
	f := os.NewFile(uintptr(h), "pipe")
	defer f.Close()
	fmt.Println("CreateFile 成了")
	if _, err := f.WriteString(`{"cmd":"status"}` + "\n"); err != nil {
		fmt.Println("写不成：", err)
		return nil
	}
	done := make(chan string, 1)
	go func() {
		l, err := bufio.NewReader(f).ReadString('\n')
		if err != nil {
			l = "读不成：" + err.Error()
		}
		done <- l
	}()
	select {
	case l := <-done:
		if len(l) > 300 {
			l = l[:300] + "…"
		}
		fmt.Println("回话：", strings.TrimSpace(l))
	case <-time.After(10 * time.Second):
		fmt.Println("10 秒没回话")
	}
	return nil
}
