//go:build lab

package main

// Z9d 审查后上机必核第 4 件：造一次「交 LUID 交不上」。z9lab wfphold <秒> 另开一个 WFP 会话，开一个写事务不提交，占这么久再撤：
// 这段时间 moonsaged 写 WFP（交 LUID、awg0 重配后整份重写）要等它，等不到就失败（会话的等事务超时是系统默认值，上机量）。
// 直接调 fwpuclnt.dll，不经 internal/wfp（那是 Z9b 的）。

import (
	"fmt"
	"strconv"
	"time"
	"unsafe"

	"golang.org/x/sys/windows"
)

var (
	modfwpuclnt          = windows.NewLazySystemDLL("fwpuclnt.dll")
	procEngineOpen0      = modfwpuclnt.NewProc("FwpmEngineOpen0")
	procEngineClose0     = modfwpuclnt.NewProc("FwpmEngineClose0")
	procTransactionBegin = modfwpuclnt.NewProc("FwpmTransactionBegin0")
	procTransactionAbort = modfwpuclnt.NewProc("FwpmTransactionAbort0")
)

func wfpHold(secs string) error {
	n, err := strconv.Atoi(secs)
	if err != nil {
		return err
	}
	var h uintptr
	if r, _, _ := procEngineOpen0.Call(0, 10 /* RPC_C_AUTHN_WINNT */, 0, 0, uintptr(unsafe.Pointer(&h))); r != 0 {
		return fmt.Errorf("开不了 WFP 会话：0x%x", r)
	}
	defer procEngineClose0.Call(h)
	t0 := time.Now()
	if r, _, _ := procTransactionBegin.Call(h, 0); r != 0 {
		return fmt.Errorf("开不了写事务：0x%x", r)
	}
	fmt.Printf("%s 开了写事务（%.1f 秒拿到），占 %d 秒\n", time.Now().Format("15:04:05.0"), time.Since(t0).Seconds(), n)
	time.Sleep(time.Duration(n) * time.Second)
	r, _, _ := procTransactionAbort.Call(h)
	fmt.Printf("%s 撤了写事务（0x%x）\n", time.Now().Format("15:04:05.0"), r)
	return nil
}
