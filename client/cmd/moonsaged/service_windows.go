package main

import (
	"bytes"
	"context"
	"fmt"
	"os"
	"strings"
	"time"

	"golang.org/x/sys/windows"
	"golang.org/x/sys/windows/svc"
	"golang.org/x/sys/windows/svc/eventlog"

	"moonsage/client/internal/winpaths"
	"moonsage/client/internal/winsec"
)

// moonsaged 以 SYSTEM 跑 iphlpapi、WFP 这些都是系统调用；仅有的外部命令（wstunnel）用完整路径起。
// PATH 只留 System32，不用 SCM 或调用者带过来的（同 macOS 的审查低 9）。
func init() {
	if sys, err := windows.GetSystemDirectory(); err == nil {
		os.Setenv("PATH", sys)
	}
}

// defaultConfig 是默认的配置文件（%ProgramData%\MoonSage\etc\moonsaged.json，D1）。
func defaultConfig() string { return winpaths.Join(winpaths.Default().Etc(), "moonsaged.json") }

// asService：是不是 SCM 起的（D2）。不是就照旧控制台模式，方便排查。
func asService() bool {
	ok, err := svc.IsWindowsService()
	return err == nil && ok
}

// runService 用 svc.Run 包一层 serve：停止、关机取消 ctx，等 serve 退完再报停。serve 出错时的那一句记进事件日志
// （服务没有控制台），退出码交给 SCM：非 0 算失败，照装服务时设的恢复动作拉起（D2）。
func runService(cfgPath string, guard bool) int {
	h := &handler{cfg: cfgPath, guard: guard}
	if err := svc.Run(winsec.ServiceName, h); err != nil {
		return 1
	}
	return h.code
}

type handler struct {
	cfg   string
	guard bool
	code  int
}

func (h *handler) Execute(_ []string, req <-chan svc.ChangeRequest, st chan<- svc.Status) (bool, uint32) {
	st <- svc.Status{State: svc.StartPending}
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	var errBuf bytes.Buffer
	done := make(chan int, 1)
	go func() { done <- serve(ctx, h.cfg, h.guard, &errBuf) }()
	st <- svc.Status{State: svc.Running, Accepts: svc.AcceptStop | svc.AcceptShutdown}
	for {
		select {
		case h.code = <-done:
			report(h.code, errBuf.String())
			return h.code != 0, uint32(h.code)
		case c := <-req:
			switch c.Cmd {
			case svc.Interrogate:
				st <- c.CurrentStatus
			case svc.Stop, svc.Shutdown:
				st <- svc.Status{State: svc.StopPending, WaitHint: 15000}
				cancel()
				select {
				case h.code = <-done:
					report(h.code, errBuf.String())
				case <-time.After(14 * time.Second): // 退不完也报停，别让 SCM 一直等（errBuf 还可能在写，不读它）
					report(1, "moonsaged 停了 14 秒还没退完")
				}
				return false, 0
			}
		}
	}
}

// report 把出错的那一句记进应用程序事件日志（来源 MoonSage，装服务时注册）；记不上就算了。
func report(code int, msg string) {
	msg = strings.TrimSpace(msg)
	if code == 0 && msg == "" {
		return
	}
	l, err := eventlog.Open(winsec.ServiceName)
	if err != nil {
		return
	}
	defer l.Close()
	if msg == "" {
		msg = "moonsaged 退出"
	}
	l.Error(1, fmt.Sprintf("%s（退出码 %d）", msg, code))
}
