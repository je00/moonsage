// moonsaged 是 MoonSage 客户端的守护进程（docs/client/客户端设计.md 第四、五节）：
// 管 AWG 隧道走哪条线路，平时走 UDP，UDP 被丢时经 wstunnel 走 TCP，UDP 恢复后再切回来。
//
//	moonsaged [-config /etc/moonsage/moonsaged.json]          守护进程（moonsage.service）
//	moonsaged [-config …] -guard                              只按缓存的档案加内网黑洞路由就退出（moonsage-guard.service）
//	moonsaged [-config …] -killswitch-boot                    Linux 电脑版：开机先加断网保护只拦的那份就退出（moonsage-killswitch-boot.service）
//
// 要 root（改 AWG、路由、hosts，开 ICMP 套接字）。装、开机自启见 moonsage import、moonsage enroll（internal/setup）。
// 状态目录里有登记状态（moonsage enroll 装的，还没取到档案）时先走登记模式（internal/enroll）：答控制口、问前门，
// 取到档案、写好配置以后在同一个进程里转进平常的守护进程。
package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"os/signal"
	"path/filepath"
	"syscall"
	"time"

	"moonsage/client/internal/ctl"
	"moonsage/client/internal/daemon"
	"moonsage/client/internal/enroll"
	"moonsage/client/internal/setup"
)

func main() {
	cfg := flag.String("config", defaultConfig(), "配置文件（没有就全用默认）")
	ver := flag.Bool("version", false, "打印版本")
	guard := flag.Bool("guard", false, "只按缓存的档案加内网黑洞路由就退出（开机时、网络起来之前）")
	ksBoot := flag.Bool("killswitch-boot", false, "Linux 电脑版：开机先加断网保护只拦的那份就退出（网络起来之前）")
	flag.Parse()
	if *ver {
		fmt.Println(daemon.Version)
		return
	}
	if *ksBoot {
		os.Exit(killswitchBoot(*cfg, os.Stderr))
	}
	if asService() { // Windows：SCM 起的（service_windows.go），停止、关机由 SCM 说
		os.Exit(runService(*cfg, *guard))
	}
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	os.Exit(serve(ctx, *cfg, *guard, os.Stderr))
}

// serve 是读配置以后的那一段（Z9 方案 D2：Windows 的服务包装和控制台模式都调它），返回退出码。
// 出错的那一句写进 errw（unix 上是标准错误，launchd、systemd 收；Windows 服务没有控制台，另记事件日志）。
func serve(ctx context.Context, cfgPath string, guard bool, errw io.Writer) int {
	c, digest, err := daemon.LoadConfigWithDigest(cfgPath)
	if err != nil {
		fmt.Fprintln(errw, err)
		return 2
	}
	if !guard {
		if err := setup.RecordDaemonLaunch(cfgPath, digest, c.Desktop.Digest); err != nil {
			fmt.Fprintln(errw, "未记录启动摘要，升级时将重新加载服务：", err)
		}
	}
	if enroll.Pending(c.StateDir) {
		if guard { // 待登记：还没有档案，不知道内网网段，没有要守的
			fmt.Println("待登记：还没有档案，不加黑洞路由")
			return 0
		}
		if err := runEnroll(ctx, c); err != nil {
			if errors.Is(err, context.Canceled) {
				return 0
			}
			fmt.Fprintln(errw, "moonsaged（登记）：", err)
			return 1
		}
	}
	if guard {
		if err := daemon.Guard(ctx, c, func(s string) { fmt.Println(s) }); err != nil {
			fmt.Fprintln(errw, "moonsaged -guard：", err)
			return 1
		}
		return 0
	}
	if err := daemon.Run(ctx, c); err != nil {
		fmt.Fprintln(errw, "moonsaged：", err)
		return 1
	}
	return 0
}

// runEnroll 是登记模式：日志照平常的写法（同一个文件、logs 命令照样看得到），控制口照平常的权限开。
// 登记成了返回 nil，接着由 main 进平常的 daemon.Run。
func runEnroll(ctx context.Context, c daemon.Config) error {
	if err := os.MkdirAll(c.StateDir, 0o700); err != nil {
		return err
	}
	logger := daemon.NewLogger(os.Stdout, c.LogPath())
	defer logger.Close()
	for _, warning := range c.Warnings {
		logger.Log(warning)
	}
	hc, err := c.HTTPClient()
	if err != nil {
		return err
	}
	if c.TestCAFile != "" {
		logger.Log("配置了 test_ca_file（只给测试机用）：问前门只信 " + c.TestCAFile + " 里的 CA")
	}
	l, err, permErr := ctl.Listen(c.Socket)
	if err != nil {
		return fmt.Errorf("开不了控制口 %s：%w", c.Socket, err)
	}
	if permErr != nil {
		logger.Log("控制口 " + c.Socket + " 的权限设不上（" + permErr.Error() + "），只有 root 连得上")
	}
	logger.Log(fmt.Sprintf("moonsaged %s 起来了：待登记，等面板批准", daemon.Version))
	d := &enroll.Daemon{StatePath: filepath.Join(c.StateDir, enroll.StateFile), ProfilePath: c.ProfilePath(), HTTP: hc,
		Log: logger.Log, Version: daemon.Version, Started: time.Now(),
		Logs: func(after uint64, n int) []ctl.LogLine {
			var out []ctl.LogLine
			for _, x := range logger.After(after, n) {
				out = append(out, ctl.LogLine(x))
			}
			return out
		},
		OnDone: func(node string) {
			if err := setup.NoteNode(c.StateDir, node); err != nil {
				logger.Log("清单里记不上节点名：" + err.Error())
			}
		}}
	return d.Run(ctx, l)
}
