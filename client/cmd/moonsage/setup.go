package main

import (
	"bufio"
	"context"
	"errors"
	"flag"
	"fmt"
	"io"
	"net"
	"os"
	"os/signal"
	"os/user"
	"path/filepath"
	"strings"
	"syscall"
	"time"

	"moonsage/client/internal/ctl"
	"moonsage/client/internal/daemon"
	"moonsage/client/internal/doctor"
	"moonsage/client/internal/ping"
	"moonsage/client/internal/setup"
	"moonsage/client/internal/wst"
)

// callerHome 是 sudo 之前那个用户的家目录（找下载目录里的配置用）。
func callerHome() string {
	if u := os.Getenv("SUDO_USER"); u != "" {
		if x, err := user.Lookup(u); err == nil {
			return x.HomeDir
		}
	}
	h, _ := os.UserHomeDir()
	return h
}

func realEnv(out io.Writer, socket string) *setup.Env {
	return &setup.Env{Paths: installPaths(), Out: out,
		Connected: setup.Connected(socket), Logs: setup.Logs(socket, 20)}
}

func defaultSocket() string {
	if s := os.Getenv("MOONSAGE_SOCKET"); s != "" {
		return s
	}
	if c, err := daemon.LoadConfig(installPaths().Config()); err == nil {
		return c.Socket
	}
	return ctl.DefaultSocket
}

func runImport(args []string, out, errw io.Writer) int {
	fs := flag.NewFlagSet("moonsage import", flag.ContinueOnError)
	fs.SetOutput(errw)
	prof := fs.String("profile", "", "客户端档案文件（本机的 JSON）。订阅链接别放在这里：不给这一项，会在终端里问")
	from := fs.String("from", "", "两份旧配置在哪：目录，或 <前缀>（<前缀>-main.conf、<前缀>-backup1.conf）")
	pkg := fs.String("pkg-dir", "", "安装包目录（安装脚本传；也在这里找旧配置）")
	testCA := fs.String("test-ca-file", "", "只给测试机用：前门是自签证书时，取档案和 wstunnel 都只信这个 CA")
	linkFile := fs.String("link-file", "", "订阅链接放在这个文件里（App 用：只有本人读得到的临时文件；macOS、Linux 上读完就删，Windows 上由 App 删；链接本身不上命令行）")
	keep := fs.Bool("keep", false, "没连上也不退回（排查用）")
	orEnroll := fs.Bool("or-enroll", false, "找不到旧配置就当新设备登记（moonsage enroll；装脚本用）")
	pendingOnly := fs.Bool("pending-only", false, "只在待登记、找得到面板下载的那两份时 import（接管待登记）；不是就退 3、什么都不动（Windows 装脚本用）")
	noDirect := fs.Bool("no-direct", false, "不起打洞直连（Linux：moonsaged.json 写 \"direct\": false）")
	wait := fs.Duration("wait", 60*time.Second, "等 moonsaged 连上最多多久")
	if fs.Parse(args) != nil || fs.NArg() > 0 {
		return 2
	}
	fail := func(err error) int {
		fmt.Fprintln(errw, "moonsage import："+err.Error())
		return 1
	}
	cwd, _ := os.Getwd()
	home := callerHome()
	dirs := []string{*pkg, cwd, filepath.Join(home, "Downloads"), filepath.Join(home, "下载")}
	if *pendingOnly && !setup.CanTakeOverPending(installPaths(), *from, dirs) {
		// 不是待登记（普通升级）不出声：装脚本照旧 refresh（第二轮审查对 L3 剩的那半）
		if setup.Pending(installPaths()) {
			fmt.Fprintln(out, "这台在待登记，但没找到面板下载的那两份配置：不 import，照旧 refresh")
		}
		return 3
	}
	if *orEnroll && *prof == "" && *linkFile == "" && !setup.HasPair(installPaths(), *from, dirs) {
		fmt.Fprintln(out, "没找到面板下载的旧配置：这台当新设备登记（moonsage enroll）")
		var eargs []string
		if *testCA != "" { // 测试机的前门是自签证书：照样带过去
			eargs = append(eargs, "--test-ca-file", *testCA)
		}
		return runEnroll(eargs, out, errw, realEnrollEnv(out))
	}
	// 先核能不能装，再问订阅链接：别让人粘了链接才被拒
	if err := checkFree(installPaths()); err != nil {
		return fail(err)
	}
	link := ""
	if *linkFile != "" {
		if *prof != "" {
			return fail(errors.New("--link-file 和 --profile 二选一"))
		}
		l, note, err := setup.ReadLinkFile(*linkFile)
		if note != "" {
			fmt.Fprintln(out, note) // 没删（Z9e 审查专节）：说一句，别让人以为删了
		}
		if err != nil {
			return fail(err)
		}
		link = l
	} else if *prof == "" {
		if noStdin {
			fmt.Fprintln(errw, "moonsage import：要 --link-file 或 --profile（App 起的，不在终端里问）")
			return 2
		}
		// 订阅链接里有令牌：只在终端里问，或从标准输入读一行，从不放在命令行上（shell 历史、/proc/*/cmdline 别的用户都看得到）
		link = readSecretLine(out, "贴上这个节点的订阅链接（面板节点卡片上那个）或档案链接，回车（不回显）：")
	}
	o := setup.ImportOpts{From: *from, ProfileFile: *prof, ProfileURL: link, TestCAFile: *testCA, Keep: *keep, Wait: *wait,
		Version: daemon.Version, SearchDirs: dirs, NoDirect: *noDirect}
	if err := doImport(context.Background(), realEnv(out, installPaths().Socket()), o); err != nil {
		return fail(err)
	}
	return 0
}

func runUninstall(args []string, out, errw io.Writer) int {
	fs := flag.NewFlagSet("moonsage uninstall", flag.ContinueOnError)
	fs.SetOutput(errw)
	yes := fs.Bool("yes", false, "不问，直接卸")
	force := fs.Bool("force", false, "清单丢了也照默认位置清")
	if fs.Parse(args) != nil || fs.NArg() > 0 {
		return 2
	}
	if !*yes {
		if !isTTY(os.Stdin) {
			fmt.Fprintln(errw, "moonsage uninstall：要确认，加 --yes")
			return 2
		}
		fmt.Fprint(out, uninstallPrompt+"输入 yes：")
		line, _ := bufio.NewReader(os.Stdin).ReadString('\n')
		if strings.TrimSpace(line) != "yes" {
			fmt.Fprintln(out, "没卸")
			return 1
		}
	}
	if err := doUninstall(context.Background(), realEnv(out, defaultSocket()), setup.UninstallOpts{Force: *force}); err != nil {
		fmt.Fprintln(errw, "moonsage uninstall："+err.Error())
		return 1
	}
	return 0
}

func runDoctor(args []string, out, errw io.Writer) int {
	fs := flag.NewFlagSet("moonsage doctor", flag.ContinueOnError)
	fs.SetOutput(errw)
	sock := fs.String("socket", defaultSocket(), "moonsaged 的控制口")
	if fs.Parse(args) != nil || fs.NArg() > 0 {
		return 2
	}
	e := &doctor.Env{Paths: installPaths(), Version: daemon.Version,
		Status: func() (*ctl.Status, error) {
			r, err := ctl.Call(*sock, ctl.Request{Cmd: "status"})
			if err != nil {
				return nil, fmt.Errorf("%s", explain(err, *sock))
			}
			return r.Status, nil
		},
		Logs: func(n int) ([]string, error) {
			r, err := ctl.Call(*sock, ctl.Request{Cmd: "logs", N: n})
			if err != nil {
				return nil, fmt.Errorf("%s", explain(err, *sock))
			}
			var ls []string
			for _, l := range r.Logs {
				ls = append(ls, l.Time.Local().Format("01-02 15:04:05")+" "+l.Text)
			}
			return ls, nil
		},
		Front: wst.ProbeFront,
		Ping:  pingTarget,
		Win:   doctorWin, // Windows 才有（platform_windows.go）
	}
	fmt.Fprint(out, doctor.Run(context.Background(), e))
	return 0
}

// pingTarget 经隧道 ping 探测口：3 次里有 1 次回就算通。
func pingTarget(target string) bool {
	ip := net.ParseIP(target).To4()
	if ip == nil {
		return false
	}
	pg, err := ping.Open()
	if err != nil {
		return false
	}
	defer pg.Close()
	for i := 0; i < 3; i++ {
		if pg.Ping(ip, 2*time.Second, nil, true) {
			return true
		}
	}
	return false
}

// readSecretLine 读一行带令牌的东西（订阅链接）：在终端里问，读的时候关掉回显（echoOff：stty -echo、Windows 控制台模式，读完恢复），不留在屏幕和
// 网页终端的回滚里（审查低）；不在终端里时从标准输入读一行。
func readSecretLine(out io.Writer, prompt string) string {
	if noStdin {
		return ""
	}
	if isTTY(os.Stdin) {
		fmt.Fprint(out, prompt)
		if restore, ok := echoOff(); ok {
			// Ctrl-C、被杀时也把回显恢复（复审低：不然终端一直不回显）
			sig := make(chan os.Signal, 1)
			signal.Notify(sig, os.Interrupt, syscall.SIGTERM, syscall.SIGHUP)
			done := make(chan struct{})
			go func() {
				select {
				case <-sig:
					restore()
					fmt.Fprintln(out)
					os.Exit(130)
				case <-done:
				}
			}()
			defer func() {
				close(done)
				signal.Stop(sig)
				restore()
				fmt.Fprintln(out)
			}()
		}
	}
	line, _ := bufio.NewReader(os.Stdin).ReadString('\n')
	return strings.TrimSpace(line)
}

func isTTY(f *os.File) bool {
	if noStdin && f == os.Stdin {
		return false
	}
	fi, err := f.Stat()
	return err == nil && fi.Mode()&os.ModeCharDevice != 0
}
