package main

import (
	"bufio"
	"context"
	"flag"
	"fmt"
	"io"
	"moonsage/client/internal/asadmin"
	"os"
	"runtime"
	"strings"
	"time"

	"moonsage/client/internal/ctl"
	"moonsage/client/internal/daemon"
	"moonsage/client/internal/enroll"
	"moonsage/client/internal/profile"
	"moonsage/client/internal/setup"
)

// moonsage enroll（设计 7.4，Z8e）：新设备自己生成钥匙，已连内网的设备在面板上批准。
//
//	sudo moonsage enroll [--name 设备名] [--front 配对地址 | --offline] [--panel 面板地址] [--new] [--container] [--no-wait] [--light]
//	sudo moonsage enroll --profile <文件>
//	sudo moonsage enroll cancel
//
// 装成待登记的服务、印二维码，然后跟着控制口等：批准了说节点名，作废了说怎么重来。Ctrl-C 只是不看了，moonsaged 在后台接着等。
// App 的向导用 --no-wait：不等、不印登记码和二维码（审查 11-17：这段输出经 osascript 进 App；App 的码从控制口取）。

// enrollEnv 是 enroll 要的外部东西（测试里换成假的）。
type enrollEnv struct {
	install  func(ctx context.Context, o setup.EnrollOpts) (*enroll.State, error)
	cancel   func() (*enroll.State, error)
	pending  func() *enroll.State // 已经装成待登记时盘上那一份（要 root 读）；没有是 nil
	socket   string
	tty      bool
	stdin    io.Reader
	hostname string
	every    time.Duration
	now      func() time.Time
}

func realEnrollEnv(out io.Writer) enrollEnv {
	host, _ := os.Hostname()
	host, _, _ = strings.Cut(host, ".") // 同 hostname -s
	if h := localHostName(); h != "" {
		host = h
	}
	e := realEnv(out, installPaths().Socket())
	return enrollEnv{
		install: func(ctx context.Context, o setup.EnrollOpts) (*enroll.State, error) { return doEnroll(ctx, e, o) },
		cancel:  func() (*enroll.State, error) { return setup.EnrollCancel(e) },
		pending: func() *enroll.State {
			st, err := enroll.Load(installPaths().EnrollState())
			if err != nil {
				return nil
			}
			return st
		},
		socket: installPaths().Socket(), tty: isTTY(os.Stdin), stdin: os.Stdin, hostname: host,
		every: time.Second, now: time.Now,
	}
}

func runEnroll(args []string, out, errw io.Writer, env enrollEnv) int {
	fail := func(err error) int {
		fmt.Fprintln(errw, "moonsage enroll："+err.Error())
		return 1
	}
	if len(args) > 0 && args[0] == "cancel" {
		if len(args) > 1 {
			fmt.Fprintln(errw, "用法："+asadmin.Cmd("enroll cancel"))
			return 2
		}
		st, err := env.cancel()
		if err != nil {
			return fail(err)
		}
		fmt.Fprintf(out, "已撤销设备 %s 的登记，钥匙、令牌已删；重来："+asadmin.Cmd("enroll --new")+"；全部退回："+asadmin.Cmd("uninstall")+"\n", st.Name)
		return 0
	}
	fs := flag.NewFlagSet("moonsage enroll", flag.ContinueOnError)
	fs.SetOutput(errw)
	name := fs.String("name", "", "设备名（默认取主机名）；面板批准时还能改")
	front := fs.String("front", "", "服务器配对地址（域名或公网 IPv4，可带端口）")
	panel := fs.String("panel", "", "面板地址（用来生成批准页链接）")
	offline := fs.Bool("offline", false, "等待导入离线档案")
	file := fs.String("profile", "", "导入离线登记的档案文件")
	testCA := fs.String("test-ca-file", "", "只给测试机用：前门是自签证书时只信这个 CA")
	container := fs.Bool("container", false, "在 Linux 容器里只写登记配置，由容器入口起 moonsaged")
	renew := fs.Bool("new", false, "作废手上的登记码，换新钥匙、新令牌")
	noWait := fs.Bool("no-wait", false, "装好就返回，不等批准、不印登记码（App 用：码从控制口取）")
	light := fs.Bool("light", false, "终端是浅色背景：二维码画黑点")
	if fs.Parse(args) != nil || fs.NArg() > 0 {
		return 2
	}
	if *file != "" {
		if fs.NFlag() != 1 {
			fmt.Fprintln(errw, "moonsage enroll：--profile 单独使用")
			return 2
		}
		if err := importProfileFile(out, env.socket, "import-enrollment-profile", *file); err != nil {
			return fail(err)
		}
		return 0
	}
	if *offline && *front != "" {
		fmt.Fprintln(errw, "moonsage enroll：--offline 和 --front 二选一")
		return 2
	}
	if *container && runtime.GOOS != "linux" {
		return fail(fmt.Errorf("--container 只用于 Linux 容器"))
	}
	o := setup.EnrollOpts{Container: *container, Name: *name, Front: *front, Panel: *panel, Offline: *offline, TestCAFile: *testCA, New: *renew, Version: daemon.Version}
	// 已经在登记的：没给的照旧（setup 里补），不用再给前门
	var cur *enroll.State
	if env.pending != nil {
		cur = env.pending()
	}
	if cur != nil {
		for _, c := range []struct {
			v     string
			check func(string) error
		}{{o.Name, enroll.CheckName}, {o.Front, enroll.CheckFront}, {o.Panel, enroll.CheckPanel}} {
			if c.v != "" {
				if err := c.check(c.v); err != nil {
					return fail(err)
				}
			}
		}
		return finishEnroll(out, errw, env, o, *noWait, *light)
	}
	// 第一次装：设备名默认取主机名；前门没给就在终端里问
	if o.Name == "" {
		o.Name = enroll.DefaultName(env.hostname)
	}
	if !o.Offline && o.Front == "" && env.tty {
		fmt.Fprint(out, "服务器配对地址（域名或公网 IPv4，可带端口），回车：")
		line, _ := bufio.NewReader(env.stdin).ReadString('\n')
		o.Front = strings.TrimSpace(line)
	}
	if !o.Offline && o.Front == "" {
		fmt.Fprintln(errw, "moonsage enroll：用 --front 填服务器配对地址，离线登记用 --offline")
		return 2
	}
	if !o.Offline {
		if err := enroll.CheckFront(o.Front); err != nil {
			return fail(err)
		}
	}
	for _, err := range []error{enroll.CheckName(o.Name), enroll.CheckPanel(o.Panel)} {
		if err != nil {
			return fail(err)
		}
	}
	return finishEnroll(out, errw, env, o, *noWait, *light)
}

func importProfileFile(out io.Writer, sock, cmd, path string) error {
	b, err := profile.ReadFile(path)
	if err != nil {
		return fmt.Errorf("档案文件读不了：%w", err)
	}
	resp, err := ctl.Call(sock, ctl.Request{Cmd: cmd, ProfileFile: b})
	if err != nil {
		return err
	}
	fmt.Fprintln(out, resp.Msg)
	return nil
}

// finishEnroll 装（或接着、或换新的）、印二维码，不加 --no-wait 就跟着等。
func finishEnroll(out, errw io.Writer, env enrollEnv, o setup.EnrollOpts, noWait, light bool) int {
	fail := func(err error) int {
		fmt.Fprintln(errw, "moonsage enroll："+err.Error())
		return 1
	}
	st, err := env.install(context.Background(), o)
	if err != nil {
		return fail(err)
	}
	if noWait {
		fmt.Fprintf(out, "已装成待登记：设备 %s，公钥指纹 %s。登记码、二维码在 App 里看，或在终端跑 "+asadmin.Cmd("enroll")+"\n", st.Name, st.Fingerprint())
		return 0
	}
	banner, err := enroll.Banner(st, light)
	if err != nil {
		return fail(err)
	}
	fmt.Fprint(out, banner)
	if st.Front == "" {
		fmt.Fprintln(out, "批准后，请用 "+asadmin.Cmd("enroll --profile <文件>")+" 导入下载的档案。")
		return 0
	}
	fmt.Fprintln(out, "等批准……（Ctrl-C 只是不看了，moonsaged 在后台接着等；再看："+asadmin.Cmd("enroll")+"）")
	return followEnroll(out, errw, env, st)
}

// followEnroll 跟着控制口等：登记成了（status 里没有 enroll 段了）说节点名、地址；作废了说怎么重来。
func followEnroll(out, errw io.Writer, env enrollEnv, st *enroll.State) int {
	lastErr := ""
	for {
		time.Sleep(env.every)
		r, err := ctl.Call(env.socket, ctl.Request{Cmd: "status"})
		if err != nil || r.Status == nil {
			continue // 转成平常模式那一下控制口会断一会儿
		}
		s := r.Status
		if s.Enroll == nil {
			fmt.Fprintf(out, "登记成了：节点 %s，内网地址 %s。看现状：moonsage status\n", s.Node, s.Address)
			return 0
		}
		if s.Enroll.Phase != string(enroll.Waiting) {
			fmt.Fprintf(errw, "%s：%s。重来："+asadmin.Cmd("enroll --new")+"\n", enroll.VoidText(enroll.Phase(s.Enroll.Phase)), s.Enroll.Why)
			return 1
		}
		if s.Enroll.PollErr != lastErr {
			if s.Enroll.PollErr != "" {
				fmt.Fprintln(out, "  问前门出错（接着问）："+s.Enroll.PollErr)
			}
			lastErr = s.Enroll.PollErr
		}
	}
}

// enrollStatusText 是 moonsage status 在待登记时的样子。不出登记码。
func enrollStatusText(e *ctl.EnrollStatus, now time.Time) string {
	var b strings.Builder
	switch e.Phase {
	case "waiting":
		fmt.Fprintf(&b, "内网：待登记，等批准（设备 %s，公钥指纹 %s）\n", e.Name, e.Fingerprint)
		if e.Front == "" {
			fmt.Fprintf(&b, "  离线登记须在 %s 前用 %s 导入档案。\n", e.GiveUp.Local().Format("15:04:05"), asadmin.Cmd("enroll --profile <文件>"))
			break
		}
		if now.Before(e.CodeExpires) {
			fmt.Fprintf(&b, "  二维码 %s 作废；再看二维码："+asadmin.Cmd("enroll")+"\n", e.CodeExpires.Local().Format("15:04:05"))
		} else {
			fmt.Fprintf(&b, "  二维码已作废，%s 前还接刚才批准的；重来："+asadmin.Cmd("enroll --new")+"\n", e.GiveUp.Local().Format("15:04:05"))
		}
	default:
		fmt.Fprintf(&b, "内网：待登记，%s：%s\n  重来："+asadmin.Cmd("enroll --new")+"\n", enroll.VoidText(enroll.Phase(e.Phase)), e.Why)
	}
	if e.PollErr != "" {
		fmt.Fprintln(&b, "  最近一次问前门："+e.PollErr)
	}
	return b.String()
}
