//go:build lab && linux

// kslab 是 102 Lima 实测用的驱动（不进正式包：带 lab 标签才编）：用真的 killswitch.Keeper 和真的 nft 那头（sys_linux.go），
// 照 moonsaged 的节奏（0.5 秒一轮、5 秒核一次）跑，好不装 AWG、档案就测断网保护本身。
//
//	kslab -state /var/lib/moonsage/killswitch.json -allow /etc/moonsage/killswitch-allow.conf -cgroups a,b -awg 10.20.0.0/24 [-direct]
//
// 命令从 <dir>/cmd 读（一行：on、off、pause N、direct <lan,…> <wan,…>、auto <域名> <端口> <tcp|udp> <IPv4>），办完删掉；
// 每轮把现状写进 <dir>/status.json。脚本在 docs/client/实测/z102/。
package main

import (
	"context"
	"encoding/json"
	"flag"
	"fmt"
	"os"
	"os/signal"
	"path/filepath"
	"strconv"
	"strings"
	"syscall"
	"time"

	"moonsage/client/internal/ctl"
	"moonsage/client/internal/killswitch"
	"moonsage/client/internal/profile"
)

func main() {
	state := flag.String("state", "/var/lib/moonsage/killswitch.json", "")
	allow := flag.String("allow", "/etc/moonsage/killswitch-allow.conf", "")
	cgs := flag.String("cgroups", "system.slice/moonsage-service.service,system.slice/clash-verge-service.service", "")
	names := flag.String("names", "moonsage-mihomo,moonsage-mihomo-alpha,verge-mihomo,verge-mihomo-alpha", "")
	awg := flag.String("awg", "10.20.0.0/24", "")
	doh := flag.String("doh", "", "以逗号分隔的 IPv4 JSON DoH 入口")
	direct := flag.Bool("direct", true, "")
	dir := flag.String("dir", "/run/z102", "")
	flag.Parse()
	var dohURLs []string
	if *doh != "" {
		dohURLs = strings.Split(*doh, ",")
		for _, u := range dohURLs {
			if _, ok := profile.DoHAddress(u); !ok {
				fmt.Fprintln(os.Stderr, "无效的 DoH 入口")
				os.Exit(2)
			}
		}
	}
	os.MkdirAll(*dir, 0o755)
	os.MkdirAll(filepath.Dir(*state), 0o700)
	sys := killswitch.NewLinuxSys()
	logf := func(s string) { fmt.Println(time.Now().Format("15:04:05.000"), s) }
	k := &killswitch.Keeper{Sys: sys, StatePath: *state, AllowPath: *allow, Names: strings.Split(*names, ","), Cgroups: strings.Split(*cgs, ","),
		Direct: *direct, Platform: killswitch.LinuxPlatform, Log: logf}
	if *awg != "" {
		k.AWG = strings.Split(*awg, ",")
	}
	k.Start(time.Now())
	k.SetProfile(nil, dohURLs, true)
	// 控制口：真的 ctl.Listen（有 desktop.json 时组给 sudo）、真的 Keeper.Handle（改的只认 root），好用真的 moonsage 命令问
	if l, err, perr := ctl.Listen(filepath.Join(*dir, "ctl.sock")); err == nil {
		if perr != nil {
			logf("控制口权限设不上：" + perr.Error())
		}
		go ctl.Serve(l, func(r ctl.Request) ctl.Response {
			if r.Cmd == "killswitch" {
				return k.Handle(r, time.Now())
			}
			return ctl.Response{Err: "kslab 只答 killswitch"}
		})
	}
	sig := make(chan os.Signal, 1)
	signal.Notify(sig, syscall.SIGTERM, os.Interrupt)
	t := time.NewTicker(500 * time.Millisecond)
	var auto []killswitch.Entry
	for n := 1; ; n++ {
		select {
		case <-sig:
			logf("退出（不动规则）")
			return
		case <-t.C:
		}
		now := time.Now()
		k.Tick(now)
		if n%10 == 0 {
			k.Check(now)
		}
		if b, err := os.ReadFile(filepath.Join(*dir, "cmd")); err == nil {
			os.Remove(filepath.Join(*dir, "cmd"))
			f := strings.Fields(string(b))
			switch {
			case len(f) == 1 && (f[0] == "on" || f[0] == "off"):
				r := k.Handle(ctl.Request{Cmd: "killswitch", KS: f[0], PeerUID: 0}, now)
				logf("命令 " + f[0] + "：" + r.Msg + r.Err)
			case len(f) == 2 && f[0] == "pause":
				m, _ := strconv.Atoi(f[1])
				r := k.Handle(ctl.Request{Cmd: "killswitch", KS: "pause", Minutes: m, PeerUID: 0}, now)
				logf("命令 pause：" + r.Msg + r.Err)
			case len(f) >= 1 && f[0] == "direct":
				var lan, wan []string
				if len(f) > 1 && f[1] != "-" {
					lan = strings.Split(f[1], ",")
				}
				if len(f) > 2 && f[2] != "-" {
					wan = strings.Split(f[2], ",")
				}
				logf(fmt.Sprintf("命令 direct：生效 %v", k.SetDirect(lan, wan)))
			case len(f) == 5 && f[0] == "auto":
				p, _ := strconv.Atoi(f[2])
				auto = append(auto, killswitch.Entry{Domain: f[1], Port: p, Proto: f[3], Seeds: []string{f[4]}})
				k.SetAuto(auto)
				logf("命令 auto：" + strings.Join(f[1:], " "))
			case len(f) == 2 && f[0] == "doh": // 照 moonsaged 的做法用 DoH 解析一个名字（连接绑物理网卡，第 5 条放）
				c := killswitch.DoHClient(sys.Physical())
				addrs, err := killswitch.Resolve(context.Background(), c, dohURLs, f[1])
				logf(fmt.Sprintf("命令 doh：%s → %v %v", f[1], addrs, err))
			case len(f) == 1 && f[0] == "noauto":
				auto = nil
				k.SetAuto(nil)
			}
		}
		st, _ := json.Marshal(k.Status(now))
		os.WriteFile(filepath.Join(*dir, "status.json.tmp"), st, 0o644)
		os.Rename(filepath.Join(*dir, "status.json.tmp"), filepath.Join(*dir, "status.json"))
	}
}
