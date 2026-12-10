//go:build lab

// 往我们的 WFP 子层加、删、核规则的几件：g1、lab-add、del、expect、fallback（list、clear、appid 在 main 里）。

package main

import (
	"errors"
	"fmt"
	"net/netip"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync/atomic"
	"time"

	"moonsage/client/internal/ctl"
	"moonsage/client/internal/killswitch"
	"moonsage/client/internal/wfp"
	"moonsage/client/internal/winpaths"
	"moonsage/client/internal/winsec"
)

func g1(cidr string) error {
	p, err := netip.ParsePrefix(cidr)
	if err != nil {
		return err
	}
	self, _ := os.Executable()
	fs, err := wfp.Base(wfp.Ours(self, self, []netip.Prefix{p}, luidArg()))
	if err != nil {
		return err
	}
	e, err := wfp.Open()
	if err != nil {
		return err
	}
	defer e.Close()
	if err := e.ReplaceBase(winsec.ServiceName, fs); err != nil {
		return err
	}
	pn, sn, err := e.Count()
	fmt.Printf("加上了：persistent %d 条、静态 %d 条（%v）\n", pn, sn, err)
	return nil
}

func withEngine(f func(e *wfp.Engine) error) error {
	e, err := wfp.Open()
	if err != nil {
		return err
	}
	defer e.Close()
	if err := f(e); err != nil {
		return err
	}
	fmt.Println("办完了")
	return nil
}

// labAdd：Z9b D5 的实验规则（静态，进我们自己的子层）。
func labAdd(cidr string) error {
	p, err := netip.ParsePrefix(cidr)
	if err != nil {
		return err
	}
	self, _ := os.Executable()
	sys := winsec.MatchSDDL(winsec.SIDSystem)
	var fs []wfp.Filter
	for _, l := range []wfp.Layer{wfp.ConnectV4, wfp.ConnectV6, wfp.RecvAcceptV4, wfp.RecvAcceptV6} {
		fs = append(fs, wfp.Filter{Name: "MoonSage Lab 硬放行 z9lab", Layer: l, Weight: wfp.WeightS1,
			Conds:  []wfp.Cond{{Field: wfp.AppID, Match: wfp.Equal, Path: self}, {Field: wfp.UserID, Match: wfp.Equal, SDDL: sys}},
			Action: wfp.PermitHard})
	}
	for _, l := range []wfp.Layer{wfp.ConnectV4, wfp.RecvAcceptV4} {
		fs = append(fs, wfp.Filter{Name: "MoonSage Lab G1 " + p.String(), Layer: l, Weight: wfp.WeightG1,
			Conds: []wfp.Cond{{Field: wfp.RemoteAddr, Match: wfp.Equal, Prefix: p},
				{Field: wfp.InterfaceType, Match: wfp.NotEqual, Num: wfp.IfTypeVirtual},
				{Field: wfp.Flags, Match: wfp.NoneSet, Num: wfp.FlagIsLoopback}},
			Action: wfp.Block})
	}
	return withEngine(func(e *wfp.Engine) error { return e.ReplaceStatic(winsec.ServiceName, fs) })
}

func delRule(prefix string) error {
	e, err := wfp.Open()
	if err != nil {
		return err
	}
	defer e.Close()
	l, err := e.List()
	if err != nil {
		return err
	}
	for _, f := range l {
		if strings.HasPrefix(f.Name, prefix) {
			if err := e.DeleteByID(f.ID); err != nil {
				return err
			}
			fmt.Printf("%s 删了 %s\n", time.Now().Format("15:04:05.000"), f.Key())
			return nil
		}
	}
	return errors.New("没有这条")
}

func expect(allow []string) error {
	l := winpaths.Default()
	apps := []string{winpaths.Join(l.Cores(), "verge-mihomo.exe")}
	tun, err := killswitch.NewWinSys(apps).Tunnels()
	if err != nil {
		return err
	}
	var luid uint64 // 我们那张 Wintun 的 LUID：从虚拟网卡表里取（「名字#LUID」）
	for _, t := range tun {
		if n, v, _ := strings.Cut(t, "#"); n == "MoonSage" {
			luid, _ = strconv.ParseUint(v, 0, 64)
		}
	}
	base, err := wfp.Base(wfp.Ours(l.Moonsaged(), l.Wstunnel(), []netip.Prefix{netip.MustParsePrefix("10.99.0.0/24")}, luid))
	if err != nil {
		return err
	}
	in := killswitch.Input{CoreApps: apps, Extra: tun}
	for _, a := range allow { // 地址/协议/端口
		f := strings.Split(a, "/")
		port, _ := strconv.Atoi(f[2])
		in.Allow = append(in.Allow, killswitch.Allow{Addrs: []string{f[0]}, Proto: f[1], Port: port, Manual: true})
	}
	k, err := killswitch.WFPRules(in)
	if err != nil {
		return err
	}
	fmt.Print(wfp.Dump(append(base, k...)))
	return nil
}

// fallback [1|2] [秒]：真的 WFP、真的 winSys 起一个断网保护，看兜底。用完撤掉。
//   - 1（默认）：内核名单里一条不是完整路径（WFPRules 回错），退成第 1 档。
//   - 2（审查二轮中 2）：名单是好的，包一层 Sys 拒绝带 K2 的那份（完整的、第 1 档都加不上），退成第 2 档；然后改成只拒完整的，
//     5 秒那次（Check）应换到第 1 档；再全放开，应换回完整的。
//   - 秒 > 0：停掉 moonsaged 以后，第一档（或第二档）加上时占着控制口这么久，status、killswitch 照 Keeper 的现状答，
//     让真的 moonsage killswitch、moonsage doctor 来读它的说法。
func fallback(mode, secs string) error {
	dir, err := os.MkdirTemp("", "z9b-fallback")
	if err != nil {
		return err
	}
	defer os.RemoveAll(dir)
	state := filepath.Join(dir, "killswitch.json")
	os.WriteFile(state, []byte(`{"enabled":true}`), 0o600)
	good := winpaths.Join(winpaths.Default().Cores(), "verge-mihomo.exe")
	sys := &rejecting{Sys: killswitch.NewWinSys([]string{good})}
	apps := []string{good, "verge-mihomo.exe"}
	if mode == "2" {
		apps = []string{good}
		sys.mode.Store(2)
	}
	var logged atomic.Int32
	k := &killswitch.Keeper{Sys: sys, StatePath: state, AllowPath: filepath.Join(dir, "allow.conf"), Names: []string{"verge-mihomo.exe"},
		CoreApps: apps, Platform: killswitch.WindowsPlatform, Log: func(s string) { logged.Add(1); fmt.Println("  日志：", s) }}
	show := func(what string) {
		st := k.Status(time.Now())
		fmt.Printf("%s %s：现状 fallback=%d；规则 %s；出错：%s\n", time.Now().Format("15:04:05"), what, st.Fallback, st.Rules, st.Error)
		e, err := wfp.Open()
		if err != nil {
			return
		}
		defer e.Close()
		list, _ := e.List()
		n := map[string]int{}
		for _, f := range list {
			if f.Persistent {
				continue
			}
			for _, g := range []string{"K1 ", "K2 ", "K3 ", "K4 ", "K5 ", "K6 ", "K7 ", "K8 "} {
				if strings.Contains(f.Name, "MoonSage "+g) {
					n[strings.TrimSpace(g)]++
				}
			}
		}
		fmt.Printf("  WFP 里的静态规则（按组数）：%v\n", n)
	}
	k.Start(time.Now())
	show("起来")
	if n, _ := strconv.Atoi(secs); n > 0 {
		l, err, _ := ctl.Listen(ctl.DefaultSocket)
		if err != nil {
			fmt.Println("  占不了控制口（moonsaged 停了吗）：", err)
		} else {
			fmt.Printf("  占着控制口 %d 秒\n", n)
			go ctl.Serve(l, func(r ctl.Request) ctl.Response {
				st := k.Status(time.Now())
				switch r.Cmd {
				case "status":
					return ctl.Response{Status: &ctl.Status{Version: "z9lab fallback", Node: "z9lab", Started: time.Now(), Killswitch: st}}
				case "killswitch":
					return ctl.Response{Killswitch: st}
				}
				return ctl.Response{Err: "z9lab 不答 " + r.Cmd}
			})
			// 这段照 daemon 那样每 5 秒核一次（停在兜底档时每次都重试完整的、失败），数记了几行日志（审查第三轮低 4）
			before, checks := logged.Load(), 0
			for end := time.Now().Add(time.Duration(n) * time.Second); time.Now().Before(end); {
				time.Sleep(5 * time.Second)
				k.Check(time.Now())
				checks++
			}
			fmt.Printf("  占着控制口 %d 秒，核对 %d 次，这段记了 %d 行日志\n", n, checks, logged.Load()-before)
			l.Close()
		}
	}
	if mode == "2" {
		sys.mode.Store(1)
		k.Check(time.Now())
		show("只拒完整的那份，5 秒那次以后")
		sys.mode.Store(0)
		k.Check(time.Now())
		show("全放开，5 秒那次以后")
	}
	e, err := wfp.Open()
	if err != nil {
		return err
	}
	defer e.Close()
	return e.ReplaceStatic(winsec.ServiceName, nil)
}

// rejecting 包一层真的 Sys：mode 2 拒绝带 ALE 层 K2 的那份（NoVirtual 没置），1 拒绝完整的那份（带内核名单），0 不拒。
type rejecting struct {
	killswitch.Sys
	mode atomic.Int32
}

func (r *rejecting) Load(in killswitch.Input) error {
	switch m := r.mode.Load(); {
	case m == 2 && !in.NoVirtual:
		return errors.New("注入：带 K2 的加不上")
	case m == 1 && len(in.CoreApps) > 0:
		return errors.New("注入：完整的加不上")
	}
	return r.Sys.Load(in)
}
