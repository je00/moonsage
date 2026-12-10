//go:build lab

// 经隧道进来的连接重新授权（审查第三轮上机第 2 条的后一半）：对端经 awg0 连进来，装上 K 组以后哪一头先发，连接断不断。

package main

import (
	"bufio"
	"context"
	"fmt"
	"net"
	"net/netip"
	"os/exec"
	"strings"
	"time"

	"moonsage/client/internal/killswitch"
	"moonsage/client/internal/wfp"
	"moonsage/client/internal/winpaths"
	"moonsage/client/internal/winsec"
)

// reauthin <product|new|single|new-nolan|single-nolan> <端口>：在隧道地址上听着，等对端（GCP 上的 reauthin.py）连进来两条：
//   - A「本机先发」：装上 K 组以后由本机先发一行，对端回一行。本机先发的包在接收层重新授权，到达那组是空的（微软文档），
//     要靠接收层交叉的那条（下一跳，带「是重新授权」标志）接住；
//   - B「对端先发」：对端过一会儿先发一行，本机回一行。
//
// 改规则（只有改在接收层，进来的连接才重新授权）：product 是 moonsage killswitch on（真产品装 K 组）；new、single 是 z9lab 自己装
// （single 去掉交叉的那两条，就是中 1 以前的 K2，对照组）。隧道网段在 10.0.0.0/8 里时 K6（局域网）进出都放它，K2 有没有那条
// 都一样；-nolan 再去掉覆盖对端地址的那几条 K6，只剩 K2 能放，题才考得到 K2。前提：moonsaged 在跑、断网保护关着，而且起来以后没开过（不然关着时
// 5 秒一次的核对会撤掉 z9lab 装的）。完了撤掉 z9lab 装的；product 的由驱动脚本关。连接关掉保活，免得保活包先替谁发了。
func reauthin(variant, port string) error {
	var k []wfp.Filter
	if variant != "product" {
		l := winpaths.Default()
		apps := []string{winpaths.Join(l.Cores(), "verge-mihomo.exe")}
		tun, err := killswitch.NewWinSys(apps).Tunnels()
		if err != nil {
			return err
		}
		if k, err = killswitch.WFPRules(killswitch.Input{CoreApps: apps, Extra: tun}); err != nil {
			return err
		}
		if strings.HasPrefix(variant, "single") {
			k = dropCrossK2(k)
		}
		if strings.HasSuffix(variant, "-nolan") {
			k = dropLANFor(k, netip.MustParseAddr("10.99.0.1"))
		}
	}
	lc := net.ListenConfig{KeepAlive: -1}
	ln, err := lc.Listen(context.Background(), "tcp4", "0.0.0.0:"+port)
	if err != nil {
		return err
	}
	defer ln.Close()
	fmt.Printf("%s 听着 %s（%s）\n", stamp(), ln.Addr(), variant)
	conns := map[string]net.Conn{}
	readers := map[string]*bufio.Reader{}
	ln.(*net.TCPListener).SetDeadline(time.Now().Add(90 * time.Second))
	for len(conns) < 2 {
		c, err := ln.Accept()
		if err != nil {
			return fmt.Errorf("等对端连进来：%w", err)
		}
		r := bufio.NewReader(c)
		c.SetReadDeadline(time.Now().Add(10 * time.Second))
		hello, err := r.ReadString('\n')
		if err != nil {
			c.Close()
			continue
		}
		name := strings.TrimSpace(strings.TrimPrefix(hello, "hello "))
		if _, err := fmt.Fprintf(c, "ok %s\n", name); err != nil {
			return err
		}
		conns[name], readers[name] = c, r
		fmt.Printf("%s 连进来 %s：%s → %s\n", stamp(), name, c.RemoteAddr(), c.LocalAddr())
	}
	defer func() {
		for _, c := range conns {
			c.Close()
		}
	}()
	time.Sleep(3 * time.Second) // 两条都闲着（握手、hello 的 ACK 都过去了）
	switch variant {
	case "product":
		out, err := exec.Command(`C:\Program Files\MoonSage\service\moonsage.exe`, "killswitch", "on").CombinedOutput()
		fmt.Printf("%s 改规则：moonsage killswitch on：%s %v\n", stamp(), strings.TrimSpace(string(out)), err)
		time.Sleep(2 * time.Second) // 等 moonsaged 把 K 组加上
	default:
		e, err := wfp.Open()
		if err != nil {
			return err
		}
		defer e.Close()
		defer func() { fmt.Printf("%s 撤掉 K 组：%v\n", stamp(), e.ReplaceStatic(winsec.ServiceName, nil)) }()
		if err := e.ReplaceStatic(winsec.ServiceName, k); err != nil {
			return fmt.Errorf("装 K 组：%w", err)
		}
		fmt.Printf("%s 改规则：z9lab 装上 K 组（%s）%d 条\n", stamp(), variant, len(staticIDs(e)))
	}
	time.Sleep(time.Second)
	// A：本机先发
	a, ar := conns["A"], readers["A"]
	res := "照通"
	if _, err := fmt.Fprintf(a, "ping A\n"); err != nil {
		res = "断了（发）：" + errCode(err)
	} else {
		a.SetReadDeadline(time.Now().Add(10 * time.Second))
		if line, err := ar.ReadString('\n'); err != nil {
			res = "断了（收）：" + errCode(err)
		} else {
			res += "：" + strings.TrimSpace(line)
		}
	}
	fmt.Printf("%s A 本机先发：%s\n", stamp(), res)
	// B：对端先发（对端在连上后约 15 秒发）
	b, br := conns["B"], readers["B"]
	b.SetReadDeadline(time.Now().Add(20 * time.Second))
	res = "照通"
	if line, err := br.ReadString('\n'); err != nil {
		res = "断了（收）：" + errCode(err)
	} else if _, err := fmt.Fprintf(b, "pong %s\n", strings.TrimSpace(line)); err != nil {
		res = "断了（回）：" + errCode(err)
	} else {
		res += "：收到 " + strings.TrimSpace(line)
	}
	fmt.Printf("%s B 对端先发：%s\n", stamp(), res)
	time.Sleep(2 * time.Second) // 让 B 的回话发出去
	return nil
}

// dropCrossK2 去掉 K2 交叉的那两条（连接层的到达、接收层的下一跳），就是中 1 以前的 K2。
func dropCrossK2(k []wfp.Filter) []wfp.Filter {
	var keep []wfp.Filter
	for _, f := range k {
		connect := f.Layer == wfp.ConnectV4 || f.Layer == wfp.ConnectV6
		recv := f.Layer == wfp.RecvAcceptV4 || f.Layer == wfp.RecvAcceptV6
		if (connect && strings.HasSuffix(f.Name, "K2 虚拟网卡（到达）")) || (recv && strings.HasSuffix(f.Name, "K2 虚拟网卡（下一跳）")) {
			continue
		}
		keep = append(keep, f)
	}
	return keep
}

// dropLANFor 去掉 ALE 层里放行范围盖住 addr 的那几条 K6（局域网）：实验里让隧道对端只能靠 K2 放。
func dropLANFor(k []wfp.Filter, addr netip.Addr) []wfp.Filter {
	var keep []wfp.Filter
	for _, f := range k {
		if strings.Contains(f.Name, "K6 局域网") {
			for _, c := range f.Conds {
				if c.Field == wfp.RemoteAddr && c.Prefix.Contains(addr) {
					goto skip
				}
			}
		}
		keep = append(keep, f)
	skip:
	}
	return keep
}
