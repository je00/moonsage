//go:build lab

// 重新授权（审查二轮清单第 2 条）：z9lab 自己装 K 组，开经 Meta 的长连接，闲着时改一次规则，看已有连接断不断。

package main

import (
	"bufio"
	"fmt"
	"io"
	"net"
	"net/netip"
	"strings"
	"sync/atomic"
	"time"

	"moonsage/client/internal/killswitch"
	"moonsage/client/internal/wfp"
	"moonsage/client/internal/winpaths"
	"moonsage/client/internal/winsec"
)

// reauth <new|single|arrival> <ale|fwd|none|install>：K 组照 expect 那样算（内核名单、此刻的虚拟网卡），z9lab 自己装（ReplaceStatic）。
//   - new 是现在的 K2（每层两条：本机 53 且下一跳 53；本机 53 且到达 53）；single 去掉连接层的「到达」、接收层的「下一跳」，
//     就是中 1 以前的 K2（对照组）；arrival 反过来（连接层只看到达、接收层只看下一跳），看重新授权时另一组字段在不在。
//   - 三种经 Meta 的连接（不绑网卡，走 Meta 的路由）：
//     客户端先发：1.1.1.1:80 保活，HEAD 一次读完回话、闲着；改完规则由本机再发一次 HEAD。
//     服务器先发：httpbingo.org 的 /delay/10，请求发出去以后闲着，改完规则第一个包是服务器的回话。
//     一直在下：阿里云镜像的 ls-lR.gz，慢慢读（约 160 KB/s），改规则时两头都在动。
//   - 改规则：ale 在连接层加一条无关的（UDP 远端 9 端口放行）；fwd 只在转发层加一条（目的 203.0.113.0/24 放行）；none 不改。
//     按 Key 换，只加这一条：报改前改后 K 组规则号有几个变了。install 是连接在没有 K 组时开好，改规则就是把 K 组装上（同 V17：
//     装上那一刻已有连接要重新授权，K8 会拦下对不上的）。
//
// moonsaged 的断网保护要先关（不然 5 秒一核会换回它自己那份）；内核替身要以 SYSTEM 跑着（core.ps1 start，K3 认它）。
// 完了撤掉（静态规则一条不留）。打出来的「规则 号 名字」给驱动脚本对 netsh wfp capture 里丢包的规则号。
func reauth(variant, trigger string) error {
	l := winpaths.Default()
	apps := []string{winpaths.Join(l.Cores(), "verge-mihomo.exe")}
	tun, err := killswitch.NewWinSys(apps).Tunnels()
	if err != nil {
		return err
	}
	k, err := killswitch.WFPRules(killswitch.Input{CoreApps: apps, Extra: tun})
	if err != nil {
		return err
	}
	if variant == "single" || variant == "arrival" {
		drop := [2]string{"K2 虚拟网卡（到达）", "K2 虚拟网卡（下一跳）"} // 连接层去掉的、接收层去掉的
		if variant == "arrival" {
			drop[0], drop[1] = drop[1], drop[0]
		}
		var keep []wfp.Filter
		for _, f := range k {
			connect := f.Layer == wfp.ConnectV4 || f.Layer == wfp.ConnectV6
			if (connect && strings.HasSuffix(f.Name, drop[0])) || ((f.Layer == wfp.RecvAcceptV4 || f.Layer == wfp.RecvAcceptV6) && strings.HasSuffix(f.Name, drop[1])) {
				continue
			}
			keep = append(keep, f)
		}
		k = keep
	}
	// 名字先解析好（K 组装上以后 DNS 只能经 Meta，这里不想让解析掺进来）
	echo, err := net.LookupHost("httpbingo.org")
	if err != nil {
		return err
	}
	mirror, err := net.LookupHost("mirrors.aliyun.com")
	if err != nil {
		return err
	}
	e, err := wfp.Open()
	if err != nil {
		return err
	}
	defer e.Close()
	defer func() {
		err := e.ReplaceStatic(winsec.ServiceName, nil)
		fmt.Printf("%s 撤掉 K 组：%v\n", stamp(), err)
	}()
	install := func() (map[uint64]string, error) {
		if err := e.ReplaceStatic(winsec.ServiceName, k); err != nil {
			return nil, fmt.Errorf("装 K 组：%w", err)
		}
		ids := staticIDs(e)
		for id, name := range ids {
			fmt.Printf("规则 %d %s\n", id, name)
		}
		fmt.Printf("%s 装上 K 组（%s）%d 条；目标 1.1.1.1 %s %s\n", stamp(), variant, len(ids), echo[0], mirror[0])
		return ids, nil
	}
	var before map[uint64]string
	if trigger != "install" {
		if before, err = install(); err != nil {
			return err
		}
	}

	// 客户端先发
	cf, err := net.DialTimeout("tcp", "1.1.1.1:80", 5*time.Second)
	if err != nil {
		return fmt.Errorf("连 1.1.1.1:80：%w", err)
	}
	defer cf.Close()
	cfr := bufio.NewReader(cf)
	if err := head(cf, cfr); err != nil {
		return fmt.Errorf("1.1.1.1 第一次 HEAD：%w", err)
	}
	// 服务器先发
	sf, err := net.DialTimeout("tcp", echo[0]+":80", 5*time.Second)
	if err != nil {
		return fmt.Errorf("连 httpbingo：%w", err)
	}
	defer sf.Close()
	if _, err := io.WriteString(sf, "GET /delay/10 HTTP/1.1\r\nHost: httpbingo.org\r\nUser-Agent: curl/8.9.1\r\nAccept: */*\r\nConnection: close\r\n\r\n"); err != nil {
		return err
	}
	sent := time.Now()
	// 一直在下
	st, err := net.DialTimeout("tcp", mirror[0]+":80", 5*time.Second)
	if err != nil {
		return fmt.Errorf("连镜像：%w", err)
	}
	defer st.Close()
	if _, err := io.WriteString(st, "GET /debian/ls-lR.gz HTTP/1.1\r\nHost: mirrors.aliyun.com\r\nUser-Agent: curl/8.9.1\r\nAccept: */*\r\nConnection: close\r\n\r\n"); err != nil {
		return err
	}
	st.SetReadDeadline(time.Now().Add(10 * time.Second))
	str := bufio.NewReader(st)
	status, err := str.ReadString('\n')
	if err != nil {
		return fmt.Errorf("镜像回话：%w", err)
	}
	fmt.Printf("%s 镜像回话：%s\n", stamp(), strings.TrimSpace(status))
	var got atomic.Int64
	var stErr atomic.Value
	go func() {
		buf := make([]byte, 16<<10)
		for {
			st.SetReadDeadline(time.Now().Add(15 * time.Second))
			n, err := str.Read(buf)
			got.Add(int64(n))
			if err != nil {
				stErr.Store(err.Error())
				return
			}
			time.Sleep(100 * time.Millisecond)
		}
	}()
	fmt.Printf("%s 三条连上了：本地 %s、%s、%s（应是 Meta 的地址）\n", stamp(), cf.LocalAddr(), sf.LocalAddr(), st.LocalAddr())

	time.Sleep(3 * time.Second) // 1.1.1.1 那条闲着、httpbingo 在等回话
	b0 := got.Load()
	switch trigger {
	case "install":
		if _, err := install(); err != nil {
			return err
		}
	case "ale", "fwd":
		extra := wfp.Filter{Name: "MoonSage Lab 触发", Layer: wfp.ConnectV4, Weight: 1, Action: wfp.Permit,
			Conds: []wfp.Cond{{Field: wfp.Protocol, Match: wfp.Equal, Num: 17}, {Field: wfp.RemotePort, Match: wfp.Equal, Num: 9}}}
		if trigger == "fwd" {
			extra = wfp.Filter{Name: "MoonSage Lab 触发", Layer: wfp.ForwardV4, Weight: 1, Action: wfp.Permit,
				Conds: []wfp.Cond{{Field: wfp.DestAddr, Match: wfp.Equal, Prefix: netip.MustParsePrefix("203.0.113.0/24")}}}
		}
		if err := e.ReplaceStatic(winsec.ServiceName, append(append([]wfp.Filter{}, k...), extra)); err != nil {
			return fmt.Errorf("改规则：%w", err)
		}
		after := staticIDs(e)
		changed := 0
		for id := range before {
			if _, ok := after[id]; !ok {
				changed++
			}
		}
		fmt.Printf("%s 改了规则（%s）：原来的 %d 条里规则号变了的 %d 条，现在 %d 条\n", stamp(), trigger, len(before), changed, len(after))
	default:
		fmt.Printf("%s 不改规则\n", stamp())
	}

	time.Sleep(time.Second)
	cfRes := "照通"
	if err := head(cf, cfr); err != nil {
		cfRes = "断了：" + errCode(err)
	}
	fmt.Printf("%s 客户端先发（1.1.1.1 再 HEAD）：%s\n", stamp(), cfRes)
	sf.SetReadDeadline(sent.Add(25 * time.Second))
	line, err := bufio.NewReader(sf).ReadString('\n')
	sfRes := "照通：" + strings.TrimSpace(line)
	if err != nil {
		sfRes = "断了：" + errCode(err)
	}
	fmt.Printf("%s 服务器先发（httpbingo 等了 %.1f 秒的回话）：%s\n", stamp(), time.Since(sent).Seconds(), sfRes)
	time.Sleep(3 * time.Second)
	b1 := got.Load()
	stRes := "照通"
	if v := stErr.Load(); v != nil && b1 == b0 {
		stRes = "断了：" + v.(string)
	} else if v != nil {
		stRes = "收完或出错：" + v.(string)
	}
	fmt.Printf("%s 一直在下（镜像）：改规则前收了 %d 字节，之后又收了 %d 字节；%s\n", stamp(), b0, b1-b0, stRes)
	return nil
}

// head 在保活的连接上发一次 HEAD，读到回话头结束（10 秒）。
func head(c net.Conn, r *bufio.Reader) error {
	if _, err := io.WriteString(c, "HEAD / HTTP/1.1\r\nHost: 1.1.1.1\r\nConnection: keep-alive\r\n\r\n"); err != nil {
		return err
	}
	c.SetReadDeadline(time.Now().Add(10 * time.Second))
	for {
		line, err := r.ReadString('\n')
		if err != nil {
			return err
		}
		if line == "\r\n" {
			return nil
		}
	}
}

// staticIDs 是我们 provider 下的静态规则：规则号 → 名字。
func staticIDs(e *wfp.Engine) map[uint64]string {
	l, _ := e.List()
	out := map[uint64]string{}
	for _, f := range l {
		if !f.Persistent {
			out[f.ID] = f.Key()
		}
	}
	return out
}

func stamp() string { return time.Now().Format("15:04:05.000") }
