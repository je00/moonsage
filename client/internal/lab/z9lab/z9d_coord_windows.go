//go:build lab

package main

// Z9d 的探针：B3（已经开着的套接字跟不跟 /32 走）、协调口认入口网卡（IP_PKTINFO），挂在 twotun 那个实验台上。

import (
	"fmt"
	"net"
	"net/netip"
	"sort"
	"strings"
	"time"

	"github.com/amnezia-vpn/amneziawg-go/tun/tuntest"

	"moonsage/client/internal/winipcfg"
	"moonsage/client/internal/winudp"
)

// b3（主线 11-19 要两个方向都核）：两个一直开着的 UDP 套接字，u9 绑 10.77.0.2 没连、u10 连着 B:10。
// 依次：没有 /32、加 /32、撤 /32、再加 /32、拆掉 A1（整张网卡没了，同 I4 拆 awg1）；每次两个各发 3 个，看 B 从哪张收到。
// 要的：没有 /32 走 B0，有 /32 走 B1，A1 拆了回 B0、不卡在没了的网卡上。
func (w *labWorld) b3(l1 winipcfg.LUID) int {
	fmt.Println("B3 已经开着的套接字跟不跟 /32 走：")
	u9, err := net.ListenUDP("udp4", net.UDPAddrFromAddrPort(netip.AddrPortFrom(labA, 0)))
	if err != nil {
		fmt.Println("  开不了 u9：", err)
		return 1
	}
	defer u9.Close()
	u10, err := net.DialUDP("udp4", net.UDPAddrFromAddrPort(netip.AddrPortFrom(labA, 0)), net.UDPAddrFromAddrPort(netip.AddrPortFrom(labB, 10)))
	if err != nil {
		fmt.Println("  开不了 u10：", err)
		return 1
	}
	defer u10.Close()
	bad := 0
	shot := func(what, want string) {
		w.mu.Lock()
		w.seen = map[string]int{}
		w.mu.Unlock()
		var errs []string
		for i := 0; i < 3; i++ {
			if _, err := u9.WriteToUDPAddrPort([]byte("b3"), netip.AddrPortFrom(labB, 9)); err != nil {
				errs = append(errs, "u9 "+err.Error())
			}
			if _, err := u10.Write([]byte("b3")); err != nil {
				errs = append(errs, "u10 "+err.Error())
			}
		}
		time.Sleep(500 * time.Millisecond)
		w.mu.Lock()
		var saw []string
		ok := w.seen[want+" UDP→9 10.77.0.2"] == 3 && w.seen[want+" UDP→10 10.77.0.2"] == 3
		for k, n := range w.seen {
			if strings.Contains(k, " UDP→") {
				saw = append(saw, fmt.Sprintf("%s×%d", k, n))
			}
		}
		w.mu.Unlock()
		sort.Strings(saw)
		mark := "符合"
		if !ok {
			mark, bad = "不符", bad+1
		}
		fmt.Printf("  %-12s 要走 %s：B 收到 [%s] 发送报错 %v  %s\n", what, want, strings.Join(saw, ","), errs, mark)
	}
	labDirect(l1, false)
	shot("没有 /32", "B0")
	labDirect(l1, true)
	shot("加了 /32", "B1")
	labDirect(l1, false)
	shot("撤了 /32", "B0")
	labDirect(l1, true)
	shot("又加 /32", "B1")
	w.devs[2].Close() // A1 那个设备连网卡一起关掉（指向它的 /32 跟着没了）
	time.Sleep(time.Second)
	shot("拆了 A1", "B0")
	return bad
}

// pktinfo：绑在 10.77.0.2:52100 上、开了 IP_PKTINFO 的套接字，收 B 经 H（从 A0 进来）、B 直连（从 A1 进来）、本机回环发来的
// 各一个 UDP 包，看认成哪张网卡。要的是 Z13A0、Z13A1、回环（协调口按名字比，回环的丢）。
func (w *labWorld) pktinfo(l1 winipcfg.LUID) error {
	c, err := winudp.ListenPktInfo(labCoor)
	if err != nil {
		return err
	}
	defer c.Close()
	labDirect(l1, false)
	type got struct {
		from netip.AddrPort
		idx  int
		text string
	}
	ch := make(chan got, 8)
	go func() {
		buf := make([]byte, 2048)
		for {
			n, from, idx, err := c.ReadFrom(buf)
			if err != nil {
				return
			}
			ch <- got{from, idx, string(buf[:n])}
		}
	}()
	send := func(via *tuntest.ChannelTUN, text string) {
		via.Outbound <- udpPacket(labB.As4(), labA.As4(), 40000, labCoor.Port(), []byte(text))
	}
	want := map[string]string{"经H": "Z13A0", "直连": "Z13A1", "回环": "回环"}
	send(w.tB0, "经H")
	send(w.tB1, "直连")
	if lc, err := net.DialUDP("udp4", nil, net.UDPAddrFromAddrPort(labCoor)); err == nil {
		lc.Write([]byte("回环"))
		lc.Close()
	}
	bad := 0
	seen := map[string]bool{}
	for deadline := time.After(3 * time.Second); len(seen) < 3; {
		select {
		case g := <-ch:
			name := "认不出"
			if ifi, err := net.InterfaceByIndex(g.idx); err == nil {
				name = ifi.Name
				if ifi.Flags&net.FlagLoopback != 0 {
					name = "回环"
				}
			}
			mark := "符合"
			if want[g.text] != name {
				mark = "不符"
				bad++
			}
			seen[g.text] = true
			fmt.Printf("  协调口收到「%s」：来源 %s，网卡号 %d（%s）  %s\n", g.text, g.from, g.idx, name, mark)
		case <-deadline:
			for k := range want {
				if !seen[k] {
					fmt.Printf("  协调口没收到「%s」  不符\n", k)
					bad++
				}
			}
			seen = map[string]bool{"": true, "x": true, "y": true}
		}
	}
	if bad > 0 {
		return fmt.Errorf("%d 个包认得不对", bad)
	}
	return nil
}
