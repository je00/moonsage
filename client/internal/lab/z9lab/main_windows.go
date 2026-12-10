//go:build lab

// z9lab 是 Z9a「开工第一件先测」用的实验小工具（只编 Windows，不进安装包）：在测试机 z9-win 里跑，
// 一件一个子命令，结果打成一行一件事，抄进结果.md。驱动在 docs/client/实测/z9/。
//
//	z9lab whoami                    本进程令牌：用户、Administrators 组（启用、deny-only）、完整性级别、提没提权（第 2 件）
//	z9lab ringbind                  WinRingBind、StdNetBind 各往 127.0.0.1 的 UDP 回显口发一包、收回（第 3 件）
//	z9lab pipe-serve <管道名>       用 ctl.Listen、ctl.Serve 开控制口，回话里写对端认成了谁（第 4 件）
//	z9lab pipe-call <管道名> [cmd]  用 ctl.Call 问一次（cmd 默认 status）
//	z9lab g1 <网段> [网卡名]        把 G、S 两组按这个网段加进 WFP（第 5 件；给了网卡名就按它的 LUID 加转发层的放行；完了用 moonsage wfp-clear 撤）
//	z9lab connect <地址:端口> [本地地址]  TCP 连一次，报错误码（WFP 拦是 WSAEACCES 10013）；给了本地地址就绑在它上面（Z9b 的 G2：绑隧道地址）
//	z9lab ping <地址>               用 internal/ping 的原始 ICMP 套接字 ping 3 次（第 6 件；以 SYSTEM 跑）
//	z9lab job <秒>                  起一个子进程放进作业对象，自己睡这么久；被 taskkill /F 以后看子进程还在不在（WK5）
//	z9lab lab-add [网段]           Z9b D5：往我们的子层加实验用的静态规则：z9lab.exe 以 SYSTEM 跑时硬放行（S1 那样），
//	                                发往网段（默认 10.98.0.0/24）的走非虚拟网卡就拦（G1 那样）
//	z9lab lab-del                   撤掉我们子层里的静态规则（实验的、K 组的）
//	z9lab list                      列我们 provider 下的规则
//	z9lab clear                     撤掉我们 provider 下的全部（同 moonsage wfp-clear，没装 moonsage 时救急用）
//	z9lab appid <路径>              取一个路径的 WFP AppID（文件不在时报什么）
//	z9lab appid-cmp <路径>…         系统给的 AppID 和 wfp.BuildAppID 自己拼的逐字节比（K3 的内核文件不在时靠后者）
//	z9lab listen <端口> <秒>        TCP 在 0.0.0.0:端口 上听这么久，进来一个记一行（Defender 进站那件）
//	z9lab connect-if <网卡> <地址:端口>  绑在这张网卡上（IP_UNICAST_IF）TCP 连一次：躲开 Meta 的 /0，测「直连拦没拦」
//	z9lab expect [手写例外 地址/协议/端口]…  按此刻的输入算应有的 G、S、K 三组（同金样本的函数），一行一条（V1 拿去和 netsh 比）
//	z9lab del <规则名前缀>          删我们 provider 下名字以它开头的第一条规则（V5：5 秒内该补回）
//	z9lab hammer <网卡> <地址:端口> <秒>  每 50 毫秒绑物理网卡直连一次，记连上几次（V10）
//	z9lab hold <网卡> <地址:端口> <次>   连上以后不断，每秒发一次 HEAD 读回话，记第几次开始没回（V17）
//	z9lab p2p <网段> <源地址>       主线 11-19 的「我们的 Wintun」（审查二轮加：前后 ALE 层规则号、注入写失败再交）：接管 MoonSage 那张（awg0），建测试 Wintun「Z9P2P」当 awg1
//	                                （挂 203.0.113.0/24 的路由），三个阶段（还没交、SetP2P 交了、交 0）各列转发层按 LUID 的放行，
//	                                再从绑在源地址（awg0 的地址；awg0 要开弱主机发送）上的套接字连 203.0.113.9:80，数 Z9P2P 收到几个包
//	z9lab fallback [1|2] [秒]       用真的 WFP 起一个断网保护，看退成只拦的那份：1 是内核名单里塞一个坏路径；2 是拒绝带 K2 的，
//	                                退到第 2 档、再放开看换档（审查二轮中 2）；秒是占着控制口让 moonsage killswitch、doctor 读
//	z9lab reauth <new|single|arrival> <ale|fwd|none|install>  审查二轮清单第 2 条：自己装 K 组（single 是中 1 以前的 K2），开三种经 Meta 的长连接，
//	                                闲着时在连接层（ale）或只在转发层（fwd）加一条无关规则，再让指定一头先发，看断不断（reauth_windows.go）
//	z9lab reauthin <product|new|single> <端口>  经隧道进来的连接：对端（GCP 上的 reauthin.py）连进来两条，装上 K 组以后
//	                                本机先发、对端先发各一条，看断不断（reauthin_windows.go）
//	z9lab limited <程序> [参数…]    拼一个受限令牌（管理员组只拒绝、去掉特权、完整性中，同 UAC 下没提权）起这个程序、等它跑完
//	z9lab fwdback                   审查二轮清单第 8 条的替身：两张测试 Wintun（Z9In 当隧道那头、Z9Fwd 当下面的机器那头，都开转发），
//	                                从 Z9In 塞源地址 10.99.0.1 发往 192.168.77.2（局域网）、203.0.113.9（公网）的包，数 Z9Fwd 收到几个
//	z9lab tun <名字> <地址/前缀> <路由> <秒>  建一张测试 Wintun（类型 53），配地址和一条路由，留这么久（V16：代替别人的隧道）
//	Z9c 第一轮审查的探针见 z9c_windows.go：z9c-image、z9c-pipe。
//	Z9d 的子命令见 z9d_*_windows.go：twotun（z9d_twotun）、ifaces、ports、stun、linklocal（z9d_net）、wfphold（z9d_wfphold）；wfpclear 同 clear。
//	z9lab fwd <目的地址> <秒>       造转发（审查 M1）：建一张测试 Wintun「Z9Fwd」（192.168.77.1/24），每秒往里塞一个
//	                                「下面机器」192.168.77.2 发往目的地址 9999 端口的 UDP 包；转发要另外在这张网卡和出口网卡上打开
package main

import (
	"errors"
	"fmt"
	"os"

	"golang.org/x/sys/windows"

	"moonsage/client/internal/ctl"
	"moonsage/client/internal/wfp"
	"moonsage/client/internal/winnet"
	"moonsage/client/internal/winsec"
)

func main() {
	if len(os.Args) < 2 {
		fmt.Fprintln(os.Stderr, "用法见源码文件头")
		os.Exit(2)
	}
	var err error
	switch os.Args[1] {
	case "whoami":
		err = whoami()
	case "ringbind":
		err = ringbind()
	case "pipe-serve":
		err = pipeServe(arg(2, winsecPipe()))
	case "z9c-image":
		err = z9cImage(arg(2, "verge-mihomo.exe"))
	case "z9c-pipe":
		err = z9cPipe()
	case "pipe-call":
		err = pipeCall(arg(2, winsecPipe()), arg(3, "status"))
	case "g1":
		err = g1(arg(2, ""))
	case "connect":
		err = connect(arg(2, ""), arg(3, ""))
	case "ping":
		err = pingIt(arg(2, ""))
	case "job":
		err = job(arg(2, "60"))
	case "fwd":
		err = fwd(arg(2, "10.99.0.9"), arg(3, "20"))
	case "lab-add":
		err = labAdd(arg(2, "10.98.0.0/24"))
	case "lab-del":
		err = withEngine(func(e *wfp.Engine) error { return e.ReplaceStatic(winsec.ServiceName, nil) })
	case "list":
		err = withEngine(func(e *wfp.Engine) error {
			l, err := e.List()
			for _, f := range l {
				fmt.Printf("%d persistent=%v %s\n", f.ID, f.Persistent, f.Key())
			}
			return err
		})
	case "clear", "wfpclear": // wfpclear 是 Z9d 的驱动里的叫法
		err = withEngine(func(e *wfp.Engine) error { return e.Clear() })
	case "appid":
		err = withEngine(func(e *wfp.Engine) error {
			return e.ReplaceStatic(winsec.ServiceName, []wfp.Filter{{Name: "MoonSage Lab appid", Layer: wfp.ConnectV4, Weight: 1,
				Conds:  []wfp.Cond{{Field: wfp.AppID, Match: wfp.Equal, Path: arg(2, "")}, {Field: wfp.UserID, Match: wfp.Equal, SDDL: winsec.MatchSDDL(winsec.SIDSystem)}},
				Action: wfp.Permit}})
		})
	case "appid-cmp":
		for _, p := range os.Args[2:] {
			sys, err := wfp.SystemAppID(p)
			own, err2 := wfp.BuildAppID(p)
			fmt.Printf("%s：一样=%v（系统 %d 字节 %v；自己拼 %d 字节 %v）\n", p, err == nil && err2 == nil && string(sys) == string(own), len(sys), err, len(own), err2)
		}
	case "connect-if":
		err = connectIf(arg(2, ""), arg(3, ""))
	case "expect":
		err = expect(os.Args[2:])
	case "del":
		err = delRule(arg(2, "MoonSage K8"))
	case "hammer":
		err = hammer(arg(2, ""), arg(3, ""), arg(4, "10"))
	case "hold":
		err = hold(arg(2, ""), arg(3, ""), arg(4, "30"))
	case "p2p":
		err = p2p(arg(2, "10.99.0.0/24"), arg(3, "10.99.0.2"))
	case "fallback":
		err = fallback(arg(2, "1"), arg(3, "0"))
	case "limited":
		err = limited(os.Args[2:])
	case "fwdback":
		err = fwdback()
	case "reauthin":
		err = reauthin(arg(2, "product"), arg(3, "9566"))
	case "reauth":
		err = reauth(arg(2, "new"), arg(3, "ale"))
	case "tun":
		err = testTun(arg(2, "Z9Awg"), arg(3, "10.99.0.129/25"), arg(4, "10.99.0.128/25"), arg(5, "60"))
	case "listen":
		err = listen(arg(2, "9555"), arg(3, "60"))
	case "wfphold":
		err = wfpHold(arg(2, "30"))
	case "twotun":
		err = twotun(arg(2, "p32"), arg(3, "") == "hold")
	case "ifaces":
		err = ifaces()
	case "ports":
		err = ports(arg(2, "41000"), arg(3, "41999"), arg(4, ""))
	case "stun":
		err = stun(arg(2, ""), os.Args[min(3, len(os.Args)):])
	case "linklocal":
		err = linklocal(arg(2, ""), arg(3, "0"), arg(4, ""))
	default:
		err = errors.New("不认识的子命令")
	}
	if err != nil {
		fmt.Println("错：", err)
		os.Exit(1)
	}
}

func arg(i int, def string) string {
	if len(os.Args) > i {
		return os.Args[i]
	}
	return def
}

func winsecPipe() string { return ctl.DefaultSocket }

// luidArg：g1 的第三个参数是某张网卡的名字，按它的 LUID 加转发层的放行（不给就只有拦）。
func luidArg() uint64 {
	if len(os.Args) < 4 {
		return 0
	}
	l, err := winnet.LUIDOf(os.Args[3])
	if err != nil {
		fmt.Println("找不到网卡：", err)
		return 0
	}
	return uint64(l)
}

func errCode(err error) string {
	var errno windows.Errno
	if errors.As(err, &errno) {
		return fmt.Sprintf("错误码 %d", uint32(errno))
	}
	return err.Error()
}
