package daemon

import (
	"context"
	"errors"
	"net"
	"net/netip"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"time"

	"github.com/amnezia-vpn/amneziawg-go/conn"
	"github.com/amnezia-vpn/amneziawg-go/tun"

	"moonsage/client/internal/awgemb"
	"moonsage/client/internal/direct"
	"moonsage/client/internal/direct/punch"
)

// awg1Src 是建 awg1 要的、平台各有不同的几样：awg0 的配置从哪读、打洞套接字怎么开、网卡怎么配、网卡怎么建。
type awg1Src struct {
	conf   string                                         // awg0 的配置（报错用；read 是 nil 时照它读文件）
	read   func() ([]byte, error)                         // nil：读 conf 这个文件
	open   func(netip.Addr) (*net.UDPConn, error)         // nil：punch.Listen（本机网络空间）
	net    awgemb.PeersNet                                // nil：awg1Net(c)
	newTUN func(name string, mtu int) (tun.Device, error) // nil：tun.CreateTUN（Windows 上要另一个固定 GUID）
}

// awg1ConfPath 是 awg0 的配置在哪（macOS、普通 Linux、NAS）。
func awg1ConfPath(c Config, goos string) (string, error) {
	if c.AWGConf != "" {
		return c.AWGConf, nil
	}
	if goos == "darwin" || goos == "windows" {
		return "", errors.New("配置里没有 awg_conf，取不到主隧道的密钥")
	}
	q := c.AWGQuick
	if q == "" {
		q = c.Interface
	}
	if q == "" {
		q = "awg0"
	}
	if strings.Contains(q, "/") {
		return q, nil
	}
	return "/etc/amnezia/amneziawg/" + q + ".conf", nil // awg-quick 照名字找配置的地方（112）
}

// newAwg1 是建直连网卡的函数（交给 direct.Runner：名单不空时才调）。收发层是 punch（D2）：每一对的打洞套接字、
// 带令牌验路都在它那里，awg1 往哪发只由它验过的路定（I7）。
// 本机地址 me 由 direct 给（档案的 awg.address，名单也照它核）：网卡和过滤层用同一个（Z13c 审查低 6），awg0 的配置里
// 写的不是它就不建。
func newAwg1(c Config, log func(string), hooks p2pHooks) func(s direct.Self) (direct.Awg1, error) {
	return func(s direct.Self) (direct.Awg1, error) {
		src, err := awg1Source(c, runtime.GOOS)
		if err != nil {
			return nil, err
		}
		if src.net == nil {
			src.net = awg1Net(c)
		}
		a, err := buildAwg1(src, s, log, hooks)
		if err != nil {
			return nil, err
		}
		return a, nil
	}
}

// buildAwg1 照 src 建 awg1（不分平台：读 awg0 的配置、建 TUN、配网卡都从 src 来，题里换掉）。次序：
//   - 建网卡、配地址（Peers.Up，Windows 上两项弱主机设置回读对了才算配好）；
//   - 平台要跟着办的（hooks.up，Windows：LUID 交给 WFP 转发层，方案 D6）。没办成就不建：hooks.down、拆网卡、回错，Runner 照旧
//     经 VPS、Awg1Retry 后再试（主线 11-19：交成之前直连的包在转发层就丢，不留黑洞）；
//   - 回给 Runner 以后它才配对端、加 /32（发第一个直连包）。
//
// 拆（Close）反过来：先 hooks.down（Windows：撤 /32、LUID 交 0），再删网卡。
func buildAwg1(src awg1Src, s direct.Self, log func(string), hooks p2pHooks) (*awg1Dev, error) {
	me := s.Address
	// 收发层只认过了 D14 那道筛子的来源（伪造成 8.8.8.8:53 这类的 ping 一个都不回，Z13d 审查中 1）
	a := &awg1Dev{b: punch.New(punch.Config{Log: log, SourceOK: direct.SourceOK(s), Open: src.open})}
	a.p = &awgemb.Peers{Iface: awg1Iface, Conf: src.conf, Read: src.read, Address: me, Net: src.net, Log: log, NewTUN: src.newTUN,
		NewBind: func() conn.Bind { return a.b },
		Wrap:    func(d tun.Device) tun.Device { a.f = direct.NewFilter(d, me); return a.f }}
	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()
	if err := a.p.Up(ctx); err != nil {
		a.b.Shutdown()
		return nil, err
	}
	if hooks.up != nil && !hooks.up(a.p.Name()) {
		if hooks.down != nil {
			hooks.down()
		}
		a.p.Close()
		a.b.Shutdown()
		return nil, errors.New("直连网卡的 LUID 交不上 WFP 的转发层（方案 D6）")
	}
	a.down = hooks.down
	// 打洞包、探测补满到 awg1 上最大的 AWG 包（数据包：16 字节头 + MTU + 16 字节校验，加 S4）：小包能过、大包被丢的路不当通
	// （Z13d 审查低 6）
	a.b.SetBigLen(a.p.MaxPacket())
	return a, nil
}

type awg1Dev struct {
	p    *awgemb.Peers
	f    *direct.Filter
	b    *punch.Bind
	down func() // 拆之前平台要办的（p2pHooks.down），可以是 nil
}

// SetPeers 配上路验过的对端（在握手、在用的，I4）。先换过滤层、再换 AWG 的对端：撤的那一台，过滤层先不放它的包；
// 加的那一台，AWG 还没配上它时本来就没有它的包。
func (a *awg1Dev) SetPeers(ps []direct.Peer) error {
	addrs := make([]netip.Addr, 0, len(ps))
	confs := make([]awgemb.PeerConf, 0, len(ps))
	for _, p := range ps {
		addrs = append(addrs, p.Address)
		confs = append(confs, awgemb.PeerConf{PublicKey: p.PublicKey, Address: p.Address, Keepalive: p.Keepalive})
	}
	a.f.SetPeers(addrs)
	return a.p.SetPeers(confs)
}

func (a *awg1Dev) Handshake(p direct.Peer) time.Time { return a.p.Handshake(p.PublicKey) }
func (a *awg1Dev) Paths() direct.Paths               { return a.b }

// Close 拆网卡、关所有打洞套接字；拆之前先办平台的（Windows：撤 /32、LUID 交 0，方案 D6）。Runner 在锁外调（审查低 2）。
func (a *awg1Dev) Close() {
	if a.down != nil {
		a.down()
	}
	a.p.Close()
	a.b.Shutdown()
}

func (a *awg1Dev) Name() string { return a.p.Name() }

// looseKeeper 是交给 direct.Runner 的 Keep（Linux，path 是 awg0 的 rp_filter）：awg1 建着时把 awg0 那张网卡的 rp_filter 设成 2（宽松），
// 拆了改回原来的（I3，主线 11-18）。为什么：对端的 /32 指向 awg1 以后，对端经 VPS 发来的包从 awg0 进来，生效的 rp_filter 是
// all 和网卡里大的那个；Debian 默认 all=1（严格），这些包全被内核丢掉，两头不同步时就单向不通（Z13d 实验台 11-18 实测）。
// 宽松照样挡路由表里到不了的源；awg0 进来的包本来要过 AWG 的 allowed-ips。名单为空、没有 awg1 时 awg0 一点不变（I2）。
//
// 改之前的值连同开机号（boot_id）和 awg0 的网卡号记在 origFile（状态目录，0600），这个标记就是「是我改的」：
//   - 没有 awg1、有标记、开机号和网卡号都对得上：值是 2 就改回原值，删标记；
//   - 重启过、awg0 已经不是原来那张了（被 awg-quick 重建过）：新网卡的值是它自己的，不碰，删标记；
//   - 标记读不懂（原值不是 0、1、2）：记一行、删标记、不碰值；没有标记不碰。
//
// awg0 被 awg-quick 重建以后，awg1 还建着就照新网卡补上，标记换成新网卡的原值和网卡号；补上记一行日志，同样的不刷屏。
// 只动 awg0 这一张，all 和别的网卡不碰（主线 11-18）。ident 给出此刻的开机号和 awg0 的网卡号（测试换掉它）。
func looseKeeper(path, origFile, iface string, ident func() (boot, ifindex string), log func(string)) func(bool) {
	last := "" // 上一行日志：同样的情况不刷屏
	note := func(s string) {
		if s != last {
			log(s)
			last = s
		}
	}
	type mark struct{ orig, boot, ifindex string }
	read := func() (m mark, have, ok bool) {
		b, err := os.ReadFile(origFile)
		if err != nil {
			return m, false, false
		}
		for _, f := range strings.Fields(string(b)) {
			k, v, _ := strings.Cut(f, "=")
			switch k {
			case "orig":
				m.orig = v
			case "boot":
				m.boot = v
			case "ifindex":
				m.ifindex = v
			}
		}
		return m, true, (m.orig == "0" || m.orig == "1" || m.orig == "2") && m.boot != "" && m.ifindex != ""
	}
	return func(on bool) {
		cur, err := os.ReadFile(path)
		if err != nil {
			return // awg0 此刻不在（重建中）：下一步再核
		}
		v := strings.TrimSpace(string(cur))
		boot, idx := ident()
		m, have, ok := read()
		if have && !ok {
			note("「是我改的」标记 " + origFile + " 读不懂，删掉，不碰 " + iface + " 的 rp_filter")
			os.Remove(origFile)
			have = false
		}
		same := have && m.boot == boot && m.ifindex == idx
		switch {
		case on && v != "2":
			if !same { // 头一回、或 awg0 重建过、重启过：这张网卡此刻的值就是它原来的
				if boot == "" || idx == "" {
					note("读不到开机号、" + iface + " 的网卡号，不改它的 rp_filter：直连两头不同步的那几秒可能单向不通")
					return
				}
				if err := writeMark(origFile, "orig="+v+" boot="+boot+" ifindex="+idx+"\n"); err != nil {
					note("记不下 " + iface + " 原来的 rp_filter（" + err.Error() + "），不改它：直连两头不同步的那几秒可能单向不通")
					return
				}
			}
			if err := os.WriteFile(path, []byte("2"), 0o644); err != nil {
				note("设不了 " + iface + " 的 rp_filter（" + err.Error() + "）：直连两头不同步的那几秒可能单向不通")
				return
			}
			if !have {
				note("直连网卡建着：" + iface + " 的 rp_filter 从 " + v + " 设成 2（宽松），两头不同步时经 VPS 来的包也收（I3）；拆了改回 " + v)
			} else {
				note(iface + " 的 rp_filter 回到了 " + v + "（网卡重建过），直连网卡还建着，补回 2")
			}
		case !on && have && !same:
			note("重启过、或 " + iface + " 已经不是原来那张网卡：不照标记改回 rp_filter，标记删掉")
			os.Remove(origFile)
		case !on && have:
			if v == "2" {
				if err := os.WriteFile(path, []byte(m.orig), 0o644); err != nil {
					note("改不回 " + iface + " 的 rp_filter（" + err.Error() + "），下一步再试")
					return
				}
				note("直连网卡拆了：" + iface + " 的 rp_filter 改回 " + m.orig)
			}
			os.Remove(origFile)
		}
	}
}

// writeMark 先写同目录的临时文件（0600）再改名：写到一半被杀、磁盘满时，原来的标记还在或者没有，不会留半截（复审低 6）。
func writeMark(path, content string) error {
	f, err := os.CreateTemp(filepath.Dir(path), "."+filepath.Base(path)+".*.tmp")
	if err != nil {
		return err
	}
	tmp := f.Name()
	_, err = f.WriteString(content)
	if cerr := f.Close(); err == nil {
		err = cerr
	}
	if err == nil {
		err = os.Chmod(tmp, 0o600)
	}
	if err == nil {
		err = os.Rename(tmp, path)
	}
	if err != nil {
		os.Remove(tmp)
	}
	return err
}
