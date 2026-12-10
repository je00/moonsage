package awgemb

import (
	"context"
	"encoding/hex"
	"errors"
	"fmt"
	"net/netip"
	"os"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/amnezia-vpn/amneziawg-go/conn"
	"github.com/amnezia-vpn/amneziawg-go/device"
	"github.com/amnezia-vpn/amneziawg-go/tun"

	"moonsage/client/internal/awgconf"
)

// PeersNet 给直连网卡配地址（macOS 是 macnet，Linux 另有一份）；routes 总是空的：直连网卡不加路由（Z13c）。
type PeersNet interface {
	Configure(ctx context.Context, iface string, addr netip.Prefix, mtu int, routes []netip.Prefix) error
}

// PeerConf 是直连网卡上的一个对端：钥匙和它的隧道地址（allowed-ips 只放这个 /32，I3）。
type PeerConf struct {
	PublicKey [32]byte
	Address   netip.Addr
	// Keepalive：开 25 秒保活。新配上、又开着保活的对端，AWG 马上发一个保活、发起握手；关着的只应答对方发起的握手。
	// 两头同时发起握手会互相盖掉（见 direct 的 planPairsLocked），所以握上手之前只让一头开。
	Keepalive bool
}

// Peers 是第二张网卡 awg1（打洞直连，方案 D1、D2、D10）：在本进程里跑的 amneziawg-go，进程没了它就没了（I6）。
//   - 私钥、混淆参数、地址、MTU 都照 awg0 的配置（Conf，只读不写）；不另存配置文件；
//   - 只给网卡配和 awg0 同一个 /32 地址，不加路由（发往对端走哪张网卡由直连那边加删主机路由，Z13d）；
//   - 对端在运行时配：只放钥匙和 /32，没有 PSK（D10）；endpoint 只写对端的隧道地址（端口 0），是给收发层认对端的名字，
//     真去处由收发层（punch.Bind，NewBind）照验过的路定；保活 25 秒（D7），新配上的对端马上发一个保活、握手。
type Peers struct {
	Iface   string                                         // Linux 是固定名字，macOS 写 utun（系统挑号）
	Conf    string                                         // awg0 的配置
	Read    func() ([]byte, error)                         // 不是 nil 时照它读 awg0 的配置（NAS：在 awg 容器里读进内存），Conf 只用来报错
	Address netip.Addr                                     // 本机隧道地址（档案的）：awg0 的配置里写的不是它就不建（Z13c 审查低 6）
	Net     PeersNet                                       // nil：不配地址（测试）
	Wrap    func(tun.Device) tun.Device                    // 包住 TUN 的过滤层（direct.Filter，I8）
	NewTUN  func(name string, mtu int) (tun.Device, error) // 默认是真的 TUN
	NewBind func() conn.Bind                               // 收发层，必须给：直连网卡不用默认的（那个会开套接字）
	Log     func(string)

	mu   sync.Mutex
	dev  *device.Device
	name string
	errs errLog
	have map[[32]byte]PeerConf // 此刻配着的对端
	mtu  int
	s4   int
}

// MaxPacket 是网卡起来以后，往外发的 AWG 数据包最长多少字节（UDP 负载）：16 字节头 + MTU + 16 字节校验，混淆参数 S4
// 不是 0 时前面再补这么多字节的垃圾（照 awg0 的配置）。没起来是 0。
func (p *Peers) MaxPacket() int {
	p.mu.Lock()
	defer p.mu.Unlock()
	if p.mtu == 0 {
		return 0
	}
	return p.mtu + 32 + p.s4
}

func (p *Peers) log(s string) {
	if p.Log != nil {
		p.Log(s)
	}
}

// Up 建网卡、配地址。已经起了不再起。
func (p *Peers) Up(ctx context.Context) error {
	p.mu.Lock()
	defer p.mu.Unlock()
	if p.dev != nil {
		return nil
	}
	if p.NewBind == nil {
		return errors.New("直连网卡没给收发层")
	}
	read := p.Read
	if read == nil {
		read = func() ([]byte, error) { return os.ReadFile(p.Conf) }
	}
	b, err := read()
	if err != nil {
		return fmt.Errorf("读不了 awg0 的配置 %s：%w", p.Conf, err)
	}
	c, err := awgconf.Parse(b)
	if err != nil {
		return fmt.Errorf("awg0 的配置 %s：%w", p.Conf, err)
	}
	priv, err := keyHex("PrivateKey", c.Get("Interface.PrivateKey"))
	if err != nil {
		return err
	}
	addr, err := netip.ParsePrefix(c.Get("Interface.Address"))
	if err != nil || !addr.Addr().Is4() {
		return errors.New("awg0 的 Address 不是 IPv4 地址/前缀")
	}
	if p.Address.IsValid() && addr.Addr() != p.Address {
		return fmt.Errorf("awg0 的配置里本机地址是 %s，档案里是 %s：对不上，不建直连网卡", addr.Addr(), p.Address)
	}
	addr = netip.PrefixFrom(addr.Addr(), 32)
	mtu := DefaultMTU
	if m := c.Get("Interface.MTU"); m != "" {
		if mtu, err = strconv.Atoi(m); err != nil || mtu < 576 || mtu > 9000 {
			return fmt.Errorf("awg0 的 MTU %q 不对", m)
		}
	}
	var u strings.Builder
	fmt.Fprintf(&u, "private_key=%s\nlisten_port=0\n", priv)
	for _, o := range obfuscation {
		if v := c.Get("Interface." + o[0]); v != "" {
			fmt.Fprintf(&u, "%s=%s\n", o[1], v)
		}
	}
	newTUN := p.NewTUN
	if newTUN == nil {
		newTUN = tun.CreateTUN
	}
	p.mtu, p.s4 = mtu, 0
	if v := c.Get("Interface.S4"); v != "" {
		if p.s4, err = strconv.Atoi(v); err != nil || p.s4 < 0 || p.s4 > 65535 {
			return fmt.Errorf("awg0 的 S4 %q 不对", v)
		}
	}
	td, err := newTUN(p.Iface, mtu)
	if err != nil {
		return fmt.Errorf("建不了直连网卡 %s：%w", p.Iface, err)
	}
	name, err := td.Name()
	if err != nil {
		name = p.Iface
	}
	if p.Wrap != nil {
		td = p.Wrap(td)
	}
	dev := device.NewDevice(td, p.NewBind(), newLogger(p.log, &p.errs))
	// 关掉漫游（Z13d 审查低 1，主线 11-18），要在配对端之前调。所有对端共用一个收发层：amneziawg-go 收到一个有效的包，
	// 会把这个对端的去处改成包是从哪个 endpoint 来的（receive.go 里 peer.SetEndpointFromPacket）。收发层给每一对一个固定的
	// endpoint，可一个名单里的对端 X 要是抢先把 Y 发来的包从自己那条路转进来，AWG 就会把 Y 的去处改成 X 那一对，
	// 发给 Y 的密文从此走 X 那条路（读不到内容，但能让 Y 不通、看流量）。关了漫游，去处只由 SetPeers 写的 endpoint 定。
	dev.DisableSomeRoamingForBrokenMobileSemantics()
	if err := dev.IpcSet(u.String()); err != nil {
		dev.Close()
		return fmt.Errorf("配不上直连网卡：%s", ipcErr(err))
	}
	if err := dev.Up(); err != nil {
		dev.Close()
		return fmt.Errorf("起不了直连网卡：%w", err)
	}
	if p.Net != nil {
		if err := p.Net.Configure(ctx, name, addr, mtu, nil); err != nil {
			dev.Close()
			return fmt.Errorf("给 %s 配地址失败：%w", name, err)
		}
	}
	p.dev, p.name = dev, name
	return nil
}

// Keepalive 是直连对端的保活间隔（D7：awg1 的保活照开 25 秒）。
const Keepalive = 25

// SetPeers 把对端换成 ps：不在 ps 里的删掉，新来的加上（马上握手），没变的不碰（不用 replace_peers：
// 那会把在用的对端的会话也重置掉）。
//
// 前提（Z13d 审查、主线 11-18）：网卡运行中的 SetPeers 只带对端那几行（public_key、remove、allowed_ip、endpoint、保活），
// 不带 h1–h4、jc 这类设备级的行。amneziawg-go 每次 IpcSet 都把混淆头的指针原样写回一遍，和收包协程读同一处（-race 报的那个），
// 值不变才无害；带了设备级的行，运行中改混淆参数就真成了竞争。
func (p *Peers) SetPeers(ps []PeerConf) error {
	p.mu.Lock()
	defer p.mu.Unlock()
	if p.dev == nil {
		return errors.New("直连网卡没起来")
	}
	want := map[[32]byte]PeerConf{}
	for _, x := range ps {
		if !x.Address.Is4() {
			return fmt.Errorf("对端地址 %s 不是 IPv4", x.Address)
		}
		want[x.PublicKey] = x
	}
	ka := func(x PeerConf) int {
		if x.Keepalive {
			return Keepalive
		}
		return 0
	}
	var u strings.Builder
	for k, h := range p.have {
		if w, ok := want[k]; !ok || w.Address != h.Address {
			fmt.Fprintf(&u, "public_key=%s\nremove=true\n", hex.EncodeToString(k[:]))
		}
	}
	for _, x := range ps {
		h, ok := p.have[x.PublicKey]
		switch {
		case ok && h == x:
			continue
		case ok && h.Address == x.Address: // 只是保活开关变了（握上手以后应答的那头开保活）：不动会话
			fmt.Fprintf(&u, "public_key=%s\nupdate_only=true\npersistent_keepalive_interval=%d\n", hex.EncodeToString(x.PublicKey[:]), ka(x))
		default:
			fmt.Fprintf(&u, "public_key=%s\nreplace_allowed_ips=true\nallowed_ip=%s/32\nendpoint=%s\npersistent_keepalive_interval=%d\n",
				hex.EncodeToString(x.PublicKey[:]), x.Address, netip.AddrPortFrom(x.Address, 0), ka(x))
		}
	}
	if u.Len() > 0 {
		if err := p.dev.IpcSet(u.String()); err != nil {
			return fmt.Errorf("配不上直连网卡的对端：%s", ipcErr(err))
		}
	}
	p.have = want
	return nil
}

// Handshake 是和 pub 那个对端最近一次握上手的时刻；没握过、没这个对端、网卡没起来都是零值。
func (p *Peers) Handshake(pub [32]byte) time.Time {
	p.mu.Lock()
	dev := p.dev
	p.mu.Unlock()
	if dev == nil {
		return time.Time{}
	}
	out, err := dev.IpcGet()
	if err != nil {
		return time.Time{}
	}
	return handshakeOf(out, hex.EncodeToString(pub[:]))
}

// handshakeOf 从 UAPI 的输出里找这个对端的 last_handshake_time_sec、_nsec。
func handshakeOf(uapi, pubHex string) time.Time {
	var sec, nsec int64
	in := false
	for _, l := range strings.Split(uapi, "\n") {
		k, v, _ := strings.Cut(l, "=")
		switch {
		case k == "public_key":
			in = v == pubHex
		case in && k == "last_handshake_time_sec":
			sec, _ = strconv.ParseInt(v, 10, 64)
		case in && k == "last_handshake_time_nsec":
			nsec, _ = strconv.ParseInt(v, 10, 64)
		}
	}
	if sec == 0 && nsec == 0 {
		return time.Time{}
	}
	return time.Unix(sec, nsec)
}

// Close 拆网卡（系统跟着撤掉它的地址和路由）。
func (p *Peers) Close() {
	p.mu.Lock()
	defer p.mu.Unlock()
	if p.dev != nil {
		p.dev.Close()
		p.dev, p.name, p.have = nil, "", nil
	}
}

// Name 是网卡的真名；没起来是空。
func (p *Peers) Name() string {
	p.mu.Lock()
	defer p.mu.Unlock()
	return p.name
}
