// Package awgemb 是内嵌 AWG 驱动（设计 4.2、Z8）：在 moonsaged 进程里跑 amneziawg-go（v0.2.19，和服务端同为 AWG 2.0 参数），
// 自己建 utun、配 peer，不靠 awg、awg-quick 命令。电脑版（macOS）用；Linux、NAS 照旧用外挂驱动（internal/awgext）。
//
// 配置照旧是一份 awg-quick 格式的 .conf（internal/awgconf 读、核：只认面板会写的键，没有钩子），Endpoint 写成本地中转口。
// 网卡的地址、内网网段的路由交给 Net（macOS 上是 internal/macnet：ifconfig、route）。
//
// 读数走 UAPI 的 get：那份输出里有本机私钥，这里只挑握手、字节、对端地址、对端公钥几项，原文不出这个包。
package awgemb

import (
	"bufio"
	"context"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"fmt"
	"net"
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
	"moonsage/client/internal/awgext"
	"moonsage/client/internal/macnet"
)

// DefaultMTU 是配置里没写 MTU 时用的（档案的 awg.mtu 也是 1280）。
const DefaultMTU = 1280

// Net 给网卡配地址、加内网路由、守住内网不外泄（macOS 上是 *macnet.Net）。
type Net interface {
	Configure(ctx context.Context, iface string, addr netip.Prefix, mtu int, routes []netip.Prefix) error
	Remove(ctx context.Context, iface string, routes []netip.Prefix)
	// Guard 给内网网段常驻黑洞（网卡不在时发往内网的包不从物理网卡出去）；退出时不撤，卸载时撤。
	Guard(ctx context.Context, routes []netip.Prefix) error
}

// AddrChecker 是 Net 可选实现的（Windows 的 winnet，Z9e 方案 E6 第 4 条）：建设备之前查隧道地址在不在别的网卡上，
// 回配着它的网卡名（skip 那张不算）。macOS 的 macnet 不实现：不查。
type AddrChecker interface {
	AddrBusy(addr netip.Addr, skip string) []string
}

// AddrBusyError：隧道地址已经在别的网卡上（多半是 AmneziaWG App 的隧道开着，同一个节点）。建设备之前查到时网卡、peer 都没建，
// 不会先发出那次同钥匙的握手；配地址时撞上「已存在」（查完到配之间被抢）也回它。Ifaces 是占着的网卡，查不到是空。
type AddrBusyError struct {
	Addr   netip.Addr
	Ifaces []string
}

func (e *AddrBusyError) who() string {
	if len(e.Ifaces) == 0 {
		return "别的网卡"
	}
	return "网卡 " + strings.Join(e.Ifaces, "、") + " " // 后面接中文：名字两边都空一格
}

func (e *AddrBusyError) Error() string {
	return fmt.Sprintf("隧道地址 %s 已经在%s上（多半是 AmneziaWG 的隧道开着）", e.Addr, e.who())
}

// Reading 是给状态机、status 的那一句（例「10.20.0.101 被网卡 test-desktop 占着」）。
func (e *AddrBusyError) Reading() string { return fmt.Sprintf("%s 被%s占着", e.Addr, e.who()) }

// Driver 是一张由本进程建的 AWG 网卡。
type Driver struct {
	Iface string // utun 名，macOS 上要写成 utunN（N 固定，钩子、断网保护按名字认它）
	Conf  string // AWG 配置文件（awg-quick 格式，0600）
	Net   Net    // nil：不配地址、路由（测试）
	Log   func(string)

	// 测试替换：建网卡、建 UDP 收发层。默认是真的 utun 和系统的 UDP。
	NewTUN  func(name string, mtu int) (tun.Device, error)
	NewBind func() conn.Bind

	mu     sync.Mutex
	dev    *device.Device
	name   string // 系统给的真名（Iface 是 utun 时由系统挑号）
	routes []netip.Prefix
	errs   errLog
	wmu    sync.Mutex // 只管 warn：Up、Pull 拿着 mu 时也会摆黑洞
	warn   string     // 内网那一段被别人的路由占着时的说明（Z8b 方案 D12）；没有是空
	busy   string     // 网卡没起来、因为隧道地址被占时的说明（Z9e）；wmu 管。Up 拿着 mu 最长十几秒，读它不等 mu
}

var errDown = errors.New("内嵌 AWG 网卡没起来")

func (d *Driver) log(s string) {
	if d.Log != nil {
		d.Log(s)
	}
}

// settings 是从配置文件读出来、要交给设备的东西。
type settings struct {
	uapi   string // UAPI 的 set 正文（含私钥，只交给设备，不记日志）
	addr   netip.Prefix
	mtu    int
	routes []netip.Prefix
	peer   string // VPS 公钥（十六进制）
}

func (d *Driver) load() (*settings, error) {
	b, err := os.ReadFile(d.Conf)
	if err != nil {
		return nil, fmt.Errorf("读不了 AWG 配置 %s：%w", d.Conf, err)
	}
	c, err := awgconf.Parse(b)
	if err != nil {
		return nil, fmt.Errorf("AWG 配置 %s：%w", d.Conf, err)
	}
	return build(c)
}

// keyHex 把 base64 的钥匙换成 UAPI 要的十六进制。报错不带钥匙本身。
func keyHex(name, b64 string) (string, error) {
	b, err := base64.StdEncoding.DecodeString(b64)
	if err != nil || len(b) != 32 {
		return "", fmt.Errorf("%s 不是 32 字节的 base64", name)
	}
	return hex.EncodeToString(b), nil
}

// obfuscation 是 [Interface] 里 AWG 的混淆参数和它们在 UAPI 里的键（同一顺序写进去）。
var obfuscation = [][2]string{{"Jc", "jc"}, {"Jmin", "jmin"}, {"Jmax", "jmax"}, {"S1", "s1"}, {"S2", "s2"}, {"S3", "s3"}, {"S4", "s4"},
	{"H1", "h1"}, {"H2", "h2"}, {"H3", "h3"}, {"H4", "h4"}, {"I1", "i1"}}

func build(c *awgconf.Conf) (*settings, error) {
	s := &settings{mtu: DefaultMTU}
	priv, err := keyHex("PrivateKey", c.Get("Interface.PrivateKey"))
	if err != nil {
		return nil, err
	}
	if s.peer, err = keyHex("PublicKey", c.Get("Peer.PublicKey")); err != nil {
		return nil, err
	}
	psk, err := keyHex("PresharedKey", c.Get("Peer.PresharedKey"))
	if err != nil {
		return nil, err
	}
	if s.addr, err = netip.ParsePrefix(c.Get("Interface.Address")); err != nil || !s.addr.Addr().Is4() {
		return nil, errors.New("Address 不是 IPv4 地址/前缀")
	}
	s.addr = netip.PrefixFrom(s.addr.Addr(), 32)
	if m := c.Get("Interface.MTU"); m != "" {
		if s.mtu, err = strconv.Atoi(m); err != nil || s.mtu < 576 || s.mtu > 9000 {
			return nil, fmt.Errorf("MTU %q 不对", m)
		}
	}
	ep, err := resolve(c.Endpoint())
	if err != nil {
		return nil, err
	}
	var b strings.Builder
	fmt.Fprintf(&b, "private_key=%s\nlisten_port=0\n", priv)
	for _, o := range obfuscation {
		if v := c.Get("Interface." + o[0]); v != "" {
			fmt.Fprintf(&b, "%s=%s\n", o[1], v)
		}
	}
	fmt.Fprintf(&b, "replace_peers=true\npublic_key=%s\npreshared_key=%s\nendpoint=%s\n", s.peer, psk, ep)
	if k := c.Get("Peer.PersistentKeepalive"); k != "" {
		fmt.Fprintf(&b, "persistent_keepalive_interval=%s\n", k)
	}
	b.WriteString("replace_allowed_ips=true\n")
	for _, a := range c.AllowedIPs() {
		p, err := netip.ParsePrefix(a)
		if err != nil {
			return nil, fmt.Errorf("AllowedIPs 里的 %s 不对", a)
		}
		s.routes = append(s.routes, p)
		fmt.Fprintf(&b, "allowed_ip=%s\n", p)
	}
	s.uapi = b.String()
	return s, nil
}

// resolve 把 host:port 换成 IPv4:port（UAPI 不解析名字）。
func resolve(ep string) (string, error) {
	host, port, err := net.SplitHostPort(ep)
	if err != nil {
		return "", fmt.Errorf("对端地址 %q 不对", ep)
	}
	if ip, err := netip.ParseAddr(host); err == nil {
		return netip.AddrPortFrom(ip, mustPort(port)).String(), nil
	}
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	ips, err := net.DefaultResolver.LookupNetIP(ctx, "ip4", host)
	if err != nil || len(ips) == 0 {
		return "", fmt.Errorf("解析不了 %s：%v", host, err)
	}
	return netip.AddrPortFrom(ips[0].Unmap(), mustPort(port)).String(), nil
}

func mustPort(s string) uint16 {
	n, _ := strconv.ParseUint(s, 10, 16)
	return uint16(n)
}

// errLog 把 amneziawg-go 的出错日志转给守护进程的日志，同一句连着出现只记一次（坏网络上它会一直报同一句）。
type errLog struct {
	mu   sync.Mutex
	last string
}

func (d *Driver) logger() *device.Logger { return newLogger(d.log, &d.errs) }

// newLogger 把 amneziawg-go 的出错日志交给 log，同一句连着出现只记一次（awg0、awg1 共用）。
func newLogger(log func(string), e *errLog) *device.Logger {
	return &device.Logger{
		Verbosef: device.DiscardLogf,
		Errorf: func(format string, args ...any) {
			msg := fmt.Sprintf(format, args...)
			e.mu.Lock()
			dup := msg == e.last
			e.last = msg
			e.mu.Unlock()
			if !dup {
				log("amneziawg-go：" + msg)
			}
		},
	}
}

// Guard 只给配置里的内网网段加黑洞，不建网卡：moonsaged 起来第一件事就调，手动断开（不起网卡）时重启也守住内网
// （独立审查 11-17 阻断：系统重启后路由表是空的）。黑洞退出时不撤，卸载时撤。
// 只读配置里的 AllowedIPs（Z8b 方案 D9）：钥匙坏了、对端名字解析不了，黑洞照样加。
func (d *Driver) Guard(ctx context.Context) error {
	if d.Net == nil {
		return nil
	}
	routes, err := d.Routes()
	if err != nil {
		return err
	}
	return d.guard(ctx, routes)
}

// guard 摆黑洞。那一段被别人的路由占着（macnet.Taken）不算失败：记下、换了说法才记一行，网卡照起（Z8b 方案 D12）。
func (d *Driver) guard(ctx context.Context, routes []netip.Prefix) error {
	err := d.Net.Guard(ctx, routes)
	var tk *macnet.Taken
	if !errors.As(err, &tk) {
		return err
	}
	d.wmu.Lock()
	changed := err.Error() != d.warn
	d.warn = err.Error()
	d.wmu.Unlock()
	if changed {
		d.log(err.Error())
	}
	return nil
}

// GuardWarning 是内网那一段被别人的路由占着时的说明（moonsage status、doctor 用）；没有是空。
func (d *Driver) GuardWarning() string {
	d.wmu.Lock()
	defer d.wmu.Unlock()
	return d.warn
}

// Routes 是配置里的内网网段（AllowedIPs），只读这一项。断网保护「内网网段只许走隧道」也用它（和黑洞同一份）。
func (d *Driver) Routes() ([]netip.Prefix, error) {
	b, err := os.ReadFile(d.Conf)
	if err != nil {
		return nil, fmt.Errorf("读不了 AWG 配置 %s：%w", d.Conf, err)
	}
	var out []netip.Prefix
	for _, a := range awgconf.AllowedIPsOf(b) {
		if p, err := netip.ParsePrefix(a); err == nil {
			out = append(out, p)
		}
	}
	if len(out) == 0 {
		return nil, fmt.Errorf("AWG 配置 %s 里没有 AllowedIPs", d.Conf)
	}
	return out, nil
}

// IfaceBusy 是网卡没起来、因为隧道地址被别的网卡占着时的说明（状态机的读数，Z9e）；没有是空。每次 Up 先清，
// 只在这一次 Up 回 *AddrBusyError 时再立。
func (d *Driver) IfaceBusy() string {
	d.wmu.Lock()
	defer d.wmu.Unlock()
	return d.busy
}

func (d *Driver) setBusy(err error) {
	w := ""
	var be *AddrBusyError
	if errors.As(err, &be) {
		w = be.Reading()
	}
	d.wmu.Lock()
	d.busy = w
	d.wmu.Unlock()
}

// Up 建网卡、配 peer、配地址和路由（moonsaged 起来时网卡不在就起）。已经起了不再起。
func (d *Driver) Up(ctx context.Context) error {
	err := d.up(ctx)
	d.setBusy(err)
	return err
}

func (d *Driver) up(ctx context.Context) error {
	d.mu.Lock()
	defer d.mu.Unlock()
	if d.dev != nil {
		return nil
	}
	s, err := d.load()
	if err != nil {
		return err
	}
	// 先守住内网，再建网卡：建到一半出错、moonsaged 挂了，发往内网的包都落进黑洞
	if d.Net != nil {
		if err := d.guard(ctx, s.routes); err != nil {
			return err
		}
	}
	// 隧道地址已经在别的网卡上：不建网卡、不配 peer，免得先发出一次同钥匙的握手把 VPS 那头的对端换过来（Z9e，审查 B2）
	if c, ok := d.Net.(AddrChecker); ok {
		if on := c.AddrBusy(s.addr.Addr(), d.Iface); len(on) > 0 {
			return &AddrBusyError{Addr: s.addr.Addr(), Ifaces: on}
		}
	}
	newTUN, newBind := d.NewTUN, d.NewBind
	if newTUN == nil {
		newTUN = tun.CreateTUN
	}
	if newBind == nil {
		newBind = conn.NewDefaultBind
	}
	td, err := newTUN(d.Iface, s.mtu)
	if err != nil {
		return fmt.Errorf("建不了网卡 %s：%w", d.Iface, err)
	}
	name, err := td.Name()
	if err != nil {
		name = d.Iface
	}
	dev := device.NewDevice(td, newBind(), d.logger())
	if err := dev.IpcSet(s.uapi); err != nil {
		dev.Close()
		return fmt.Errorf("配不上 AWG：%s", ipcErr(err))
	}
	if err := dev.Up(); err != nil {
		dev.Close()
		return fmt.Errorf("起不了 AWG：%w", err)
	}
	if d.Net != nil {
		if err := d.Net.Configure(ctx, name, s.addr, s.mtu, s.routes); err != nil {
			dev.Close()
			var be *AddrBusyError
			if errors.As(err, &be) {
				return be // 查完到配之间被别人抢了（Windows 配地址撞「已存在」）：同一种错
			}
			return fmt.Errorf("给 %s 配地址、路由失败：%w", name, err)
		}
	}
	d.dev, d.name, d.routes = dev, name, s.routes
	return nil
}

// ipcErr 只留 UAPI 错误的说法，不带正文（正文里有私钥）。
func ipcErr(err error) string {
	var ie *device.IPCError
	if errors.As(err, &ie) {
		return fmt.Sprintf("UAPI 错误 %d", ie.ErrorCode())
	}
	return "UAPI 出错"
}

// Down 拿掉网卡（关设备就关掉了 utun，系统随之撤掉指向它的路由）。
func (d *Driver) Down(ctx context.Context) error {
	d.mu.Lock()
	dev, name, routes := d.dev, d.name, d.routes
	d.dev = nil
	d.mu.Unlock()
	if dev == nil {
		return nil
	}
	if d.Net != nil {
		d.Net.Remove(ctx, name, routes)
	}
	dev.Close()
	return nil
}

// Pull 是外挂驱动的「awg-quick down 再 up」：照配置文件重配一遍（peer 换掉、会话清掉，端口、对端地址回到配置里的样子），
// utun 不拆，地址、路由再核一遍。网卡不在就起。
func (d *Driver) Pull(ctx context.Context) error {
	d.mu.Lock()
	dev, name := d.dev, d.name
	d.mu.Unlock()
	if dev == nil {
		return d.Up(ctx)
	}
	s, err := d.load()
	if err != nil {
		return err
	}
	if err := dev.IpcSet(s.uapi); err != nil {
		return fmt.Errorf("重配 AWG：%s", ipcErr(err))
	}
	if d.Net != nil {
		if err := d.guard(ctx, s.routes); err != nil {
			return err
		}
		if err := d.Net.Configure(ctx, name, s.addr, s.mtu, s.routes); err != nil {
			return fmt.Errorf("给 %s 配地址、路由失败：%w", name, err)
		}
	}
	d.mu.Lock()
	d.routes = s.routes
	d.mu.Unlock()
	return nil
}

// Restart 是状态机的「重启 AWG」：拆掉 utun 重建。拆到建好之间发往内网的包由「内网不外泄」兜住（Z8a）。
func (d *Driver) Restart(ctx context.Context) error {
	d.Down(ctx)
	return d.Up(ctx)
}

// UpDesc、RestartDesc 写进日志。
func (d *Driver) UpDesc() string      { return "在进程里建 " + d.Iface + "（内嵌 amneziawg-go）" }
func (d *Driver) RestartDesc() string { return "拆掉重建 " + d.Iface + "（内嵌 amneziawg-go）" }

func (d *Driver) device() (*device.Device, error) {
	d.mu.Lock()
	defer d.mu.Unlock()
	if d.dev == nil {
		return nil, errDown
	}
	return d.dev, nil
}

// Read 读握手、收发字节、对端地址。
func (d *Driver) Read(ctx context.Context) (awgext.Reading, error) {
	var r awgext.Reading
	dev, err := d.device()
	if err != nil {
		return r, err
	}
	out, err := dev.IpcGet()
	if err != nil {
		return r, fmt.Errorf("读 AWG：%s", ipcErr(err))
	}
	return parseGet(out)
}

// parseGet 从 UAPI 的 get 输出里挑这一个 peer 的几项（第一个 public_key 之前是本机的，含私钥，跳过）。
func parseGet(out string) (awgext.Reading, error) {
	var r awgext.Reading
	var sec, nsec int64
	inPeer := false
	sc := bufio.NewScanner(strings.NewReader(out))
	for sc.Scan() {
		k, v, ok := strings.Cut(sc.Text(), "=")
		if !ok {
			continue
		}
		if k == "public_key" {
			if inPeer {
				break // 只该有一个 peer
			}
			inPeer = true
			if b, err := hex.DecodeString(v); err == nil && len(b) == 32 {
				r.Peer = base64.StdEncoding.EncodeToString(b)
			}
			continue
		}
		if !inPeer {
			continue
		}
		switch k {
		case "endpoint":
			r.Endpoint = v
		case "last_handshake_time_sec":
			sec, _ = strconv.ParseInt(v, 10, 64)
		case "last_handshake_time_nsec":
			nsec, _ = strconv.ParseInt(v, 10, 64)
		case "rx_bytes":
			r.Rx, _ = strconv.ParseInt(v, 10, 64)
		case "tx_bytes":
			r.Tx, _ = strconv.ParseInt(v, 10, 64)
		}
	}
	if !inPeer {
		return r, errors.New("网卡上没有 peer")
	}
	if sec > 0 {
		r.Handshake = time.Unix(sec, nsec)
	}
	return r, nil
}

// Endpoint 只读对端地址。
func (d *Driver) Endpoint(ctx context.Context) (string, error) {
	r, err := d.Read(ctx)
	return r.Endpoint, err
}

// SetEndpoint 改 VPS 那个 peer 的对端地址；newPort 时连本机监听端口一起换（随机）。名字先解析成 IPv4。
func (d *Driver) SetEndpoint(ctx context.Context, ep string, newPort bool) error {
	dev, err := d.device()
	if err != nil {
		return err
	}
	addr, err := resolve(ep)
	if err != nil {
		return err
	}
	r, err := d.Read(ctx)
	if err != nil {
		return err
	}
	pk, err := keyHex("对端公钥", r.Peer)
	if err != nil {
		return err
	}
	var b strings.Builder
	if newPort {
		b.WriteString("listen_port=0\n")
	}
	fmt.Fprintf(&b, "public_key=%s\nupdate_only=true\nendpoint=%s\n", pk, addr)
	if err := dev.IpcSet(b.String()); err != nil {
		return fmt.Errorf("改对端地址：%s", ipcErr(err))
	}
	return nil
}

// Name 是系统给的网卡真名（没起来时是配置里的名字）。
func (d *Driver) Name() string {
	d.mu.Lock()
	defer d.mu.Unlock()
	if d.dev != nil && d.name != "" {
		return d.name
	}
	return d.Iface
}
