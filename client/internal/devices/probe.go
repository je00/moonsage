package devices

import (
	"bufio"
	"bytes"
	"context"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"net"
	"os"
	"os/exec"
	"runtime"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"time"

	"moonsage/client/internal/asadmin"
	"moonsage/client/internal/ping"
)

// MaxPorts 是每台最多探几个端口（6.6）。
const MaxPorts = 5

// ShortRange 是当单个端口探的端口段最多几个端口（6.6，老板 11-17 定）：权限里只存端口号，连号的单个端口
// 面板显示成一段（「8022,8023」显示成「8022-8023」），这样的短段也逐个探；更长的段照旧不探。
const ShortRange = 5

// DialTimeout 是探一个端口最多等多久。
const DialTimeout = 2 * time.Second

// Plan 是这台要探什么（6.6「探测守规矩」）：只探在线的、本机可访问的；只探授权里写明的单个 TCP 端口和
// 不超过 ShortRange 个端口的短段（展开成单个端口，按授权里的顺序、去重），每台最多 MaxPorts 个；
// 全范围授权（全部协议、不带端口段）只 ping；全部协议带端口段的（X11：临时端口拦截开着时「全部协议 · 1-49151」）
// 也 ping，端口段照 TCP 的规则；更长的端口段、UDP 不逐个探。
type Plan struct {
	Ports   []int  `json:"ports,omitempty"`   // 要探的 TCP 端口（单个端口和展开的短段，去过重）
	Skipped int    `json:"skipped,omitempty"` // 写明了、但超过 5 个没探的（去过重）
	Ping    bool   `json:"ping,omitempty"`    // 全部协议：ping（不带端口段的只 ping）
	Why     string `json:"why,omitempty"`     // 什么都不探时为什么
	// Reason 是 Why 的码（App 按它出中、英文，Z8f）：inbound_only、online_unknown、offline、no_address、
	// outside_network、ranges、udp_only、unknown_scope、no_ports
	Reason string `json:"reason,omitempty"`
	Ranges bool   `json:"ranges,omitempty"` // 另有超过 ShortRange 个端口的段没探
	UDP    bool   `json:"udp,omitempty"`    // 另有 UDP 端口没探（UDP 没有应答可等）
}

// IsOnline 说这台在不在线：AWG 看 3 分钟内的握手，VPS 自己算在线；VLESS 只能访问本机，用不上。
func (e *Entry) IsOnline() bool { return e.Online.State == "recent" || e.Online.State == "hub" }

// MakePlan 定这台探什么。nets 是档案的内网网段：VPS 给的地址不在里面（例：127.0.0.1、公网地址）就不探，
// 免得一份不对的设备视图让本机去连别的地方。
func MakePlan(e *Entry, nets []*net.IPNet) Plan {
	ip := net.ParseIP(e.Address)
	switch {
	case e.Out == nil:
		return Plan{Why: "只能它访问本机，不探", Reason: "inbound_only"}
	case e.Online.State == "unknown":
		return Plan{Why: "看不出在不在线，不探", Reason: "online_unknown"}
	case !e.IsOnline():
		return Plan{Why: "离线，不探", Reason: "offline"}
	case ip == nil: // 空地址拼出来的「:22」会连到本机
		return Plan{Why: "没有内网地址，不探", Reason: "no_address"}
	case !inside(ip, nets):
		return Plan{Why: "地址不在内网网段，不探", Reason: "outside_network"}
	}
	var p Plan
	unknown, full := false, false
	seen := map[int]bool{}
	for _, s := range e.Out.Scopes {
		switch s.Protocol {
		case "all":
			p.Ping = true
			full = full || len(s.Ports) == 0
			fallthrough // 带端口段的：TCP 只放这几段，照 TCP 的规则探
		case "tcp":
			for _, r := range s.Ports {
				lo, hi := r[0], r[1]
				switch {
				case lo < 1 || hi > 65535 || lo > hi: // 端口号不对：不探
					unknown = true
					continue
				case hi-lo+1 > ShortRange: // 每段单独看，不和别的段拼起来算
					p.Ranges = true
					continue
				}
				for port := lo; port <= hi; port++ {
					switch {
					case seen[port]: // 段和单个端口重叠：探一次、算一次
					case len(p.Ports) < MaxPorts:
						p.Ports = append(p.Ports, port)
					default:
						p.Skipped++
					}
					seen[port] = true
				}
			}
		case "udp":
			p.UDP = true
		default:
			unknown = true
		}
	}
	if full {
		return Plan{Ping: true}
	}
	if len(p.Ports) == 0 && !p.Ping {
		switch {
		case p.Ranges:
			p.Why, p.Reason = "范围授权，不逐个探", "ranges"
		case p.UDP:
			p.Why, p.Reason = "只授权了 UDP 端口，不探", "udp_only"
		case unknown:
			p.Why, p.Reason = "授权范围看不懂，不探", "unknown_scope"
		default:
			p.Why, p.Reason = "没有写明的端口，不探", "no_ports"
		}
	}
	return p
}

func inside(ip net.IP, nets []*net.IPNet) bool {
	for _, n := range nets {
		if n.Contains(ip) {
			return true
		}
	}
	return false
}

// PortResult 是一个端口的实测。
type PortResult struct {
	Port int           `json:"port"`
	OK   bool          `json:"ok"`
	RTT  time.Duration `json:"rtt_ns,omitempty"`
	Fail string        `json:"fail,omitempty"` // refused（有回应：没服务在听）、timeout（没回应）、其他错误原文的类别
}

// PingResult 是 ping 的结果。
type PingResult struct {
	OK   bool          `json:"ok"`
	RTT  time.Duration `json:"rtt_ns,omitempty"`
	Fail string        `json:"fail,omitempty"` // no_reply、no_permission
}

// Measured 是一台的实测。
type Measured struct {
	Ports []PortResult `json:"ports,omitempty"`
	Ping  *PingResult  `json:"ping,omitempty"`
	// At 是测的时刻（本机的钟）：moonsaged 记着上次测的、这一轮没探时交回去，App 写「x 分钟前测的」（Z8f）
	At time.Time `json:"at"`
}

// Probes 说这个计划探不探东西。
func (p Plan) Probes() bool { return len(p.Ports) > 0 || p.Ping }

// Failed 是探了、没通的端口（ping 没回不算：很多系统默认不回 ping）。
func (m *Measured) Failed() []PortResult {
	var bad []PortResult
	if m == nil {
		return nil
	}
	for _, r := range m.Ports {
		if !r.OK {
			bad = append(bad, r)
		}
	}
	return bad
}

// Prober 是本机的探法（测试换成假的）。
type Prober struct {
	Dial func(ctx context.Context, addr string) error
	Ping func(ctx context.Context, ip net.IP) (time.Duration, error) // 没回、没权限、期限到了时返回错误
}

// ICMP 是经隧道 ping 一次的真做法（命令行、moonsaged 共用）：原始套接字第一次用时才开、一直用这一个，开不了就是
// 没权限；最多等 2 秒，ctx 的期限更早就等到期限（Z8f 独立审查中 2）。moonsaged 里它和探测口各用各的套接字：
// 共用的话这里收的回包会算进探测的回包数。
func ICMP() func(ctx context.Context, ip net.IP) (time.Duration, error) {
	var once sync.Once
	var pg *ping.Pinger
	var openErr error
	return func(ctx context.Context, ip net.IP) (time.Duration, error) {
		once.Do(func() { pg, openErr = ping.Open() })
		if openErr != nil {
			return 0, ErrNoPermission
		}
		v4 := ip.To4()
		if v4 == nil {
			return 0, ErrNoReply
		}
		wait := 2 * time.Second
		if dl, ok := ctx.Deadline(); ok {
			wait = min(wait, time.Until(dl))
		}
		if wait <= 0 {
			return 0, ErrNoReply
		}
		start := time.Now()
		if !pg.Ping(v4, wait, ctx.Done(), true) {
			return 0, ErrNoReply
		}
		return time.Since(start), nil
	}
}

// DialTCP 连一下就关。
func DialTCP(ctx context.Context, addr string) error {
	c, err := (&net.Dialer{Timeout: DialTimeout}).DialContext(ctx, "tcp", addr)
	if err == nil {
		c.Close()
	}
	return err
}

// ErrNoReply 是 ping 没回；ErrNoPermission 是开不了原始套接字（不是 root）。
var (
	ErrNoReply      = errors.New("ping 没回")
	ErrNoPermission = errors.New("ping " + asadmin.Need())
)

func failKind(err error) string {
	var ne net.Error
	switch {
	case errors.Is(err, syscall.ECONNREFUSED):
		return "refused"
	case errors.As(err, &ne) && ne.Timeout(), errors.Is(err, context.DeadlineExceeded):
		return "timeout"
	case errors.Is(err, syscall.EHOSTUNREACH), errors.Is(err, syscall.ENETUNREACH):
		return "unreachable"
	}
	return "error"
}

// Run 按计划探所有设备（同时探，每个端口最多等 DialTimeout）。
func (p Prober) Run(ctx context.Context, list []*Entry, plans map[string]Plan) map[string]*Measured {
	out := map[string]*Measured{}
	var mu sync.Mutex
	var wg sync.WaitGroup
	for _, e := range list {
		plan := plans[e.ID()]
		if !plan.Probes() {
			continue
		}
		m := &Measured{Ports: make([]PortResult, len(plan.Ports)), At: time.Now()}
		mu.Lock()
		out[e.ID()] = m
		mu.Unlock()
		for i, port := range plan.Ports {
			wg.Add(1)
			go func(i, port int, host string) {
				defer wg.Done()
				start := time.Now()
				err := p.Dial(ctx, net.JoinHostPort(host, strconv.Itoa(port)))
				r := PortResult{Port: port, OK: err == nil}
				if err == nil {
					r.RTT = time.Since(start)
				} else {
					r.Fail = failKind(err)
				}
				m.Ports[i] = r
			}(i, port, e.Address)
		}
		if plan.Ping {
			wg.Add(1)
			go func(ip net.IP) {
				defer wg.Done()
				r := &PingResult{}
				rtt, err := p.Ping(ctx, ip)
				switch {
				case err == nil:
					r.OK, r.RTT = true, rtt
				case errors.Is(err, ErrNoPermission):
					r.Fail = "no_permission"
				default:
					r.Fail = "no_reply"
				}
				mu.Lock()
				m.Ping = r
				mu.Unlock()
			}(net.ParseIP(e.Address))
		}
	}
	wg.Wait()
	return out
}

// Conn 是本机连接表里和某台设备之间一条已建立的 TCP 连接。
type Conn struct {
	Port    int  `json:"port"`    // 对方的端口（本机连它）或本机的端口（它连本机）
	Inbound bool `json:"inbound"` // 它连着本机
}

// ErrNoConnTable 是这台系统上读不到连接表（6.6 的「正在连」做了 Linux 和 macOS）。
var ErrNoConnTable = errors.New("这台系统上读不到连接表，不显示正在连")

// SkippedLines 是连接表读到了、只是有几行读不懂跳过了：表照用，只记个数（不带原文：里面有本机和对方的地址）。
type SkippedLines struct{ N int }

func (e *SkippedLines) Error() string {
	return fmt.Sprintf("连接表里有 %d 行读不懂，跳过了", e.N)
}

// SystemConnections 读这台系统的 TCP 连接表：Linux 读 /proc/net/tcp、tcp6；macOS 跑 netstat -anl -p tcp（Z8f）。
// 规矩两边一样：只算本机这一头，听着的端口上的连接算「它连本机」。看 ctx 的期限，最多 3 秒。
func SystemConnections(ctx context.Context) (map[string][]Conn, error) {
	switch runtime.GOOS {
	case "linux":
		return Connections("/proc")
	case "darwin":
		ctx, cancel := context.WithTimeout(ctx, 3*time.Second)
		defer cancel()
		// -l：不截断地址。默认的 -an 会把长的 IPv6 地址截成「fe80::252b:d83a:.1024」，解不出来（独立审查中 1）
		out, err := exec.CommandContext(ctx, "/usr/sbin/netstat", "-anl", "-p", "tcp").Output()
		if err != nil { // 跑不起来、到期限没跑完：同读不到连接表，照常往下（不卡住）
			return nil, ErrNoConnTable
		}
		m, skipped := ParseNetstat(bytes.NewReader(out))
		if skipped > 0 {
			return m, &SkippedLines{N: skipped}
		}
		return m, nil
	}
	return nil, ErrNoConnTable
}

// ParseNetstat 解 macOS netstat -an -p tcp 的输出：「Proto Recv-Q Send-Q 本机地址 对方地址 状态」，
// 地址写成「a.b.c.d.端口」「*.端口」「IPv6.端口」（端口在最后一个点后面）。
// 解不了的不报错（主线 11-18 定）：读不懂的行跳过、记个数（第二个返回值），不废整张表；
// 没有表头、行太长读不下去，就当没有正在连的。
func ParseNetstat(r io.Reader) (map[string][]Conn, int) {
	listen := map[int]bool{}
	type row struct {
		local  int
		remote string
		rport  int
	}
	var est []row
	sc := bufio.NewScanner(r)
	header, skipped := false, 0
	for sc.Scan() {
		f := strings.Fields(sc.Text())
		if len(f) >= 2 && f[0] == "Proto" {
			header = true
			continue
		}
		if !header || len(f) == 0 || !strings.HasPrefix(f[0], "tcp") {
			continue
		}
		if len(f) < 6 {
			skipped++
			continue
		}
		_, lport, err1 := dotAddr(f[3])
		raddr, rport, err2 := dotAddr(f[4])
		if err1 != nil || err2 != nil {
			skipped++
			continue
		}
		switch f[5] {
		case "LISTEN":
			listen[lport] = true
		case "ESTABLISHED":
			if raddr != "" && rport > 0 {
				est = append(est, row{lport, raddr, rport})
			}
		}
	}
	out := map[string][]Conn{}
	if sc.Err() != nil || !header {
		return out, 0
	}
	for _, r := range est {
		c := Conn{Port: r.rport}
		if listen[r.local] {
			c = Conn{Port: r.local, Inbound: true}
		}
		out[r.remote] = append(out[r.remote], c)
	}
	return out, skipped
}

// dotAddr 解 netstat 的「地址.端口」；地址是 * 时给空串。IPv6 里的 IPv4 映射地址换成 IPv4，网卡后缀（%en0）去掉。
func dotAddr(s string) (string, int, error) {
	i := strings.LastIndexByte(s, '.')
	if i < 0 {
		return "", 0, errors.New("没有端口")
	}
	host, p := s[:i], s[i+1:]
	if p == "*" {
		return host, 0, nil
	}
	port, err := strconv.ParseUint(p, 10, 16)
	if err != nil {
		return "", 0, err
	}
	if host == "*" {
		return "", int(port), nil
	}
	if j := strings.IndexByte(host, '%'); j >= 0 {
		host = host[:j]
	}
	ip := net.ParseIP(host)
	if ip == nil {
		return "", 0, fmt.Errorf("地址 %q 不认得", host)
	}
	if v4 := ip.To4(); v4 != nil {
		ip = v4
	}
	return ip.String(), int(port), nil
}

// Connections 读本机的 TCP 连接表（Linux 的 /proc/net/tcp、tcp6），按对方地址分好。只看本机自己这一头的连接，
// 不用 conntrack：经本机转发的连接不算「本机在连它」。
func Connections(proc string) (map[string][]Conn, error) {
	if runtime.GOOS != "linux" && proc == "/proc" {
		return nil, ErrNoConnTable
	}
	listen := map[int]bool{}
	type row struct {
		local  int
		remote string
		rport  int
	}
	var est []row
	read := 0
	for _, name := range []string{"tcp", "tcp6"} {
		f, err := os.Open(proc + "/net/" + name)
		if err != nil {
			continue
		}
		read++
		rows, err := parseTCPTable(f)
		f.Close()
		if err != nil {
			return nil, err
		}
		for _, r := range rows {
			switch r.state {
			case "0A":
				listen[r.lport] = true
			case "01":
				est = append(est, row{r.lport, r.raddr, r.rport})
			}
		}
	}
	if read == 0 {
		return nil, ErrNoConnTable
	}
	out := map[string][]Conn{}
	for _, r := range est {
		c := Conn{Port: r.rport}
		if listen[r.local] {
			c = Conn{Port: r.local, Inbound: true}
		}
		out[r.remote] = append(out[r.remote], c)
	}
	return out, nil
}

type tcpRow struct {
	lport, rport int
	raddr, state string
}

func parseTCPTable(r io.Reader) ([]tcpRow, error) {
	sc := bufio.NewScanner(r)
	var rows []tcpRow
	first := true
	for sc.Scan() {
		if first {
			first = false
			continue
		}
		f := strings.Fields(sc.Text())
		if len(f) < 4 {
			continue
		}
		_, lport, err1 := hexAddr(f[1])
		raddr, rport, err2 := hexAddr(f[2])
		if err1 != nil || err2 != nil {
			return nil, fmt.Errorf("连接表读不懂：%q", sc.Text())
		}
		rows = append(rows, tcpRow{lport, rport, raddr, f[3]})
	}
	return rows, sc.Err()
}

// hexAddr 解 /proc/net/tcp 的「地址:端口」：地址是按 32 位字、主机字节序（x86、arm 都是小端）的十六进制。
// IPv6 里的 IPv4 映射地址（::ffff:a.b.c.d，听在 :: 上的服务收的 IPv4 连接）换成 IPv4。
func hexAddr(s string) (string, int, error) {
	a, p, ok := strings.Cut(s, ":")
	if !ok {
		return "", 0, errors.New("没有端口")
	}
	port, err := strconv.ParseUint(p, 16, 16)
	if err != nil {
		return "", 0, err
	}
	raw, err := hex.DecodeString(a)
	if err != nil || (len(raw) != 4 && len(raw) != 16) {
		return "", 0, errors.New("地址长度不对")
	}
	ip := make(net.IP, len(raw))
	for i := 0; i < len(raw); i += 4 {
		ip[i], ip[i+1], ip[i+2], ip[i+3] = raw[i+3], raw[i+2], raw[i+1], raw[i]
	}
	if v4 := ip.To4(); v4 != nil {
		ip = v4
	}
	return ip.String(), int(port), nil
}
