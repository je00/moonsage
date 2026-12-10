// Package direct 是打洞直连（设计 12.5，方案 docs/client/z13-p2p-方案.md）：名单和租期、协调口、第二张网卡 awg1、
// 每一对设备的状态和唯一的退路。awg0、本地中转、线路状态机都不经这里（不变量 I2）。
package direct

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/netip"
	"regexp"
	"strconv"
	"strings"
	"sync"
	"time"

	"moonsage/client/internal/profile"
)

// ListPath 是名单口（方案接口一）：和上报同一个口（9081），路径换成它。
const ListPath = "/client/v1/direct"

const (
	MaxPeers = 16        // D12
	MaxSTUN  = 8         // 名单口给的 STUN 地址最多几个
	MaxLease = time.Hour // 名单里的 lease 最多认到 1 小时
	// Grace 是取不到名单时手上的名单最多再留多久（I11，主线 11-18）：从上次取到起算，不超过服务端给的租期。
	// 平时每 poll 取一次、取到就重新算，所以它只在取不到（5xx、超时、连不上）时起作用。原来是 1 小时：
	// 503 也会因为和权限无关的原因出现（投影服务停了），这段时间里 VPS 收了权限，直连就最长还能活 1 小时（Z13a 独立审查）。
	Grace       = 5 * time.Minute
	DefaultPoll = 15 * time.Second // D4：多久取一次名单
	minPoll     = 5 * time.Second
	maxPoll     = 5 * time.Minute
	maxBody     = 64 << 10 // 16 个对端的名单不到 3 KB
)

// Self 是核名单要用的本机事实：本机隧道地址、内网网段、VPS 的内网地址，和 VPS 的公网地址（档案 awg.endpoints 里写成 IP 的；
// 不当候选、不当 STUN，审查低 8）。
type Self struct {
	Address netip.Addr
	Network netip.Prefix
	VPS     netip.Addr
	Avoid   []netip.Addr
}

// Peer 是名单里一台能直连的设备。
type Peer struct {
	Name      string
	Address   netip.Addr
	PublicKey [32]byte
	// Keepalive 不是名单里的：配到 awg1 上时开不开 25 秒保活（planPairsLocked 定）。开着的那头一配上就发起握手；
	// 握上手之前只让一头开，两头同时发起会互相盖掉。
	Keepalive bool
}

// List 是核过的一份名单。
type List struct {
	Node    string
	Address netip.Addr
	Lease   time.Duration
	Poll    time.Duration
	STUN    []netip.AddrPort
	Peers   []Peer
}

type wirePeer struct {
	Name      string `json:"name"`
	Address   string `json:"address"`
	PublicKey string `json:"public_key"`
}

type wireList struct {
	Schema  int         `json:"schema"`
	Node    string      `json:"node"`
	Address string      `json:"address"`
	Lease   json.Number `json:"lease"`
	Poll    json.Number `json:"poll"`
	STUN    []string    `json:"stun"`
	Peers   *[]wirePeer `json:"peers"`
}

// Parse 读一份名单并核对（方案接口一、D12）。有一处不对整份不认：读不懂的名单当撤（I11），不挑着用。
func Parse(b []byte, s Self) (*List, error) {
	var w wireList
	d := json.NewDecoder(bytes.NewReader(b))
	d.UseNumber()
	if err := d.Decode(&w); err != nil {
		return nil, fmt.Errorf("名单不是 JSON：%w", err)
	}
	if d.More() {
		return nil, errors.New("名单后面还有东西")
	}
	if err := noDupKeys(b); err != nil {
		return nil, err
	}
	if w.Schema != 1 {
		return nil, fmt.Errorf("名单版本 %d 不认识", w.Schema)
	}
	if !profile.ValidNode(w.Node) {
		return nil, errors.New("名单的节点名无效")
	}
	l := &List{Node: w.Node}
	var err error
	if l.Address, err = netip.ParseAddr(w.Address); err != nil || l.Address != s.Address {
		return nil, fmt.Errorf("名单不是给本机（%s）的：%q", s.Address, w.Address)
	}
	lease, err := strconv.ParseInt(string(w.Lease), 10, 64)
	if err != nil || lease <= 0 {
		return nil, fmt.Errorf("名单的租期无效：%q", w.Lease)
	}
	l.Lease = min(time.Duration(lease)*time.Second, MaxLease)
	l.Poll = DefaultPoll
	if w.Poll != "" {
		p, err := strconv.ParseInt(string(w.Poll), 10, 64)
		if err != nil || p <= 0 {
			return nil, fmt.Errorf("名单的 poll 无效：%q", w.Poll)
		}
		l.Poll = min(max(time.Duration(p)*time.Second, minPoll), maxPoll)
	}
	if len(w.STUN) > MaxSTUN {
		return nil, fmt.Errorf("名单里的 STUN 有 %d 个，最多 %d 个", len(w.STUN), MaxSTUN)
	}
	for _, x := range w.STUN {
		ap, err := netip.ParseAddrPort(x)
		if err != nil || !ap.Addr().Is4() || !publicV4(ap.Addr(), s) || ap.Port() == 0 {
			return nil, fmt.Errorf("名单里的 STUN 地址无效（只认公网 IPv4 加端口）：%q", x)
		}
		l.STUN = append(l.STUN, ap)
	}
	if w.Peers == nil {
		return nil, errors.New("名单里没有 peers")
	}
	if len(*w.Peers) > MaxPeers {
		return nil, fmt.Errorf("名单里有 %d 个对端，最多 %d 个", len(*w.Peers), MaxPeers)
	}
	names, addrs, keys := map[string]bool{}, map[netip.Addr]bool{}, map[[32]byte]bool{}
	for _, wp := range *w.Peers {
		p, err := parsePeer(wp, s)
		if err != nil {
			return nil, err
		}
		if names[p.Name] || addrs[p.Address] || keys[p.PublicKey] {
			return nil, fmt.Errorf("名单里的对端 %s 和别的重了（名字、地址或钥匙）", p.Name)
		}
		names[p.Name], addrs[p.Address], keys[p.PublicKey] = true, true, true
		l.Peers = append(l.Peers, p)
	}
	return l, nil
}

// noDupKeys：同一个对象里不许有重复的键（审查低 1）。Go 读 JSON 的键不分大小写，"peers" 和 "PEERS" 都在时后一个算数，
// 所以按不分大小写比。
func noDupKeys(b []byte) error {
	d := json.NewDecoder(bytes.NewReader(b))
	d.UseNumber()
	var walk func() error
	walk = func() error {
		t, err := d.Token()
		if err != nil {
			return err
		}
		switch t {
		case json.Delim('{'):
			seen := map[string]bool{}
			for d.More() {
				k, err := d.Token()
				if err != nil {
					return err
				}
				key := strings.ToLower(fmt.Sprint(k))
				if seen[key] {
					return fmt.Errorf("名单里的键 %q 重了", key)
				}
				seen[key] = true
				if err := walk(); err != nil {
					return err
				}
			}
			_, err = d.Token()
			return err
		case json.Delim('['):
			for d.More() {
				if err := walk(); err != nil {
					return err
				}
			}
			_, err = d.Token()
			return err
		}
		return nil
	}
	return walk()
}

func parsePeer(w wirePeer, s Self) (Peer, error) {
	p := Peer{Name: w.Name}
	if !profile.ValidNode(w.Name) {
		return p, fmt.Errorf("名单里的对端名无效：%q", w.Name)
	}
	a, err := netip.ParseAddr(w.Address)
	nw := s.Network.Masked()
	if err != nil || !a.Is4() || !nw.Contains(a) || a == nw.Addr() || a == lastAddr(nw) || a == s.Address || a == s.VPS {
		return p, fmt.Errorf("名单里 %s 的地址无效：%q", w.Name, w.Address)
	}
	p.Address = a
	k, err := base64.StdEncoding.DecodeString(w.PublicKey)
	if err != nil || len(k) != 32 || [32]byte(k) == [32]byte{} {
		return p, fmt.Errorf("名单里 %s 的公钥无效", w.Name)
	}
	p.PublicKey = [32]byte(k)
	return p, nil
}

// lastAddr 是 IPv4 网段的最后一个地址（广播）。
func lastAddr(p netip.Prefix) netip.Addr {
	a := p.Addr().As4()
	v := uint32(a[0])<<24 | uint32(a[1])<<16 | uint32(a[2])<<8 | uint32(a[3])
	v |= 1<<(32-p.Bits()) - 1
	return netip.AddrFrom4([4]byte{byte(v >> 24), byte(v >> 16), byte(v >> 8), byte(v)})
}

// ListURL 从档案的上报地址换出名单口的地址。
func ListURL(report string) (string, error) { return profile.SameService(report, ListPath) }

// Client 是取名单用的 HTTP 客户端：不走环境变量里的代理，不留长连接；名单只是读一个文件，10 秒够了。
// 3xx 不跟着走（审查中 3：Location 写域名就要查 DNS、连外面的主机），原样交回来，Fetch 当撤。
func Client() *http.Client {
	return &http.Client{Timeout: 10 * time.Second, Transport: &http.Transport{
		Proxy: nil, DisableKeepAlives: true, DialContext: (&net.Dialer{Timeout: 5 * time.Second}).DialContext,
	}, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
}

// Kind 是取一次名单的结果。
type Kind int

const (
	Renewed    Kind = iota // 取到、读得懂：续上
	Withdrawn              // 撤：404、403、400 这类，或 200 却读不懂
	NotRenewed             // 没续上：429、5xx、连不上、超时；不撤也不延期
)

func (k Kind) String() string {
	switch k {
	case Renewed:
		return "续上"
	case Withdrawn:
		return "撤"
	}
	return "没续上"
}

// Outcome 是取一次名单的结果；续上时带名单。
type Outcome struct {
	Kind Kind
	List *List
	Why  string
}

// Fetch 取一次名单（I11）：200 且读得懂是续上；429、5xx、连不上、超时是没续上（手上的名单最多再留 Grace）；
// 别的一律撤（宁可不直连）。
func Fetch(ctx context.Context, c *http.Client, url string, s Self) Outcome {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, url, nil)
	if err != nil {
		return Outcome{Kind: Withdrawn, Why: "名单口地址无效：" + err.Error()}
	}
	resp, err := c.Do(req)
	if err != nil {
		return Outcome{Kind: NotRenewed, Why: "取不到名单：" + err.Error()}
	}
	defer resp.Body.Close()
	if resp.StatusCode == http.StatusOK {
		body, err := io.ReadAll(io.LimitReader(resp.Body, maxBody))
		if err != nil {
			return Outcome{Kind: NotRenewed, Why: "读名单读到一半断了：" + err.Error()}
		}
		l, err := Parse(body, s)
		if err != nil {
			return Outcome{Kind: Withdrawn, Why: "VPS 回的名单读不懂：" + err.Error()}
		}
		return Outcome{Kind: Renewed, List: l, Why: fmt.Sprintf("取到名单，%d 个对端", len(l.Peers))}
	}
	// 非 200 照状态码判（审查低 2）：正文只为日志里的错误码，读不全也不影响判
	body, _ := io.ReadAll(io.LimitReader(resp.Body, 4096))
	switch {
	case resp.StatusCode == http.StatusTooManyRequests || resp.StatusCode >= 500:
		return Outcome{Kind: NotRenewed, Why: fmt.Sprintf("VPS 回了 %d%s", resp.StatusCode, errCode(body))}
	}
	return Outcome{Kind: Withdrawn, Why: fmt.Sprintf("VPS 回了 %d%s", resp.StatusCode, errCode(body))}
}

// codeRE：服务端回的错误码（unknown_source、agent 这类）；别的不进日志。
var codeRE = regexp.MustCompile(`^[a-z_]{1,32}$`)

func errCode(body []byte) string {
	var e struct {
		Error string `json:"error"`
	}
	if json.Unmarshal(body, &e) == nil && codeRE.MatchString(e.Error) {
		return "（" + e.Error + "）"
	}
	return ""
}

// Clock 给租期用：墙上钟和单调钟分开读（macOS 睡着时单调钟不走，墙上钟会被拨）。
type Clock interface {
	Wall() time.Time
	Mono() time.Duration
}

type realClock struct{ start time.Time }

func (r realClock) Wall() time.Time     { return time.Now().Round(0) } // 去掉单调钟读数，只比墙上钟
func (r realClock) Mono() time.Duration { return time.Since(r.start) }

var processStart = time.Now()

// RealClock 是真的钟。
func RealClock() Clock { return realClock{processStart} }

// Book 记着最后一次续上的名单和那一刻的两个钟。
type Book struct {
	mu   sync.Mutex
	list *List
	wall time.Time
	mono time.Duration
}

// Apply 记下一次取名单的结果：续上换名单、重新起算；撤清空；没续上什么都不动（不延期）。
func (b *Book) Apply(o Outcome, c Clock) {
	b.mu.Lock()
	defer b.mu.Unlock()
	switch o.Kind {
	case Renewed:
		b.list, b.wall, b.mono = o.List, c.Wall(), c.Mono()
	case Withdrawn:
		b.list = nil
	}
}

// Current 是此刻还有效的名单；没取到过、撤了、过期了都是 nil。从上次取到起最多 Grace（服务端租期更短按它）。
// 两个钟各自算，哪个先满算哪个：墙上钟往后拨了照单调钟，睡着时单调钟不走照墙上钟。
func (b *Book) Current(c Clock) *List {
	b.mu.Lock()
	defer b.mu.Unlock()
	if b.list == nil {
		return nil
	}
	if limit := b.limitLocked(); c.Wall().Sub(b.wall) >= limit || c.Mono()-b.mono >= limit {
		return nil
	}
	return b.list
}

func (b *Book) limitLocked() time.Duration { return min(b.list.Lease, Grace) }

// Until 是此刻的名单在墙上钟哪一刻失效；没有名单是零值。
func (b *Book) Until(c Clock) time.Time {
	if b.Current(c) == nil {
		return time.Time{}
	}
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.wall.Add(b.limitLocked())
}

// Fetched 是此刻的名单哪一刻（墙上钟）取到的；没有名单是零值。
func (b *Book) Fetched(c Clock) time.Time {
	if b.Current(c) == nil {
		return time.Time{}
	}
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.wall
}

// Peers 是此刻还有效的对端；没有就是 nil。
func (b *Book) Peers(c Clock) []Peer {
	l := b.Current(c)
	if l == nil || len(l.Peers) == 0 {
		return nil
	}
	return append([]Peer(nil), l.Peers...)
}
