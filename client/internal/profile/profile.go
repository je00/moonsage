// Package profile 是客户端档案（设计 7.1，服务端 lib/server_kit_client_profile.py 生成）：读、核、存本机缓存、刷新。
//
// 缓存 0600：档案里有 wstunnel 的路径密钥，profile_url 里有令牌。断网、VPS 换 IP 时照用缓存里的。
// 刷新：每 6 小时一次、每次切换线路后一次（时机由状态机定）、上报回应带的摘要和本机的对不上时一次（91）；刷不到不影响运行。
// 刷新的错误分两类（91，设计 7.1「上报回应带摘要」）：FetchError 是「取失败」（连不上、超时、5xx、429、408、读到一半断了），
// 过一会儿再取可能就好；别的是「取到了」（4xx、档案不合法、节点不对、存不下），再取也一样。
// 404 单独认得出（NotFound）：经前门时订阅服务的 5xx 和前门限连接的 503 都被改成 404，404 不一定是真没有，由调的人定怎么办。
// 日志里不出现令牌和路径密钥：网址只写主机名。
package profile

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"maps"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"
	"unicode"
)

// Endpoint 是一个 UDP 入口。
type Endpoint struct {
	Profile string `json:"profile"` // main、backup1、backup2
	Host    string `json:"host"`
	Port    int    `json:"port"`
}

// Addr 是 host:port。
func (e Endpoint) Addr() string { return net.JoinHostPort(e.Host, strconv.Itoa(e.Port)) }

// Name 是给人看的名字，措辞同面板。
func (e Endpoint) Name() string {
	switch e.Profile {
	case "main":
		return "主入口"
	case "backup1":
		return "备用 1"
	case "backup2":
		return "备用 2"
	}
	return e.Profile
}

// TCP 是 TCP 备用线路（wstunnel）。
type TCP struct {
	URL        string `json:"url"`
	PathPrefix string `json:"path_prefix"`
	Remote     string `json:"remote"`
	Wstunnel   struct {
		Version string            `json:"version"`
		SHA256  map[string]string `json:"sha256"`
	} `json:"wstunnel"`
}

// Profile 是一份档案里 moonsaged 用得到的部分；别的字段（混淆参数、tun、订阅）原样留在缓存里给别人用。
type Profile struct {
	Schema int    `json:"schema"`
	Node   string `json:"node"`
	AWG    struct {
		Address         string     `json:"address"`
		ServerPublicKey string     `json:"server_public_key"`
		AllowedIPs      []string   `json:"allowed_ips"`
		MTU             int        `json:"mtu"`
		Endpoints       []Endpoint `json:"endpoints"`
	} `json:"awg"`
	TCP   *TCP `json:"tcp"`
	Probe struct {
		Target string `json:"target"`
		Mode   string `json:"mode"`
	} `json:"probe"`
	ProfileURL        string   `json:"profile_url"`
	ClashSubscription string   `json:"clash_subscription"`
	PanelURL          string   `json:"panel_url,omitempty"`
	DoH               []string `json:"doh,omitempty"`
	Report            string   `json:"report"`
	// Hosts 是内网域名到地址，和这个节点订阅里注入的同源（设计 7.1）：没有 Clash 的设备（Linux、NAS）由 moonsaged
	// 写进 hosts 里自己那一段（8.1）。nil 是档案里没有这一项（旧服务端）：不碰 hosts；空表是服务端撤了映射：清掉那一段。
	// 只有精确名字（通配的服务端不放）。
	Hosts map[string]string `json:"hosts"`
	// HomeRaw 是 home 段原文（设计 7.1，Z11）；解析好的在 Home。
	HomeRaw json.RawMessage `json:"home"`
	// Home 是在家直连（6.7）：nil 是档案里没有这一段（面板没登记家里网络），或这一段读不懂（原因在 HomeErr）。
	Home    *Home  `json:"-"`
	HomeErr string `json:"-"`

	raw    []byte
	digest string
}

var (
	nodeRE   = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9_.-]{0,63}$`)
	prefixRE = regexp.MustCompile(`^[0-9a-f]{32}$`)
	wssRE    = regexp.MustCompile(`^wss?://[A-Za-z0-9.-]+:[0-9]{1,5}$`)
	remoteRE = regexp.MustCompile(`^[0-9.]+:[0-9]{1,5}$`)
	shaRE    = regexp.MustCompile(`^[0-9a-f]{64}$`)
)

// ValidNode：节点名的规矩（和服务端登记的一样）。档案、直连名单里的节点名都照它核。
func ValidNode(s string) bool { return nodeRE.MatchString(s) }

// SameService 从档案的上报地址换出同一个口上别的路径（设计 7.5：档案不另加地址，取 report、换路径）。
func SameService(report, path string) (string, error) {
	u, err := url.Parse(report)
	if err != nil || (u.Scheme != "http" && u.Scheme != "https") || u.Host == "" || u.User != nil {
		return "", fmt.Errorf("档案里的上报地址无效：%q", report)
	}
	u.Path, u.RawPath, u.RawQuery, u.Fragment = path, "", "", ""
	return u.String(), nil
}

// Parse 读一份档案并核对 moonsaged 要用的字段。
func Parse(b []byte) (*Profile, error) {
	p := &Profile{}
	if err := json.Unmarshal(b, p); err != nil {
		return nil, fmt.Errorf("档案不是 JSON：%w", err)
	}
	if p.Schema != 1 {
		return nil, fmt.Errorf("档案版本 %d 不认识", p.Schema)
	}
	if !nodeRE.MatchString(p.Node) {
		return nil, errors.New("档案的节点名无效")
	}
	if len(p.AWG.Endpoints) == 0 || p.AWG.Endpoints[0].Profile != "main" {
		return nil, errors.New("档案里没有 UDP 主入口")
	}
	for _, e := range p.AWG.Endpoints {
		if e.Host == "" || e.Port < 1 || e.Port > 65535 {
			return nil, errors.New("档案里的 UDP 入口无效")
		}
	}
	if ip := net.ParseIP(p.Probe.Target); ip == nil || ip.To4() == nil {
		return nil, errors.New("档案里的探测口无效")
	}
	if t := p.TCP; t != nil {
		if !wssRE.MatchString(t.URL) || !prefixRE.MatchString(t.PathPrefix) || !remoteRE.MatchString(t.Remote) {
			return nil, errors.New("档案里的 TCP 线路无效")
		}
		for _, d := range t.Wstunnel.SHA256 {
			if !shaRE.MatchString(d) {
				return nil, errors.New("档案里 wstunnel 的 sha256 无效")
			}
		}
	}
	if p.ProfileURL != "" {
		if u, err := url.Parse(p.ProfileURL); err != nil || u.Scheme != "https" || u.Host == "" {
			return nil, errors.New("档案的 profile_url 无效")
		}
	}
	if p.ClashSubscription != "" {
		if u, err := url.Parse(p.ClashSubscription); err != nil || u.Scheme != "https" || u.Hostname() == "" || u.User != nil {
			return nil, errors.New("档案的 clash_subscription 无效")
		}
	}
	if p.PanelURL != "" && !validPanelURL(p.PanelURL, p.AWG.AllowedIPs) {
		return nil, errors.New("档案的 panel_url 无效：须为内网 IPv4 加端口的 HTTP(S) 地址")
	}
	if len(p.DoH) > 4 {
		return nil, errors.New("档案的 doh 最多有 4 项")
	}
	for i, s := range p.DoH {
		if _, ok := DoHAddress(s); !ok {
			return nil, fmt.Errorf("档案的 doh 第 %d 项无效：须为 IPv4 的 HTTPS JSON 查询入口", i+1)
		}
	}
	if h, err := parseHome(p.HomeRaw); err != nil {
		p.HomeErr = err.Error()
	} else {
		p.Home = h
	}
	p.raw = append([]byte(nil), b...)
	sum := sha256.Sum256(b)
	p.digest = hex.EncodeToString(sum[:])
	return p, nil
}

func validPanelURL(raw string, allowed []string) bool {
	u, addr, ok := ipv4URL(raw)
	if !ok || (u.Scheme != "http" && u.Scheme != "https") || u.Port() == "" || u.Path != "" {
		return false
	}
	for _, cidr := range allowed {
		if p, err := netip.ParsePrefix(cidr); err == nil && p.Contains(addr.Addr()) {
			return true
		}
	}
	return false
}

// DoHAddress 是 JSON DoH 入口的 IPv4 和端口。nft 只放行同一地址和端口。
func DoHAddress(raw string) (netip.AddrPort, bool) {
	u, dst, ok := ipv4URL(raw)
	return dst, ok && u.Scheme == "https" && u.Path != ""
}

func ipv4URL(raw string) (*url.URL, netip.AddrPort, bool) {
	u, err := url.Parse(raw)
	if err != nil || u.User != nil || u.ForceQuery || u.RawQuery != "" || strings.Contains(raw, "#") {
		return nil, netip.AddrPort{}, false
	}
	ip, err := netip.ParseAddr(u.Hostname())
	if err != nil || !ip.Is4() {
		return nil, netip.AddrPort{}, false
	}
	port := uint64(443)
	switch {
	case u.Host == ip.String():
	case strings.HasPrefix(u.Host, ip.String()+":"):
		port, err = strconv.ParseUint(u.Port(), 10, 16)
		if err != nil || port == 0 {
			return nil, netip.AddrPort{}, false
		}
	default:
		return nil, netip.AddrPort{}, false
	}
	return u, netip.AddrPortFrom(ip, uint16(port)), true
}

// Secrets 是档案里的秘密：wstunnel 的路径密钥、档案和订阅地址（里面有令牌）连同令牌本身。诊断报告最后再抹一遍用。
func (p *Profile) Secrets() []string {
	var out []string
	if p.TCP != nil && p.TCP.PathPrefix != "" {
		out = append(out, p.TCP.PathPrefix)
	}
	for _, u := range []string{p.ProfileURL, p.ClashSubscription} {
		if u == "" {
			continue
		}
		out = append(out, u)
		if x, err := url.Parse(u); err == nil {
			for _, seg := range strings.Split(x.Path, "/") {
				if len(seg) >= 16 {
					out = append(out, seg)
				}
			}
		}
	}
	return out
}

// Raw 是档案原文。
func (p *Profile) Raw() []byte { return p.raw }

// TunExcludeHosts 是档案 tun 段排除里的 /32：VPS 的公网地址（lib/server_kit_client_tun.py）。电脑版 App 的保底层（app 命令）、
// 断网保护的自动例外（初始地址）都用它。照档案的顺序，去重；没有 tun 段是空。
func (p *Profile) TunExcludeHosts() []string {
	var raw struct {
		Tun struct {
			Exclude []string `json:"route-exclude-address"`
		} `json:"tun"`
	}
	if json.Unmarshal(p.raw, &raw) != nil {
		return nil
	}
	var out []string
	seen := map[string]bool{}
	for _, e := range raw.Tun.Exclude {
		if pf, err := netip.ParsePrefix(e); err == nil && pf.Addr().Is4() && pf.Bits() == 32 && !seen[pf.Addr().String()] {
			seen[pf.Addr().String()] = true
			out = append(out, pf.Addr().String())
		}
	}
	return out
}

// EndpointNames 是各 UDP 入口给人看的名字。
func (p *Profile) EndpointNames() []string {
	out := make([]string, len(p.AWG.Endpoints))
	for i, e := range p.AWG.Endpoints {
		out[i] = e.Name()
	}
	return out
}

// Load 读本机缓存。
func Load(path string) (*Profile, error) {
	b, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	return Parse(b)
}

// Save 原子地写本机缓存，0600。
func Save(path string, b []byte) error {
	dir := filepath.Dir(path)
	f, err := os.CreateTemp(dir, ".profile-*")
	if err != nil {
		return err
	}
	tmp := f.Name()
	defer os.Remove(tmp)
	if err := f.Chmod(0o600); err != nil {
		f.Close()
		return err
	}
	if _, err := f.Write(b); err != nil {
		f.Close()
		return err
	}
	if err := f.Sync(); err != nil {
		f.Close()
		return err
	}
	if err := f.Close(); err != nil {
		return err
	}
	return os.Rename(tmp, path)
}

// HostOf 是网址的主机名（日志里只写它，不写令牌）。
func HostOf(u string) string {
	if x, err := url.Parse(u); err == nil && x.Host != "" {
		return x.Host
	}
	return "（网址无效）"
}

// FetchError 是「取失败」：没从前门拿到一份完整的回答。Error() 就是原来那句，日志、回话不变。
type FetchError struct{ Err error }

func (e *FetchError) Error() string { return e.Err.Error() }
func (e *FetchError) Unwrap() error { return e.Err }

// StatusError 是前门回的不是 200。Error() 就是原来那句「前门回 <码>」。
type StatusError struct{ Code int }

func (e *StatusError) Error() string { return fmt.Sprintf("前门回 %d", e.Code) }

// NotFound：前门回了 404。经前门时它也可能是订阅服务正重启（5xx）、前门限连接（503）被改过来的。
func NotFound(err error) bool {
	var s *StatusError
	return errors.As(err, &s) && s.Code == http.StatusNotFound
}

// FetchFailed：这个错是「取失败」（过一会儿再取可能就好），不是「取到了」。
func FetchFailed(err error) bool {
	var f *FetchError
	return errors.As(err, &f)
}

// Store 是本机缓存加刷新。
type Store struct {
	Path   string
	Client *http.Client
	Log    func(string)
	// OnChange 在档案换了以后调（moonsaged 用它更新 wstunnel 的配置）。
	OnChange func(old, new *Profile)
	PSK      func(context.Context) (string, error) // 每次认证现读主隧道的 AWG 配置

	// rsem 让一次只刷一份：后台那次和 moonsage profile refresh 那次串着来（89），OnChange 不会为同一份调两次。
	// 是信号量不是锁：手动那次等它时要认 ctx（后台那次卡在前门上最长 30 秒，控制口一问只有 10 秒）
	rsem      chan struct{}
	mu        sync.Mutex
	cur       *Profile
	refreshed time.Time // 最近一次刷新成功（没变也算）
	failed    time.Time // 最近一次刷新失败
	badMAC    bool
	published string // 上报口给的最近一次档案摘要
	running   bool
}

// Open 读缓存。
func Open(path string, log func(string)) (*Store, error) {
	p, err := Load(path)
	if err != nil {
		return nil, err
	}
	if fi, err := os.Stat(path); err == nil && fi.Mode().Perm()&0o077 != 0 {
		os.Chmod(path, 0o600) // 有人改宽了：收回
	}
	if log == nil {
		log = func(string) {}
	}
	return &Store{Path: path, cur: p, Log: log, Client: &http.Client{Timeout: 30 * time.Second}}, nil
}

// Get 是当前档案。
func (s *Store) Get() *Profile {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.cur
}

// Times 是最近一次刷新成功、失败的时刻（给 status）。
func (s *Store) Times() (ok, failed time.Time) {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.refreshed, s.failed
}

// ObserveDigest 记下上报口的摘要，返回当前档案能否联网刷新。
func (s *Store) ObserveDigest(digest string) bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.published = digest
	return s.cur.ProfileURL != ""
}

// UpdateInfo 与档案使用同一份快照，避免 App 拿到不同轮次的订阅和刷新时刻。
func (s *Store) UpdateInfo() (p *Profile, refreshed, failed time.Time, pending, badMAC bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	p = s.cur
	return p, s.refreshed, s.failed, p.ProfileURL == "" && s.published != "" && s.published != p.digest, s.badMAC
}

// Digest 是档案原文的 SHA-256，与上报口的摘要同算法。
func (p *Profile) Digest() string { return p.digest }

// RefreshAsync 在后台刷新一次；上一次还没完就不再起。
func (s *Store) RefreshAsync(ctx context.Context) {
	s.mu.Lock()
	if s.running {
		s.mu.Unlock()
		return
	}
	s.running = true
	s.mu.Unlock()
	go func() {
		defer func() {
			s.mu.Lock()
			s.running = false
			s.mu.Unlock()
		}()
		s.Refresh(ctx)
	}()
}

// Refresh 从 profile_url 取一份新的；取不到、不合法、节点不对都照用旧的，只记一行。
func (s *Store) Refresh(ctx context.Context) error {
	_, err := s.RefreshNow(ctx)
	return err
}

// RefreshNow 同 Refresh，再回一句给人看的：换了的话是「档案已更新……」那一句，没变是空（moonsage profile refresh，89）。
// 前一次还在刷时等它刷完再刷一次：手里那份是点了以后才取的。
func (s *Store) RefreshNow(ctx context.Context) (string, error) {
	sem, err := s.beginUpdate(ctx)
	if err != nil {
		return "", err
	}
	defer func() { <-sem }()
	old := s.Get()
	if old.ProfileURL == "" {
		return OfflineRefresh, nil
	}
	msg, err := s.refresh(ctx, old)
	if err != nil {
		s.mu.Lock()
		s.failed = time.Now()
		s.badMAC = s.badMAC || errors.Is(err, ErrMAC)
		s.mu.Unlock()
		s.Log(fmt.Sprintf("档案刷新失败（%s），照用本机那份：%v", HostOf(old.ProfileURL), err))
	}
	return msg, err
}

// OfflineRefresh 是手动刷新无发布地址的档案时给人的说明。定时刷新同样跳过，不记成败。
const OfflineRefresh = "此档案不自动刷新，有更新时请从面板重新下载，再用 moonsage profile import 导入"

func (s *Store) beginUpdate(ctx context.Context) (chan struct{}, error) {
	s.mu.Lock()
	if s.rsem == nil {
		s.rsem = make(chan struct{}, 1)
	}
	sem := s.rsem
	s.mu.Unlock()
	select {
	case sem <- struct{}{}:
		return sem, nil
	case <-ctx.Done():
		return nil, &FetchError{errors.New("上一次档案更新还没完，过一会儿再试")}
	}
}

func (s *Store) refresh(ctx context.Context, old *Profile) (string, error) {
	ctx, cancel := context.WithTimeout(ctx, 30*time.Second)
	defer cancel()
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, old.ProfileURL, nil)
	if err != nil {
		return "", errors.New("profile_url 无效")
	}
	req.Header.Set("User-Agent", "moonsaged")
	// 刷完就关连接：几小时才刷一次，保活没用，反倒在前门上多占一条空闲连接（Go 默认留 90 秒；Z5 实测前门上同一台设备 2 条）
	req.Close = true
	resp, err := s.Client.Do(req)
	if err != nil {
		var ue *url.Error
		if errors.As(err, &ue) {
			return "", &FetchError{ue.Err} // 不带网址（里面有令牌）
		}
		return "", &FetchError{err}
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		err := &StatusError{resp.StatusCode}
		if resp.StatusCode >= 500 || resp.StatusCode == http.StatusTooManyRequests || resp.StatusCode == http.StatusRequestTimeout {
			return "", &FetchError{err} // 订阅服务正重启、前门忙
		}
		return "", err
	}
	b, err := ReadBody(resp.Body)
	if err != nil {
		return "", &FetchError{err}
	}
	psk, err := s.readPSK(ctx)
	if err != nil {
		return "", err
	}
	if err := Verify(b, resp.Header.Get(MACHeader), psk); err != nil {
		return "", err
	}
	p, err := Parse(b)
	if err != nil {
		return "", err
	}
	return s.adopt(old, p)
}

// Import 用本机主隧道的密钥核档案文件，和联网刷新串行采用。
func (s *Store) Import(ctx context.Context, file []byte) (string, error) {
	sem, err := s.beginUpdate(ctx)
	if err != nil {
		return "", err
	}
	defer func() { <-sem }()
	psk, err := s.readPSK(ctx)
	if err != nil {
		return "", err
	}
	p, err := ParseFile(file, psk)
	if err != nil {
		return "", err
	}
	return s.adopt(s.Get(), p)
}

func (s *Store) readPSK(ctx context.Context) (string, error) {
	if s.PSK != nil {
		if key, err := s.PSK(ctx); err == nil && key != "" {
			return key, nil
		}
	}
	return "", &FetchError{errors.New("读不到本机 AWG 配置中的预共享密钥")}
}

func (s *Store) adopt(old, p *Profile) (string, error) {
	if p.Node != old.Node {
		return "", fmt.Errorf("取到的是节点 %s 的档案，不是 %s", p.Node, old.Node)
	}
	changed := !bytes.Equal(p.raw, old.raw)
	if changed {
		if err := Save(s.Path, p.raw); err != nil {
			return "", fmt.Errorf("存不下：%w", err)
		}
	}
	s.mu.Lock()
	if changed {
		s.cur = p
	}
	s.refreshed = time.Now()
	s.badMAC = false
	s.mu.Unlock()
	if !changed {
		return "", nil
	}
	msg := "档案已更新" + Diff(old, p)
	s.Log(msg)
	if s.OnChange != nil {
		s.OnChange(old, p)
	}
	return msg, nil
}

// Diff 用一句话说档案哪里变了（不说秘密本身）。
func Diff(a, b *Profile) string {
	var parts []string
	ea, _ := json.Marshal(a.AWG.Endpoints)
	eb, _ := json.Marshal(b.AWG.Endpoints)
	if !bytes.Equal(ea, eb) {
		parts = append(parts, "UDP 入口")
	}
	ta, _ := json.Marshal(a.TCP)
	tb, _ := json.Marshal(b.TCP)
	if !bytes.Equal(ta, tb) {
		parts = append(parts, "TCP 线路")
	}
	if a.Probe != b.Probe {
		parts = append(parts, "探测口")
	}
	if a.AWG.ServerPublicKey != b.AWG.ServerPublicKey {
		parts = append(parts, "VPS 公钥")
	}
	// 马上用上的两样：内网域名马上重写 hosts 那一段（89：moonsage profile refresh 把这句回给人看，只改了 hosts 时不能说没变）、
	// 在家直连马上重判
	var now []string
	if (a.Hosts == nil) != (b.Hosts == nil) || !maps.Equal(a.Hosts, b.Hosts) {
		now = append(now, "内网域名，马上更新 hosts")
	}
	if !bytes.Equal(a.HomeRaw, b.HomeRaw) {
		now = append(now, "在家直连，马上重判在不在家")
	}
	if a.PanelURL != b.PanelURL {
		now = append(now, "面板地址")
	}
	if !slices.Equal(a.DoH, b.DoH) {
		now = append(now, "DoH")
	}
	if a.ClashSubscription != b.ClashSubscription {
		now = append(now, "订阅地址")
	}
	switch {
	case len(parts) == 0 && len(now) == 0:
		return "（moonsaged 用到的部分没变）"
	case len(parts) == 0:
		return "（变了：" + strings.Join(now, "；") + "）"
	}
	out := "（变了：" + strings.Join(parts, "、") + "；下次切换线路时用上"
	if len(now) > 0 {
		out += "。也变了：" + strings.Join(now, "；")
	}
	return out + "）"
}

// FileSHA256 是文件的 sha256（核 wstunnel 二进制用）。
func FileSHA256(path string) (string, error) {
	f, err := os.Open(path)
	if err != nil {
		return "", err
	}
	defer f.Close()
	h := sha256.New()
	if _, err := io.Copy(h, f); err != nil {
		return "", err
	}
	return hex.EncodeToString(h.Sum(nil)), nil
}

// Obfuscation 是档案 awg.obfuscation 里的 AWG 混淆参数（服务端 lib/server_kit_client_profile.py 的 OBFUSCATION_KEYS）。
type Obfuscation struct {
	Jc, Jmin, Jmax, S1, S2, S3, S4 int
	H1, H2, H3, H4, I1             string
}

var obfuscationInts = []string{"jc", "jmin", "jmax", "s1", "s2", "s3", "s4"}
var obfuscationStrs = []string{"h1", "h2", "h3", "h4", "i1"}

// Obfuscation 读混淆参数（Z8e：登记时由档案拼 AWG 配置要用）。规矩同服务端：12 个键一个不多一个不少，
// 前 7 个是不小于 0 的整数，后 5 个是不超过 2048 字、没有控制字符的字符串（拼进配置时不会多出一行）。
// 平常读档案用不着它，所以 Parse 不核这一段：没有或不对时只有登记失败。
func (p *Profile) Obfuscation() (*Obfuscation, error) {
	var raw struct {
		AWG struct {
			Obfuscation map[string]json.RawMessage `json:"obfuscation"`
		} `json:"awg"`
	}
	if err := json.Unmarshal(p.raw, &raw); err != nil {
		return nil, fmt.Errorf("档案不是 JSON：%w", err)
	}
	m := raw.AWG.Obfuscation
	if m == nil {
		return nil, errors.New("档案里没有 AWG 混淆参数（服务端太旧，先升级 server-kit）")
	}
	if len(m) != len(obfuscationInts)+len(obfuscationStrs) {
		return nil, errors.New("档案里的 AWG 混淆参数不全或多了")
	}
	o := &Obfuscation{}
	ints := []*int{&o.Jc, &o.Jmin, &o.Jmax, &o.S1, &o.S2, &o.S3, &o.S4}
	for i, k := range obfuscationInts {
		v, ok := m[k]
		if !ok || json.Unmarshal(v, ints[i]) != nil || *ints[i] < 0 || strings.ContainsAny(string(v), ".eE") {
			return nil, fmt.Errorf("档案里的 AWG 混淆参数 %s 无效", k)
		}
	}
	strs := []*string{&o.H1, &o.H2, &o.H3, &o.H4, &o.I1}
	for i, k := range obfuscationStrs {
		v, ok := m[k]
		if !ok || json.Unmarshal(v, strs[i]) != nil || len(*strs[i]) > 2048 || strings.IndexFunc(*strs[i], unicode.IsControl) >= 0 {
			return nil, fmt.Errorf("档案里的 AWG 混淆参数 %s 无效", k)
		}
	}
	return o, nil
}
