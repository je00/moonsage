// Package devices 是 moonsage devices（设计 6.6、7.5）：经隧道向 VPS 取「我可访问 / 可访问我」两组设备，
// 按 6.6 的规矩少量实测端口，列出来或给一台的三段路径。
//
// 四件事分开取、分开说：授权和在线来自 VPS（GET /client/v1/peers，和面板连接视图同源），端口实测是本机探的，
// 正在连读本机的连接表。本机到 VPS 断了时只报一次，设备一律写「暂时看不到」，不当成它们的问题。
package devices

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"time"

	"moonsage/client/internal/profile"
)

// PeersPath 是设备视图的路径：和上报（档案的 report）同一个口（设计 7.5）。
const PeersPath = "/client/v1/peers"

// Scope 是一条授权范围：protocol 是 all、tcp、udp，认不出时是 unknown；ports 是闭区间端口段；text 是面板的措辞。
type Scope struct {
	Protocol string   `json:"protocol"`
	Ports    [][2]int `json:"ports"`
	Text     string   `json:"text"`
}

// Online 是 VPS 看到的在线状态。AWG：recent、idle、never、unknown 加最近一次握手（Unix 秒）；
// VLESS：traffic、quiet、unknown；VPS 自己：hub。
type Online struct {
	State         string `json:"state"`
	LastHandshake *int64 `json:"last_handshake,omitempty"`
}

// Grant 是接口里的一台设备（某一个方向上）。
type Grant struct {
	Name     string   `json:"name"`
	Kind     string   `json:"kind"` // awg、vless、vps
	Address  string   `json:"address"`
	Relation string   `json:"relation"` // mutual、one_way
	Access   string   `json:"access"`   // full、partial
	Scopes   []Scope  `json:"scopes"`
	Domains  []string `json:"domains"`
	Online   Online   `json:"online"`
}

// View 是接口的回应（设计 7.5，Z10 定稿）。
type View struct {
	Schema          int     `json:"schema"`
	Node            string  `json:"node"`
	Address         string  `json:"address"`
	Now             int64   `json:"now"` // VPS 的钟，「多久前握手」按它算
	OnlineAvailable bool    `json:"online_available"`
	Outbound        []Grant `json:"outbound"`
	Inbound         []Grant `json:"inbound"`
}

// PeersURL 从档案的上报地址换出设备视图的地址：同一个口，路径换成 PeersPath。
func PeersURL(report string) (string, error) { return profile.SameService(report, PeersPath) }

// HTTPError 是 VPS 回了、但不是 200。
type HTTPError struct {
	Status int
	Code   string
}

func (e *HTTPError) Error() string {
	switch {
	case e.Status == http.StatusForbidden && e.Code == "unknown_source":
		return "VPS 认不出这台设备（登记里没有这个内网地址，或刚换过）"
	case e.Status == http.StatusServiceUnavailable && e.Code == "agent":
		return "VPS 的管理代理暂时读不到授权"
	case e.Status == http.StatusTooManyRequests:
		return "问得太频，过一会儿再试"
	case e.Status == http.StatusNotFound:
		return "VPS 上还没有设备视图（服务端是 Z10 之前的版本）"
	}
	if e.Code != "" {
		return fmt.Sprintf("VPS 回了 %d（%s）", e.Status, e.Code)
	}
	return fmt.Sprintf("VPS 回了 %d", e.Status)
}

// Client 是取设备视图用的 HTTP 客户端：不走环境变量里的代理（同上报），不留长连接。
// VPS 那头冷的时候要跑一遍节点视图脚本，所以整体给 30 秒；连不上 5 秒就放弃。
func Client() *http.Client {
	return &http.Client{Timeout: 30 * time.Second, Transport: &http.Transport{
		Proxy: nil, DisableKeepAlives: true, DialContext: (&net.Dialer{Timeout: 5 * time.Second}).DialContext,
	}, CheckRedirect: noRedirect}
}

// noRedirect：3xx 不跟着走，原样交回来（Z13c 审查中 3：Location 写域名就要查 DNS、连外面的主机）。
func noRedirect(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }

// Fetch 取一次。VPS 回了别的状态码时错误是 *HTTPError；连不上、超时是网络错误。
func Fetch(ctx context.Context, c *http.Client, peersURL string) (*View, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, peersURL, nil)
	if err != nil {
		return nil, err
	}
	resp, err := c.Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	body, err := io.ReadAll(io.LimitReader(resp.Body, 4<<20))
	if err != nil {
		return nil, err
	}
	if resp.StatusCode != http.StatusOK {
		var e struct {
			Error string `json:"error"`
		}
		json.Unmarshal(body, &e)
		return nil, &HTTPError{Status: resp.StatusCode, Code: e.Error}
	}
	var v View
	if err := json.Unmarshal(body, &v); err != nil || v.Schema != 1 {
		return nil, fmt.Errorf("VPS 回的设备视图看不懂")
	}
	return &v, nil
}

// Entry 是一台设备：两个方向的授权并在一起（双向的只出现一次）。
type Entry struct {
	Grant
	Out *Grant `json:"outbound,omitempty"` // 本机能访问它：授权范围
	In  *Grant `json:"inbound,omitempty"`  // 它能访问本机：授权范围
}

// ID 是 kind:name（AWG、VLESS 可能同名）。
func (e *Entry) ID() string { return e.Kind + ":" + e.Name }

// Direction 是方向的措辞（同面板）。
func (e *Entry) Direction() string {
	switch {
	case e.Out != nil && e.In != nil:
		return "↔ 双向"
	case e.Out != nil:
		return "→ 我可访问"
	}
	return "← 可访问我"
}

// Merge 把两组并成一台一项。
func Merge(v *View) []*Entry {
	byID := map[string]*Entry{}
	var list []*Entry
	add := func(g Grant, out bool) {
		e := byID[g.Kind+":"+g.Name]
		if e == nil {
			e = &Entry{Grant: g}
			byID[e.ID()] = e
			list = append(list, e)
		}
		if out {
			e.Out = &g
		} else {
			e.In = &g
		}
	}
	for _, g := range v.Outbound {
		add(g, true)
	}
	for _, g := range v.Inbound {
		add(g, false)
	}
	return list
}

// Pins 是置顶的设备名（6.6 的 ★），存在状态目录的 pinned-devices.json：{"pinned": ["nas", ...]}。
type Pins map[string]bool

// LoadPins 读置顶；文件不在就是没有。
func LoadPins(path string) (Pins, error) {
	b, err := readFile(path)
	if errors.Is(err, os.ErrNotExist) {
		return Pins{}, nil
	}
	if err != nil {
		return nil, err
	}
	var f struct {
		Pinned []string `json:"pinned"`
	}
	if err := json.Unmarshal(b, &f); err != nil {
		return nil, fmt.Errorf("%s 读不懂：%w", path, err)
	}
	p := Pins{}
	for _, n := range f.Pinned {
		p[n] = true
	}
	return p, nil
}

// SavePins 写置顶（0644，先写临时文件再改名）。
func SavePins(path string, p Pins) error {
	names := make([]string, 0, len(p))
	for n, on := range p {
		if on {
			names = append(names, n)
		}
	}
	sort.Strings(names)
	b, _ := json.MarshalIndent(map[string][]string{"pinned": names}, "", "  ")
	return writeFile(path, append(b, '\n'), 0o644)
}

// SaveCache 记下最近一次取到的设备视图（0600，里面有授权）：本机到 VPS 断了时照它列出设备，写「暂时看不到」。
func SaveCache(path string, v *View) error {
	b, err := json.Marshal(v)
	if err != nil {
		return err
	}
	return writeFile(path, b, 0o600)
}

// LoadCache 读最近一次的；没有或读不懂返回 nil。
func LoadCache(path string) *View {
	b, err := readFile(path)
	if err != nil {
		return nil
	}
	var v View
	if json.Unmarshal(b, &v) != nil || v.Schema != 1 {
		return nil
	}
	return &v
}

// maxStateFile 是置顶、断线缓存最多读多大：再大就是坏了，当空。
const maxStateFile = 4 << 20

// readFile 读状态目录里的小文件：不跟符号链接、只认普通文件、最多 maxStateFile。是链接、不是普通文件、太大都报错，
// 调用的人当空（置顶记一行照跑，缓存当没有）。
func readFile(path string) ([]byte, error) {
	f, err := os.OpenFile(path, os.O_RDONLY|noFollow, 0)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return nil, err
		}
		return nil, fmt.Errorf("%s 打不开（是符号链接，或没权限）：%w", path, err)
	}
	defer f.Close()
	if fi, err := f.Stat(); err != nil || !fi.Mode().IsRegular() {
		return nil, fmt.Errorf("%s 不是普通文件", path)
	}
	b, err := io.ReadAll(io.LimitReader(f, maxStateFile+1))
	if err != nil {
		return nil, err
	}
	if len(b) > maxStateFile {
		return nil, fmt.Errorf("%s 太大了", path)
	}
	return b, nil
}

// writeFile 原子写：同目录临时文件、写完 fsync、改权限、再改名换上（改名换掉的是链接本身，不跟着写到别处）。
func writeFile(path string, b []byte, mode os.FileMode) error {
	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
		return err
	}
	tmp, err := os.CreateTemp(filepath.Dir(path), "."+filepath.Base(path)+".")
	if err != nil {
		return err
	}
	defer os.Remove(tmp.Name())
	if _, err := tmp.Write(b); err != nil {
		tmp.Close()
		return err
	}
	if err := tmp.Sync(); err != nil {
		tmp.Close()
		return err
	}
	if err := tmp.Chmod(mode); err != nil {
		tmp.Close()
		return err
	}
	if err := tmp.Close(); err != nil {
		return err
	}
	return os.Rename(tmp.Name(), path)
}

// Find 按名字找（不分大小写）；AWG、VLESS 同名时都给。
func Find(list []*Entry, name string) []*Entry {
	var hit []*Entry
	for _, e := range list {
		if strings.EqualFold(e.Name, name) {
			hit = append(hit, e)
		}
	}
	return hit
}
