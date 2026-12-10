package daemon

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"moonsage/client/internal/asadmin"
	"net/netip"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"time"

	"moonsage/client/internal/ctl"
)

// 手动连接、断开内网（Z8c，主线 11-17）：moonsage link up|down，只认 root。
// 断开时主循环暂停（不探测、不切换、不上报），AWG 下线（驱动支持时），内网网段的黑洞接住；
// 选择存在状态目录的 link.json（不进 state.json），重启后照旧。守护进程里没有平台相关的，所有平台一样。

// LinkState 是 link.json。
type LinkState struct {
	Down  bool      `json:"down"`
	Since time.Time `json:"since"`
}

// LinkPath 是 link.json 的路径。
func (c Config) LinkPath() string { return filepath.Join(c.StateDir, "link.json") }

// LoadLink 读 link.json。没有文件是连着；读不懂也当连着（宁可连上，不能悄悄断着），同时报错让调用的人记一行。
func LoadLink(path string) (LinkState, error) {
	b, err := os.ReadFile(path)
	if errors.Is(err, os.ErrNotExist) {
		return LinkState{}, nil
	}
	if err != nil {
		return LinkState{}, err
	}
	var s LinkState
	if err := json.Unmarshal(b, &s); err != nil {
		return LinkState{}, fmt.Errorf("link.json 读不懂，当连着：%w", err)
	}
	return s, nil
}

// SaveLink 写 link.json（0600）：写进同目录一个唯一的临时文件、落盘，再改名，断电、并发都不会留下半个文件。
func SaveLink(path string, s LinkState) error {
	b, err := json.Marshal(s)
	if err != nil {
		return err
	}
	f, err := os.CreateTemp(filepath.Dir(path), filepath.Base(path)+".*")
	if err != nil {
		return err
	}
	tmp := f.Name()
	_, err = f.Write(b)
	if err == nil {
		err = f.Sync()
	}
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

// linkMu 让两条同时来的 up、down 一条一条办：读现状、存文件、改主循环一起做完，文件和内存对得上。
var linkMu sync.Mutex

func linkWord(down bool) string {
	if down {
		return "down"
	}
	return "up"
}

// handleLink 答控制口的 link：空是只看；up、down 只认 root。canDown 是驱动下不下得了线（NAS 的 docker 驱动下不了）。
func handleLink(req ctl.Request, loop *Loop, path string, now time.Time, canDown bool, log func(string)) ctl.Response {
	linkMu.Lock()
	defer linkMu.Unlock()
	paused, _ := loop.Paused()
	switch req.Link {
	case "":
		return ctl.Response{Link: linkWord(paused)}
	case "up", "down":
	default:
		return ctl.Response{Err: "只能是 up、down"}
	}
	if !req.FromRoot() {
		return ctl.Response{Err: "连接、断开内网" + asadmin.Need() + "：" + asadmin.Cmd("link "+req.Link), Link: linkWord(paused)}
	}
	down := req.Link == "down"
	if down == paused {
		return ctl.Response{Link: req.Link, Msg: map[bool]string{true: "内网本来就是断开的", false: "内网本来就连着"}[down]}
	}
	s := LinkState{Down: down}
	if down {
		s.Since = now
	}
	if err := SaveLink(path, s); err != nil {
		return ctl.Response{Err: "记不下来（" + err.Error() + "），没改", Link: linkWord(paused)}
	}
	loop.SetPaused(down)
	if down && !canDown {
		log("手动断开内网（moonsage link down）：这个驱动下不了线，只停了探测和上报")
		return ctl.Response{Link: "down", Msg: "已手动断开内网：不探测、不上报了，但这个驱动下不了线，AWG 还在；" + asadmin.Cmd("link up") + " 连上"}
	}
	if down {
		log("手动断开内网（moonsage link down）")
		return ctl.Response{Link: "down", Msg: "已手动断开内网：AWG 下线、不探测、不上报，发往内网网段的包落进黑洞（只给私有网段加，配置里关了黑洞就没有）；" + asadmin.Cmd("link up") + " 连上"}
	}
	log("手动连上内网（moonsage link up）")
	return ctl.Response{Link: "up", Msg: "已连上内网：AWG 拉起来，重新开始探测"}
}

// hostOnly 去掉地址的掩码：10.20.0.12/32 → 10.20.0.12。
func hostOnly(a string) string {
	if p, err := netip.ParsePrefix(a); err == nil {
		return p.Addr().String()
	}
	return strings.TrimSpace(a)
}

// pauseAWG 是手动断开、连上时对 AWG 做的事：断开停 wstunnel、下线网卡（驱动有 Down 才下，不往 AWG 接口里加方法：
// Z5 的 docker 驱动也实现那个接口）；连上拉起网卡，线路由主循环重新开始时接上。
func pauseAWG(ctx context.Context, paused bool, drv AWG, w *RealWorld, log func(string)) {
	if !paused {
		if err := drv.Up(ctx); err != nil {
			log("拉起 AWG 失败：" + err.Error())
		}
		return
	}
	if w.WST != nil {
		w.WST.Stop()
	}
	d, ok := drv.(interface{ Down(context.Context) error })
	if !ok {
		log("这个驱动下不了线：手动断开只停了探测和上报，AWG 还在")
		return
	}
	if err := d.Down(ctx); err != nil {
		log("下线 AWG 失败：" + err.Error())
	}
}

// keepLinkDown：手动断开着，网卡却在（NAS 上 awg 容器自己重启时，entrypoint 会把网卡拉起来），让它再下线（Z5，主线 11-17）。
// moonsaged 起来时、awg 换了网络空间时调。没断开、网卡本来就不在时不动。
func keepLinkDown(ctx context.Context, paused bool, drv AWG, w *RealWorld, log func(string)) {
	if !paused || !canGoDown(drv) {
		return
	}
	if _, err := drv.Read(ctx); err != nil {
		return
	}
	log("手动断开着，可网卡又起来了（awg 容器重启过？），让它下线")
	pauseAWG(ctx, true, drv, w, log)
}

// canGoDown：驱动有没有 Down（awgext、awgemb 都有）。
func canGoDown(drv AWG) bool {
	_, ok := drv.(interface{ Down(context.Context) error })
	return ok
}

// guardAtStart 是 moonsaged 起来第一件事：驱动会自己加黑洞（macOS 的内嵌驱动）就先加上，不管 link 是什么状态。
// Linux 的外挂驱动没有这一步：那边开机由 moonsage-guard.service 加、system 每分钟核。
func guardAtStart(ctx context.Context, drv AWG, log func(string)) {
	g, ok := drv.(interface{ Guard(context.Context) error })
	if !ok {
		return
	}
	if err := g.Guard(ctx); err != nil {
		log("起来时加黑洞路由失败（隧道不在时发往内网的包可能从默认路由出去）：" + err.Error())
	}
}

// restoreLink 照 link.json 恢复手动断开（起来时、主循环跑之前）。
func restoreLink(loop *Loop, s LinkState) {
	if s.Down {
		loop.restorePaused(s.Since)
	}
}

// pausedURL 给上报用：手动断开期间给空地址，Sender 就不报（不往内网发包）。
func pausedURL(loop *Loop, url func() string) func() string {
	return func() string {
		if p, _ := loop.Paused(); p {
			return ""
		}
		return url()
	}
}

// markPaused 把手动断开期间的 Status 照实改：阶段是 paused，不算断线，AWG 不在（断开前的读数不留）。
func markPaused(s *ctl.Status) {
	s.Phase = "paused"
	s.Down, s.DownSince, s.NextTry = false, time.Time{}, time.Time{}
	s.AWGOK, s.Endpoint, s.Handshake = false, "", time.Time{}
	s.IfaceBusy = "" // 「手动断开」顶替「网卡没起来」，两句不一起出（Z9e）
}
