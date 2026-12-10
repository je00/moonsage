package daemon

import (
	"context"
	"sync"
	"time"
)

// takenWatch 是 Windows 上「内网被别人占着」那句（Z9e 方案 E6 第 3 条，审查 M2）：别的网卡上有落在内网网段里的路由
// （多半是 AmneziaWG 的隧道开着）。macOS 的那句由 awgemb 摆黑洞时认（macnet.Taken），Windows 不摆黑洞，所以自己读路由表：
// 隔 every 才真读一次，每次重算，没了就清；说法变了记一行。网卡没起来（隧道地址被占）时不出这句：那是另一件事，只走
// iface_busy（第二轮低 4 后半），两句不一起出。在哪个平台都能测；driver_windows.go 接上真的路由表。
type takenWatch struct {
	busy  func() string          // 网卡没起来的那句（驱动的 IfaceBusy）
	scan  func() (string, error) // 读一次路由表、判一次（winnet.Taken）
	now   func() time.Time       // 测试里换掉
	every time.Duration          // 多久真读一次
	log   func(string)

	mu      sync.Mutex
	at      time.Time // 上次真读的时刻
	warn    string
	scanErr string // 上次读不了路由表的那句（同一句只记一次）
}

// Warning 是现在的那一句；没有是空。status、上报、doctor 经 status 都问它。
func (t *takenWatch) Warning() string {
	if t.busy != nil && t.busy() != "" {
		return ""
	}
	t.mu.Lock()
	defer t.mu.Unlock()
	now := t.now()
	if !t.at.IsZero() && now.Sub(t.at) < t.every && now.After(t.at) {
		return t.warn
	}
	t.at = now
	w, err := t.scan()
	if err != nil {
		if s := "读不了路由表，认不出内网有没有被别的网卡占着：" + err.Error(); s != t.scanErr {
			t.scanErr = s
			t.log(s)
		}
		w = "" // 读不了就不报（不当成被占）
	} else {
		t.scanErr = ""
	}
	switch {
	case w == t.warn:
	case w != "":
		t.log(w)
	default:
		t.log("内网不再被别的网卡占着")
	}
	t.warn = w
	return w
}

// watch 每 every 重算一次，直到 ctx 取消：没人问 status 时，出现、没了也照样进日志。
func (t *takenWatch) watch(ctx context.Context) {
	tk := time.NewTicker(t.every)
	defer tk.Stop()
	for {
		t.Warning()
		select {
		case <-ctx.Done():
			return
		case <-tk.C:
		}
	}
}
