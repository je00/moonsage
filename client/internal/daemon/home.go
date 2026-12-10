package daemon

import (
	"context"
	"crypto/x509"
	"moonsage/client/internal/asadmin"
	"path/filepath"
	"time"

	"moonsage/client/internal/ctl"
	"moonsage/client/internal/homelan"
	"moonsage/client/internal/profile"
)

// HomeStatePath 是在家直连本机记下的回答（答否的网关 MAC、已报给面板的），状态目录里的 home.json。
func (c Config) HomeStatePath() string { return filepath.Join(c.StateDir, "home.json") }

// homeOff 是在家直连关着的原因；开着是空。
func homeOff(c Config) string {
	switch {
	case !c.HomeOn():
		return "配置里关了在家直连（home_lan: false），总走 AWG"
	case c.HostsFile == "":
		return "配置里 hosts_file 是空的：改不了名字解析，不判在家"
	}
	return ""
}

// startHome 起在家直连（设计 6.7，Z11b）：一个 goroutine 判在家，起来马上判、网络一变马上判、档案换了马上判，
// 在家时经 system.setHome 交 hosts 那一段的在家一层。返回检测器和「等它撤干净」：ctx 取消后它撤掉家里那层才返回。
func startHome(ctx context.Context, c Config, store *profile.Store, sys *system, log func(string)) (*homelan.Detector, func()) {
	var roots *x509.CertPool // nil：系统根证书库
	if c.TestCAFile != "" {
		roots, _ = c.caPool() // LoadConfig 核过读得了
	}
	d := &homelan.Detector{
		Off:     homeOff(c),
		Home:    func() (*profile.Home, string) { p := store.Get(); return p.Home, p.HomeErr },
		Observe: homelan.Observe,
		Verify: func(ctx context.Context, a profile.HomeAnchor, t time.Duration) error {
			return homelan.VerifyAnchor(ctx, a, roots, t)
		},
		Apply:     sys.setHome,
		Refresh:   func() { store.RefreshAsync(ctx) },
		Fresh:     func() bool { ok, _ := store.Times(); return !ok.IsZero() },
		StatePath: c.HomeStatePath(),
		Log:       log,
	}
	done := make(chan struct{})
	go func() {
		defer close(done)
		d.Run(ctx)
	}()
	if d.Off == "" {
		go func() {
			if err := homelan.Watch(ctx, d.Kicks()); err != nil && ctx.Err() == nil {
				log("盯不了网络变化（" + err.Error() + "），在家直连只每分钟判一次")
			}
		}()
	}
	return d, func() {
		select {
		case <-done:
		case <-time.After(10 * time.Second):
		}
	}
}

// handleHome 答 moonsage home：不带回答是看现状；yes、no 交给检测器（它核对 MAC 还是用户看到的那个、报网关）。
func handleHome(req ctl.Request, d *homelan.Detector) ctl.Response {
	switch req.Answer {
	case "":
		return ctl.Response{Home: d.Status()}
	case "yes", "no":
		if !req.FromRoot() {
			return ctl.Response{Err: "回答在不在家" + asadmin.Need() + "：" + asadmin.Cmd("home "+req.Answer), Home: d.Status()}
		}
		// 控制口一问一答 10 秒：现核锚点 3 秒、报网关 5 秒，留一点余量
		ctx, cancel := context.WithTimeout(context.Background(), 9*time.Second)
		defer cancel()
		msg, err := d.Answer(ctx, req.Answer == "yes", req.MAC)
		if err != nil {
			return ctl.Response{Err: err.Error(), Home: d.Status()}
		}
		return ctl.Response{Msg: msg, Home: d.Status()}
	}
	return ctl.Response{Err: "只能答 yes 或 no"}
}
