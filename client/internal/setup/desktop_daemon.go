package setup

import (
	"context"
	"errors"
	"fmt"
	"net/netip"
	"os"
	"path/filepath"
	"time"

	"moonsage/client/internal/ctl"
)

func daemonStatus(ctx context.Context, p Paths) (*ctl.Status, error) {
	res := make(chan *ctl.Status, 1)
	go func() {
		reply, err := ctl.Call(p.Socket(), ctl.Request{Cmd: "status"})
		if err != nil {
			res <- nil
			return
		}
		res <- reply.Status
	}()
	var s *ctl.Status
	select {
	case s = <-res:
	case <-ctx.Done():
		return nil, ctx.Err()
	}
	if s == nil || s.Started.IsZero() {
		return nil, errors.New("moonsaged 控制口无应答")
	}
	return s, nil
}

func desktopStatus(ctx context.Context, e *Env) (daemonHealth, error) {
	s, err := daemonStatus(ctx, e.Paths)
	if err != nil {
		return daemonHealth{}, err
	}
	if s.Enroll != nil {
		return daemonHealth{Protection: "enroll", Started: s.Started}, nil
	}
	ks := s.Killswitch
	// 第一次把命令行安装接到桌面时，旧进程没有加载桌面组件。
	// 只有从未保存过保护状态时才允许采用关闭基线，切换后必须有真实状态。
	if ks == nil {
		if _, err := os.Lstat(e.Paths.KillswitchState()); errors.Is(err, os.ErrNotExist) {
			ks = &ctl.KillswitchStatus{State: "unmanaged"}
		}
	}
	if ks == nil || ks.State != "unmanaged" && ks.State != ctl.KSOff && ks.State != ctl.KSOn && ks.State != ctl.KSPaused ||
		ks.State == ctl.KSOn && (ks.Rules != ctl.KSRulesCore && ks.Rules != ctl.KSRulesBlocked || ks.Fallback != 0 || ks.Error != "") {
		return daemonHealth{}, errors.New("断网保护未就绪")
	}
	h := daemonHealth{Started: s.Started, Target: s.Target, Protection: ks.State, PausedUntil: ks.PausedUntil}
	h.Core = ks.State == ctl.KSOn && ks.Rules == ctl.KSRulesCore
	if ip, err := netip.ParseAddr(s.Target); err == nil && ip.Is4() && s.AWGOK && s.Iface != "" {
		_, err := e.run(ctx, "ping", "-n", "-I", s.Iface, "-c", "1", "-W", "0.5", ip.String())
		h.Peer = err == nil
	}
	return h, nil
}

func (o DesktopOpts) waitDaemon(ctx context.Context, e *Env, base daemonHealth) error {
	for {
		now, err := o.status(ctx, e)
		if err == nil && now.Protection != "unmanaged" && (base.Protection == "" || base.accepts(now)) {
			return nil
		}
		if err == nil {
			err = errors.New("moonsaged 进程、内网或断网保护还未恢复")
		}
		select {
		case <-ctx.Done():
			return errors.Join(ctx.Err(), err)
		case <-time.After(100 * time.Millisecond):
		}
	}
}

func desktopDir(p Paths) string { return filepath.Join(p.State, "desktop-update") }

func (o DesktopOpts) updateDaemon(ctx context.Context, e *Env, l DesktopLayout, version string, changed bool, desktop []byte) error {
	p := e.Paths
	update := desktopChanges(ctx, e, l, version, installedVersion(ctx, e, p))
	cli := filepath.Join(l.Pkg, "moonsage")
	if !changed && !update.install && !update.restart {
		if update.cli {
			return switchCopy(cli, p.Bin, 0o755)
		}
		return nil
	}
	dir := desktopDir(p)
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return err
	}
	if err := rootOnly(dir, l.RootUID, true); err != nil {
		return err
	}
	tx := desktopTrial{dir: dir}
	if update.install {
		for name, path := range map[string]string{"moonsaged": p.Sbin, "moonsage": p.Bin, "wstunnel": p.Wstunnel()} {
			src := filepath.Join(l.Pkg, name)
			if !sameDigest(src, path) {
				tx.files = append(tx.files, desktopFile{path, src, 0o755})
			}
		}
		for name, text := range Units(p) {
			next := filepath.Join(dir, name)
			if err := writeAtomic(next, []byte(text), 0o644); err != nil {
				return err
			}
			tx.files = append(tx.files, desktopFile{p.Unit(name), next, 0o644})
		}
	} else if update.cli {
		tx.files = append(tx.files, desktopFile{p.Bin, cli, 0o755})
	}
	if desktop != nil {
		next := filepath.Join(dir, "desktop.json")
		if err := writeAtomic(next, desktop, 0o644); err != nil {
			return err
		}
		tx.files = append(tx.files, desktopFile{l.DesktopJSON, next, 0o644})
	}
	staging, err := os.MkdirTemp(dir, "candidate-")
	if err != nil {
		return err
	}
	defer os.RemoveAll(staging)
	// 首装特权服务前没有这一层。已经有的服务在正向切换和换回前都要重新确认。
	haveService := showProp(ctx, e, "LoadState", ServiceUnit) != "not-found" || exists(p.Unit(ServiceUnit))
	peerReady := func(ctx context.Context) error {
		if haveService && showProp(ctx, e, "ActiveState", ServiceUnit) != "active" {
			return errors.New("特权服务未就绪，保留正在运行的 moonsaged")
		}
		return nil
	}
	tx.preflight = func() (daemonHealth, error) {
		if err := peerReady(ctx); err != nil {
			return daemonHealth{}, err
		}
		for _, f := range tx.files {
			if err := rootOnly(f.live, l.RootUID, false); err != nil {
				return daemonHealth{}, err
			}
		}
		if o.space != nil {
			if err := o.space(dir, tx.files); err != nil {
				return daemonHealth{}, err
			}
		}
		if err := tx.stage(ctx, e, l, staging); err != nil {
			return daemonHealth{}, err
		}
		before, err := o.status(ctx, e)
		if before.Protection == "unmanaged" {
			before.Protection = ctl.KSOff
		}
		return before, err
	}
	tx.restart = func(ctx context.Context) error {
		if update.install || update.reload {
			if _, err := e.systemctl(ctx, "daemon-reload"); err != nil {
				return err
			}
		}
		if err := peerReady(ctx); err != nil {
			return err
		}
		_, err := e.systemctl(ctx, "restart", UnitMain)
		return err
	}
	tx.check = func(ctx context.Context, b daemonHealth) error { return o.waitDaemon(ctx, e, b) }
	if err := tx.run(); err != nil {
		return err
	}
	e.say("moonsaged 已切换，控制口、内网和断网保护核对通过")
	return nil
}

// 只试跑和发布同一份副本。外部包管理器也可能在同时改动 /usr 下的文件。
func (tx *desktopTrial) stage(ctx context.Context, e *Env, l DesktopLayout, dir string) error {
	for i, f := range tx.files {
		if filepath.Dir(f.next) != l.Pkg {
			continue
		}
		name := filepath.Base(f.next)
		next := filepath.Join(dir, name)
		if err := switchCopy(f.next, next, f.mode); err != nil {
			return err
		}
		tx.files[i].next = next
	}
	if _, err := checkLayout(l); err != nil {
		return err
	}
	for _, f := range tx.files {
		if filepath.Dir(f.next) != dir {
			continue
		}
		name := filepath.Base(f.next)
		if !sameDigest(filepath.Join(l.Pkg, name), f.next) {
			return fmt.Errorf("暂存时安装包里的 %s 变了", name)
		}
		if flag := map[string]string{"moonsaged": "-version", "wstunnel": "--version"}[name]; flag != "" {
			if _, err := e.runFor(ctx, 5*time.Second, f.next, flag); err != nil {
				return fmt.Errorf("试运行 %s：%w", name, err)
			}
		}
	}
	return nil
}
