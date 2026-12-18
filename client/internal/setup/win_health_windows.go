package setup

import (
	"context"
	"errors"
	"fmt"
	"net/netip"
	"os/exec"
	"path/filepath"
	"time"

	"golang.org/x/sys/windows"
	"golang.org/x/sys/windows/svc"
	"golang.org/x/sys/windows/svc/mgr"
	"moonsage/client/internal/ctl"
	"moonsage/client/internal/ping"
)

func (winSys) ProxyReady() error {
	m, err := mgr.Connect()
	if err != nil {
		return err
	}
	defer m.Disconnect()
	s, err := m.OpenService("moonsage_service")
	if errors.Is(err, windows.ERROR_SERVICE_DOES_NOT_EXIST) {
		return nil
	}
	if err != nil {
		return err
	}
	defer s.Close()
	status, err := s.Query()
	if err != nil {
		return err
	}
	if status.State != svc.Running {
		return errors.New("特权服务没有在跑，不能同时停内网服务")
	}
	return nil
}

func winHealth(ctx context.Context, p Paths) (daemonHealth, error) {
	s, err := daemonStatus(ctx, p)
	if err != nil {
		return daemonHealth{}, err
	}
	if s.Enroll != nil {
		return daemonHealth{Protection: "enroll", Started: s.Started}, nil
	}
	k := s.Killswitch
	if k == nil || k.Error != "" || k.State != ctl.KSOn && k.State != ctl.KSOff && k.State != ctl.KSPaused ||
		k.State == ctl.KSOn && (!k.PFEnabled || k.Fallback != 0 || k.Rules != ctl.KSRulesCore && k.Rules != ctl.KSRulesBlocked) {
		return daemonHealth{}, errors.New("WFP 断网保护未就绪")
	}
	h := daemonHealth{Started: s.Started, Protection: k.State, PausedUntil: k.PausedUntil, Target: s.Target, Core: k.Rules == ctl.KSRulesCore}
	if ip, err := netip.ParseAddr(s.Target); err == nil && ip.Is4() && s.AWGOK {
		probe, err := ping.Open()
		if err != nil {
			return daemonHealth{}, err
		}
		defer probe.Close()
		h.Peer = probe.Ping(ip.AsSlice(), 500*time.Millisecond, ctx.Done(), true)
	}
	return h, ctx.Err()
}

func (winSys) Preflight(ctx context.Context, p Paths, pkg string) (daemonHealth, error) {
	ctx, cancel := context.WithTimeout(ctx, 15*time.Second)
	defer cancel()
	for _, cmd := range [][2]string{{"moonsaged.exe", "-version"}, {"wstunnel.exe", "--version"}} {
		if err := exec.CommandContext(ctx, filepath.Join(pkg, cmd[0]), cmd[1]).Run(); err != nil {
			return daemonHealth{}, fmt.Errorf("%s %s：%w", cmd[0], cmd[1], err)
		}
	}
	for _, dir := range []string{p.Lib, p.Data()} {
		ptr, err := windows.UTF16PtrFromString(dir)
		if err != nil {
			return daemonHealth{}, err
		}
		var free uint64
		if err = windows.GetDiskFreeSpaceEx(ptr, &free, nil, nil); err != nil {
			return daemonHealth{}, err
		}
		if free < 8<<20 {
			return daemonHealth{}, errors.New("升级后没有足够的空间运行服务")
		}
	}
	return winHealth(ctx, p)
}

func (ws winSys) CheckDaemon(ctx context.Context, p Paths, base daemonHealth) error {
	for {
		now, err := winHealth(ctx, p)
		if err == nil && base.accepts(now) {
			pid, queryErr := ws.InstalledPID(p)
			if queryErr == nil && pid > 0 {
				return nil
			}
			err = queryErr
		}
		if err == nil {
			err = errors.New("新进程、内网对端或断网保护未恢复")
		}
		select {
		case <-ctx.Done():
			return errors.Join(ctx.Err(), err)
		case <-time.After(100 * time.Millisecond):
		}
	}
}
