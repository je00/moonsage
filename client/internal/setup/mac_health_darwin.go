package setup

import (
	"context"
	"errors"
	"fmt"
	"net/netip"
	"os"
	"path/filepath"
	"time"

	"golang.org/x/sys/unix"
	"moonsage/client/internal/ctl"
	"moonsage/client/internal/killswitch"
	"moonsage/client/internal/profile"
)

func macStatus(ctx context.Context, e *Env) (daemonHealth, error) {
	res := make(chan *ctl.Status, 1)
	go func() {
		resp, err := ctl.Call(e.Paths.Socket(), ctl.Request{Cmd: "status"})
		if err != nil {
			res <- nil
			return
		}
		res <- resp.Status
	}()
	var s *ctl.Status
	select {
	case s = <-res:
	case <-ctx.Done():
		return daemonHealth{}, ctx.Err()
	}
	if s == nil {
		return daemonHealth{}, errors.New("控制口无应答")
	}
	if s.Enroll != nil {
		return daemonHealth{Protection: "enroll", Started: s.Started}, nil
	}
	ks := s.Killswitch
	if ks == nil || ks.State != ctl.KSOff && ks.State != ctl.KSPaused && ks.State != ctl.KSOn ||
		ks.State == ctl.KSOn && (!ks.PFEnabled || ks.Rules != ctl.KSRulesCore && ks.Rules != ctl.KSRulesBlocked || ks.Error != "") {
		return daemonHealth{}, errors.New("断网保护未就绪")
	}
	h := daemonHealth{Target: s.Target, Protection: ks.State, PausedUntil: ks.PausedUntil, Started: s.Started}
	if ip, err := netip.ParseAddr(s.Target); err == nil && ip.Is4() && s.AWGOK {
		_, err := e.run(ctx, "ping", "-n", "-c", "1", "-W", "500", ip.String())
		h.Peer = err == nil
	}
	return h, nil
}

func macCheck(ctx context.Context, e *Env, base daemonHealth) error {
	for {
		now, err := macStatus(ctx, e)
		if err == nil && base.accepts(now) {
			return nil
		}
		if err == nil {
			err = errors.New("新进程、内网对端或断网保护未就绪")
		}
		select {
		case <-ctx.Done():
			return macTimeout(ctx, err)
		case <-time.After(100 * time.Millisecond):
		}
	}
}

func macDaemonUpdate(ctx context.Context, e *Env, dir string, boot bool) int {
	p := e.Paths
	cli := filepath.Join(p.Lib, "moonsage")
	var cached bool
	tx := macChange{dir: dir, guard: macGuard, plist: p.Plist(), trial: macTrial, recovery: macJobPlist(dir, "recover"), out: e.Out,
		files: []desktopFile{
			{p.Sbin, filepath.Join(dir, "moonsaged"), 0o755},
			{p.Wstunnel(), filepath.Join(dir, "wstunnel"), 0o755},
			{cli, filepath.Join(dir, "moonsage"), 0o755},
			{p.Plist(), "", 0o644}, // Restore last, after all the old executables.
		},
		preflight: func() (daemonHealth, error) {
			if _, err := e.run(ctx, filepath.Join(dir, "moonsaged"), "-version"); err != nil {
				return daemonHealth{}, err
			}
			if _, err := e.run(ctx, filepath.Join(dir, "wstunnel"), "--version"); err != nil {
				return daemonHealth{}, err
			}
			if err := writeAtomic(macTrial, []byte(LaunchdPlist(p)), 0o644); err != nil {
				return daemonHealth{}, err
			}
			if err := syncPath(macTrial); err != nil {
				return daemonHealth{}, err
			}
			return macStatus(ctx, e)
		},
		restart: func(ctx context.Context, rollback bool) error {
			if !rollback && cached {
				return macKickstart(ctx, e)
			}
			if err := bootout(ctx, e); err != nil {
				return err
			}
			if rollback {
				return bootstrap(ctx, e)
			}
			return bootstrapFrom(ctx, e, macTrial)
		},
		check: func(ctx context.Context, base daemonHealth) error { return macCheck(ctx, e, base) },
	}
	if !boot {
		if err := macSpace(dir, tx.files); err != nil {
			e.say("预检：%v", err)
			return 1
		}
		unchanged := true
		for i, f := range tx.files[:3] {
			a, err := fileSum(f.next)
			b, oldErr := fileSum(f.live)
			if err != nil || oldErr != nil || a != b {
				if i < 2 {
					unchanged = false
				}
				continue
			}
			fi, statErr := os.Lstat(f.live)
			_, attrErr := unix.Getxattr(f.live, "com.apple.quarantine", nil)
			if statErr == nil && fi.Mode().Perm() == f.mode && errors.Is(attrErr, unix.ENOATTR) {
				tx.files[i].next = ""
			}
		}
		var current bool
		cached, current = macCurrent(ctx, e)
		if unchanged && current {
			// 只修文件属性或换 CLI，不需要重启运行中的同一份程序。
			for _, f := range tx.files[:3] {
				if f.next != "" {
					if err := os.Rename(f.next, f.live); err != nil {
						e.say("替换 %s 失败：%v", f.live, err)
						return 1
					}
				}
			}
			e.say("运行中的 moonsaged、配置和启动项都没变，跳过重启")
			return 0
		}
	}
	return tx.run(boot)
}

func macSpace(dir string, files []desktopFile) error {
	var stat unix.Statfs_t
	if err := unix.Statfs(dir, &stat); err != nil {
		return err
	}
	var need uint64 = 8 << 20
	for _, f := range files {
		size, err := macTrustedFile(f.live)
		if err != nil {
			return err
		}
		var volume unix.Statfs_t
		if err := unix.Statfs(f.live, &volume); err != nil {
			return err
		}
		if volume.Fsid != stat.Fsid {
			return fmt.Errorf("%s 和暂存目录不在同一卷", f.live)
		}
		need += 2 * size
	}
	if stat.Bavail*uint64(stat.Bsize) < need {
		return errors.New("没有足够空间留底和换回")
	}
	return nil
}

// Both the submission and the worker check their inputs before copying.
func macTrustedFile(path string) (uint64, error) {
	var meta unix.Stat_t
	if err := unix.Lstat(path, &meta); err != nil {
		return 0, err
	}
	if meta.Mode&unix.S_IFMT != unix.S_IFREG || meta.Uid != 0 || meta.Gid != 0 || meta.Mode&0o7022 != 0 || meta.Nlink != 1 {
		return 0, fmt.Errorf("不能信任 %s 的文件类型、属主或权限", path)
	}
	return uint64(meta.Size), macNoACL(path)
}

// 开机时 pf 的内核状态已重置。在任何可能阻塞的目录权限查询与文件恢复之前加载。
func macGuardRecovery(e *Env) {
	p := e.Paths
	prefixes, _ := macRoutes(nil, p)
	routes := make([]string, 0, len(prefixes))
	for _, prefix := range prefixes {
		routes = append(routes, prefix.String())
	}
	prof, _ := profile.Load(p.Profile())
	k := killswitch.Keeper{Sys: killswitch.NewSys(), StatePath: filepath.Join(p.State, "killswitch.json"), AllowPath: p.KillswitchAllow(), AWG: routes, Log: func(s string) { e.say("%s", s) }}
	k.GuardRecovery(time.Now(), killswitch.AutoEntries(prof))
	if status := k.Status(time.Now()); status.State == ctl.KSOn {
		e.say("启动恢复保护：pf=%t，规则=%s，%s", status.PFEnabled, status.Rules, status.Error)
	}
}
