package setup

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"strconv"
	"strings"
)

type desktopUpdate struct {
	install, cli, reload, restart bool
}

func sameDigest(source, installed string) bool {
	info, err := os.Lstat(installed)
	if err != nil || !info.Mode().IsRegular() || info.Mode().Perm()&0o111 == 0 {
		return false
	}
	a, err := fileSum(source)
	if err != nil {
		return false
	}
	b, err := fileSum(installed)
	return err == nil && a == b
}

func unitMatches(ctx context.Context, e *Env, unit, want string) bool {
	b, _, err := readRegular(e.Paths.Unit(unit), int64(len(want))+1)
	return err == nil && string(b) == want && unitLoaded(ctx, e, unit) &&
		showProp(ctx, e, "NeedDaemonReload", unit) == "no"
}

func desktopChanges(ctx context.Context, e *Env, l DesktopLayout, pkg, inst string) desktopUpdate {
	p := e.Paths
	pid, _ := strconv.Atoi(showProp(ctx, e, "MainPID", UnitMain))
	_, live := matchLaunch(p, p.Unit(UnitMain), pid)
	// A newer installation still needs to load whatever is now on disk.
	if pkg != inst && !replaceDaemon(pkg, inst) {
		reload := !unitLoaded(ctx, e, UnitMain) || showProp(ctx, e, "NeedDaemonReload", UnitMain) != "no"
		return desktopUpdate{reload: reload, restart: reload || !live}
	}
	if !sameDigest(filepath.Join(l.Pkg, "moonsaged"), p.Sbin) ||
		!sameDigest(filepath.Join(l.Pkg, "wstunnel"), p.Wstunnel()) {
		return desktopUpdate{install: true}
	}
	u := desktopUpdate{cli: !sameDigest(filepath.Join(l.Pkg, "moonsage"), p.Bin)}
	for name, text := range Units(p) {
		if !unitMatches(ctx, e, name, text) {
			u.install = true
			return u
		}
	}
	u.restart = !live
	return u
}

// Service files live in a private tree. The unprivileged check uses the
// installer's read-only IPC probe, which also renders the full unit template.
func serviceUpToDate(ctx context.Context, e *Env, l DesktopLayout, gid int) (bool, string) {
	if !unitLoaded(ctx, e, ServiceUnit) || showProp(ctx, e, "NeedDaemonReload", ServiceUnit) != "no" {
		return false, "单元没加载或待重新加载"
	}
	private := false
	for _, pair := range [][3]string{
		{filepath.Join(l.ServiceState, "bin", "moonsage-service"), l.ServiceBin, "服务程序"},
		{filepath.Join(l.ServiceState, "cores", filepath.Base(l.CoreBin)), l.CoreBin, "内核"},
	} {
		a, err := fileSum(pair[0])
		if errors.Is(err, os.ErrPermission) && os.Geteuid() != 0 {
			private = true
			continue
		}
		b, sourceErr := fileSum(pair[1])
		if err != nil || sourceErr != nil || a != b {
			return false, pair[2] + "没装或和包里的不一样"
		}
	}
	mode := "--check-service"
	if state := showProp(ctx, e, "ActiveState", ServiceUnit); state == "inactive" || state == "failed" {
		if private {
			return false, "服务没在运行，普通用户无法核对已安装文件"
		}
		mode = "--check-unit"
	}
	out, err := e.run(ctx, l.ServiceInstall, mode, strconv.Itoa(gid))
	if err != nil || strings.TrimSpace(string(out)) != "current" {
		return false, "特权服务启动配置或运行中的组件和包里的不一致"
	}
	return true, ""
}
