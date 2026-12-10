package setup

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"syscall"

	"moonsage/client/internal/blackhole"
	"moonsage/client/internal/bypass"
	"moonsage/client/internal/hostsfile"
)

// UninstallOpts 是 moonsage uninstall 的参数。
type UninstallOpts struct {
	Force bool // 没有清单也照默认位置清一遍（装到一半、清单丢了时）
}

// Uninstall 是 moonsage uninstall：照清单退回装之前的样子，最后核对旧配置一字不差。
func Uninstall(ctx context.Context, e *Env, o UninstallOpts) error {
	if err := e.needRoot(); err != nil {
		return err
	}
	m, err := loadManifest(e.Paths.Manifest())
	if err != nil {
		if !errors.Is(err, os.ErrNotExist) || !o.Force {
			if errors.Is(err, os.ErrNotExist) {
				return fmt.Errorf("没装过（没有 %s）；清单丢了要硬清加 --force", e.Paths.Manifest())
			}
			return err
		}
		p := e.Paths
		m = &Manifest{Schema: 1, Iface: Iface, Written: []string{p.Conf(), p.Config(), p.Profile(), p.Unit(UnitMain), p.Unit(UnitGuard)},
			Binaries: []string{p.Bin, p.Sbin, p.Lib}}
		if desktopInstalled(p, m) { // Linux 电脑版（102）：开机单元、desktop.json 也照默认位置删
			m.Written = append(m.Written, p.Unit(BootUnit), p.DesktopJSON())
		}
		e.say("没有清单：照默认位置清，旧单元不知道装之前的状态，不动它们")
	}
	// Linux 电脑版：先撤断网保护的表，撤不掉就停下、什么都不删（102 方案 E4；同 macOS 卸载「等不到就停下」）
	if !m.Container {
		if err := teardownDesktop(ctx, e, m); err != nil {
			return err
		}
	}
	return uninstall(ctx, e, m, true)
}

// uninstall 照清单退回；装到一半出错时 Import 也用它（removeBinaries=false：安装包放的二进制留着，好再试）。
func uninstall(ctx context.Context, e *Env, m *Manifest, removeBinaries bool) error {
	p := e.Paths
	var problems []string
	note := func(format string, a ...any) {
		s := fmt.Sprintf(format, a...)
		problems = append(problems, s)
		e.say("  ✗ %s", s)
	}
	cleanNetwork := !m.Container || (removeBinaries && !pendingEnroll(p) && exists(p.Conf()) && exists(p.Profile()))
	if cleanNetwork {
		if m.Container {
			// The embedded interface disappears when the container stops. An
			// interface still present in this namespace may belong to the host.
			if _, err := e.run(ctx, "ip", "link", "show", "dev", Iface); err == nil {
				return errors.New("网络里还有 moonsage 网卡。先停止 Compose 服务及同一网络里的 MoonSage 实例，再卸载")
			}
		} else {
			e.say("停 moonsaged、拿掉网卡 %s", Iface)
			e.systemctl(ctx, "disable", "--now", UnitMain, UnitGuard)
			if _, err := e.run(ctx, "ip", "link", "show", "dev", Iface); err == nil {
				if _, err := e.runQuick(ctx, "awg-quick", "down", Iface); err != nil {
					if _, err2 := e.run(ctx, "ip", "link", "del", "dev", Iface); err2 != nil {
						note("拿不掉网卡 %s：%v", Iface, err)
					}
				}
			}
		}
		if removed, err := (&blackhole.Guard{Run: blackhole.Runner(e.run)}).Clear(ctx); err != nil {
			note("撤黑洞路由失败：%v", err)
		} else if len(removed) > 0 {
			e.say("撤了黑洞路由 %s", strings.Join(removed, "、"))
		}
		if removed, err := (&bypass.Guard{Run: bypass.Runner(e.run)}).Clear(ctx); err != nil {
			note("撤 TUN 旁路规则失败：%v（手工撤：ip -4 rule del pref %d，一条一条撤到报错为止）", err, bypass.Pref)
		} else if len(removed) > 0 {
			e.say("撤了 TUN 旁路规则 %s", strings.Join(removed, "、"))
		}
		for _, h := range hostsFiles(p) {
			if ch, err := hostsfile.Apply(h, nil); err != nil {
				note("拿掉 %s 里 moonsage 那一段失败：%v", h, err)
			} else if ch {
				e.say("拿掉了 %s 里 moonsage 那一段", h)
			}
		}
	}
	for _, w := range m.Written {
		if err := os.Remove(w); err != nil && !errors.Is(err, os.ErrNotExist) {
			note("删不掉 %s：%v", w, err)
		}
	}
	if !m.Container {
		e.systemctl(ctx, "daemon-reload")
		e.systemctl(ctx, "reset-failed", UnitMain, UnitGuard)

		// 旧单元照装之前的样子：启用的再启用，在跑的再起
		for _, u := range m.OldUnits {
			if u.Enabled == "enabled" {
				if _, err := e.systemctl(ctx, "enable", u.Unit); err != nil {
					note("恢复启用 %s 失败：%v", u.Unit, err)
				}
			}
			if u.Active {
				e.say("恢复 %s", u.Unit)
				if _, err := e.systemctl(ctx, "start", u.Unit); err != nil {
					note("起 %s 失败：%v", u.Unit, err)
				}
			}
		}
	}
	// 删自己的目录：钩子目录里有别人放的钩子就留着
	removeIfEmpty(p.HooksDir())
	removeIfEmpty(p.Etc)
	// Linux 电脑版：desktop-setup 把 /etc/moonsage 设成了 0711（107），desktop.json 删了就改回 0700（目录还在时：里面留着钩子）
	if m.EtcOpened || contains(m.Written, p.DesktopJSON()) {
		if err := closeEtc(p.Etc); err != nil {
			note("%s 改不回 0700：%v", p.Etc, err)
		}
	}
	if err := os.RemoveAll(p.State); err != nil {
		var pe *os.PathError
		// On a bind mount RemoveAll empties the directory but cannot unlink the mount point.
		if !m.Container || !errors.Is(err, syscall.EBUSY) || !errors.As(err, &pe) || pe.Path != p.State {
			note("删不掉 %s：%v", p.State, err)
		}
	}
	if removeBinaries {
		for _, b := range m.Binaries {
			if err := os.RemoveAll(b); err != nil {
				note("删不掉 %s：%v", b, err)
			}
		}
	}
	if exists(p.HooksDir()) {
		e.say("%s 里还有钩子，没删", p.HooksDir())
	}

	// 核对：旧配置一字不差、旧单元回到装之前的状态
	e.say("核对：")
	for _, f := range m.OldFiles {
		now, err := fileState(f.Path)
		switch {
		case err != nil:
			note("%s 不在了：%v", f.Path, err)
		case now.SHA256 != f.SHA256:
			note("%s 和装之前不一样（sha256 变了）", f.Path)
		case now.Mode != f.Mode:
			note("%s 内容一样，权限从 %s 变成了 %s", f.Path, f.Mode, now.Mode)
		default:
			e.say("  ✓ %s 和装之前一字不差（sha256 %s…）", f.Path, f.SHA256[:12])
		}
	}
	if !m.Container {
		for _, u := range m.OldUnits {
			now := e.unitState(ctx, u.Unit)
			if u.Enabled == "not-found" && now.Enabled == "not-found" {
				continue
			}
			if now.Enabled == u.Enabled && now.Active == u.Active {
				e.say("  ✓ %s 回到装之前：%s，%s", u.Unit, u.Enabled, activeText(u.Active))
			} else {
				note("%s 装之前 %s、%s，现在 %s、%s", u.Unit, u.Enabled, activeText(u.Active), now.Enabled, activeText(now.Active))
			}
		}
	}
	if m.Hosts != nil && !m.Container {
		if now, err := fileState(m.Hosts.Path); err == nil && now.SHA256 == m.Hosts.SHA256 {
			e.say("  ✓ %s 和装之前一字不差", m.Hosts.Path)
		} else if err == nil {
			e.say("  ! %s 和装之前不一样：moonsage 那一段已拿掉，剩下的是装之后别的程序改的", m.Hosts.Path)
		}
	}
	if len(problems) > 0 {
		return fmt.Errorf("卸载完了，但有 %d 处不对（见上面 ✗）", len(problems))
	}
	e.say("卸载完了，退回到装之前的样子")
	return nil
}

// hostsFiles 是 moonsaged 可能写过那一段的 hosts 文件：默认的，加上配置里改过的 hosts_file（设成空字符串就是不碰）。
func hostsFiles(p Paths) []string {
	out := []string{p.Hosts}
	b, err := os.ReadFile(p.Config())
	if err != nil {
		return out
	}
	var cfg map[string]any
	if json.Unmarshal(b, &cfg) != nil {
		return out
	}
	if h, ok := cfg["hosts_file"].(string); ok && h != "" && h != p.Hosts {
		out = append(out, h)
	}
	return out
}

func activeText(a bool) string {
	if a {
		return "在跑"
	}
	return "没跑"
}

// removeIfEmpty 删一个目录，连同里面的空目录；有文件就不删。
func removeIfEmpty(dir string) {
	ents, err := os.ReadDir(dir)
	if err != nil {
		return
	}
	for _, e := range ents {
		if e.IsDir() {
			removeIfEmpty(filepath.Join(dir, e.Name()))
		}
	}
	os.Remove(dir)
}

// Refresh 是升级（安装脚本发现已经装过时）：照新版本重写两个单元，daemon-reload，重启。清单、配置都不动。
func Refresh(ctx context.Context, e *Env) error {
	if err := e.needRoot(); err != nil {
		return err
	}
	m, err := loadManifest(e.Paths.Manifest())
	if err != nil {
		return fmt.Errorf("没装过（%v）：用 moonsage import", err)
	}
	if m.Container {
		return errors.New("容器安装请重建 Compose 服务来升级")
	}
	for name, text := range Units(e.Paths) {
		if err := m.writeFile(e.Paths.Unit(name), []byte(text), 0o644); err != nil {
			return err
		}
	}
	if err := saveManifest(e.Paths.Manifest(), m); err != nil {
		return err
	}
	if _, err := e.systemctl(ctx, "daemon-reload"); err != nil {
		return fmt.Errorf("systemctl daemon-reload：%w", err)
	}
	if _, err := e.systemctl(ctx, "restart", UnitGuard, UnitMain); err != nil {
		return fmt.Errorf("重启 %s：%w", UnitMain, err)
	}
	e.say("换了二进制、更新了单元，重启了 %s", UnitMain)
	return nil
}
