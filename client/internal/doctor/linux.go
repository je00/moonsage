package doctor

import (
	"context"
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"time"

	"moonsage/client/internal/ctl"
	"moonsage/client/internal/setup"
)

// kernels 查每个装着的内核有没有 AWG 模块：内核升级后缺模块，开机进了它 AWG 就起不来（测试机上碰到过，设计 8.1）。
func (e *Env) kernels(ctx context.Context, r *report, st *ctl.Status) {
	r.sec("内核和 AWG 模块")
	if st != nil && st.Driver == ctl.DriverEmbedded {
		r.ok("主隧道用内嵌的 amneziawg-go")
		return
	}
	boot, mods := e.Boot, e.Modules
	if boot == "" {
		boot = "/boot"
	}
	if mods == "" {
		mods = "/lib/modules"
	}
	imgs, _ := filepath.Glob(filepath.Join(boot, "vmlinuz-*"))
	var vers []string
	for _, img := range imgs {
		vers = append(vers, strings.TrimPrefix(filepath.Base(img), "vmlinuz-"))
	}
	if len(vers) == 0 {
		r.info("%s 下没有内核（不是 Debian 那样装内核的系统），没查", boot)
		return
	}
	sort.Slice(vers, func(i, j int) bool { return versionLess(vers[i], vers[j]) })
	running, _ := e.run(ctx, "uname", "-r")
	newest := vers[len(vers)-1]
	for _, v := range vers {
		var tags []string
		if v == running {
			tags = append(tags, "正在跑")
		}
		if v == newest {
			tags = append(tags, "版本最新，下次开机多半进它")
		}
		tag := ""
		if len(tags) > 0 {
			tag = "（" + strings.Join(tags, "，") + "）"
		}
		if hasModule(filepath.Join(mods, v)) {
			r.ok("内核 %s%s：有 AWG 模块", v, tag)
		} else {
			r.hm("内核 %s%s：没有 AWG 模块，启动后使用内嵌驱动", v, tag)
		}
	}
	if b, err := os.ReadFile(filepath.Join(boot, "grub", "grubenv")); err == nil {
		for _, l := range strings.Split(string(b), "\n") {
			if strings.HasPrefix(l, "next_entry=") && len(l) > len("next_entry=") {
				r.info("grub 设了下次开机进：%s", strings.TrimPrefix(l, "next_entry="))
			}
		}
	}
}

func hasModule(dir string) bool {
	found := false
	filepath.WalkDir(dir, func(p string, d os.DirEntry, err error) error {
		if err == nil && !d.IsDir() && strings.HasPrefix(d.Name(), "amneziawg.ko") {
			found = true
			return filepath.SkipAll
		}
		return nil
	})
	return found
}

// versionLess 按版本号比（数字段按数值）：6.1.0-9 < 6.1.0-56。
func versionLess(a, b string) bool {
	for a != "" && b != "" {
		da, db := digits(a), digits(b)
		if da != "" && db != "" {
			if len(strings.TrimLeft(da, "0")) != len(strings.TrimLeft(db, "0")) {
				return len(strings.TrimLeft(da, "0")) < len(strings.TrimLeft(db, "0"))
			}
			if x, y := strings.TrimLeft(da, "0"), strings.TrimLeft(db, "0"); x != y {
				return x < y
			}
			a, b = a[len(da):], b[len(db):]
			continue
		}
		if a[0] != b[0] {
			return a[0] < b[0]
		}
		a, b = a[1:], b[1:]
	}
	return len(a) < len(b)
}

func digits(s string) string {
	i := 0
	for i < len(s) && s[i] >= '0' && s[i] <= '9' {
		i++
	}
	return s[:i]
}

func (e *Env) install(ctx context.Context, r *report, now time.Time) {
	r.sec("安装")
	for _, u := range []string{setup.UnitMain, setup.UnitGuard} {
		en, _ := e.run(ctx, "systemctl", "is-enabled", u)
		act, _ := e.run(ctx, "systemctl", "is-active", u)
		line := fmt.Sprintf("%s：%s，%s", u, firstLine(en), firstLine(act))
		want := "active"
		if en == "enabled" && act == want {
			r.ok("%s", line)
		} else {
			r.no("%s（应该是 enabled、active）", line)
		}
	}
	if n, err := e.run(ctx, "systemctl", "show", "-p", "NRestarts", "--value", setup.UnitMain); err == nil && n != "" && n != "0" {
		r.hm("moonsaged 被 systemd 拉起过 %s 次（看 journalctl -u moonsage）", n)
	}
}
