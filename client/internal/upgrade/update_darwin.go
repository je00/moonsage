package upgrade

import (
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"os/user"
	"path/filepath"
	"runtime"
	"strings"
	"time"

	"golang.org/x/sys/unix"
	"moonsage/client/internal/setup"
)

const live = "/Applications/" + appName

func bundleVersion(ctx context.Context, app string) (string, error) {
	if fi, err := os.Lstat(app); err != nil || !fi.IsDir() {
		return "", fmt.Errorf("找不到安装目录 %s", app)
	}
	plist := app + "/Contents/Info.plist"
	value := func(key string) (string, error) {
		out, err := exec.CommandContext(ctx, "/usr/bin/plutil", "-extract", key, "raw", "-o", "-", plist).Output()
		if err != nil {
			return "", fmt.Errorf("无法读取 %s 的 %s：%w", app, key, err)
		}
		return strings.TrimSpace(string(out)), nil
	}
	if id, err := value("CFBundleIdentifier"); err != nil || id != "io.github.je00.moonsage" {
		return "", fmt.Errorf("%s 的应用标识不符", app)
	}
	if exe, err := value("CFBundleExecutable"); err != nil || exe != "clash-verge" {
		return "", fmt.Errorf("%s 的主程序名不符", app)
	}
	return value("CFBundleShortVersionString")
}

// Leave the Developer ID requirement empty for ad-hoc releases. When
// notarization is enabled pin the team's identifier here, never in JSON.
const teamID = ""

func verifyBundle(ctx context.Context, app string) error {
	if err := checkQuarantine(app); err != nil {
		return err
	}
	args := []string{"--verify", "--deep", "--strict"}
	if teamID != "" {
		args = append(args, "-R=anchor apple generic and certificate leaf[subject.OU] = \""+teamID+"\"")
	}
	if b, err := exec.CommandContext(ctx, "/usr/bin/codesign", append(args, app)...).CombinedOutput(); err != nil {
		return fmt.Errorf("App 签名校验失败：%w %s", err, b)
	}
	return nil
}

func (s Source) candidate(ctx context.Context, out io.Writer, dir, current string) (string, error) {
	f, err := os.CreateTemp(dir, "archive-")
	if err != nil {
		return "", err
	}
	defer os.Remove(f.Name())
	defer f.Close()
	version, err := s.fetch(ctx, out, current, f)
	if err != nil {
		return "", err
	}
	fmt.Fprintf(out, "[1/4] minisign 验签通过，%s → %s\n", current, version)
	if _, err := f.Seek(0, io.SeekStart); err != nil {
		return "", err
	}
	if err := unpack(f, dir); err != nil {
		return "", err
	}
	app := filepath.Join(dir, appName)
	if err := verifyBundle(ctx, app); err != nil {
		return "", err
	}
	bundled, err := bundleVersion(ctx, app)
	if err != nil {
		return "", err
	}
	if bundled != version {
		return "", errors.New("包内版本与签名版本不符")
	}
	return version, nil
}

func resources(app string) setup.DesktopLayout {
	base := app + "/Contents/Resources/resources/"
	return setup.DesktopLayout{Pkg: base + "moonsage", ServiceInstall: base + "moonsage-service-install", ServiceBin: base + "moonsage-service", CoreBin: app + "/Contents/MacOS/verge-mihomo"}
}

// launchd does not inherit SUDO_UID. Preserve the existing installation's
// group, even with nobody logged in or a different SSH administrator.
func serviceGroup(ctx context.Context) (string, error) {
	const plist = "/Library/LaunchDaemons/io.github.je00.moonsage.service.plist"
	var st unix.Stat_t
	if err := unix.Lstat(plist, &st); err != nil {
		return "", err
	}
	if st.Uid != 0 || st.Mode&(unix.S_IFMT|0022) != unix.S_IFREG {
		return "", errors.New("不可信的特权服务启动项")
	}
	value, err := exec.CommandContext(ctx, "/usr/bin/plutil", "-extract", "GroupName", "raw", "-o", "-", plist).Output()
	if err != nil {
		return "", err
	}
	group, err := user.LookupGroup(strings.TrimSpace(string(value)))
	if err != nil {
		return "", err
	}
	return group.Gid, nil
}

func layer(ctx context.Context, out io.Writer, gid, program string, args ...string) (int, error) {
	ctx, cancel := context.WithTimeout(ctx, 2*time.Minute)
	defer cancel()
	cmd := exec.CommandContext(ctx, program, args...)
	cmd.Stdout, cmd.Stderr = out, out
	cmd.Env = []string{"PATH=/usr/bin:/bin:/usr/sbin:/sbin", "HOME=/var/root", "LANG=C"}
	if gid != "" {
		cmd.Env = append(cmd.Env, "CLASH_VERGE_SERVICE_GID="+gid)
	}
	err := cmd.Run()
	if err == nil {
		return 0, nil
	}
	var exit *exec.ExitError
	if errors.As(err, &exit) {
		switch exit.ExitCode() {
		case 1, 2, 3:
			return exit.ExitCode(), err
		}
	}
	return 3, err
}

func (s Source) upgrade(ctx context.Context, e *setup.Env, dir string) (code int, err error) {
	current, err := bundleVersion(ctx, live)
	if err != nil {
		return 1, err
	}
	next := filepath.Join(dir, appName)
	// After exchange next contains the previous bundle. Keep it on any
	// uncertain outcome. Never clean up the installed path itself.
	defer func() {
		if code != 3 {
			os.RemoveAll(next)
		}
	}()
	version, err := s.candidate(ctx, e.Out, dir, current)
	if err != nil {
		return 1, err
	}
	l := resources(next)
	digest, err := setup.CheckMacBundle(l)
	if err != nil {
		return 1, err
	}
	arch, err := os.ReadFile(l.Pkg + "/ARCH")
	if err != nil || strings.TrimSpace(string(arch)) != "darwin-"+runtime.GOARCH {
		return 1, errors.New("安装包与本机架构不符")
	}
	var from, to unix.Stat_t
	if unix.Lstat(next, &from) != nil || unix.Lstat(live, &to) != nil || from.Dev != to.Dev {
		return 1, errors.New("新旧 App 必须在同一卷")
	}
	if err := verifyBundle(ctx, live); err != nil {
		return 1, fmt.Errorf("旧 App 不适合换回：%w", err)
	}
	gid, err := serviceGroup(ctx)
	if err != nil {
		return 1, fmt.Errorf("读取原特权服务的用户组：%w", err)
	}
	fmt.Fprintln(e.Out, "App 签名、隔离标记、架构和 SHA256SUMS 检查通过")
	fmt.Fprintln(e.Out, "[2/4] 检查内网服务、隧道与命令行")
	if code, err := layer(ctx, e.Out, "", "/bin/sh", l.Pkg+"/moonsage-install.sh", "--no-setup"); err != nil {
		return code, err
	}
	fmt.Fprintln(e.Out, "[3/4] 检查特权服务和代理内核")
	if code, err := layer(ctx, e.Out, gid, l.ServiceInstall, "--install-service", "--install-core", l.CoreBin, "--sha256", digest); err != nil {
		return code, err
	}
	lock, err := setup.MacAppLock(ctx, e)
	if err != nil {
		return 1, err
	}
	defer lock.Close()
	fmt.Fprintln(e.Out, "[4/4] 切换 App")
	if got, err := bundleVersion(ctx, live); err != nil || got != current {
		return 1, errors.New("安装的版本已经改变，请重试")
	}
	uid, err := console()
	if err != nil {
		return 1, err
	}
	d := desktop{uid: uid, out: e.Out}
	_, d.core, err = d.processes()
	if err != nil {
		return 1, err
	}
	swap := func() error {
		var here, there unix.Stat_t
		if unix.Lstat(live, &here) != nil || unix.Lstat(next, &there) != nil || here.Ino != to.Ino || there.Ino != from.Ino {
			return errors.New("交换前 App 已被替换")
		}
		if err := unix.RenameatxNp(unix.AT_FDCWD, live, unix.AT_FDCWD, next, unix.RENAME_SWAP); err != nil {
			return err
		}
		from, to = to, from
		return nil
	}
	tx := appSwitch{gui: uid != 0, stop: d.stop, swap: swap, start: d.start}
	code = tx.run(e.Out)
	if code == 0 {
		fmt.Fprintln(e.Out, "已升级到", version)
	}
	return code, nil
}
