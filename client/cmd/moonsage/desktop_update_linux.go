package main

import (
	"bufio"
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"time"

	"moonsage/client/internal/setup"
	"moonsage/client/internal/upgrade"
)

const desktopCLI = "/usr/lib/MoonSage/resources/moonsage/moonsage"

func runDesktopUpdate(args []string, out, errw io.Writer) int {
	uid, err := strconv.ParseUint(os.Getenv("PKEXEC_UID"), 10, 32)
	if len(args) != 0 || os.Geteuid() != 0 || err != nil || uid == 0 {
		fmt.Fprintln(errw, "请从桌面更新窗口授权")
		return 2
	}
	if err := installDesktopUpdate(os.Stdin, uid, out); err != nil {
		fmt.Fprintln(errw, "MoonSage 更新失败：", err)
		return 1
	}
	return 0
}

func desktopCommand(ctx context.Context, prog string, args ...string) *exec.Cmd {
	c := exec.CommandContext(ctx, prog, args...)
	c.Dir = "/"
	c.Env = []string{"PATH=/usr/sbin:/usr/bin:/sbin:/bin", "LANG=C.UTF-8", "DEBIAN_FRONTEND=noninteractive"}
	return c
}

// pkexec has already completed. No caller-controlled paths or options reach dpkg.
func installDesktopUpdate(input io.Reader, uid uint64, out io.Writer) error {
	lock, err := setup.LockDesktopUpdate()
	if err != nil {
		return err
	}
	defer lock.Close()
	dir, err := os.MkdirTemp("/var/cache", "moonsage-update-")
	if err != nil {
		return err
	}
	defer os.Remove(dir)
	name := filepath.Join(dir, "update.deb")
	defer os.Remove(name)
	r := bufio.NewReaderSize(input, 8192)
	sig, err := r.ReadSlice('\n')
	if err != nil {
		return errors.New("缺少更新签名")
	}
	signature := string(sig)
	f, err := os.OpenFile(name, os.O_RDWR|os.O_CREATE|os.O_EXCL, 0o600)
	if err != nil {
		return err
	}
	defer f.Close()
	const limit = 512 << 20
	if n, err := io.Copy(f, io.LimitReader(r, limit+1)); err != nil || n == 0 || n > limit {
		return errors.New("更新包为空、超过 512 MiB 或写入失败")
	}
	if _, err = f.Seek(0, io.SeekStart); err != nil {
		return err
	}
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	cur, err := desktopCommand(ctx, "/usr/bin/dpkg-query", "-W", "-f=${Version}", "moonsage").Output()
	if err != nil {
		return fmt.Errorf("读取已安装版本：%w", err)
	}
	version, err := upgrade.VerifyRelease(f, signature, strings.TrimSpace(string(cur)))
	if err != nil {
		return err
	}
	fields, err := desktopCommand(ctx, "/usr/bin/dpkg-deb", "-f", name, "Package", "Version").Output()
	if err != nil || string(fields) != "Package: moonsage\nVersion: "+version+"\n" {
		return errors.New("安装包名称或版本与签名不符")
	}
	install := desktopCommand(ctx, "/usr/bin/dpkg", "--refuse-downgrade", "-i", name)
	if err := install.Run(); err != nil {
		if ctx.Err() != nil {
			return errors.New("安装 deb 超时（30 秒）")
		}
		return fmt.Errorf("安装 deb：%w", err)
	}
	// A desktop that hasn't enrolled still needs the interactive wizard.
	if _, err := os.Lstat(setup.DefaultPaths().Manifest()); errors.Is(err, os.ErrNotExist) {
		return nil
	} else if err != nil {
		return err
	}
	if err := lock.Close(); err != nil {
		return err
	}
	c := desktopCommand(context.Background(), desktopCLI, "desktop-setup")
	c.Env = append(c.Env, "PKEXEC_UID="+strconv.FormatUint(uid, 10))
	c.Stdout = out
	if err := c.Run(); err != nil && !setup.DesktopSetupPending(err) {
		return fmt.Errorf("应用已安装，后台设置失败：%w（见 journalctl -u moonsage-desktop-setup）", err)
	}
	return nil
}
