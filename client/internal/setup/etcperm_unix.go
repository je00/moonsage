//go:build unix

package setup

import (
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"strings"
	"syscall"
)

// 107：/etc/moonsage 原来是 0700（writeAtomic 写 0600 的 moonsaged.json 时建的），App 不提权跑的 desktop-setup --check
// 进不了目录、读不到 desktop.json。desktop-setup 第 2 步把它设成 0711（只给进、不给列）；设之前逐项核目录里现有的，
// 别人（组不是 root 时组也算）不能读的才放行。没装电脑版的机器（NAS、服务器）不跑 desktop-setup，目录照旧 0700。

type etcKind int

const (
	etcSecretFile etcKind = iota + 1 // 带秘密：只给 root（组是 root 时组可读）
	etcSecretDir                     // 钩子目录：钩子可能带秘密，只给 root；组、别人只有读和进的位（0755）就收紧成 0700
	etcPlainFile                     // 断网保护的例外表：keeper 写的就是 0644，不是秘密；只要别人不能写
	etcDesktop                       // desktop.json：这一步接着就照 0644 重写
)

// etcEntries 是 Linux 上会落进 /etc/moonsage 的（8.1 安装脚本、import、登记、断网保护、钩子目录、desktop-setup）。
// 另外名字以「moonsaged.json.」开头的（运维改配置前留的备份，ThinkPad 上有）当带秘密的文件核（etcBackupPrefix）。
// 别的一律拒：先看清是什么、挪走再跑（崩过留下的 desktop.json.moonsage-tmp 也是）。
var etcEntries = map[string]etcKind{
	"moonsaged.json":        etcSecretFile,
	"hooks.d":               etcSecretDir,
	"killswitch-allow.conf": etcPlainFile,
	"desktop.json":          etcDesktop,
}

const etcBackupPrefix = "moonsaged.json."

func etcKindOf(name string) (etcKind, bool) {
	if k, ok := etcEntries[name]; ok {
		return k, true
	}
	if strings.HasPrefix(name, etcBackupPrefix) {
		return etcSecretFile, true
	}
	return 0, false
}

// checkEtc 核 dir 和里面的每一项（不跟链接），只核不改。dir 不在不算错（新设备：这一步接着建）。回要收紧成 0700 的钩子目录
// （组、别人只有读和进的位；别人能写的照旧拒）：全核过了才由 tightenDir 收紧，有一项拒就什么都不动。
func checkEtc(dir string, uid int) ([]string, error) {
	fi, err := os.Lstat(dir)
	if errors.Is(err, fs.ErrNotExist) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	if err := etcOwned(dir, fi, uid, true); err != nil {
		return nil, err
	}
	ents, err := os.ReadDir(dir)
	if err != nil {
		return nil, err
	}
	var tighten []string
	for _, d := range ents {
		path := filepath.Join(dir, d.Name())
		kind, ok := etcKindOf(d.Name())
		if !ok {
			return nil, fmt.Errorf("%s 里有没列过的 %s：改成 0711 以前先看清是什么、挪走再跑（不改权限）", dir, d.Name())
		}
		if kind == etcDesktop {
			continue
		}
		fi, err := os.Lstat(path)
		if err != nil {
			return nil, err
		}
		if err := etcOwned(path, fi, uid, kind == etcSecretDir); err != nil {
			return nil, err
		}
		if kind == etcPlainFile {
			continue
		}
		perm := fi.Mode().Perm()
		if kind == etcSecretDir {
			if perm&0o077 != 0 {
				tighten = append(tighten, path)
			}
			continue
		}
		if perm&0o007 != 0 || (perm&0o070 != 0 && fileGID(fi) != 0) {
			return nil, fmt.Errorf("%s 是 %v：带秘密的只给 root（0600），不然 %s 改成 0711 以后别人读得到；先 chmod 600（目录 700）再跑（不改权限）",
				path, perm, dir)
		}
	}
	return tighten, nil
}

// tightenDir 把钩子目录收紧成 0700：不跟链接打开、fstat 核过是 uid 的目录、别人不能写，对同一个 fd 改。回原来的权限。
func tightenDir(path string, uid int) (os.FileMode, error) {
	f, err := os.OpenFile(path, os.O_RDONLY|syscall.O_DIRECTORY|syscall.O_NOFOLLOW, 0)
	if err != nil {
		return 0, err
	}
	defer f.Close()
	fi, err := f.Stat()
	if err != nil {
		return 0, err
	}
	if !fi.IsDir() || fileUID(fi) != uid || fi.Mode().Perm()&0o022 != 0 {
		return 0, fmt.Errorf("%s 不是 root 的、别人写不了的目录", path)
	}
	return fi.Mode().Perm(), f.Chmod(0o700)
}

// etcOwned：不是链接、类型对、属主是 uid、组和别人不能写。
func etcOwned(path string, fi os.FileInfo, uid int, dir bool) error {
	switch {
	case fi.Mode()&os.ModeSymlink != 0:
		return fmt.Errorf("%s 是个链接（不改权限）", path)
	case dir && !fi.IsDir(), !dir && !fi.Mode().IsRegular():
		return fmt.Errorf("%s 不是普通的%s（不改权限）", path, map[bool]string{true: "目录", false: "文件"}[dir])
	case fileUID(fi) != uid:
		return fmt.Errorf("%s 的属主是 uid %d，不是 root（不改权限）", path, fileUID(fi))
	case fi.Mode().Perm()&0o022 != 0:
		return fmt.Errorf("%s 组或别人能写（%v，不改权限）", path, fi.Mode().Perm())
	}
	return nil
}

// openEtc 把 dir 设成 0711（checkEtc 过了以后）。不跟链接打开目录、fstat 核过是 uid 的目录，对同一个 fd 改。回改没改。
func openEtc(dir string, uid int) (bool, error) {
	f, err := os.OpenFile(dir, os.O_RDONLY|syscall.O_DIRECTORY|syscall.O_NOFOLLOW, 0)
	if err != nil {
		return false, err
	}
	defer f.Close()
	fi, err := f.Stat()
	if err != nil {
		return false, err
	}
	if !fi.IsDir() || fileUID(fi) != uid {
		return false, fmt.Errorf("%s 不是 root 的目录", dir)
	}
	if fi.Mode().Perm() == EtcOpenMode {
		return false, nil
	}
	return true, f.Chmod(EtcOpenMode)
}

// etcMode 是 dir 现在的权限（核第 6 步用）。
func etcMode(dir string) (os.FileMode, error) {
	fi, err := os.Lstat(dir)
	if err != nil {
		return 0, err
	}
	return fi.Mode().Perm(), nil
}

// closeEtc 把 dir 改回 0700（卸载删了 desktop.json、新设备没装成时）。目录不在不算错。
func closeEtc(dir string) error {
	err := os.Chmod(dir, EtcClosedMode)
	if errors.Is(err, fs.ErrNotExist) {
		return nil
	}
	return err
}

// fileGID 是文件的属组（读不出来是 -1）。
func fileGID(fi os.FileInfo) int {
	if st, ok := fi.Sys().(*syscall.Stat_t); ok {
		return int(st.Gid)
	}
	return -1
}

// probeDesktop：desktop.json 读不读得了（--check 用）。确定不在回 fs.ErrNotExist；进不了目录、打不开（权限、IO 错）回那个错；
// 打得开回 nil（读得懂读不懂交给 desktop.ReadAs）。不跟链接、O_NONBLOCK（FIFO 不挂住）。
func probeDesktop(path string) error {
	if _, err := os.Lstat(path); err != nil {
		return err
	}
	f, err := os.OpenFile(path, os.O_RDONLY|syscall.O_NOFOLLOW|syscall.O_NONBLOCK, 0)
	if err != nil {
		if errors.Is(err, syscall.ELOOP) {
			return nil // 链接：ReadAs 报读不懂（bad），重跑设置会换掉它
		}
		return err
	}
	f.Close()
	return nil
}
