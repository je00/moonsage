//go:build unix

package setup

import (
	"fmt"
	"os"
	"path/filepath"
	"strings"

	"golang.org/x/sys/unix"
)

// beforeUnlink、beforeFallbackOpen 是测试用的口子：验完、删之前调（造「读和删之间被换了」）；按路径读的退路在 Lstat 以后、
// 打开之前调（造「Lstat 到 open 之间被换成 FIFO」）。
var beforeUnlink, beforeFallbackOpen func()

// openLinkFile 读订阅链接的临时文件，读完验过才删（Z9e 独立审查低 8、removeLinkFile 专节，客户端线审查低 1）。
// 读和删用同一个目录句柄：从 / 起逐级 openat、每级 O_NOFOLLOW 走到上一级目录（哪一级是链接就走不下去），在这个句柄上
// openat(名字, O_NOFOLLOW|O_NONBLOCK) 打开、fstat 核是普通文件、不超过 4 KB。done(true) 时才删，删要同时满足：
//   - 上一级目录归当前有效用户、组和别人都不可写（运维放在 /root 那种；/tmp 这类所有人可写的不删）；
//   - 文件归当前有效用户；
//   - 删前 fstatat 这一项还是读的那个（dev、ino 一样），再 unlinkat。
//
// 不删时回一句「链接文件 X 没删（原因），用完自己删」给调用方印出来；验不过（done(false)）不删、不说。
// 路径里有链接（macOS 的 /var、/tmp 都是）走不到句柄那一步时，照旧按路径不跟最后一级读，不删，也说一句。
func openLinkFile(path string) (*os.File, func(valid bool) string, error) {
	return openLinkFileAs(path, os.Geteuid())
}

func openLinkFileAs(path string, euid int) (*os.File, func(valid bool) string, error) {
	abs, err := filepath.Abs(path)
	if err != nil {
		return nil, nil, errLinkUnreadable
	}
	dir, base := filepath.Split(abs)
	dirfd, werr := walkNoFollow(dir)
	if werr != nil {
		f, err := openByPath(path)
		if err != nil {
			return nil, nil, err
		}
		return f, keepNote(path, "路径里有一级是链接，删不了"), nil
	}
	fd, err := unix.Openat(dirfd, base, unix.O_RDONLY|unix.O_NOFOLLOW|unix.O_NONBLOCK|unix.O_CLOEXEC, 0)
	if err != nil {
		unix.Close(dirfd)
		if err == unix.ELOOP {
			return nil, nil, errLinkNotRegular
		}
		return nil, nil, errLinkUnreadable
	}
	var st unix.Stat_t
	if unix.Fstat(fd, &st) != nil || st.Mode&unix.S_IFMT != unix.S_IFREG {
		unix.Close(fd)
		unix.Close(dirfd)
		return nil, nil, errLinkNotRegular
	}
	if st.Size > 4096 {
		unix.Close(fd)
		unix.Close(dirfd)
		return nil, nil, errLinkTooBig
	}
	f := os.NewFile(uintptr(fd), path)
	done := func(valid bool) string {
		defer unix.Close(dirfd)
		if !valid {
			return ""
		}
		var ds unix.Stat_t
		switch {
		case unix.Fstat(dirfd, &ds) != nil:
			return noteFor(path, "读不了上一级目录")
		case int(ds.Uid) != euid:
			return noteFor(path, "上一级目录不归当前用户")
		case ds.Mode&0o022 != 0:
			return noteFor(path, "上一级目录组或别人写得了")
		case int(st.Uid) != euid:
			return noteFor(path, "文件不归当前用户")
		}
		if beforeUnlink != nil {
			beforeUnlink()
		}
		var now unix.Stat_t
		if unix.Fstatat(dirfd, base, &now, unix.AT_SYMLINK_NOFOLLOW) != nil || now.Dev != st.Dev || now.Ino != st.Ino {
			return noteFor(path, "读完以后这一项被换了")
		}
		if err := unix.Unlinkat(dirfd, base, 0); err != nil {
			return noteFor(path, "删不掉："+err.Error())
		}
		return ""
	}
	return f, done, nil
}

// walkNoFollow 从 / 起逐级打开目录，每一级都不跟链接；回最后一级的句柄。
func walkNoFollow(dir string) (int, error) {
	fd, err := unix.Open("/", unix.O_RDONLY|unix.O_DIRECTORY|unix.O_CLOEXEC, 0)
	if err != nil {
		return -1, err
	}
	for _, c := range strings.Split(strings.Trim(dir, "/"), "/") {
		if c == "" {
			continue
		}
		next, err := unix.Openat(fd, c, unix.O_RDONLY|unix.O_DIRECTORY|unix.O_NOFOLLOW|unix.O_CLOEXEC, 0)
		unix.Close(fd)
		if err != nil {
			return -1, err
		}
		fd = next
	}
	return fd, nil
}

// openByPath：走不到句柄那一步时（路径里有链接）按路径读，只不跟最后一级；不删。
func openByPath(path string) (*os.File, error) {
	fi, err := os.Lstat(path)
	if err != nil {
		return nil, errLinkUnreadable
	}
	if !fi.Mode().IsRegular() {
		return nil, errLinkNotRegular
	}
	if beforeFallbackOpen != nil {
		beforeFallbackOpen()
	}
	f, err := os.OpenFile(path, os.O_RDONLY|unix.O_NOFOLLOW|unix.O_NONBLOCK, 0)
	if err != nil {
		return nil, errLinkUnopenable
	}
	// 打开以后再核一遍（复看 N5）：Lstat 到 open 之间被换成 FIFO 时，Linux 上读会一直等；和走句柄那条一样核类型、大小
	st, err := f.Stat()
	if err != nil || !st.Mode().IsRegular() {
		f.Close()
		return nil, errLinkNotRegular
	}
	if st.Size() > 4096 {
		f.Close()
		return nil, errLinkTooBig
	}
	return f, nil
}

func keepNote(path, why string) func(bool) string {
	return func(valid bool) string {
		if !valid {
			return ""
		}
		return noteFor(path, why)
	}
}

func noteFor(path, why string) string {
	return fmt.Sprintf("链接文件 %s 没删（%s），用完自己删", path, why)
}
