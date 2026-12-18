package upgrade

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"

	"golang.org/x/sys/unix"
	"moonsage/client/internal/setup"
)

func privateStage(st *unix.Stat_t) bool {
	return st.Uid == 0 && st.Mode == unix.S_IFDIR|0700
}

func validateStage(dir string) error {
	var st unix.Stat_t
	if err := unix.Lstat(dir, &st); err != nil {
		return err
	}
	if !privateStage(&st) {
		return fmt.Errorf("暂存目录必须归 root 所有、权限 0700：%s", dir)
	}
	return setup.MacPrivate(dir)
}

func checkAttribute(name string) error {
	_, err := unix.Lgetxattr(name, quarantine, nil)
	return attributeError(name, err)
}

func attributeError(name string, err error) error {
	if errors.Is(err, unix.ENOATTR) {
		return nil
	}
	if err == nil {
		return fmt.Errorf("拒绝带 %s 隔离标记的更新包：%s", quarantine, name)
	}
	return fmt.Errorf("无法确认 %s 的隔离标记：%w", name, err)
}

func checkQuarantine(app string) error {
	return filepath.WalkDir(app, func(name string, d os.DirEntry, err error) error {
		if err != nil {
			return err
		}
		if !d.IsDir() && !d.Type().IsRegular() {
			return fmt.Errorf("不能信任 %s 的文件类型", name)
		}
		return checkAttribute(name)
	})
}
