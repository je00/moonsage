package killswitch

import (
	"errors"
	"io"
	"os"
	"path/filepath"

	"golang.org/x/sys/windows"

	"moonsage/client/internal/winsec"
)

// readAllowFile 读手写表（Windows，Z9 方案 WK4）：不跟链接；得是普通文件，它和所在目录都只有 SYSTEM、管理员改得了
// （winsec.OpenTrusted）。别人改得了这张表，就能让 SYSTEM 进程直连任意地址。没有这个文件是空表、不算错。
func readAllowFile(path string) ([]Entry, []string, error) {
	f, err := winsec.OpenTrusted(path)
	switch {
	case errors.Is(err, os.ErrNotExist):
		return nil, nil, nil
	case err != nil:
		return nil, nil, err
	}
	defer f.Close()
	b, err := io.ReadAll(io.LimitReader(f, 1<<20))
	if err != nil {
		return nil, nil, err
	}
	es, bad := ParseAllow(b)
	return es, bad, nil
}

// fileOwner：Windows 的属主是 SID，不是 uid；权限变没变看 aclSig。
func fileOwner(os.FileInfo) int { return -1 }

// aclSig 是表和它所在目录的属主、DACL（SDDL）：改好权限以后修改时间、大小都没变，不算进来就要等动一下文件才重读（审查 L1）。
// 读不到的那一项写错误原文（读不到本身也是一种样子）。
var aclSig = func(path string) string {
	one := func(p string) string {
		sd, err := windows.GetNamedSecurityInfo(p, windows.SE_FILE_OBJECT, windows.OWNER_SECURITY_INFORMATION|windows.DACL_SECURITY_INFORMATION)
		if err != nil {
			return err.Error()
		}
		return sd.String()
	}
	return one(path) + "|" + one(filepath.Dir(path))
}
