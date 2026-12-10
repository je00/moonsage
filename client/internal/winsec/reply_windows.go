package winsec

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"time"
	"unsafe"

	"golang.org/x/sys/windows"
)

// WriteReply 把 b 写成 dir\<id>.txt（dir 不在就带 DataDirSDDL 建；上一级要已经在、而且可信：没装、数据目录被别人抢先建了的
// 不写，审查 L9），只给这个进程令牌的用户读；先删掉
// 比 ReplyKeep 旧的回话。文件已经在就拒（号是一次性的）。
func WriteReply(dir, id string, b []byte, now time.Time) error {
	if !ValidReplyID(id) {
		return errors.New("回话号不对：要 32 个小写十六进制字符")
	}
	if err := checkSecureDir(filepath.Dir(dir)); err != nil {
		return fmt.Errorf("不写回话：%w", err)
	}
	if err := MkdirSecure(dir, DataDirSDDL); err != nil {
		return err
	}
	pruneReplies(dir, now)
	u, err := windows.GetCurrentProcessToken().GetTokenUser()
	if err != nil {
		return err
	}
	sd, err := windows.SecurityDescriptorFromString(ReplySDDL(u.User.Sid.String()))
	if err != nil {
		return err
	}
	path := filepath.Join(dir, id+".txt")
	p, err := windows.UTF16PtrFromString(path)
	if err != nil {
		return err
	}
	sa := windows.SecurityAttributes{Length: uint32(unsafe.Sizeof(windows.SecurityAttributes{})), SecurityDescriptor: sd}
	h, err := windows.CreateFile(p, windows.GENERIC_WRITE, 0, &sa, windows.CREATE_NEW, windows.FILE_ATTRIBUTE_NORMAL, 0)
	runtime.KeepAlive(sd)
	if err != nil {
		return fmt.Errorf("建回话文件 %s：%w", path, err)
	}
	f := os.NewFile(uintptr(h), path)
	_, werr := f.Write(b)
	if cerr := f.Close(); werr == nil {
		werr = cerr
	}
	return werr
}

func pruneReplies(dir string, now time.Time) {
	ents, err := os.ReadDir(dir)
	if err != nil {
		return
	}
	for _, e := range ents {
		if !strings.HasSuffix(e.Name(), ".txt") || !ValidReplyID(strings.TrimSuffix(e.Name(), ".txt")) {
			continue
		}
		if fi, err := e.Info(); err == nil && now.Sub(fi.ModTime()) > ReplyKeep {
			os.Remove(filepath.Join(dir, e.Name()))
		}
	}
}
