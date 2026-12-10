package killswitch

import (
	"errors"
	"fmt"
	"os"
)

// readAllow 读手写表；文件变了（或 force）才重读，返回读没读。改时间之外也看大小、权限、属主：chmod、chown 修好了也重读。
func (k *Keeper) readAllow(force bool) bool {
	sig := ""
	if fi, err := os.Lstat(k.AllowPath); err == nil {
		sig = fmt.Sprint(fi.ModTime().UnixNano(), fi.Size(), fi.Mode(), fileOwner(fi), aclSig(k.AllowPath))
	} else if !errors.Is(err, os.ErrNotExist) {
		sig = err.Error()
	}
	if !force && sig == k.allowSig {
		return false
	}
	k.allowSig = sig
	es, bad, err := readAllowFile(k.AllowPath)
	if err != nil {
		k.setErr(errAllow, "直连例外表 "+k.AllowPath+" 不合格，当空表（"+fmt.Sprintf(k.w().AllowFix, k.AllowPath)+"）："+err.Error())
	} else {
		k.setErr(errAllow, "")
	}
	for _, l := range bad {
		k.log("直连例外表里这一行不对，跳过：" + l)
	}
	k.manual = es
	return true
}
