package winsec

import (
	"fmt"
	"strings"
)

// 装之前、起来时核整棵目录（审查 B1）：Windows 默认让 Users 在 C:\ProgramData 下建子目录、建的人就是属主，
// 普通账户能在装之前抢先建好 %ProgramData%\MoonSage 或下面的 etc、state，给自己留一条显式的完全控制，
// 装完以后档案、私钥、moonsaged.json 都继承它的权限，再把 wstunnel 指到自己的程序，就以 SYSTEM 跑起来了。
//
// 判断是纯函数（Entry 是读到的事实，tree_windows.go 不跟链接地读），在 mac 上跑题。

// Entry 是目录树里的一项。
type Entry struct {
	Path    string
	Dir     bool
	Reparse bool   // 重解析点（符号链接、目录联接）：一律不跟、不信
	Links   uint32 // 文件的硬链接数（NumberOfLinks）
	SD      SD
}

// 文件的安全描述符（目录那两份去掉 OICI，文件上没有继承这回事）。
const (
	DataFileSDDL    = "O:BAG:SYD:PAI(A;;FA;;;SY)(A;;FA;;;BA)"
	ServiceFileSDDL = "O:BAG:SYD:PAI(A;;FA;;;SY)(A;;FA;;;BA)(A;;0x1200a9;;;BU)"
)

// CheckInstalled 判一项是不是装好的样子（install 碰到已经在的、moonsaged 起来、import、doctor 都用它）：不是重解析点；
// 文件只有一个名字（硬链接多于一个的，install 换权限时会连带把别处的文件锁死，复审 L1）；CheckTrusted 过（属主可信、
// 除了 SYSTEM、管理员谁都写不了，继承来的也算）。
//
// install 不再接着用「属主可信、只是继承了 ProgramData 写权限」的目录（复审 L1：管理员手建过才会有，普通账户能留着
// 继承来的写句柄，把空着的 etc\awg、state 改成联接偷私钥）：不是装好的样子就拒，让管理员删掉再装。
func CheckInstalled(e Entry) string {
	switch {
	case e.Reparse:
		return "是链接（重解析点）"
	case !e.Dir && e.Links > 1:
		return fmt.Sprintf("有 %d 个硬链接", e.Links)
	}
	return CheckTrusted(e.SD)
}

// CheckTree 用 check 核每一项，把不合格的全列出来；全合格回空。
func CheckTree(es []Entry, check func(Entry) string) string {
	var bad []string
	for _, e := range es {
		if why := check(e); why != "" {
			bad = append(bad, e.Path+"："+why)
		}
	}
	return strings.Join(bad, "；")
}
