package winsec

import (
	"errors"
	"fmt"
	"strconv"
	"strings"
)

// 几个熟 SID。
const (
	SIDSystem           = "S-1-5-18"     // SY：LocalSystem
	SIDAdmins           = "S-1-5-32-544" // BA：Administrators 组
	SIDUsers            = "S-1-5-32-545" // BU：Users 组
	SIDInteractive      = "S-1-5-4"      // IU：交互登录的用户
	SIDAuthenticated    = "S-1-5-11"     // AU
	SIDEveryone         = "S-1-1-0"      // WD
	SIDCreatorOwner     = "S-1-3-0"      // CO
	SIDOwnerRights      = "S-1-3-4"      // OW
	SIDTrustedInstaller = "S-1-5-80-956008885-3418522649-1831038044-1853292631-2271478464"
)

// 访问掩码里用到的几位（winnt.h）。
const (
	FileWriteData       = 0x00000002
	FileAppendData      = 0x00000004 // 管道上就是 FILE_CREATE_PIPE_INSTANCE：能再建一个同名实例，抢别人的连接
	FileDeleteChild     = 0x00000040
	Delete              = 0x00010000
	WriteDAC            = 0x00040000
	WriteOwner          = 0x00080000
	GenericAll          = 0x10000000
	GenericExecute      = 0x20000000
	GenericWrite        = 0x40000000
	GenericRead         = 0x80000000
	FileAllAccess       = 0x001F01FF
	FileGenericRead     = 0x00120089
	FileGenericWrite    = 0x00120116
	FileGenericExecute  = 0x001200A0
	PipeReadWriteNoInst = 0x0012019B // 读写数据，不带 FILE_CREATE_PIPE_INSTANCE（同 App 里 moonsage-service 的管道）
)

// WriteMask 是「改得了内容、换得掉、改得了权限」的几位：以 SYSTEM 读、跑的东西，只许 SYSTEM 和管理员有这些。
const WriteMask = GenericAll | GenericWrite | WriteDAC | WriteOwner | Delete | FileWriteData | FileAppendData | FileDeleteChild

// 装的时候设的安全描述符（D1、D3）。P 是受保护：不继承上一级（ProgramData 默认让 Users 在子目录里建文件）。
const (
	// DataDirSDDL 设在 %ProgramData%\MoonSage 上（etc、state 都在下面，档案里有订阅令牌）：只有 SYSTEM、管理员能读写
	// （主线 11-19 定 D3：只看的命令也只给 Administrators，状态目录不另外放给交互登录用户）。
	DataDirSDDL = "O:BAG:SYD:PAI(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)"
	// ServiceDirSDDL 设在 %ProgramFiles%\MoonSage\service 上：程序只有 SYSTEM、管理员改得了（以 SYSTEM 跑的程序不放在
	// 用户可写的地方，同 macOS）；Users 能读、能跑（没提权的管理员要跑 moonsage.exe status）。
	ServiceDirSDDL = "O:BAG:SYD:PAI(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)(A;OICI;0x1200a9;;;BU)"
	// PipeSDDL 是控制口管道：属主 SYSTEM；SYSTEM、管理员全权；交互登录用户只能读写数据、不能再建实例。
	// 不加高完整性标签：加了的话，没提权的 App 和 moonsage status 都连不上。谁能用哪条命令由 RoleOf 按连接判。
	PipeSDDL = "O:SYG:SYD:P(A;;GA;;;SY)(A;;GA;;;BA)(A;;0x12019b;;;IU)"
)

// ACE 是一条访问控制项。
type ACE struct {
	Allow       bool
	SID         string
	Mask        uint32
	InheritOnly bool // 只给下面继承，不管这个对象自己
	Inherited   bool // 是从上一级继承来的（不是在这个对象上显式加的）
}

// SD 是解析出来的安全描述符（只认这里用得到的那几样）。
type SD struct {
	Owner     string
	Group     string
	Protected bool
	DACL      []ACE
	NullDACL  bool // 没有 DACL：谁都能做任何事
}

var sidAlias = map[string]string{"SY": SIDSystem, "BA": SIDAdmins, "BU": SIDUsers, "IU": SIDInteractive,
	"AU": SIDAuthenticated, "WD": SIDEveryone, "CO": SIDCreatorOwner, "OW": SIDOwnerRights}

var rightAlias = map[string]uint32{"GA": GenericAll, "GR": GenericRead, "GW": GenericWrite, "GX": GenericExecute,
	"FA": FileAllAccess, "FR": FileGenericRead, "FW": FileGenericWrite, "FX": FileGenericExecute,
	"SD": Delete, "WD": WriteDAC, "WO": WriteOwner, "RC": 0x00020000, "CC": 0x1, "DC": 0x2, "LC": 0x4, "SW": 0x8,
	"RP": 0x10, "WP": 0x20, "DT": 0x40, "LO": 0x80, "CR": 0x100}

// ParseSDDL 解析这个包里用到的那一小撮 SDDL（O:、G:、D: 加 A、D 两种 ACE）。认不出的一律报错，不猜。
// 给单元题核常量用；Windows 上设权限照样交给系统的 ConvertStringSecurityDescriptorToSecurityDescriptor。
func ParseSDDL(s string) (SD, error) {
	var sd SD
	for s != "" {
		if len(s) < 2 || s[1] != ':' {
			return sd, fmt.Errorf("SDDL 读不懂：%q", s)
		}
		tag := s[0]
		s = s[2:]
		// 这一段到下一个括号外的「X:」为止
		end, depth := len(s), 0
		for k := 0; k < len(s); k++ {
			switch c := s[k]; {
			case c == '(':
				depth++
			case c == ')':
				depth--
			case depth == 0 && k+1 < len(s) && s[k+1] == ':' && strings.IndexByte("OGDS", c) >= 0:
				end = k
			}
			if end != len(s) {
				break
			}
		}
		part := s[:end]
		s = s[end:]
		switch tag {
		case 'O':
			sd.Owner = sidOf(part)
		case 'G':
			sd.Group = sidOf(part)
		case 'D':
			if err := parseDACL(&sd, part); err != nil {
				return sd, err
			}
		default:
			return sd, fmt.Errorf("SDDL 里不认识 %c:", tag)
		}
	}
	return sd, nil
}

func sidOf(s string) string {
	if v, ok := sidAlias[s]; ok {
		return v
	}
	return s
}

func parseDACL(sd *SD, s string) error {
	i := strings.IndexByte(s, '(')
	flags := s
	if i >= 0 {
		flags = s[:i]
		s = s[i:]
	} else {
		s = ""
	}
	if flags == "NO_ACCESS_CONTROL" {
		sd.NullDACL = true
		return nil
	}
	sd.Protected = strings.Contains(flags, "P")
	for s != "" {
		j := strings.IndexByte(s, ')')
		if s[0] != '(' || j < 0 {
			return fmt.Errorf("ACE 读不懂：%q", s)
		}
		f := strings.Split(s[1:j], ";")
		s = s[j+1:]
		if len(f) != 6 {
			return fmt.Errorf("ACE 要 6 段：%q", f)
		}
		var a ACE
		switch f[0] {
		case "A":
			a.Allow = true
		case "D":
		default:
			return fmt.Errorf("不认识的 ACE 类型 %q", f[0])
		}
		a.InheritOnly = strings.Contains(f[1], "IO")
		a.Inherited = strings.Contains(f[1], "ID")
		m, err := parseRights(f[2])
		if err != nil {
			return err
		}
		a.Mask = m
		a.SID = sidOf(f[5])
		sd.DACL = append(sd.DACL, a)
	}
	return nil
}

func parseRights(r string) (uint32, error) {
	if strings.HasPrefix(r, "0x") || strings.HasPrefix(r, "0X") {
		n, err := strconv.ParseUint(r[2:], 16, 32)
		return uint32(n), err
	}
	if len(r)%2 != 0 {
		return 0, fmt.Errorf("权限读不懂：%q", r)
	}
	var m uint32
	for k := 0; k < len(r); k += 2 {
		v, ok := rightAlias[r[k:k+2]]
		if !ok {
			return 0, fmt.Errorf("不认识的权限 %q", r[k:k+2])
		}
		m |= v
	}
	return m, nil
}

// trusted 是能写我们以 SYSTEM 读、跑的东西的几个 SID。
func trusted(sid string) bool {
	return sid == SIDSystem || sid == SIDAdmins || sid == SIDTrustedInstaller
}

// ErrNullDACL：没有 DACL，谁都能写。
var ErrNullDACL = errors.New("没有 DACL（谁都能写）")

// CheckTrusted 判 moonsaged 以 SYSTEM 读、跑的文件或目录可不可信（D1、WK4；对 macOS 的「属主 root、组和别人不能写」）：
// 属主是 SYSTEM、Administrators 或 TrustedInstaller；除这三个以外，没有谁有改内容、删、改权限、改属主的权限。
// 只给下面继承的 ACE 不管这个对象自己，跳过。返回空是可信，不然是为什么不可信（给人看）。
func CheckTrusted(sd SD) string {
	if sd.NullDACL {
		return ErrNullDACL.Error()
	}
	if !trusted(sd.Owner) {
		return "属主是 " + sd.Owner + "，不是 SYSTEM 或 Administrators"
	}
	for _, a := range sd.DACL {
		if !a.Allow || a.InheritOnly || trusted(a.SID) {
			continue
		}
		if a.Mask&WriteMask != 0 {
			return fmt.Sprintf("%s 能写（权限 0x%08x）", a.SID, a.Mask)
		}
	}
	return ""
}
