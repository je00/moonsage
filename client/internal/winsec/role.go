// Package winsec 是 Windows 版 moonsaged 的安全判断（Z9 方案 D1–D3）：控制口按对端令牌认人、目录和管道的安全描述符、
// 以 SYSTEM 读的文件谁写得了、服务 SID。判断都是不分平台的纯函数（在 mac 上跑单元题），读令牌、读写 ACL 的系统调用在
// *_windows.go 里，只把读到的事实交给这些函数判。
package winsec

// Level 是对端连控制口时给的模拟级别（SECURITY_IMPERSONATION_LEVEL）。匿名级取不到令牌：服务端认不出是谁。
type Level int

const (
	LevelAnonymous Level = iota
	LevelIdentification
	LevelImpersonation
	LevelDelegation
)

// Group 是 Administrators 组（S-1-5-32-544）在令牌里的样子。没提权的管理员令牌里它是 deny-only：
// 只用来判拒绝，不给权限，但照样认得出「这是管理员」（D3：只看的命令给它）。
type Group int

const (
	GroupAbsent   Group = iota // 普通用户
	GroupDenyOnly              // 没提权的管理员（UAC 拆过的令牌）
	GroupEnabled               // 已提权的管理员；UAC 关着时管理员的令牌也是这样
)

// 完整性级别（令牌强制标签 SID 的最后一段，S-1-16-x）。
const (
	IntegrityMedium = 0x2000
	IntegrityHigh   = 0x3000
	IntegritySystem = 0x4000
)

// Peer 是从对端令牌里读出的事实（sys_windows.go 读，RoleOf 判）。
type Peer struct {
	Level      Level
	System     bool   // 令牌用户是 SYSTEM（S-1-5-18）
	Admins     Group  // Administrators 组
	Integrity  uint32 // 完整性级别（IntegrityHigh 这类）
	Restricted bool   // 受限令牌（带限制 SID，CreateRestrictedToken 出来的那种）
}

// Role 是控制口认出的身份（主线 11-19 定 D3）。
type Role int

const (
	RoleNone  Role = iota // 都拒：普通用户、匿名级、认不出的
	RoleRead              // 只看的命令能用：没提权的管理员（对应 macOS 的 admin 组不用 sudo）
	RoleAdmin             // 改状态的也能用：已提权的管理员、SYSTEM（对应 macOS 的 root）
)

// RoleOf 判对端是谁。匿名级一律当认不出：服务端那一侧取不到令牌，模拟出来的身份不可信（WK3）。受限令牌一律拒；
// 改状态那一档另要完整性级别不低于 High（审查低，加固：Administrators 启用、完整性却低的令牌只给看）。
func RoleOf(p Peer) Role {
	switch {
	case p.Level < LevelIdentification, p.Restricted:
		return RoleNone
	case (p.System || p.Admins == GroupEnabled) && p.Integrity >= IntegrityHigh:
		return RoleAdmin
	case p.Admins != GroupAbsent:
		return RoleRead
	}
	return RoleNone
}

// DenyNone 是 RoleNone 连上来时的回话（不分命令，一律回它）。
const DenyNone = "moonsage 的控制口只给 Administrators 组的账户用（普通用户看不了，也改不了）"

// Gate 把身份换成控制口要的两样：PeerUID（0 等于 macOS 的 root，Request.FromRoot 照它判）和拒绝的话。
// RoleNone 在 ctl.Serve 里就拒掉，不交给 handler：只看的命令在 unix 上靠套接字文件的权限挡人，
// Windows 上管道对交互登录用户开着，挡人只能靠这里（D3）。
func Gate(r Role) (uid int, deny string) {
	switch r {
	case RoleAdmin:
		return 0, ""
	case RoleRead:
		return -1, ""
	}
	return -1, DenyNone
}
