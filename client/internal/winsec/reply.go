package winsec

import "time"

// 回话文件（Z9c C5）：App 用 UAC 起的 moonsage.exe 拿不回输出（runas 不给管道），由它把印给用户的话写进数据目录下的
// replies\<号>.txt，单给提权令牌的用户 SID 读。同一账户 UAC 提权时这个 SID 就是 App 的，App 没提权也读得到自己那份，
// 列不了目录、写不进（Z9c 上机 e6）。号是 App 每次随机出的 128 位，小写十六进制。

// ReplyKeep：回话留多久；moonsage.exe 每次写回话时删掉比这旧的。
const ReplyKeep = 5 * time.Minute

// ValidReplyID：32 个小写十六进制字符（拼进路径，不许带别的）。
func ValidReplyID(id string) bool {
	if len(id) != 32 {
		return false
	}
	for _, c := range id {
		if (c < '0' || c > '9') && (c < 'a' || c > 'f') {
			return false
		}
	}
	return true
}

// ReplySDDL 是回话文件的安全描述符：属主管理员组；SYSTEM、管理员全权；userSID 只读（FILE_GENERIC_READ）。
// 只读不在 WriteMask 里，放在装好的数据目录下照样算可信（CheckInstalled）。
func ReplySDDL(userSID string) string {
	return "O:BAG:SYD:P(A;;FA;;;SY)(A;;FA;;;BA)(A;;0x120089;;;" + userSID + ")"
}
