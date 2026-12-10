package winsec

import (
	"strings"
	"testing"
)

func TestValidReplyID(t *testing.T) {
	for id, ok := range map[string]bool{
		"0123456789abcdef0123456789abcdef":   true,
		"0123456789ABCDEF0123456789abcdef":   false, // 只认小写
		"0123456789abcdef0123456789abcde":    false,
		"0123456789abcdef0123456789abcdef0":  false,
		`..\..\Windows\System32\drivers\etc`: false,
		"":                                   false,
	} {
		if ValidReplyID(id) != ok {
			t.Errorf("%q：要 %v", id, ok)
		}
	}
}

// 回话文件的安全描述符：只多给那个用户读；装好的数据目录里放着它也算可信（升级、doctor 不报）。
func TestReplySDDL(t *testing.T) {
	const user = "S-1-5-21-1-2-3-1001"
	s := ReplySDDL(user)
	sd, err := ParseSDDL(s)
	if err != nil {
		t.Fatal(err)
	}
	if why := CheckInstalled(Entry{Path: "r.txt", SD: sd, Links: 1}); why != "" {
		t.Fatalf("%s 不可信：%s", s, why)
	}
	found := false
	for _, a := range sd.DACL {
		if a.SID == user {
			found = true
			if !a.Allow || a.Mask&WriteMask != 0 {
				t.Errorf("给用户的那条只许读：%+v", a)
			}
		}
	}
	if !found || !strings.HasPrefix(s, "O:BA") {
		t.Errorf("%s", s)
	}
}
