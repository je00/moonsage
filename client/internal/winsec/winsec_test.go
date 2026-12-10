package winsec

import (
	"strings"
	"testing"
)

// WK3：控制口认人（表驱动、假令牌）。改状态的命令看 PeerUID==0（Request.FromRoot），只看的看 deny 是否为空。
func TestRoleOf(t *testing.T) {
	cases := []struct {
		name   string
		p      Peer
		role   Role
		uid    int
		denied bool
	}{
		{"已提权的管理员", Peer{Level: LevelImpersonation, Admins: GroupEnabled, Integrity: IntegrityHigh}, RoleAdmin, 0, false},
		{"UAC 关着的管理员（组是启用的）", Peer{Level: LevelIdentification, Admins: GroupEnabled, Integrity: IntegrityHigh}, RoleAdmin, 0, false},
		{"SYSTEM", Peer{Level: LevelImpersonation, System: true, Integrity: IntegritySystem}, RoleAdmin, 0, false},
		{"没提权的管理员：只看", Peer{Level: LevelIdentification, Admins: GroupDenyOnly, Integrity: IntegrityMedium}, RoleRead, -1, false},
		{"组启用、完整性只有中：只看", Peer{Level: LevelIdentification, Admins: GroupEnabled, Integrity: IntegrityMedium}, RoleRead, -1, false},
		{"SYSTEM 却是低完整性（不在 Administrators 组）：都拒", Peer{Level: LevelIdentification, System: true, Integrity: 0x1000}, RoleNone, -1, true},
		{"受限令牌的已提权管理员：都拒", Peer{Level: LevelImpersonation, Admins: GroupEnabled, Integrity: IntegrityHigh, Restricted: true}, RoleNone, -1, true},
		{"受限令牌的 SYSTEM：都拒", Peer{Level: LevelImpersonation, System: true, Integrity: IntegritySystem, Restricted: true}, RoleNone, -1, true},
		{"普通用户：都拒", Peer{Level: LevelImpersonation, Integrity: IntegrityMedium}, RoleNone, -1, true},
		{"匿名级的已提权管理员：都拒", Peer{Level: LevelAnonymous, Admins: GroupEnabled, Integrity: IntegrityHigh}, RoleNone, -1, true},
		{"匿名级的 SYSTEM：都拒", Peer{Level: LevelAnonymous, System: true, Integrity: IntegritySystem}, RoleNone, -1, true},
		{"零值（什么都没读出来）：都拒", Peer{}, RoleNone, -1, true},
	}
	for _, c := range cases {
		r := RoleOf(c.p)
		if r != c.role {
			t.Errorf("%s：RoleOf=%d，要 %d", c.name, r, c.role)
		}
		uid, deny := Gate(r)
		if uid != c.uid || (deny != "") != c.denied {
			t.Errorf("%s：Gate=(%d,%q)，要 uid %d、拒=%v", c.name, uid, deny, c.uid, c.denied)
		}
	}
}

// 服务 SID 的算法对上系统的：TrustedInstaller 的服务 SID 是公开的定值。
func TestServiceSID(t *testing.T) {
	if got := ServiceSID("TrustedInstaller"); got != SIDTrustedInstaller {
		t.Fatalf("ServiceSID(TrustedInstaller)=%s，要 %s", got, SIDTrustedInstaller)
	}
	if ServiceSID("moonsage") != ServiceSID(ServiceName) {
		t.Fatal("服务名不分大小写，SID 要一样")
	}
	if !strings.HasPrefix(ServiceSID(ServiceName), "S-1-5-80-") {
		t.Fatal(ServiceSID(ServiceName))
	}
}

func mustParse(t *testing.T, s string) SD {
	t.Helper()
	sd, err := ParseSDDL(s)
	if err != nil {
		t.Fatalf("ParseSDDL(%q)：%v", s, err)
	}
	return sd
}

// WK4：装的时候设的两个目录，属主和 ACE 都可信，受保护（不继承 ProgramData 让 Users 建文件那条）。
func TestDirSDDL(t *testing.T) {
	for _, s := range []string{DataDirSDDL, ServiceDirSDDL} {
		sd := mustParse(t, s)
		if !sd.Protected {
			t.Errorf("%s 没有 P（会继承上一级）", s)
		}
		if why := CheckTrusted(sd); why != "" {
			t.Errorf("%s 不可信：%s", s, why)
		}
	}
	// 数据目录里有订阅令牌：只有 SYSTEM、管理员有 ACE（D3：状态目录不放给交互登录用户）
	for _, a := range mustParse(t, DataDirSDDL).DACL {
		if a.SID != SIDSystem && a.SID != SIDAdmins {
			t.Errorf("数据目录给了 %s", a.SID)
		}
	}
	// 程序目录：Users 只能读、跑
	for _, a := range mustParse(t, ServiceDirSDDL).DACL {
		if a.SID == SIDUsers && a.Mask&WriteMask != 0 {
			t.Errorf("Users 能写程序目录：0x%x", a.Mask)
		}
	}
}

// D3：管道属主 SYSTEM、受保护；交互登录用户能读写数据、不能再建实例（抢连接）、不能改权限；没有高完整性标签。
func TestPipeSDDL(t *testing.T) {
	sd := mustParse(t, PipeSDDL)
	if sd.Owner != SIDSystem || !sd.Protected {
		t.Fatalf("属主 %s、受保护 %v", sd.Owner, sd.Protected)
	}
	if strings.Contains(PipeSDDL, "S:") {
		t.Fatal("管道不加完整性标签（加了没提权的 App 连不上）")
	}
	var iu *ACE
	for i, a := range sd.DACL {
		switch a.SID {
		case SIDSystem, SIDAdmins:
			if a.Mask != GenericAll {
				t.Errorf("%s 要全权", a.SID)
			}
		case SIDInteractive:
			iu = &sd.DACL[i]
		default:
			t.Errorf("管道多给了 %s", a.SID)
		}
	}
	if iu == nil {
		t.Fatal("没给交互登录用户（没提权的 App 连不上）")
	}
	if iu.Mask&FileAppendData != 0 || iu.Mask&(GenericAll|GenericWrite|WriteDAC|WriteOwner) != 0 {
		t.Fatalf("交互登录用户的权限 0x%x 多了（含建实例或改权限）", iu.Mask)
	}
	if iu.Mask&FileWriteData == 0 || iu.Mask&0x1 == 0 {
		t.Fatalf("交互登录用户的权限 0x%x 读写不了数据", iu.Mask)
	}
}

// WK4：以 SYSTEM 读的文件（手写例外表这类）谁写得了就当不可信。
func TestCheckTrusted(t *testing.T) {
	cases := []struct {
		sddl string
		bad  string // 空是可信；不然是原因里要有的字
	}{
		{"O:SYD:P(A;;FA;;;SY)(A;;FA;;;BA)", ""},
		{"O:BAD:P(A;;FA;;;SY)(A;;FA;;;BA)(A;;FR;;;BU)", ""},
		{"O:" + SIDTrustedInstaller + "D:(A;;FA;;;" + SIDTrustedInstaller + ")(A;;0x1200a9;;;BU)", ""},
		{"O:SYD:(A;OICIIO;GA;;;CO)(A;;FA;;;SY)", ""}, // 只给下面继承的不管自己
		{"O:SYD:NO_ACCESS_CONTROL", "没有 DACL"},
		{"O:S-1-5-21-1-2-3-1001D:(A;;FA;;;SY)", "属主"},
		{"O:SYD:(A;;FA;;;SY)(A;;FW;;;BU)", SIDUsers},
		{"O:SYD:(A;;FA;;;SY)(A;;0x2;;;AU)", SIDAuthenticated},
		{"O:SYD:(A;;FA;;;SY)(A;;0x4;;;WD)", SIDEveryone},
		{"O:SYD:(A;;FA;;;SY)(A;;WD;;;IU)", SIDInteractive},      // 改权限
		{"O:SYD:(A;;FA;;;SY)(A;;0x10000;;;IU)", SIDInteractive}, // 删
		{"O:SYD:(A;;FA;;;SY)(A;;GA;;;CO)", SIDCreatorOwner},
		{"O:SYD:(A;;FA;;;SY)(D;;FA;;;BU)", ""}, // 拒绝项不给权限
	}
	for _, c := range cases {
		why := CheckTrusted(mustParse(t, c.sddl))
		if c.bad == "" && why != "" {
			t.Errorf("%s：应可信，说 %s", c.sddl, why)
		}
		if c.bad != "" && !strings.Contains(why, c.bad) {
			t.Errorf("%s：应不可信（%s），说 %q", c.sddl, c.bad, why)
		}
	}
}

func TestParseSDDLRejects(t *testing.T) {
	for _, s := range []string{"X:SY", "D:(A;;FA;;SY)", "D:(Q;;FA;;;SY)", "D:(A;;ZZ;;;SY)", "D:(A;;FA;;;SY"} {
		if _, err := ParseSDDL(s); err == nil {
			t.Errorf("%q 应报错", s)
		}
	}
	sd := mustParse(t, MatchSDDL(ServiceSID(ServiceName)))
	if len(sd.DACL) != 1 || sd.DACL[0].SID != ServiceSID(ServiceName) || sd.DACL[0].Mask != 1 {
		t.Fatalf("MatchSDDL：%+v", sd)
	}
}
