package winsec

import (
	"strings"
	"testing"
)

const user = "S-1-5-21-1-2-3-1002" // 普通账户

func entry(t *testing.T, sddl string) Entry {
	return Entry{Path: `C:\ProgramData\MoonSage\etc`, Dir: true, SD: mustParse(t, sddl)}
}

// 审查 B1、复审 L1：装之前就有的，要本来就是装好的样子才接着用。
func TestCheckInstalledPreexisting(t *testing.T) {
	cases := []struct {
		name string
		e    Entry
		bad  string
	}{
		{"上次装的、受保护的", entry(t, DataDirSDDL), ""},
		{"管理员手建的、继承了 ProgramData 给 Users 的写权限（复审 L1）", entry(t, "O:BAD:AI(A;OICIID;FA;;;SY)(A;OICIID;FA;;;BA)(A;CIID;0x116;;;BU)(A;OICIIOID;GA;;;CO)"), SIDUsers},
		{"普通账户抢先建的", entry(t, "O:"+user+"D:AI(A;OICIID;FA;;;SY)(A;OICIID;FA;;;BA)"), "属主"},
		{"管理员建的、却有一条显式给普通账户的完全控制", entry(t, "O:BAD:AI(A;OICI;FA;;;"+user+")(A;OICIID;FA;;;SY)"), user},
		{"显式给 Users 建文件", entry(t, "O:SYD:(A;;0x2;;;BU)(A;;FA;;;SY)"), SIDUsers},
		{"显式的拒绝项不算", entry(t, "O:SYD:(D;;FA;;;"+user+")(A;;FA;;;SY)"), ""},
		{"目录联接", Entry{Path: "x", Dir: true, Reparse: true, SD: mustParse(t, DataDirSDDL)}, "链接"},
		{"没有 DACL", entry(t, "O:SYD:NO_ACCESS_CONTROL"), "没有 DACL"},
		{"文件有两个硬链接（复审 L1）", Entry{Path: "f", Links: 2, SD: mustParse(t, DataFileSDDL)}, "硬链接"},
		{"文件只有一个名字", Entry{Path: "f", Links: 1, SD: mustParse(t, DataFileSDDL)}, ""},
		{"目录的链接数不算", Entry{Path: "d", Dir: true, Links: 3, SD: mustParse(t, DataDirSDDL)}, ""},
	}
	for _, c := range cases {
		why := CheckInstalled(c.e)
		if (c.bad == "") != (why == "") || (c.bad != "" && !strings.Contains(why, c.bad)) {
			t.Errorf("%s：得 %q，要 %q", c.name, why, c.bad)
		}
	}
}

// 装好以后：继承来的给 Users 写也不行（装好的目录是受保护的，不该有）。
func TestCheckInstalled(t *testing.T) {
	if why := CheckInstalled(entry(t, DataDirSDDL)); why != "" {
		t.Fatal(why)
	}
	if why := CheckInstalled(entry(t, "O:BAD:AI(A;OICIID;FA;;;SY)(A;CIID;0x116;;;BU)")); !strings.Contains(why, SIDUsers) {
		t.Fatalf("继承来的 Users 写权限没报：%q", why)
	}
	if why := CheckInstalled(Entry{Reparse: true, SD: mustParse(t, DataDirSDDL)}); why == "" {
		t.Fatal("链接没报")
	}
	for _, s := range []string{DataFileSDDL, ServiceFileSDDL} {
		if why := CheckInstalled(Entry{SD: mustParse(t, s)}); why != "" {
			t.Errorf("%s：%s", s, why)
		}
	}
}

func TestCheckTree(t *testing.T) {
	es := []Entry{entry(t, DataDirSDDL), {Path: "b", SD: mustParse(t, "O:"+user+"D:(A;;FA;;;SY)")}, {Path: "c", Reparse: true}}
	why := CheckTree(es, CheckInstalled)
	if !strings.Contains(why, "b：属主") || !strings.Contains(why, "c：是链接") || strings.Contains(why, `etc：`) {
		t.Fatalf("%q", why)
	}
	if CheckTree(es[:1], CheckInstalled) != "" {
		t.Fatal("合格的也报了")
	}
}
