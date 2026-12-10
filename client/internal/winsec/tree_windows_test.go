package winsec

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"golang.org/x/sys/windows"
)

// 只在 Windows 上编的部分（规划 79）：真文件系统上的 SecureTree、MkdirSecure、CheckInstalledTree。要提权跑（设属主要管理员），
// 没提权就跳过。在测试机上：GOOS=windows go test -c -o winsec.test.exe ./internal/winsec，拷过去在管理员终端里跑。

func secureRoot(t *testing.T) string {
	t.Helper()
	if !windows.GetCurrentProcessToken().IsElevated() {
		t.Skip("要提权跑")
	}
	parent := t.TempDir()
	root := filepath.Join(parent, "root")
	if err := MkdirSecure(root, DataDirSDDL); err != nil {
		t.Fatal(err)
	}
	return root
}

// 升级时 SecureTree 读完目录、还没走到某个子项，它被别的进程删了：跳过这一项，整次照样成（原来整次报错）。
func TestSecureTreeChildVanishes(t *testing.T) {
	root := secureRoot(t)
	for _, n := range []string{"a.txt", "b.txt", "c.txt"} {
		if err := os.WriteFile(filepath.Join(root, n), []byte(n), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	os.Mkdir(filepath.Join(root, "sub"), 0o755)
	os.WriteFile(filepath.Join(root, "sub", "d.txt"), []byte("d"), 0o644)
	old := afterReadDir
	t.Cleanup(func() { afterReadDir = old })
	afterReadDir = func(dir string) {
		if dir == root {
			os.Remove(filepath.Join(root, "b.txt"))
			os.RemoveAll(filepath.Join(root, "sub"))
		}
	}
	if err := SecureTree(root, DataDirSDDL, DataFileSDDL); err != nil {
		t.Fatalf("子项中途没了不该整次失败：%v", err)
	}
	if why := CheckInstalledTree(root); why != "" {
		t.Fatalf("剩下的要照样设好：%s", why)
	}
}

// MkdirSecure 遇到同名的文件（不是目录）要拒，不能当成「已经建好的目录」接着用。
func TestMkdirSecureRejectsFile(t *testing.T) {
	root := secureRoot(t)
	p := filepath.Join(root, "etc")
	if err := os.WriteFile(p, []byte("x"), 0o644); err != nil {
		t.Fatal(err)
	}
	err := MkdirSecure(p, DataDirSDDL)
	if err == nil || !strings.Contains(err.Error(), "不是目录") {
		t.Fatalf("同名的是文件：%v", err)
	}
	// 已经是装好的目录：照用
	d := filepath.Join(root, "state")
	if err := MkdirSecure(d, DataDirSDDL); err != nil {
		t.Fatal(err)
	}
	if err := MkdirSecure(d, DataDirSDDL); err != nil {
		t.Fatalf("装好的目录再建一次要照用：%v", err)
	}
}

// CheckInstalledTree：装好的可信；有一项给了 Users 写就报出来。
func TestCheckInstalledTreeReal(t *testing.T) {
	root := secureRoot(t)
	f := filepath.Join(root, "x.txt")
	os.WriteFile(f, []byte("x"), 0o644)
	if why := CheckInstalledTree(root); why != "" {
		t.Fatalf("装好的：%s", why)
	}
	sd, err := windows.SecurityDescriptorFromString("D:P(A;;FA;;;SY)(A;;FA;;;BA)(A;;FW;;;BU)")
	if err != nil {
		t.Fatal(err)
	}
	dacl, _, _ := sd.DACL()
	if err := windows.SetNamedSecurityInfo(f, windows.SE_FILE_OBJECT,
		windows.DACL_SECURITY_INFORMATION|windows.PROTECTED_DACL_SECURITY_INFORMATION, nil, nil, dacl, nil); err != nil {
		t.Fatal(err)
	}
	if why := CheckInstalledTree(root); why == "" {
		t.Fatal("Users 写得了还当可信")
	}
}

// 回话文件（Z9c C5）：写得出来、只多给本进程的用户读、装好的目录照样可信；同一个号写两次拒；旧的被删。
func TestWriteReply(t *testing.T) {
	root := secureRoot(t)
	dir := filepath.Join(root, "replies")
	id := "0123456789abcdef0123456789abcdef"
	now := time.Now()
	old := filepath.Join(dir, "ffffffffffffffffffffffffffffffff.txt")
	if err := WriteReply(dir, "ffffffffffffffffffffffffffffffff", []byte("旧"), now); err != nil {
		t.Fatal(err)
	}
	os.Chtimes(old, now.Add(-10*time.Minute), now.Add(-10*time.Minute))
	if err := WriteReply(dir, id, []byte("导入失败：端口不对"), now); err != nil {
		t.Fatal(err)
	}
	if b, _ := os.ReadFile(filepath.Join(dir, id+".txt")); string(b) != "导入失败：端口不对" {
		t.Fatalf("内容：%q", b)
	}
	if _, err := os.Stat(old); !os.IsNotExist(err) {
		t.Errorf("旧回话没删：%v", err)
	}
	if err := WriteReply(dir, id, []byte("x"), now); err == nil {
		t.Error("同一个号写两次要拒")
	}
	if err := WriteReply(dir, `..\x`, []byte("x"), now); err == nil {
		t.Error("号不对要拒")
	}
	// 审查 L9：上一级不可信（这里是测试账户自己的临时目录，属主不是 SYSTEM、管理员组）就不写，replies 也不建
	loose := filepath.Join(t.TempDir(), "replies")
	if err := WriteReply(loose, id, []byte("x"), now); err == nil {
		t.Error("上一级不可信要拒")
	}
	if _, err := os.Stat(loose); !os.IsNotExist(err) {
		t.Errorf("上一级不可信时不该建 replies：%v", err)
	}
	if why := CheckInstalledTree(root); why != "" {
		t.Errorf("放了回话的数据目录要照样可信：%s", why)
	}
	u, _ := windows.GetCurrentProcessToken().GetTokenUser()
	sd, err := windows.GetNamedSecurityInfo(filepath.Join(dir, id+".txt"), windows.SE_FILE_OBJECT, windows.DACL_SECURITY_INFORMATION)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(sd.String(), u.User.Sid.String()) {
		t.Errorf("没给本用户读：%s", sd.String())
	}
}
