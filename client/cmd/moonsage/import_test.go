package main

import (
	"bytes"
	"io/fs"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"moonsage/client/internal/setup"
)

// useTempInstall 把装的位置换到临时目录，返回那个根。
func useTempInstall(t *testing.T) string {
	t.Helper()
	root := t.TempDir()
	base, old := installPaths(), installPaths
	installPaths = func() setup.Paths { return base.Under(root) }
	t.Cleanup(func() { installPaths = old })
	return root
}

func filesUnder(t *testing.T, root string) []string {
	t.Helper()
	var got []string
	filepath.WalkDir(root, func(p string, d fs.DirEntry, err error) error {
		if err == nil && !d.IsDir() {
			got = append(got, p)
		}
		return nil
	})
	return got
}

// 审查 L2：import --pending-only 不是待登记就退 3，排在核能不能装、问链接之前，盘上什么都不写
// （Windows 装脚本靠 3 决定接着 refresh）。两种：没装过、找得到一对配置；装过了（有清单、没有登记状态）。
func TestImportPendingOnlyFirst(t *testing.T) {
	root := useTempInstall(t)
	pkg := t.TempDir()
	for _, f := range []string{"home-main.conf", "home-backup1.conf"} {
		os.WriteFile(filepath.Join(pkg, f), []byte("[Interface]\n"), 0o600)
	}
	var out, errw bytes.Buffer
	if code := runImport([]string{"--pending-only", "--pkg-dir", pkg}, &out, &errw); code != 3 || out.Len()+errw.Len() != 0 {
		t.Fatalf("没装过：要退 3、不出声（装脚本照旧 refresh）：code=%d out=%q errw=%q", code, out.String(), errw.String())
	}
	if strings.Contains(out.String()+errw.String(), "贴上") {
		t.Fatal("退 3 之前不该问链接")
	}
	if got := filesUnder(t, root); len(got) != 0 {
		t.Fatalf("盘上不该有新文件：%v", got)
	}

	m := installPaths().Manifest()
	os.MkdirAll(filepath.Dir(m), 0o700)
	os.WriteFile(m, []byte(`{"node":"home"}`), 0o600)
	out.Reset()
	errw.Reset()
	if code := runImport([]string{"--pending-only", "--pkg-dir", pkg}, &out, &errw); code != 3 || out.Len()+errw.Len() != 0 {
		t.Fatalf("装过了（普通升级）也该先退 3、不出声（不是「已经装过了」的 1）：code=%d out=%q errw=%q", code, out.String(), errw.String())
	}
	if got := filesUnder(t, root); len(got) != 1 {
		t.Fatalf("除了清单不该有别的：%v", got)
	}

	// 待登记、却没找到那两份（--from 给个空目录：只在它里面找，不碰真的下载目录）：说一句，照旧退 3
	es := installPaths().EnrollState()
	os.MkdirAll(filepath.Dir(es), 0o700)
	os.WriteFile(es, []byte(`{}`), 0o600)
	out.Reset()
	errw.Reset()
	if code := runImport([]string{"--pending-only", "--from", t.TempDir()}, &out, &errw); code != 3 || !strings.Contains(out.String(), "待登记，但没找到") {
		t.Fatalf("待登记没找到配置：code=%d out=%q errw=%q", code, out.String(), errw.String())
	}
}
