//go:build unix

package setup

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"golang.org/x/sys/unix"
)

// Z9e（方案 E3 c；客户端线审查低 1；独立审查低 8、removeLinkFile 专节）：macOS、Linux 上读订阅链接的临时文件，读和删用同一个
// 逐级不跟链接走出来的目录句柄，验过才删。删要同时满足：上一级目录归当前有效用户、组和别人不可写，文件归当前有效用户，删前
// 这一项还是读的那个。不删时回一句「链接文件 X 没删（原因），用完自己删」；验不过不删、不说。

const goodLink = "https://www.moonsage.test/x\n"

func writeLink(t *testing.T, dir, body string) string {
	t.Helper()
	p := filepath.Join(dir, "link")
	if err := os.WriteFile(p, []byte(body), 0o600); err != nil {
		t.Fatal(err)
	}
	return p
}

func readAs(t *testing.T, p string, euid int) (string, string, error) {
	t.Helper()
	if p != filepath.Clean(p) {
		return ReadLinkFile(p)
	}
	f, done, err := openLinkFileAs(p, euid)
	if err != nil {
		return "", "", err
	}
	defer f.Close()
	link, err := readLink(f)
	return link, done(err == nil), err
}

func gone(p string) bool { _, err := os.Lstat(p); return os.IsNotExist(err) }

func TestLinkFileDeleteRules(t *testing.T) {
	me := os.Geteuid()
	for _, c := range []struct {
		name    string
		euid    int
		mode    os.FileMode // 上一级目录的权限
		body    string
		wantErr bool
		gone    bool
		note    string
	}{
		{"自己的目录、0700：读完删", me, 0o700, goodLink, false, true, ""},
		{"目录不归当前用户：不删、说一句", me + 1, 0o700, goodLink, false, false, "上一级目录不归当前用户"},
		{"目录组、别人写得了（/tmp 这类）：不删", me, 0o777, goodLink, false, false, "上一级目录组或别人写得了"},
		{"目录组写得了：不删", me, 0o770, goodLink, false, false, "上一级目录组或别人写得了"},
		{"内容验不过：不删、不说", me, 0o700, "http://www.moonsage.test/x\n", true, false, ""},
		{"两行：不删", me, 0o700, goodLink + goodLink, true, false, ""},
	} {
		t.Run(c.name, func(t *testing.T) {
			d := realTemp(t)
			p := writeLink(t, d, c.body)
			os.Chmod(d, c.mode)
			_, note, err := readAs(t, p, c.euid)
			if (err != nil) != c.wantErr {
				t.Fatalf("错：%v", err)
			}
			if gone(p) != c.gone {
				t.Fatalf("删了吗：%v，要 %v（%s）", gone(p), c.gone, note)
			}
			if c.note == "" && note != "" || c.note != "" && !strings.Contains(note, c.note) {
				t.Fatalf("那一句：%q，要含 %q", note, c.note)
			}
			if note != "" && !strings.Contains(note, "没删") {
				t.Fatalf("没删要说：%q", note)
			}
		})
	}
}

// 读完到删之间这一项被换了：不删换进来的，读的那个也不在原处（被挪走的）；说一句。
func TestLinkFileSwappedBeforeDelete(t *testing.T) {
	d := realTemp(t)
	p := writeLink(t, d, goodLink)
	beforeUnlink = func() {
		os.Rename(p, filepath.Join(d, "moved"))
		os.WriteFile(p, []byte("someone else's"), 0o600)
	}
	defer func() { beforeUnlink = nil }()
	_, note, err := readAs(t, p, os.Geteuid())
	if err != nil || gone(p) || !strings.Contains(note, "被换了") {
		t.Fatalf("换进来的不删：err=%v 在=%v note=%q", err, !gone(p), note)
	}
}

// 上一级目录是自己的，可路径中间哪一级是链接（用户换掉更上面一级）：照旧读得到，不删、说一句，不删到别处的同名文件。
func TestLinkFileMiddleSymlink(t *testing.T) {
	d := realTemp(t)
	real := filepath.Join(d, "real", "sub")
	os.MkdirAll(real, 0o700)
	victim := writeLink(t, real, goodLink)
	os.Symlink(filepath.Join(d, "real"), filepath.Join(d, "lnk"))
	got, note, err := readAs(t, filepath.Join(d, "lnk", "sub", "link"), os.Geteuid())
	if err != nil || got != strings.TrimSpace(goodLink) {
		t.Fatalf("照旧读得到：%q %v", got, err)
	}
	if gone(victim) || !strings.Contains(note, "路径里有一级是链接") {
		t.Fatalf("经链接不删：在=%v note=%q", !gone(victim), note)
	}
	// 直接给真路径就删
	if _, _, err := readAs(t, victim, os.Geteuid()); err != nil || !gone(victim) {
		t.Fatalf("真路径该删：%v", err)
	}
}

// 路径不是 Clean 过的（带 ..、.、//）：拒，不读不删。
func TestLinkFileUncleanPath(t *testing.T) {
	d := realTemp(t)
	p := writeLink(t, d, goodLink)
	os.Mkdir(filepath.Join(d, "a"), 0o700)
	for _, bad := range []string{d + "/a/../link", d + "/./link", d + "//link"} {
		if _, _, err := ReadLinkFile(bad); err == nil || gone(p) {
			t.Fatalf("%s 该拒（err=%v，删了=%v）", bad, err, gone(p))
		}
	}
}

// 最后一级是 FIFO：不卡住，当成不是普通文件拒（O_NONBLOCK 打开、fstat 核类型）。最后一级是链接：拒，不跟。
func TestLinkFileNotRegular(t *testing.T) {
	d := realTemp(t)
	fifo := filepath.Join(d, "fifo")
	if err := unix.Mkfifo(fifo, 0o600); err != nil {
		t.Skip(err)
	}
	if _, _, err := readAs(t, fifo, os.Geteuid()); err == nil {
		t.Fatal("FIFO 该拒")
	}
	target := writeLink(t, d, goodLink)
	os.Symlink(target, filepath.Join(d, "sym"))
	if _, _, err := readAs(t, filepath.Join(d, "sym"), os.Geteuid()); err == nil || gone(target) {
		t.Fatalf("链接该拒、目标不动：%v", err)
	}
}

// 太大：拒，不删。
func TestLinkFileTooBig(t *testing.T) {
	d := realTemp(t)
	p := writeLink(t, d, "https://"+strings.Repeat("a", 5000))
	if _, _, err := readAs(t, p, os.Geteuid()); err == nil || gone(p) {
		t.Fatalf("太大该拒、不删：%v", err)
	}
}

// realTemp：临时目录的真路径（macOS 的 /var 是链接，逐级不跟链接时那种路径不删）。
func realTemp(t *testing.T) string {
	d, err := filepath.EvalSymlinks(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	os.Chmod(d, 0o700) // umask 002 的机器上临时目录组可写，照规矩不删
	return d
}

// ReadLinkFile 走的是这一份：自己目录里的照旧读完就删（运维那种放在 /root 下的），不说话。
func TestReadLinkFileRemovesOwn(t *testing.T) {
	p := writeLink(t, realTemp(t), goodLink)
	if _, note, err := ReadLinkFile(p); err != nil || note != "" || !gone(p) {
		t.Fatalf("自己目录里的读完要删：err=%v note=%q 删了=%v", err, note, gone(p))
	}
}

// 低 8：ReadLinkFile 先验后删：root 跑 import --link-file 指错了文件（例 /etc/hosts 那种）、内容验不过时一个字节都不删。
func TestReadLinkFileBadContentKept(t *testing.T) {
	d := realTemp(t)
	for _, body := range []string{"127.0.0.1 localhost\n", "http://www.moonsage.test/x\n", goodLink + goodLink} {
		p := writeLink(t, d, body)
		if _, note, err := ReadLinkFile(p); err == nil || note != "" || gone(p) {
			t.Fatalf("%q 验不过：err=%v note=%q 删了=%v", body, err, note, gone(p))
		}
	}
}

// 复看 N5：按路径读的那条退路（路径里有一级是链接），Lstat 到 open 之间被换成 FIFO（有写端、一直不写）：不挂住，当成不是普通文件拒。
func TestLinkFileFallbackFIFOSwap(t *testing.T) {
	d := realTemp(t)
	real := filepath.Join(d, "real")
	os.Mkdir(real, 0o700)
	p := writeLink(t, real, goodLink)
	os.Symlink(real, filepath.Join(d, "lnk"))
	var w *os.File
	beforeFallbackOpen = func() {
		os.Remove(p)
		if unix.Mkfifo(p, 0o600) != nil {
			return
		}
		w, _ = os.OpenFile(p, os.O_RDWR, 0) // 占着写端，一直不写
	}
	defer func() {
		beforeFallbackOpen = nil
		if w != nil {
			w.Close()
		}
	}()
	done := make(chan error, 1)
	go func() { _, _, err := ReadLinkFile(filepath.Join(d, "lnk", "link")); done <- err }()
	select {
	case err := <-done:
		if err == nil {
			t.Fatal("换成 FIFO 的该拒")
		}
	case <-time.After(5 * time.Second):
		t.Fatal("按路径读的退路被 FIFO 挂住了")
	}
	// 退路打开以后也核大小
	big := writeLink(t, d, "https://"+strings.Repeat("a", 5000))
	os.Symlink(d, filepath.Join(d, "lnk2"))
	if _, _, err := ReadLinkFile(filepath.Join(d, "lnk2", "link")); err == nil || gone(big) {
		t.Fatalf("退路上太大的该拒、不删：%v", err)
	}
}
