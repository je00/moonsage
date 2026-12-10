package hostsfile

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// 加上再拿掉，文件回到原样一字不差：末尾有换行、没换行、空文件、只有一个换行、段外有别人的行。
func TestAddRemoveIsExactInverse(t *testing.T) {
	lines := []string{"10.20.0.103 git.example.com", "10.20.0.111 mini.example.com"}
	for _, orig := range []string{
		"127.0.0.1 localhost\n::1 localhost\n",
		"127.0.0.1 localhost",
		"",
		"\n",
		"127.0.0.1 localhost\n\n\n",
		"# 注释\r\n127.0.0.1 localhost\r\n",
	} {
		added, err := Render([]byte(orig), lines)
		if err != nil {
			t.Fatalf("%q: %v", orig, err)
		}
		if !strings.HasPrefix(string(added), orig) && orig != "127.0.0.1 localhost" {
			t.Errorf("%q: 段外的内容变了：%q", orig, added)
		}
		got, _ := Read(writeTemp(t, added))
		if strings.Join(got, "|") != strings.Join(lines, "|") {
			t.Errorf("%q: 读回来是 %q", orig, got)
		}
		// 再写一遍同样的内容：不变
		again, _ := Render(added, lines)
		if string(again) != string(added) {
			t.Errorf("%q: 写两遍不一样：%q → %q", orig, added, again)
		}
		// 换内容再拿掉
		changed, _ := Render(added, []string{"10.20.0.5 a.test"})
		back, err := Render(changed, nil)
		if err != nil {
			t.Fatal(err)
		}
		if string(back) != orig {
			t.Errorf("%q: 拿掉段后是 %q", orig, back)
		}
	}
}

func TestNoEOLMarked(t *testing.T) {
	out, _ := Render([]byte("127.0.0.1 localhost"), []string{"10.0.0.1 a.test"})
	want := "127.0.0.1 localhost\n" + Begin + noEOL + "\n10.0.0.1 a.test\n" + End + "\n"
	if string(out) != want {
		t.Fatalf("得到 %q", out)
	}
}

// 段在中间（有人在段后面又加了行）：只换段，段后面的行不动。
func TestSectionInMiddle(t *testing.T) {
	orig := "a\n" + Begin + "\n10.0.0.1 x.test\n" + End + "\nb\n"
	out, err := Render([]byte(orig), []string{"10.0.0.2 y.test"})
	if err != nil {
		t.Fatal(err)
	}
	if string(out) != "a\n"+Begin+"\n10.0.0.2 y.test\n"+End+"\nb\n" {
		t.Fatalf("得到 %q", out)
	}
	out, _ = Render([]byte(orig), nil)
	if string(out) != "a\nb\n" {
		t.Fatalf("拿掉后 %q", out)
	}
}

func TestBrokenMarkersRefuse(t *testing.T) {
	for _, s := range []string{
		Begin + "\n10.0.0.1 a\n",
		"x\n" + End + "\n",
		Begin + "\n" + End + "\n" + Begin + "\n" + End + "\n",
	} {
		if _, err := Render([]byte(s), []string{"10.0.0.1 a.test"}); err == nil {
			t.Errorf("%q 应该拒绝", s)
		}
	}
}

func TestEntries(t *testing.T) {
	lines, skipped := Entries(map[string]string{
		"git.example.com": "10.20.0.103", "*.wild.test": "10.20.0.1", "B.Test": "10.20.0.2",
		"bad..name": "10.20.0.3", "ok.test": "not-an-ip", "a-b.test": "10.20.0.4",
	})
	if strings.Join(lines, "|") != "10.20.0.4 a-b.test|10.20.0.2 b.test|10.20.0.103 git.example.com" {
		t.Errorf("行：%q", lines)
	}
	if strings.Join(skipped, "|") != "*.wild.test|bad..name|ok.test" {
		t.Errorf("跳过：%q", skipped)
	}
}

func writeTemp(t *testing.T, b []byte) string {
	p := filepath.Join(t.TempDir(), "hosts")
	if err := os.WriteFile(p, b, 0o644); err != nil {
		t.Fatal(err)
	}
	return p
}

func TestApplyKeepsModeAndSkipsNoop(t *testing.T) {
	p := writeTemp(t, []byte("127.0.0.1 localhost\n"))
	os.Chmod(p, 0o640)
	ch, err := Apply(p, []string{"10.0.0.1 a.test"})
	if err != nil || !ch {
		t.Fatal(ch, err)
	}
	fi, _ := os.Stat(p)
	if fi.Mode().Perm() != 0o640 {
		t.Errorf("权限变成了 %v", fi.Mode().Perm())
	}
	if ch, _ := Apply(p, []string{"10.0.0.1 a.test"}); ch {
		t.Error("内容没变也写了")
	}
	if ch, _ := Apply(p, nil); !ch {
		t.Error("拿掉段没写")
	}
	b, _ := os.ReadFile(p)
	if string(b) != "127.0.0.1 localhost\n" {
		t.Errorf("拿掉后 %q", b)
	}
	// 没有段、也没有要写的：不碰文件（文件不在也不报错）
	if ch, err := Apply(filepath.Join(t.TempDir(), "nope"), nil); ch || err != nil {
		t.Error(ch, err)
	}
}

// Z11 用法：在家时加一层，高层盖低层；撤掉那层回到档案的地址。
func TestKeeperLayers(t *testing.T) {
	p := writeTemp(t, []byte("127.0.0.1 localhost\n"))
	var logs []string
	k := &Keeper{Path: p, Log: func(s string) { logs = append(logs, s) }}
	if err := k.Set(LayerProfile, map[string]string{"git.example.com": "10.20.0.103", "hub.x.test": "10.20.0.111"}); err != nil {
		t.Fatal(err)
	}
	k.Set(LayerHome, map[string]string{"git.example.com": "192.168.0.101"})
	got, _ := Read(p)
	if strings.Join(got, "|") != "192.168.0.101 git.example.com|10.20.0.111 hub.x.test" {
		t.Fatalf("在家：%q", got)
	}
	k.Set(LayerHome, nil)
	got, _ = Read(p)
	if strings.Join(got, "|") != "10.20.0.103 git.example.com|10.20.0.111 hub.x.test" {
		t.Fatalf("出门：%q", got)
	}
	k.Set(LayerProfile, nil)
	b, _ := os.ReadFile(p)
	if string(b) != "127.0.0.1 localhost\n" {
		t.Fatalf("都撤掉后 %q", b)
	}
	if len(logs) != 4 {
		t.Errorf("日志：%q", logs)
	}
}

// Changed（macOS 上刷 DNS 缓存）只在那一段真改了时调。
func TestKeeperChanged(t *testing.T) {
	p := writeTemp(t, []byte("127.0.0.1 localhost\n"))
	n := 0
	k := &Keeper{Path: p, Changed: func() { n++ }}
	k.Set(LayerProfile, map[string]string{"git.example.com": "10.20.0.103"})
	k.Set(LayerProfile, map[string]string{"git.example.com": "10.20.0.103"}) // 一样：不改文件、不刷
	k.Set(LayerHome, map[string]string{"git.example.com": "192.168.0.101"})
	if n != 2 {
		t.Fatalf("调了 %d 次，应该 2 次", n)
	}
}

// K6（Z8b）：断网保护例外那一层排在最低：前门的名字和档案、在家那两层同名时，盖过它的是那两层。
func TestKeeperKillswitchLayerLowest(t *testing.T) {
	p := filepath.Join(t.TempDir(), "hosts")
	os.WriteFile(p, []byte("127.0.0.1 localhost\n"), 0o644)
	k := &Keeper{Path: p}
	k.Set(LayerKillswitch, map[string]string{"www.moonsage.test": "203.0.113.10", "rescue.moonsage.test": "203.0.113.20"})
	k.Set(LayerProfile, map[string]string{"www.moonsage.test": "10.99.0.1"})
	got := k.Merged()
	if got["www.moonsage.test"] != "10.99.0.1" || got["rescue.moonsage.test"] != "203.0.113.20" {
		t.Fatalf("%v", got)
	}
	k.Set(LayerKillswitch, nil) // 关掉断网保护：撤这一层
	if got := k.Merged(); len(got) != 1 {
		t.Fatalf("%v", got)
	}
}
