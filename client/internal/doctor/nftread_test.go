//go:build unix

package doctor

import (
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"syscall"
	"testing"
	"time"
)

// 审查一轮中 1：doctor（root）读 nft 文件不跟链接、不挂在 FIFO 上、不读超大的、只读 root 的普通文件；读不了的照实报「跳过」。
func TestReadNFTFileGuards(t *testing.T) {
	d := t.TempDir()
	me := os.Getuid()
	good := filepath.Join(d, "good.nft")
	os.WriteFile(good, []byte("flush ruleset\n"), 0o644)
	fifo := filepath.Join(d, "fifo.nft")
	if err := syscall.Mkfifo(fifo, 0o644); err != nil {
		t.Fatal(err)
	}
	zero := filepath.Join(d, "zero.nft")
	os.Symlink("/dev/zero", zero)
	big := filepath.Join(d, "big.nft")
	os.WriteFile(big, []byte(strings.Repeat("# x\n", 300000)+"flush ruleset\n"), 0o644)
	gw := filepath.Join(d, "gw.nft")
	os.WriteFile(gw, []byte("flush ruleset\n"), 0o664)
	os.Chmod(gw, 0o664)

	read := readNFTFile(me)
	if b, err := read(good); err != nil || !strings.Contains(string(b), "flush") {
		t.Fatalf("好的要读：%v", err)
	}
	for _, p := range []string{fifo, zero, big, gw} {
		done := make(chan error, 1)
		go func() { _, err := read(p); done <- err }()
		select {
		case err := <-done:
			if err == nil {
				t.Errorf("%s 不该读", filepath.Base(p))
			}
		case <-time.After(3 * time.Second):
			t.Fatalf("%s 卡住了", filepath.Base(p))
		}
	}
	link := filepath.Join(d, "link.nft") // 链到一个好好的文件：照样不跟
	os.Symlink(good, link)
	if _, err := read(link); err == nil || !strings.Contains(err.Error(), "链接") {
		t.Errorf("链接不跟：%v", err)
	}
	if _, err := readNFTFile(me + 1)(good); err == nil {
		t.Error("属主不是 root 不该读")
	}
	// 整个 doctor 那一截：这几样当 nft -f 的参数，几秒内答完、报出跳过
	units := []svcUnit{{Name: "a.service", Enabled: true, Exec: [][]string{{"nft", "-f", fifo}, {"nft", "-f", zero}, {"nft", "-f", big}}}}
	done := make(chan []string, 1)
	go func() { c, sk := nftClearers(units, read); done <- append(c, sk...) }()
	select {
	case got := <-done:
		if len(got) != 3 || strings.HasPrefix(got[0], "a.service") {
			t.Fatalf("三个都跳过、不当会清表：%v", got)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("doctor 卡住了")
	}
}

// 审查一轮低 5：include 照 nft 1.0.9 拼（Lima 上核过）：不带 ./ 的相对路径在 /etc 里找，./ 开头的相对工作目录（单元默认 /）；
// flush ruleset;、flush ruleset inet 也认，flush ruleset ip 不算（清不到 inet 的表）。
func TestNFTIncludeAndSpellings(t *testing.T) {
	files := map[string]string{
		"/opt/x/a.nft": "include \"b.nft\"\n",
		"/etc/b.nft":   "flush ruleset;\n",
		"/opt/x/b.nft": "table inet x {}\n",
		"/opt/y/c.nft": "include \"./d.nft\"\n",
		"/d.nft":       "table ip t {}; flush ruleset inet\n",
		"/opt/z/e.nft": "flush ruleset ip\n",
	}
	read := func(p string) ([]byte, error) {
		if s, ok := files[p]; ok {
			return []byte(s), nil
		}
		return nil, os.ErrNotExist
	}
	for f, want := range map[string]bool{"/opt/x/a.nft": true, "/opt/y/c.nft": true, "/opt/z/e.nft": false} {
		got, _ := nftClearers([]svcUnit{{Name: "u.service", Enabled: true, Exec: [][]string{{"nft", "-f", f}}}}, read)
		if (len(got) == 1) != want {
			t.Errorf("%s：要报 %v，得 %v", f, want, got)
		}
	}
	if includePath("b.nft") != "/etc/b.nft" || includePath("./d.nft") != "/d.nft" || includePath("/abs/x.nft") != "/abs/x.nft" {
		t.Fatal("include 拼法")
	}
}

// 一次最多读 64 个文件：通配展开出一百个，第 70 个里才有 flush ruleset——不读到它，报「读了 64 个就停」。
func TestNFTMaxFiles(t *testing.T) {
	d := t.TempDir()
	for i := 0; i < 100; i++ {
		body := "table inet t" + strconv.Itoa(i) + " {}\n"
		if i == 70 {
			body = "flush ruleset\n"
		}
		os.WriteFile(filepath.Join(d, "f"+strconv.Itoa(1000+i)+".nft"), []byte(body), 0o644)
	}
	main := filepath.Join(d, "main.nft")
	os.WriteFile(main, []byte("include \""+filepath.Join(d, "f*.nft")+"\"\n"), 0o644)
	got, sk := nftClearers([]svcUnit{{Name: "u.service", Enabled: true, Exec: [][]string{{"nft", "-f", main}}}}, os.ReadFile)
	if len(got) != 0 || len(sk) != 1 || !strings.Contains(sk[0], "64") {
		t.Fatalf("%v %v", got, sk)
	}
}

// 审查复看新低 2：几个单元读同一份文件时每个都报（文件照旧只读一次）；单元 A 的文件 include 了 Y、单元 B 直接 -f Y，两个都报。
func TestNFTEveryUnitReported(t *testing.T) {
	files := map[string]string{
		"/etc/nftables.conf": "flush ruleset\n",
		"/etc/a.nft":         "include \"/etc/y.nft\"\n",
		"/etc/y.nft":         "flush ruleset inet\n",
		"/etc/loop.nft":      "include \"/etc/loop.nft\"\n",
	}
	reads := map[string]int{}
	read := func(p string) ([]byte, error) {
		reads[p]++
		if s, ok := files[p]; ok {
			return []byte(s), nil
		}
		return nil, os.ErrNotExist
	}
	units := []svcUnit{
		{Name: "nftables.service", Enabled: true, Exec: [][]string{{"nft", "-f", "/etc/nftables.conf"}}},
		{Name: "other.service", Enabled: true, Exec: [][]string{{"nft", "-f", "/etc/nftables.conf"}}},
		{Name: "a.service", Enabled: true, Exec: [][]string{{"nft", "-f", "/etc/a.nft"}}},
		{Name: "b.service", Enabled: true, Exec: [][]string{{"nft", "-f", "/etc/y.nft"}}},
		{Name: "l1.service", Enabled: true, Exec: [][]string{{"nft", "-f", "/etc/loop.nft"}}},
		{Name: "l2.service", Enabled: true, Exec: [][]string{{"nft", "-f", "/etc/loop.nft"}}},
	}
	got, _ := nftClearers(units, read)
	if len(got) != 4 {
		t.Fatalf("四个单元都要报：%v", got)
	}
	for f, n := range reads {
		if n != 1 {
			t.Errorf("%s 读了 %d 次", f, n)
		}
	}
}
