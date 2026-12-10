package enroll

import (
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func TestNewState(t *testing.T) {
	var s seq
	st, err := NewState(&s, "new-mac", "www.moonsage.test", testPanel, "/etc/moonsage/awg/moonsage.conf", t0)
	if err != nil {
		t.Fatal(err)
	}
	if st.Phase != Waiting || st.Name != "new-mac" || !st.Created.Equal(t0) ||
		!st.CodeExpires().Equal(t0.Add(5*time.Minute)) || !st.GiveUp().Equal(t0.Add(10*time.Minute)) {
		t.Fatalf("%+v", st)
	}
	if pub, _ := PublicKey(st.PrivateKey); pub != st.PublicKey || st.PresharedKey == "" || len(st.Token) != 64 {
		t.Fatalf("钥匙、令牌：%+v", st)
	}
	if st.Fingerprint() != Fingerprint(st.PublicKey) || st.URL() != ApproveURL(testPanel, st.Code()) {
		t.Fatal("指纹、二维码内容")
	}
	for _, bad := range [][3]string{{"a b", "www.moonsage.test", testPanel}, {"mac", "x/y", testPanel}, {"mac", "www.moonsage.test", "10.20.0.1"}} {
		if _, err := NewState(&s, bad[0], bad[1], bad[2], "/x.conf", t0); err == nil {
			t.Errorf("%q 该拒", bad)
		}
	}
}

// 题 7：登记状态 0600、目录 0700；作废、撤销以后只剩状态，没有钥匙和令牌。
func TestStateFile(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "state")
	path := filepath.Join(dir, StateFile)
	var s seq
	st, _ := NewState(&s, "new-mac", "www.moonsage.test", testPanel, "/x.conf", t0)
	if err := Save(path, st); err != nil {
		t.Fatal(err)
	}
	if fi, _ := os.Stat(path); fi.Mode().Perm() != 0o600 {
		t.Errorf("文件 %v", fi.Mode().Perm())
	}
	if fi, _ := os.Stat(dir); fi.Mode().Perm() != 0o700 {
		t.Errorf("目录 %v", fi.Mode().Perm())
	}
	got, err := Load(path)
	if err != nil || got.Token != st.Token || got.PrivateKey != st.PrivateKey || !got.Created.Equal(t0) {
		t.Fatalf("读回来：%+v %v", got, err)
	}
	if !Pending(dir) {
		t.Error("有登记状态却不算待登记")
	}
	if Pending(t.TempDir()) {
		t.Error("没登记状态却算待登记")
	}

	for _, ph := range []Phase{Expired, Cancelled, Failed} {
		w := *st
		w.Wipe(ph, "为什么")
		if w.PrivateKey != "" || w.PresharedKey != "" || w.Token != "" || w.Code() != "" || w.URL() != "" {
			t.Errorf("%s 以后还有秘密：%+v", ph, w)
		}
		if w.Phase != ph || w.Why != "为什么" || w.Fingerprint() != st.Fingerprint() || w.Name != "new-mac" {
			t.Errorf("%s 以后：%+v", ph, w)
		}
		Save(path, &w)
		b, _ := os.ReadFile(path)
		for _, secret := range []string{st.PrivateKey, st.PresharedKey, st.Token} {
			if strings.Contains(string(b), secret) {
				t.Errorf("%s 以后文件里还有秘密", ph)
			}
		}
	}

	if _, err := Load(filepath.Join(dir, "没有")); !os.IsNotExist(err) {
		t.Errorf("没有文件：%v", err)
	}
	os.WriteFile(path, []byte("{坏的"), 0o600)
	if _, err := Load(path); err == nil {
		t.Error("坏文件没报错")
	}
}

// Update 在锁里读、改、写：命令改了状态，moonsaged 下一拍就照新的来。
func TestUpdate(t *testing.T) {
	path := filepath.Join(t.TempDir(), StateFile)
	var s seq
	st, _ := NewState(&s, "new-mac", "www.moonsage.test", testPanel, "/x.conf", t0)
	Save(path, st)
	if err := Update(path, func(x *State) error { x.Wipe(Cancelled, "用户撤销"); return nil }); err != nil {
		t.Fatal(err)
	}
	if got, _ := Load(path); got.Phase != Cancelled {
		t.Fatal(got.Phase)
	}
}

// Status 只给不秘密的。
func TestStatusHasNoSecrets(t *testing.T) {
	var s seq
	st, _ := NewState(&s, "new-mac", "www.moonsage.test", testPanel, "/x.conf", t0)
	es := st.Status(t0.Add(3*time.Second), "前门 www.moonsage.test 连不上：超时")
	b, _ := json.Marshal(es)
	for _, secret := range []string{st.PrivateKey, st.PresharedKey, st.Token, st.Code()} {
		if strings.Contains(string(b), secret) {
			t.Fatalf("状态里有秘密：%s", b)
		}
	}
	if es.Phase != "waiting" || es.Fingerprint != st.Fingerprint() || es.Front != "www.moonsage.test" || es.Panel != testPanel ||
		!es.CodeExpires.Equal(t0.Add(5*time.Minute)) || !es.GiveUp.Equal(t0.Add(10*time.Minute)) || es.PollErr == "" {
		t.Fatalf("%+v", es)
	}
}

// 审查 11-17 低：写临时文件不跟符号链接、不接着用别人放的文件（O_EXCL|O_NOFOLLOW）：
// 状态目录里有个指向别处的 enroll.json.tmp，写登记状态不改它指的文件。
func TestWriteIgnoresPlantedTemp(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "state", StateFile)
	os.MkdirAll(filepath.Dir(path), 0o700)
	target := filepath.Join(dir, "target")
	os.WriteFile(target, []byte("别人的文件"), 0o644)
	if err := os.Symlink(target, path+".tmp"); err != nil {
		t.Fatal(err)
	}
	var s seq
	st, _ := NewState(&s, "new-mac", "door.example.com", testPanel, "/x.conf", t0)
	if err := Save(path, st); err != nil {
		t.Fatal(err)
	}
	if b, _ := os.ReadFile(target); string(b) != "别人的文件" {
		t.Errorf("跟着符号链接写了：%q", b)
	}
	if got, err := Load(path); err != nil || got.Token != st.Token {
		t.Fatalf("%+v %v", got, err)
	}
	if fi, err := os.Lstat(path); err != nil || !fi.Mode().IsRegular() {
		t.Errorf("登记状态不是普通文件：%v %v", fi, err)
	}
}
