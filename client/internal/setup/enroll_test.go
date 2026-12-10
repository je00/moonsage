package setup

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"sync"
	"testing"
	"time"

	"moonsage/client/internal/enroll"
	"moonsage/client/internal/profile"
)

// seqRand 是确定的「随机数」。
type seqRand byte

func (s *seqRand) Read(p []byte) (int, error) {
	for i := range p {
		p[i] = byte(*s)
		*s++
	}
	return len(p), nil
}

var enrollT0 = time.Date(2026, 11, 17, 10, 0, 0, 0, time.UTC)

func enrollOpts(now *time.Time) EnrollOpts {
	s := seqRand(7)
	return EnrollOpts{Name: "new-mac", Front: "www.moonsage.test", Panel: "http://10.99.0.1:19080", Version: "test",
		Rand: &s, Now: func() time.Time { return *now }}
}

// 题 9：没装时装成待登记：登记状态 0600、moonsaged.json、launchd 配置、清单，起服务；不等连上。
func TestMacEnrollInstallsPending(t *testing.T) {
	w := newMacWorld(t)
	ctx := context.Background()
	now := enrollT0
	o := enrollOpts(&now)
	o.TestCAFile = filepath.Join(w.root, "ca.pem")
	os.WriteFile(o.TestCAFile, []byte("ca"), 0o644)
	st, err := MacEnroll(ctx, w.env(false), o)
	if err != nil {
		t.Fatalf("%v\n%s", err, w.out.String())
	}
	if st.Phase != enroll.Waiting || st.ConfPath != w.p.Conf() || st.Name != "new-mac" {
		t.Fatalf("%+v", st)
	}
	disk, err := enroll.Load(w.p.EnrollState())
	if err != nil || disk.Token != st.Token {
		t.Fatalf("盘上：%+v %v", disk, err)
	}
	if fi, _ := os.Stat(w.p.EnrollState()); fi.Mode().Perm() != 0o600 {
		t.Errorf("登记状态权限 %v", fi.Mode().Perm())
	}
	if fi, _ := os.Stat(w.p.State); fi.Mode().Perm() != 0o700 {
		t.Errorf("状态目录权限 %v", fi.Mode().Perm())
	}
	var cfg map[string]any
	b, _ := os.ReadFile(w.p.Config())
	json.Unmarshal(b, &cfg)
	if cfg["awg_conf"] != w.p.Conf() || cfg["test_ca_file"] != o.TestCAFile || cfg["state_dir"] != w.p.State {
		t.Errorf("moonsaged.json：%s", b)
	}
	if !w.loaded {
		t.Errorf("没起服务：%q", w.cmds)
	}
	m, err := loadManifest(w.p.Manifest())
	if err != nil || m.Node != "" || !strings.Contains(strings.Join(m.Written, ","), w.p.Conf()) {
		t.Fatalf("清单：%+v %v", m, err)
	}
	if strings.Contains(w.out.String(), st.PrivateKey) || strings.Contains(w.out.String(), st.Token) {
		t.Error("输出里有私钥或令牌")
	}

	// 再跑一遍、码还有效：还是同一个码
	now = enrollT0.Add(time.Minute)
	again, err := MacEnroll(ctx, w.env(false), enrollOpts(&now))
	if err != nil || again.Token != st.Token {
		t.Fatalf("接着显示同一个码：%v", err)
	}
	// --new：换新钥匙、新令牌
	o2 := enrollOpts(&now)
	o2.New = true
	s3 := seqRand(99)
	o2.Rand = &s3
	fresh, err := MacEnroll(ctx, w.env(false), o2)
	if err != nil || fresh.Token == st.Token || fresh.PrivateKey == st.PrivateKey || !fresh.Created.Equal(now) {
		t.Fatalf("--new：%v", err)
	}
	// 换了设备名：也重来
	o3 := enrollOpts(&now)
	o3.Name = "other-mac"
	s4 := seqRand(150)
	o3.Rand = &s4
	if renamed, err := MacEnroll(ctx, w.env(false), o3); err != nil || renamed.Name != "other-mac" || renamed.Token == fresh.Token {
		t.Fatalf("换名字：%v", err)
	}
	// 作废了：再跑就重来
	enroll.Update(w.p.EnrollState(), func(s *enroll.State) error { s.Wipe(enroll.Expired, "到点"); return nil })
	now = enrollT0.Add(20 * time.Minute)
	s5 := seqRand(200)
	o5 := enrollOpts(&now)
	o5.Rand = &s5
	if re, err := MacEnroll(ctx, w.env(false), o5); err != nil || re.Phase != enroll.Waiting || re.Token == "" {
		t.Fatalf("作废后重来：%+v %v", re, err)
	}

	// 撤销：删钥匙、令牌，服务留着
	c, err := EnrollCancel(w.env(false))
	if err != nil || c.Phase != enroll.Cancelled || c.Token != "" {
		t.Fatalf("撤销：%+v %v", c, err)
	}
	if !w.loaded {
		t.Error("撤销把服务也停了")
	}
}

// 题 9：已经正常装好的（登记成了、或 import 装的）拒；参数不对的拒，什么都不写。
func TestMacEnrollRefuses(t *testing.T) {
	ctx := context.Background()
	now := enrollT0
	for _, bad := range []func(*EnrollOpts){
		func(o *EnrollOpts) { o.Name = "a'b" },
		func(o *EnrollOpts) { o.Front = "https://www.moonsage.test" },
		func(o *EnrollOpts) { o.Panel = "http://10.20.0.1:9080/x" },
	} {
		w := newMacWorld(t)
		o := enrollOpts(&now)
		bad(&o)
		if _, err := MacEnroll(ctx, w.env(false), o); err == nil {
			t.Errorf("该拒：%+v", o)
		}
		if exists(w.p.Manifest()) || exists(w.p.Config()) || w.loaded {
			t.Error("拒了还写了东西")
		}
	}

	w := newMacWorld(t)
	if err := MacImport(ctx, w.env(true), w.opts(t)); err != nil {
		t.Fatal(err)
	}
	if _, err := MacEnroll(ctx, w.env(false), enrollOpts(&now)); err == nil || !strings.Contains(err.Error(), "已经装过") {
		t.Errorf("import 装过的：%v", err)
	}
	if _, err := EnrollCancel(w.env(false)); err == nil {
		t.Error("没在登记也能撤销")
	}
}

// 题 11：待登记时卸：钥匙、登记状态、服务都没了，和装之前一字不差；不说「没撤黑洞」（待登记时本来没加）。
func TestMacUninstallPending(t *testing.T) {
	w := newMacWorld(t)
	ctx := context.Background()
	now := enrollT0
	if _, err := MacEnroll(ctx, w.env(false), enrollOpts(&now)); err != nil {
		t.Fatal(err)
	}
	w.out.Reset()
	if err := MacUninstall(ctx, w.env(false), UninstallOpts{}); err != nil {
		t.Fatalf("%v\n%s", err, w.out.String())
	}
	for _, f := range []string{w.p.EnrollState(), w.p.Config(), w.p.Plist(), w.p.State, w.p.Etc, w.p.Sbin} {
		if exists(f) {
			t.Errorf("%s 还在", f)
		}
	}
	if w.loaded {
		t.Error("服务还在")
	}
	if strings.Contains(w.out.String(), "没撤黑洞") {
		t.Errorf("待登记时说没撤黑洞：\n%s", w.out.String())
	}
}

// 第一节 9：待登记时选导入：先作废登记（删钥匙、令牌），再照常装。
func TestMacImportTakesOverPending(t *testing.T) {
	w := newMacWorld(t)
	ctx := context.Background()
	now := enrollT0
	st, err := MacEnroll(ctx, w.env(false), enrollOpts(&now))
	if err != nil {
		t.Fatal(err)
	}
	w.out.Reset()
	if err := MacImport(ctx, w.env(true), w.opts(t)); err != nil {
		t.Fatalf("%v\n%s", err, w.out.String())
	}
	if exists(w.p.EnrollState()) {
		t.Error("登记状态还在")
	}
	if b, _ := os.ReadFile(w.p.Conf()); strings.Contains(string(b), st.PrivateKey) {
		t.Error("用的是登记的钥匙")
	}
	if !strings.Contains(w.out.String(), "作废") {
		t.Errorf("没说作废了登记：\n%s", w.out.String())
	}
}

// 题 9：Linux 上同一个命令：装 systemd 单元、起服务；有面板 Linux 脚本装的旧 AWG 时拒（该用 import）。
func TestLinuxEnroll(t *testing.T) {
	ctx := context.Background()
	now := enrollT0
	w := newWorld(t, "127.0.0.1 localhost\n")
	if _, err := LinuxEnroll(ctx, w.env(false), enrollOpts(&now)); err == nil || !strings.Contains(err.Error(), "import") {
		t.Fatalf("有旧 AWG：%v", err)
	}

	w = newWorld(t, "127.0.0.1 localhost\n")
	for _, op := range []string{"main", "backup1"} {
		os.Remove(filepath.Join(w.p.AWGDir, OldIface(op)+".conf"))
		w.fake.units[OldUnit(op)] = &unit{enabled: "not-found"}
	}
	delete(w.fake.links, "sk-awg-main")
	st, err := LinuxEnroll(ctx, w.env(false), enrollOpts(&now))
	if err != nil {
		t.Fatalf("%v\n%s", err, w.out.String())
	}
	if st.ConfPath != w.p.Conf() || !exists(w.p.EnrollState()) || !exists(w.p.Unit(UnitMain)) || !exists(w.p.Unit(UnitGuard)) {
		t.Fatalf("%+v", st)
	}
	cmds := strings.Join(w.fake.cmds, "\n")
	if !strings.Contains(cmds, "systemctl daemon-reload") || !strings.Contains(cmds, "systemctl enable --now "+UnitGuard+" "+UnitMain) {
		t.Errorf("%s", cmds)
	}
	w.out.Reset()
	if err := Uninstall(ctx, w.env(false), UninstallOpts{}); err != nil {
		t.Fatalf("%v\n%s", err, w.out.String())
	}
	for _, f := range []string{w.p.EnrollState(), w.p.Config(), w.p.Unit(UnitMain), w.p.State} {
		if exists(f) {
			t.Errorf("%s 还在", f)
		}
	}
}

// 题 10：App 导入那条路的订阅链接走临时文件：读完就删；链接、不是普通文件、太大、不是 https 的拒。
func TestReadLinkFile(t *testing.T) {
	dir, _ := filepath.EvalSymlinks(t.TempDir()) // 真路径：删的时候逐级不跟链接，macOS 的 /var 是链接（Z9e 客户端线审查低 1）
	os.Chmod(dir, 0o700)                         // 组、别人写得了的目录里不删（Z9e 独立审查专节）：umask 002 的机器上临时目录是组可写的
	link := "https://www.moonsage.test/" + strings.Repeat("ab", 32) + "/clash-mac.yaml"
	p := filepath.Join(dir, "link")
	os.WriteFile(p, []byte(link+"\n"), 0o600)
	got, _, err := ReadLinkFile(p)
	if err != nil || got != link {
		t.Fatalf("%q %v", got, err)
	}
	if exists(p) == (runtime.GOOS != "windows") { // Windows 上提权进程不按路径删，留给 App（审查 M1）
		t.Errorf("读完以后还在：%v（Windows 上该留着，别处该删）", exists(p))
	}

	target := filepath.Join(dir, "target")
	os.WriteFile(target, []byte(link), 0o600)
	os.Symlink(target, filepath.Join(dir, "sym"))
	os.WriteFile(filepath.Join(dir, "big"), []byte("https://"+strings.Repeat("a", 5000)), 0o600)
	os.WriteFile(filepath.Join(dir, "http"), []byte("http://www.moonsage.test/x"), 0o600)
	os.WriteFile(filepath.Join(dir, "two"), []byte(link+"\n"+link+"\n"), 0o600)
	os.Mkdir(filepath.Join(dir, "dir"), 0o700)
	for _, bad := range []string{"sym", "big", "http", "two", "dir", "没有"} {
		if _, _, err := ReadLinkFile(filepath.Join(dir, bad)); err == nil {
			t.Errorf("%s 该拒", bad)
		} else if strings.Contains(err.Error(), "ab") && strings.Contains(err.Error(), "clash") {
			t.Errorf("%s：报错里带了链接", bad)
		}
	}
	if _, err := os.Stat(target); err != nil {
		t.Error("跟着符号链接删了目标")
	}
}

// 审查前自查：取到了档案、配置没写成（档案已落盘）时用户重来或撤销：那份档案是旧令牌的，配不上新钥匙，要删掉；
// 不删的话 moonsaged 下一拍会拿旧档案配新私钥。
func TestReEnrollDropsUnfinishedProfile(t *testing.T) {
	w := newMacWorld(t)
	ctx := context.Background()
	now := enrollT0
	if _, err := MacEnroll(ctx, w.env(false), enrollOpts(&now)); err != nil {
		t.Fatal(err)
	}
	os.WriteFile(w.p.Profile(), []byte(profileJSON(pub)), 0o600)
	o := enrollOpts(&now)
	o.New = true
	s := seqRand(77)
	o.Rand = &s
	if _, err := MacEnroll(ctx, w.env(false), o); err != nil {
		t.Fatal(err)
	}
	if exists(w.p.Profile()) {
		t.Error("--new 以后旧令牌的档案还在")
	}
	os.WriteFile(w.p.Profile(), []byte(profileJSON(pub)), 0o600)
	if _, err := EnrollCancel(w.env(false)); err != nil {
		t.Fatal(err)
	}
	if exists(w.p.Profile()) {
		t.Error("撤销以后旧令牌的档案还在")
	}
}

// 审查 11-17 中 2：登记已经成了（moonsaged 删了登记状态，转成平常模式）：重来、撤销都拒，说清怎么重新登记；
// 不新建登记状态、不删档案和配置（不然下次重启又进登记模式、内网起不来）。直接调 reEnroll：
// 模拟「pendingEnroll 核过了、拿锁之前 moonsaged 刚登记成」那一下。
func TestReEnrollAfterDoneRefused(t *testing.T) {
	w := newMacWorld(t)
	ctx := context.Background()
	now := enrollT0
	if _, err := MacEnroll(ctx, w.env(false), enrollOpts(&now)); err != nil {
		t.Fatal(err)
	}
	os.WriteFile(w.p.Profile(), []byte(profileJSON(pub)), 0o600)
	os.MkdirAll(filepath.Dir(w.p.Conf()), 0o700)
	os.WriteFile(w.p.Conf(), []byte("[Interface]\n"), 0o600)
	os.Remove(w.p.EnrollState())
	o := enrollOpts(&now)
	o.New = true
	if _, err := reEnroll(w.env(false), o, now); err == nil || !strings.Contains(err.Error(), "uninstall") {
		t.Errorf("登记成了还重来：%v", err)
	}
	if _, err := MacEnroll(ctx, w.env(false), o); err == nil {
		t.Error("登记成了 --new 还重来")
	}
	if _, err := EnrollCancel(w.env(false)); err == nil {
		t.Error("登记成了还撤销")
	}
	if exists(w.p.EnrollState()) || !exists(w.p.Profile()) || !exists(w.p.Conf()) {
		t.Errorf("登记成了以后被改了：登记状态 %v，档案 %v，配置 %v", exists(w.p.EnrollState()), exists(w.p.Profile()), exists(w.p.Conf()))
	}
}

// 审查 11-17 中 2：撤销时登记状态读不了、写不进：整体失败，不删档案。
func TestEnrollCancelFailsKeepsProfile(t *testing.T) {
	w := newMacWorld(t)
	now := enrollT0
	if _, err := MacEnroll(context.Background(), w.env(false), enrollOpts(&now)); err != nil {
		t.Fatal(err)
	}
	os.WriteFile(w.p.Profile(), []byte(profileJSON(pub)), 0o600)
	os.WriteFile(w.p.EnrollState(), []byte("{坏的"), 0o600)
	if _, err := EnrollCancel(w.env(false)); err == nil {
		t.Fatal("登记状态坏了还说撤销成了")
	}
	if !exists(w.p.Profile()) {
		t.Error("撤销失败还删了档案")
	}
}

// enrolledProfile 是批准以后前门给的档案（测试值，带混淆参数，拼得成配置）。
func enrolledProfile() string {
	return `{"schema":1,"node":"new-mac","awg":{"address":"10.99.0.7/32","server_public_key":"` + pub + `",` +
		`"allowed_ips":["10.99.0.0/24"],"mtu":1280,` +
		`"obfuscation":{"jc":4,"jmin":40,"jmax":70,"s1":0,"s2":0,"s3":0,"s4":0,"h1":"1","h2":"2","h3":"3","h4":"4","i1":"<r 64>"},` +
		`"endpoints":[{"profile":"main","host":"door.example.com","port":51820}]},` +
		`"tcp":null,"probe":{"target":"10.99.0.1","mode":"auto"},` +
		`"profile_url":"https://door.example.com/0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef/moonsage-new-mac.json","hosts":{}}`
}

// 审查 11-17 中 2：moonsaged 登记成的那一刻用户点「重新生成」「撤销」（或跑 --new）：三方在同一把锁里读、判、写，
// 不管谁先，结果只有两种——
//   - moonsaged 先：登记成了，命令被拒；没有登记状态，档案、配置都在，配置里是批准的那把私钥；
//   - 命令先：新登记（或已撤销），旧令牌的档案、旧私钥的配置都没有，moonsaged 这一拍没完成。
//
// 命令错开不同的时刻进来（moonsaged 那一拍走一次 TLS，比命令慢得多）；一半是「档案已在盘上」（不走网络，接着拼）。
// go test -race 跑。
func TestEnrollRaceWithDaemon(t *testing.T) {
	var mu sync.Mutex
	approved, mac := "", ""
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		ok := approved != "" && strings.Contains(r.URL.Path, approved)
		auth := mac
		mu.Unlock()
		if !ok {
			http.NotFound(w, r)
			return
		}
		w.Header().Set(profile.MACHeader, auth)
		w.Write([]byte(enrolledProfile()))
	}))
	defer srv.Close()
	ctx := context.Background()
	won := map[string]int{}
	for i := 0; i < 160; i++ {
		cancel, onDisk := i%2 == 1, i/2%2 == 1
		delay := time.Duration(i/4%10) * 2 * time.Millisecond
		if onDisk {
			delay /= 20
		}
		w := newMacWorld(t)
		now := enrollT0
		o := enrollOpts(&now)
		o.Front = srv.Listener.Addr().String()
		st, err := MacEnroll(ctx, w.env(false), o)
		if err != nil {
			t.Fatal(err)
		}
		mu.Lock()
		approved = st.Token
		mac, _ = profile.MAC([]byte(enrolledProfile()), st.PresharedKey)
		mu.Unlock()
		if onDisk {
			os.WriteFile(w.p.Profile(), []byte(enrolledProfile()), 0o600)
		}
		d := &enroll.Daemon{StatePath: w.p.EnrollState(), ProfilePath: w.p.Profile(), HTTP: srv.Client(),
			Now: func() time.Time { return enrollT0.Add(3 * time.Second) }}
		env := w.env(false)
		o2 := o
		o2.New = true
		r := seqRand(byte(100 + i))
		o2.Rand = &r
		var done bool
		var cmdErr error
		var wg sync.WaitGroup
		start := make(chan struct{})
		wg.Add(2)
		go func() {
			defer wg.Done()
			<-start
			done, _ = d.Step(ctx)
		}()
		go func() {
			defer wg.Done()
			<-start
			time.Sleep(delay)
			if cancel {
				_, cmdErr = EnrollCancel(env)
			} else {
				_, cmdErr = reEnroll(env, o2, now)
			}
		}()
		close(start)
		wg.Wait()
		conf, _ := os.ReadFile(w.p.Conf())
		if !exists(w.p.EnrollState()) {
			won[fmt.Sprintf("moonsaged 先（档案在盘上 %v）", onDisk)]++
			if !done || cmdErr == nil || !exists(w.p.Profile()) || !strings.Contains(string(conf), st.PrivateKey) {
				t.Fatalf("第 %d 次（撤销 %v）moonsaged 先：done %v，命令 %v，档案 %v，配置 %q", i, cancel, done, cmdErr, exists(w.p.Profile()), conf)
			}
			continue
		}
		won[fmt.Sprintf("命令先（档案在盘上 %v）", onDisk)]++
		disk, err := enroll.Load(w.p.EnrollState())
		if done || cmdErr != nil || err != nil || exists(w.p.Profile()) || len(conf) > 0 {
			t.Fatalf("第 %d 次（撤销 %v）命令先：done %v，命令 %v，读 %v，档案 %v，配置 %q", i, cancel, done, cmdErr, err, exists(w.p.Profile()), conf)
		}
		if cancel && (disk.Phase != enroll.Cancelled || disk.PrivateKey != "") || !cancel && (disk.Phase != enroll.Waiting || disk.Token == st.Token) {
			t.Fatalf("第 %d 次（撤销 %v）：盘上 %+v", i, cancel, disk)
		}
	}
	// 四种先后在 mini 上每遍都碰得到（-count=30 -cpu 1,2,4 在负载下 90 遍都是），但靠时序，不断言（会偶发红）；
	// 两种先后的确定性覆盖在 TestReEnrollAfterDoneRefused、enroll 包的 TestStateChangedWhileFinishing
	t.Logf("谁先：%v", won)
}

// 审查 11-17 中 2：批准了、档案取到了（moonsaged 正在写配置）时不加 --new 再跑 enroll：不拿这份去换新的、
// 也不再给码（令牌用掉了）；档案留着。
func TestReEnrollWhileFinishingKeepsProfile(t *testing.T) {
	w := newMacWorld(t)
	ctx := context.Background()
	now := enrollT0
	if _, err := MacEnroll(ctx, w.env(false), enrollOpts(&now)); err != nil {
		t.Fatal(err)
	}
	os.WriteFile(w.p.Profile(), []byte(enrolledProfile()), 0o600)
	if _, err := MacEnroll(ctx, w.env(false), enrollOpts(&now)); err == nil || !strings.Contains(err.Error(), "已经批准了") {
		t.Errorf("档案在盘上还给码或重来：%v", err)
	}
	if !exists(w.p.Profile()) {
		t.Error("档案被删了")
	}
}
