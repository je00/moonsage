package setup

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"moonsage/client/internal/hostsfile"
	"moonsage/client/internal/profile"
)

const (
	priv = "aPrivAteKeyAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA="
	psk  = "pReSharedKeyBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBB="
	pub  = "sErverPubKeyCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCC="
)

func conf(ep string) string {
	return "[Interface]\nPrivateKey = " + priv + "\nAddress = 10.99.0.2/24\nMTU = 1280\nJc = 4\nJmin = 40\nJmax = 70\n" +
		"S1 = 0\nS2 = 0\nS3 = 0\nS4 = 0\nH1 = 1\nH2 = 2\nH3 = 3\nH4 = 4\nI1 = <r 64>\n\n" +
		"[Peer]\nPublicKey = " + pub + "\nPresharedKey = " + psk + "\nEndpoint = " + ep + "\nAllowedIPs = 10.99.0.0/24\nPersistentKeepalive = 25\n"
}

func profileJSON(serverKey string) string {
	return `{"schema":1,"node":"z4-dev","awg":{"address":"10.99.0.2/32","server_public_key":"` + serverKey + `",` +
		`"allowed_ips":["10.99.0.0/24"],"mtu":1280,"endpoints":[{"profile":"main","host":"198.18.0.2","port":51820}]},` +
		`"tcp":null,"probe":{"target":"10.99.0.1","mode":"auto"},` +
		`"profile_url":"https://www.moonsage.test/0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef/moonsage-z4-dev.json",` +
		`"hosts":{"vps.z4.test":"10.99.0.1","*.wild.test":"10.99.0.9"}}`
}

func signedProfileFile(body string) []byte {
	mac, _ := profile.MAC([]byte(body), psk)
	b, _ := json.Marshal(map[string]string{"format": profile.FileFormat, "profile": body, "mac": mac})
	return b
}

func TestLoadProfileAuthenticatesOnlineImport(t *testing.T) {
	body := []byte(profileJSON(pub))
	valid, _ := profile.MAC(body, psk)
	for _, mac := range []string{"", strings.Repeat("0", 64), valid} {
		srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
			if mac != "" {
				w.Header().Set(profile.MACHeader, mac)
			}
			w.Write(body)
		}))
		got, err := loadProfile(context.Background(), "", srv.URL+"/moonsage-z4-dev.json", srv.Client(), psk)
		srv.Close()
		if mac == valid {
			if err != nil || got.Node != "z4-dev" {
				t.Fatalf("应采用匹配的档案：%v", err)
			}
		} else if !errors.Is(err, profile.ErrMAC) {
			t.Fatalf("没有正确的认证码应拒绝：%v", err)
		}
	}
}

type unit struct {
	enabled string
	active  bool
}

type fakeSys struct {
	units  map[string]*unit
	links  map[string]bool
	routes map[string]bool
	cmds   []string
}

func newFake() *fakeSys {
	return &fakeSys{units: map[string]*unit{
		OldUnit("main"):    {"enabled", true},
		OldUnit("backup1"): {"disabled", false},
		UnitMain:           {"disabled", false},
		UnitGuard:          {"disabled", false},
	}, links: map[string]bool{"sk-awg-main": true}, routes: map[string]bool{}}
}

func (f *fakeSys) run(_ context.Context, name string, args ...string) ([]byte, error) {
	f.cmds = append(f.cmds, name+" "+strings.Join(args, " "))
	u := func(n string) *unit {
		if f.units[n] == nil {
			f.units[n] = &unit{enabled: "not-found"}
		}
		return f.units[n]
	}
	switch name {
	case "systemctl":
		switch args[0] {
		case "is-enabled":
			x := u(args[1])
			if x.enabled != "enabled" {
				return []byte(x.enabled + "\n"), errors.New("exit status 1")
			}
			return []byte("enabled\n"), nil
		case "is-active":
			if u(args[1]).active {
				return []byte("active\n"), nil
			}
			return []byte("inactive\n"), errors.New("exit status 3")
		case "disable", "enable":
			now := args[0] == "enable"
			rest := args[1:]
			alsoNow := len(rest) > 0 && rest[0] == "--now"
			if alsoNow {
				rest = rest[1:]
			}
			for _, n := range rest {
				x := u(n)
				x.enabled = map[bool]string{true: "enabled", false: "disabled"}[now]
				if alsoNow {
					f.setActive(n, now)
				}
			}
		case "start":
			f.setActive(args[1], true)
		}
	case "ip":
		switch {
		case args[0] == "link" && args[1] == "show":
			if !f.links[args[3]] {
				return nil, errors.New("does not exist")
			}
		case args[0] == "link" && args[1] == "del":
			delete(f.links, args[3])
		case strings.HasPrefix(strings.Join(args, " "), "-4 route show"):
			var b bytes.Buffer
			for r := range f.routes {
				b.WriteString("blackhole " + r + " metric 32004\n")
			}
			return b.Bytes(), nil
		case strings.HasPrefix(strings.Join(args, " "), "-4 route replace"):
			f.routes[args[4]] = true
		case strings.HasPrefix(strings.Join(args, " "), "-4 route del"):
			delete(f.routes, args[4])
		}
	case "awg-quick":
		if args[0] == "down" {
			delete(f.links, args[1])
		}
	}
	return nil, nil
}

func (f *fakeSys) setActive(n string, on bool) {
	f.units[n].active = on
	link := map[string]string{OldUnit("main"): "sk-awg-main", OldUnit("backup1"): "sk-awg-backup1", UnitMain: Iface}[n]
	if link != "" {
		if on {
			f.links[link] = true
		} else {
			delete(f.links, link)
		}
	}
}

type world struct {
	root  string
	p     Paths
	fake  *fakeSys
	out   bytes.Buffer
	hosts string
	files map[string][]byte
}

func newWorld(t *testing.T, hosts string) *world {
	w := &world{root: t.TempDir(), fake: newFake(), hosts: hosts, files: map[string][]byte{}}
	w.p = DefaultPaths().Under(w.root)
	os.MkdirAll(w.p.AWGDir, 0o700)
	for _, op := range []string{"main", "backup1"} {
		ep := map[string]string{"main": "198.18.0.2:51820", "backup1": "198.18.0.2:51821"}[op]
		path := filepath.Join(w.p.AWGDir, OldIface(op)+".conf")
		os.WriteFile(path, []byte(conf(ep)), 0o600)
		w.files[path], _ = os.ReadFile(path)
	}
	os.MkdirAll(filepath.Dir(w.p.Hosts), 0o755)
	os.WriteFile(w.p.Hosts, []byte(hosts), 0o644)
	for _, b := range []string{w.p.Bin, w.p.Sbin, w.p.Wstunnel()} {
		os.MkdirAll(filepath.Dir(b), 0o755)
		os.WriteFile(b, []byte("bin"), 0o755)
	}
	return w
}

func (w *world) env(connect bool) *Env {
	return &Env{Paths: w.p, Run: w.fake.run, Out: &w.out,
		Connected: func(ctx context.Context, d time.Duration) (bool, string) {
			if !connect {
				return false, "还没握手"
			}
			// 装好的 moonsaged 会做的：加黑洞路由、写 hosts 那一段
			w.fake.routes["10.99.0.0/24"] = true
			lines, _ := hostsfile.Entries(map[string]string{"vps.z4.test": "10.99.0.1"})
			hostsfile.Apply(w.p.Hosts, lines)
			return true, "UDP 主入口"
		},
		Logs: func() []string { return []string{"一行日志"} }}
}

func (w *world) profileFile(t *testing.T, serverKey string) string {
	p := filepath.Join(w.root, "profile.json")
	os.WriteFile(p, signedProfileFile(profileJSON(serverKey)), 0o600)
	return p
}

func TestImportThenUninstallRestoresEverything(t *testing.T) {
	w := newWorld(t, "127.0.0.1 localhost") // 末尾没有换行
	ctx := context.Background()
	err := Import(ctx, w.env(true), ImportOpts{ProfileFile: w.profileFile(t, pub), Version: "test"})
	if err != nil {
		t.Fatalf("%v\n%s", err, w.out.String())
	}
	merged, _ := os.ReadFile(w.p.Conf())
	if !strings.HasSuffix(string(merged), strings.Replace(conf("198.18.0.2:51820"), "198.18.0.2:51820", "127.0.0.1:51900", 1)) {
		t.Errorf("合成的配置：\n%s", merged)
	}
	if fi, _ := os.Stat(w.p.Conf()); fi.Mode().Perm() != 0o600 {
		t.Errorf("合成的配置权限 %v", fi.Mode().Perm())
	}
	var cfg map[string]any
	b, _ := os.ReadFile(w.p.Config())
	json.Unmarshal(b, &cfg)
	if cfg["interface"] != Iface || cfg["wstunnel"] != w.p.Wstunnel() {
		t.Errorf("moonsaged.json：%s", b)
	}
	f := w.fake
	if f.units[OldUnit("main")].enabled != "disabled" || f.units[OldUnit("main")].active || !f.units[UnitMain].active || f.units[UnitGuard].enabled != "enabled" {
		t.Errorf("单元：%+v %+v %+v", *f.units[OldUnit("main")], *f.units[UnitMain], *f.units[UnitGuard])
	}
	for _, u := range []string{UnitMain, UnitGuard} {
		if b, _ := os.ReadFile(w.p.Unit(u)); !strings.Contains(string(b), w.p.Sbin+" -config "+w.p.Config()) {
			t.Errorf("%s：%s", u, b)
		}
	}
	// 又装一次：拒绝
	if err := Import(ctx, w.env(true), ImportOpts{ProfileFile: w.profileFile(t, pub)}); err == nil || !strings.Contains(err.Error(), "已经装过") {
		t.Errorf("装两遍：%v", err)
	}

	w.out.Reset()
	if err := Uninstall(ctx, w.env(true), UninstallOpts{}); err != nil {
		t.Fatalf("%v\n%s", err, w.out.String())
	}
	for path, want := range w.files {
		if got, _ := os.ReadFile(path); !bytes.Equal(got, want) {
			t.Errorf("%s 变了", path)
		}
	}
	if got, _ := os.ReadFile(w.p.Hosts); string(got) != w.hosts {
		t.Errorf("hosts：%q", got)
	}
	if x := f.units[OldUnit("main")]; x.enabled != "enabled" || !x.active || !f.links["sk-awg-main"] {
		t.Errorf("旧主入口没恢复：%+v", *x)
	}
	if x := f.units[OldUnit("backup1")]; x.enabled != "disabled" || x.active {
		t.Errorf("备用 1 被动了：%+v", *x)
	}
	if f.links[Iface] || len(f.routes) != 0 {
		t.Errorf("网卡或黑洞路由没撤：%v %v", f.links, f.routes)
	}
	for _, p := range []string{w.p.Conf(), w.p.Config(), w.p.State, w.p.Unit(UnitMain), w.p.Etc, w.p.Bin, w.p.Sbin, w.p.Lib} {
		if exists(p) {
			t.Errorf("%s 还在", p)
		}
	}
	out := w.out.String()
	if !strings.Contains(out, "sk-awg-main.conf 和装之前一字不差") || !strings.Contains(out, "hosts 和装之前一字不差") || strings.Contains(out, "✗") {
		t.Errorf("核对：\n%s", out)
	}
	if strings.Contains(out, priv) || strings.Contains(out, psk) {
		t.Error("输出里有秘密")
	}
}

func TestImportRollsBackWhenNotConnected(t *testing.T) {
	w := newWorld(t, "127.0.0.1 localhost\n")
	err := Import(context.Background(), w.env(false), ImportOpts{ProfileFile: w.profileFile(t, pub), Wait: time.Second})
	if err == nil {
		t.Fatal("没连上应该报错")
	}
	f := w.fake
	if x := f.units[OldUnit("main")]; x.enabled != "enabled" || !x.active {
		t.Errorf("没退回旧主入口：%+v\n%s", *x, w.out.String())
	}
	if exists(w.p.Conf()) || exists(w.p.Manifest()) || !exists(w.p.Sbin) {
		t.Errorf("退回后：conf %v 清单 %v 二进制 %v", exists(w.p.Conf()), exists(w.p.Manifest()), exists(w.p.Sbin))
	}
	if !strings.Contains(w.out.String(), "一行日志") {
		t.Errorf("没打日志：%s", w.out.String())
	}
}

func TestImportRefusesMismatchBeforeTouchingAnything(t *testing.T) {
	w := newWorld(t, "")
	err := Import(context.Background(), w.env(true), ImportOpts{ProfileFile: w.profileFile(t, "oTherServerKeyDDDDDDDDDDDDDDDDDDDDDDDDDDDDD=")})
	if err == nil || !strings.Contains(err.Error(), "VPS 公钥不一样") {
		t.Fatal(err)
	}
	if exists(w.p.Manifest()) || len(w.fake.cmds) > 0 {
		t.Errorf("核对没过也动了东西：%v", w.fake.cmds)
	}
}

func TestFindPairDownloads(t *testing.T) {
	w := newWorld(t, "")
	os.Remove(filepath.Join(w.p.AWGDir, "sk-awg-backup1.conf"))
	dl := t.TempDir()
	for i, n := range []string{"old-node", "new-node"} {
		for _, s := range []string{"-main.conf", "-backup1.conf"} {
			p := filepath.Join(dl, n+s)
			os.WriteFile(p, []byte(conf("1.2.3.4:5")), 0o600)
			os.Chtimes(p, time.Now(), time.Now().Add(time.Duration(i)*time.Hour))
		}
	}
	pr, note, err := findPair(w.p, "", []string{dl})
	if err != nil || filepath.Base(pr.main) != "new-node-main.conf" || pr.installed || !strings.Contains(note, "2 对") {
		t.Fatal(pr, note, err)
	}
	pr, _, err = findPair(w.p, filepath.Join(dl, "old-node"), nil)
	if err != nil || filepath.Base(pr.backup) != "old-node-backup1.conf" {
		t.Fatal(pr, err)
	}
}

func TestProfileURL(t *testing.T) {
	tok := strings.Repeat("ab", 32)
	if got := ProfileURL("https://www.example.com/" + tok + "/clash-test-nas.yaml"); got != "https://www.example.com/"+tok+"/moonsage-test-nas.json" {
		t.Error(got)
	}
	same := "https://www.example.com/" + tok + "/moonsage-test-nas.json"
	if ProfileURL(same) != same {
		t.Error("档案链接被改了")
	}
}

// 手工配过的（没有 moonsage 的清单）：不覆盖，卸载时会删掉的东西一样都不碰。
func TestImportRefusesThingsItDidNotInstall(t *testing.T) {
	for _, mk := range []func(p Paths){
		func(p Paths) { os.MkdirAll(p.Etc, 0o755); os.WriteFile(p.Config(), []byte("{}"), 0o600) },
		func(p Paths) { os.MkdirAll(p.Units, 0o755); os.WriteFile(p.Unit(UnitMain), []byte("[Unit]"), 0o644) },
		func(p Paths) { os.MkdirAll(p.State, 0o700); os.WriteFile(p.Profile(), []byte("{}"), 0o600) },
		func(p Paths) { os.WriteFile(p.Conf(), []byte("[Interface]"), 0o600) },
	} {
		w := newWorld(t, "")
		mk(w.p)
		err := Import(context.Background(), w.env(true), ImportOpts{ProfileFile: w.profileFile(t, pub)})
		if err == nil || !strings.Contains(err.Error(), "不是 moonsage import 装的") {
			t.Fatalf("应该拒绝：%v", err)
		}
		if exists(w.p.Manifest()) || len(w.fake.cmds) > 0 {
			t.Errorf("拒绝了还动了东西：%v", w.fake.cmds)
		}
	}
	// 空的状态目录不算
	w := newWorld(t, "")
	os.MkdirAll(w.p.State, 0o700)
	if err := CheckFree(w.p); err != nil {
		t.Fatal(err)
	}
}

// 订阅链接带令牌：放在 --profile 上直接拒绝，链接不对时报错也不回显。
func TestProfileLinkNeverEchoed(t *testing.T) {
	tok := strings.Repeat("ab", 32)
	for _, c := range []struct{ file, link string }{
		{file: "https://www.example.net/" + tok + "/clash-n.yaml"},
		{link: "http://www.example.net/" + tok + "/clash-n.yaml"},
		{link: "ftp://www.example.net/" + tok + "/x"},
	} {
		_, err := loadProfile(context.Background(), c.file, c.link, nil, psk)
		if err == nil || strings.Contains(err.Error(), tok) {
			t.Errorf("%+v：%v", c, err)
		}
	}
	if _, err := loadProfile(context.Background(), "", "", nil, psk); err == nil || !strings.Contains(err.Error(), "终端") {
		t.Error(err)
	}
}

// 第一次存清单时就记着要写的文件：写到一半被杀，卸载也删得掉带私钥的合成配置。
func TestKilledHalfwayStillCleansUp(t *testing.T) {
	w := newWorld(t, "127.0.0.1 localhost\n")
	m := &Manifest{Schema: 1, Iface: Iface, Written: plannedWrites(w.p)}
	if err := saveManifest(w.p.Manifest(), m); err != nil {
		t.Fatal(err)
	}
	os.WriteFile(w.p.Conf(), []byte("PrivateKey = "+priv), 0o600) // 写了配置，还没来得及存第二次清单
	if err := Uninstall(context.Background(), w.env(true), UninstallOpts{}); err != nil {
		t.Fatalf("%v\n%s", err, w.out.String())
	}
	if exists(w.p.Conf()) {
		t.Error("带私钥的合成配置还在")
	}
}

// 配置里改过 hosts_file：卸载时那个文件里的 moonsage 段也拿掉。
func TestUninstallCleansConfiguredHostsFile(t *testing.T) {
	w := newWorld(t, "127.0.0.1 localhost\n")
	if err := Import(context.Background(), w.env(true), ImportOpts{ProfileFile: w.profileFile(t, pub)}); err != nil {
		t.Fatal(err)
	}
	other := filepath.Join(w.root, "other-hosts")
	os.WriteFile(other, []byte("# 别的\n"), 0o644)
	lines, _ := hostsfile.Entries(map[string]string{"a.z4.test": "10.99.0.1"})
	hostsfile.Apply(other, lines)
	os.WriteFile(w.p.Config(), []byte(`{"interface":"moonsage","hosts_file":"`+other+`"}`), 0o600)
	if err := Uninstall(context.Background(), w.env(true), UninstallOpts{}); err != nil {
		t.Fatalf("%v\n%s", err, w.out.String())
	}
	if b, _ := os.ReadFile(other); string(b) != "# 别的\n" {
		t.Errorf("配置里的 hosts_file 没清：%q", b)
	}
}
