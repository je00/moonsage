package profile

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

const token = "aaaabbbbccccddddaaaabbbbccccddddaaaabbbbccccddddaaaabbbbccccdddd"

// sample 照服务端 build_profile 的样子拼一份（数字、钥匙都是假的）。
func sample(profileURL string, port int) []byte {
	p := map[string]any{
		"schema": 1, "node": "z3-dev",
		"awg": map[string]any{
			"address": "10.99.0.2/32", "server_public_key": strings.Repeat("A", 43) + "=", "allowed_ips": []string{"10.99.0.0/24"}, "mtu": 1280,
			"obfuscation": map[string]any{"jc": 4, "jmin": 40, "jmax": 70, "s1": 0, "s2": 0, "s3": 0, "s4": 0, "h1": "1", "h2": "2", "h3": "3", "h4": "4", "i1": "<r 64>"},
			"endpoints":   []map[string]any{{"profile": "main", "host": "www.example.com", "port": port}, {"profile": "backup1", "host": "www.example.com", "port": 51821}},
		},
		"tcp": map[string]any{"url": "wss://www.example.com:443", "path_prefix": "0123456789abcdef0123456789abcdef", "remote": "127.0.0.1:443",
			"wstunnel": map[string]any{"version": "11.0.0", "sha256": map[string]string{"linux-amd64": strings.Repeat("6a", 32)}}},
		"probe":              map[string]any{"target": "10.99.0.1", "mode": "auto"},
		"tun":                map[string]any{"enable": true},
		"clash_subscription": "https://www.example.com/" + token + "/clash-z3-dev.yaml",
		"profile_url":        profileURL,
		"report":             "http://10.99.0.1:9081/client/v1/report",
	}
	b, _ := json.MarshalIndent(p, "", "  ")
	return b
}

func TestParse(t *testing.T) {
	p, err := Parse(sample("https://www.example.com/"+token+"/moonsage-z3-dev.json", 443))
	if err != nil {
		t.Fatal(err)
	}
	if p.Node != "z3-dev" || len(p.AWG.Endpoints) != 2 || p.TCP == nil || p.Probe.Target != "10.99.0.1" {
		t.Fatalf("读错了：%+v", p)
	}
	if strings.Join(p.EndpointNames(), ",") != "主入口,备用 1" || p.AWG.Endpoints[0].Addr() != "www.example.com:443" {
		t.Fatal(p.EndpointNames())
	}
	bad := map[string]func(m map[string]any){
		"版本不对": func(m map[string]any) { m["schema"] = 2 },
		"没有入口": func(m map[string]any) { m["awg"].(map[string]any)["endpoints"] = []any{} },
		"第一个不是主入口": func(m map[string]any) {
			m["awg"].(map[string]any)["endpoints"].([]any)[0].(map[string]any)["profile"] = "backup1"
		},
		"路径前缀不对":       func(m map[string]any) { m["tcp"].(map[string]any)["path_prefix"] = "x" },
		"探测口不对":        func(m map[string]any) { m["probe"].(map[string]any)["target"] = "vps" },
		"节点名不对":        func(m map[string]any) { m["node"] = "../x" },
		"档案地址不是 https": func(m map[string]any) { m["profile_url"] = "http://x/y" },
		"订阅地址不是 https": func(m map[string]any) { m["clash_subscription"] = "http://example.com/clash.yaml" },
		"面板不在 AWG 网段":  func(m map[string]any) { m["panel_url"] = "http://10.98.0.1:19080" },
		"面板主机是域名":      func(m map[string]any) { m["panel_url"] = "http://example.com:19080" },
		"面板没有端口":       func(m map[string]any) { m["panel_url"] = "http://10.99.0.1" },
		"DoH 主机是域名":    func(m map[string]any) { m["doh"] = []string{"https://example.com/dns-query"} },
		"DoH 不是 https": func(m map[string]any) { m["doh"] = []string{"http://1.1.1.1/dns-query"} },
		"DoH 主机是 IPv6": func(m map[string]any) { m["doh"] = []string{"https://[2001:db8::1]/dns-query"} },
	}
	for name, f := range bad {
		var m map[string]any
		json.Unmarshal(sample("https://x/y", 443), &m)
		f(m)
		b, _ := json.Marshal(m)
		if _, err := Parse(b); err == nil {
			t.Errorf("%s：应该不认", name)
		}
	}
	var m map[string]any
	json.Unmarshal(sample("https://x/y", 443), &m)
	m["tcp"] = nil
	delete(m, "clash_subscription")
	m["panel_url"] = "http://10.99.0.1:19080"
	m["doh"] = []string{"https://1.1.1.1/dns-query"}
	b, _ := json.Marshal(m)
	if p, err := Parse(b); err != nil || p.TCP != nil || p.ClashSubscription != "" || len(p.Secrets()) != 1 {
		t.Fatalf("第一层档案只保留档案地址，无 TCP 线路或订阅：%v", err)
	}
}

func TestSaveLoad0600(t *testing.T) {
	path := filepath.Join(t.TempDir(), "profile.json")
	if err := Save(path, sample("https://x/y", 443)); err != nil {
		t.Fatal(err)
	}
	fi, _ := os.Stat(path)
	if fi.Mode().Perm() != 0o600 {
		t.Fatalf("缓存权限是 %v，要 0600", fi.Mode().Perm())
	}
	os.Chmod(path, 0o644)
	if _, err := Open(path, nil); err != nil {
		t.Fatal(err)
	}
	fi, _ = os.Stat(path)
	if fi.Mode().Perm() != 0o600 {
		t.Fatal("权限被改宽了没收回")
	}
	if _, err := Open(filepath.Join(t.TempDir(), "没有.json"), nil); err == nil {
		t.Fatal("没有缓存要报错")
	}
}

func TestRefresh(t *testing.T) {
	var body []byte
	status := http.StatusOK
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/"+token+"/moonsage-z3-dev.json" {
			http.NotFound(w, r)
			return
		}
		// 刷完就关连接：不在前门上留一条空闲连接（Z5 实测：Go 默认保活 90 秒，前门上同一台设备就是 2 条）
		if !r.Close {
			t.Error("刷档案的请求要带 Connection: close")
		}
		stamp(w, body)
		w.WriteHeader(status)
		w.Write(body)
	}))
	defer srv.Close()
	url := srv.URL + "/" + token + "/moonsage-z3-dev.json"
	path := filepath.Join(t.TempDir(), "profile.json")
	Save(path, sample(url, 443))
	var logs []string
	s, err := Open(path, func(l string) { logs = append(logs, l) })
	if err != nil {
		t.Fatal(err)
	}
	s.Client = srv.Client()
	s.PSK = testKey
	changed := 0
	s.OnChange = func(_, _ *Profile) { changed++ }

	body = sample(url, 443) // 一样
	if err := s.Refresh(context.Background()); err != nil || changed != 0 || len(logs) != 0 {
		t.Fatalf("没变时不该记、不该换：%v %v", err, logs)
	}
	body = sample(url, 8443) // 主入口端口变了
	if err := s.Refresh(context.Background()); err != nil {
		t.Fatal(err)
	}
	if s.Get().AWG.Endpoints[0].Port != 8443 || changed != 1 {
		t.Fatal("新档案没用上")
	}
	if !strings.Contains(strings.Join(logs, "\n"), "档案已更新（变了：UDP 入口") {
		t.Fatalf("日志：%v", logs)
	}
	disk, _ := Load(path)
	if disk.AWG.Endpoints[0].Port != 8443 {
		t.Fatal("新档案没存盘")
	}

	status = http.StatusNotFound
	if err := s.Refresh(context.Background()); err == nil || s.Get().AWG.Endpoints[0].Port != 8443 {
		t.Fatal("取不到时照用旧的")
	}
	status = http.StatusOK
	body = []byte(strings.Replace(string(sample(url, 443)), `"z3-dev"`, `"别的"`, 1))
	if err := s.Refresh(context.Background()); err == nil {
		t.Fatal("别的节点的档案不该认")
	}
	body = []byte("{坏的")
	if err := s.Refresh(context.Background()); err == nil {
		t.Fatal("坏档案不该认")
	}
	srv.Close()
	if err := s.Refresh(context.Background()); err == nil {
		t.Fatal("连不上要报错")
	}
	all := strings.Join(logs, "\n")
	if strings.Contains(all, token) {
		t.Fatalf("日志里出现了令牌：%s", all)
	}
	if ok, failed := s.Times(); ok.IsZero() || failed.IsZero() {
		t.Fatal("刷新时刻没记")
	}
}

func TestFileSHA256(t *testing.T) {
	path := filepath.Join(t.TempDir(), "f")
	os.WriteFile(path, []byte("abc"), 0o600)
	h, err := FileSHA256(path)
	if err != nil || h != "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad" {
		t.Fatal(h, err)
	}
}

// hosts：没有这一项（旧服务端）和空表要分得开——没有就不碰 hosts 文件，空表是撤映射。
func TestHostsAbsentVersusEmpty(t *testing.T) {
	base := `{"schema":1,"node":"n1","awg":{"endpoints":[{"profile":"main","host":"h","port":1}]},"probe":{"target":"10.20.0.1"}`
	p, err := Parse([]byte(base + `}`))
	if err != nil || p.Hosts != nil {
		t.Fatalf("没有 hosts：%v %v", p.Hosts, err)
	}
	p, err = Parse([]byte(base + `,"hosts":{}}`))
	if err != nil || p.Hosts == nil || len(p.Hosts) != 0 {
		t.Fatalf("空表：%v %v", p.Hosts, err)
	}
	p, err = Parse([]byte(base + `,"hosts":{"git.example":"10.20.0.103"}}`))
	if err != nil || p.Hosts["git.example"] != "10.20.0.103" {
		t.Fatalf("有名字：%v %v", p.Hosts, err)
	}
}

// Z8e：登记时由档案拼 AWG 配置，混淆参数要齐（服务端 OBFUSCATION_KEYS 那 12 个，一个不多一个不少）；
// 不齐、类型不对的不拼，报「服务端太旧」或「无效」。读档案本身照旧，不因为它失败。
func TestObfuscation(t *testing.T) {
	p, err := Parse(sample("https://door.example.com/"+token+"/moonsage-z3-dev.json", 51820))
	if err != nil {
		t.Fatal(err)
	}
	o, err := p.Obfuscation()
	if err != nil {
		t.Fatal(err)
	}
	if *o != (Obfuscation{Jc: 4, Jmin: 40, Jmax: 70, H1: "1", H2: "2", H3: "3", H4: "4", I1: "<r 64>"}) {
		t.Fatalf("%+v", o)
	}
	for name, edit := range map[string]func(awg map[string]any){
		"没有":    func(a map[string]any) { delete(a, "obfuscation") },
		"少一个":   func(a map[string]any) { delete(a["obfuscation"].(map[string]any), "i1") },
		"多一个":   func(a map[string]any) { a["obfuscation"].(map[string]any)["i2"] = "x" },
		"负数":    func(a map[string]any) { a["obfuscation"].(map[string]any)["jc"] = -1 },
		"字符串当数": func(a map[string]any) { a["obfuscation"].(map[string]any)["jc"] = "4" },
		"带换行":   func(a map[string]any) { a["obfuscation"].(map[string]any)["i1"] = "<r 64>\nPostUp = x" },
	} {
		var m map[string]any
		json.Unmarshal(sample("https://door.example.com/"+token+"/moonsage-z3-dev.json", 51820), &m)
		edit(m["awg"].(map[string]any))
		b, _ := json.Marshal(m)
		p, err := Parse(b)
		if err != nil {
			t.Fatalf("%s：档案本身该读得进：%v", name, err)
		}
		if _, err := p.Obfuscation(); err == nil {
			t.Errorf("%s：该拒", name)
		} else if name == "没有" && !strings.Contains(err.Error(), "服务端太旧") {
			t.Errorf("%s：%v", name, err)
		}
	}
}
