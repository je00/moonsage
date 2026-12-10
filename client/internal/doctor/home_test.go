package doctor

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"moonsage/client/internal/asadmin"
	"moonsage/client/internal/ctl"
	"moonsage/client/internal/daemon"
	"moonsage/client/internal/hostsfile"
	"moonsage/client/internal/profile"
)

const homeProf = `{"schema":1,"node":"z4-dev","awg":{"endpoints":[{"profile":"main","host":"vps.example.test","port":51820}]},` +
	`"probe":{"target":"10.99.0.1","mode":"auto"},"hosts":{"git.example.net":"10.99.0.3","vps.z4.test":"10.99.0.1"},` +
	`"home":{"networks":[{"name":"家里","cidr":"192.168.0.0/24","gateway":"192.168.0.1","gateway_mac":"00:00:5e:00:53:01",` +
	`"anchor":{"host":"git.example.net","address":"192.168.0.101","port":443},` +
	`"names":{"git.example.net":"192.168.0.101","hub.example.net":"192.168.0.105"}}],` +
	`"register":"http://10.99.0.1:9081/client/v1/home/gateway"}}`

func TestHomeSection(t *testing.T) {
	p, err := profile.Parse([]byte(homeProf))
	if err != nil || p.Home == nil {
		t.Fatal(err)
	}
	hosts := filepath.Join(t.TempDir(), "hosts")
	os.WriteFile(hosts, []byte("127.0.0.1 localhost\n"), 0o644)
	// 在家：段里是档案的加上家里那层
	lines, _ := hostsfile.Entries(map[string]string{"git.example.net": "192.168.0.101", "hub.example.net": "192.168.0.105", "vps.z4.test": "10.99.0.1"})
	hostsfile.Apply(hosts, lines)
	cfg := daemon.Defaults()
	cfg.HostsFile = hosts
	in := &ctl.Status{Home: &ctl.HomeStatus{State: ctl.HomeIn, Why: "网关 192.168.0.1 的 MAC 对上登记的，锚点 git.example.net 证书核过",
		Network: "家里", Gateway: "192.168.0.1", Iface: "wlan0", MAC: "00:00:5e:00:53:01", Registered: "00:00:5e:00:53:01", Names: 2}}
	r := &report{}
	e := &Env{}
	e.hosts(r, cfg, p, in)
	e.homeCheck(r, cfg, p, in)
	out := r.b.String()
	for _, want := range []string{"和档案加在家那层一致（3 个名字）", "家里网络「家里」：网段 192.168.0.0/24，网关 192.168.0.1，网关 MAC 00:00:5e:00:53:01",
		"✓ 在家：网关 192.168.0.1 的 MAC 对上登记的", "2 个名字走家里地址"} {
		if !strings.Contains(out, want) {
			t.Errorf("没有 %q：\n%s", want, out)
		}
	}
	// 在外却还留着家里地址：不一致
	away := &ctl.Status{Home: &ctl.HomeStatus{State: ctl.HomeAway, Why: "网关 MAC 对上了，但锚点 git.example.net（192.168.0.101:443）连不上",
		Gateway: "192.168.0.1", MAC: "00:00:5e:00:53:01", Registered: "00:00:5e:00:53:01", Network: "家里"}}
	r = &report{}
	e.hosts(r, cfg, p, away)
	e.homeCheck(r, cfg, p, away)
	out = r.b.String()
	if !strings.Contains(out, "! "+hosts+" 里 moonsage 那一段和档案的不一样") || !strings.Contains(out, "! 在外：网关 MAC 对上了，但锚点") {
		t.Errorf("%s", out)
	}
	// 等你确认：说怎么答
	ask := &ctl.Status{Home: &ctl.HomeStatus{State: ctl.HomeAsk, Why: "网关 MAC 00:00:5e:00:53:2a 和登记的 00:00:5e:00:53:01 不同（换了路由器？）"}}
	r = &report{}
	e.homeCheck(r, cfg, p, ask)
	if out = r.b.String(); !strings.Contains(out, "! 等你确认") || !strings.Contains(out, asadmin.Cmd("home yes")) {
		t.Errorf("%s", out)
	}
	// 关了
	f := false
	cfg.HomeLAN = &f
	r = &report{}
	e.homeCheck(r, cfg, p, ask)
	if out = r.b.String(); !strings.Contains(out, "配置里关了（home_lan: false）") || strings.Contains(out, "等你确认") {
		t.Errorf("%s", out)
	}
}
