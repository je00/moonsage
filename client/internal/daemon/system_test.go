package daemon

import (
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"moonsage/client/internal/machine"
	"moonsage/client/internal/profile"
)

func names(es []hookEvent) string {
	var out []string
	for _, e := range es {
		s := e.Name
		for _, k := range []string{"MOONSAGE_PATH", "MOONSAGE_DOWN_SECONDS", "MOONSAGE_ACTION", "MOONSAGE_WHY"} {
			if v, ok := e.Vars[k]; ok {
				s += " " + k[9:] + "=" + v
			}
		}
		out = append(out, s)
	}
	return strings.Join(out, "; ")
}

func TestHookEvents(t *testing.T) {
	t0 := time.Date(2026, 11, 17, 10, 0, 0, 0, time.UTC)
	start := machine.Initial(machine.Restore{})
	up := start
	up.Startup = false
	if got := names(hookEvents(start, up, nil, t0)); got != "on-up PATH=udp" {
		t.Errorf("第一次通：%s", got)
	}
	if got := names(hookEvents(up, up, nil, t0)); got != "" {
		t.Errorf("没变化：%s", got)
	}
	down := up
	down.Down, down.DownAt = true, t0
	if got := names(hookEvents(up, down, nil, t0)); got != "on-down PATH=udp" {
		t.Errorf("断：%s", got)
	}
	tcp := down
	tcp.Down, tcp.DownAt = false, time.Time{}
	tcp.Path, tcp.LastSwitch, tcp.LastSwitchWhy = machine.PathTCP, t0.Add(27*time.Second), "UDP 不通"
	got := names(hookEvents(down, tcp, []machine.Action{{Kind: machine.ActEnterTCP}}, t0.Add(27*time.Second)))
	if got != "on-recovered PATH=tcp DOWN_SECONDS=27; on-path-change PATH=tcp WHY=UDP 不通" {
		t.Errorf("切 TCP 恢复：%s", got)
	}
	got = names(hookEvents(tcp, tcp, []machine.Action{{Kind: machine.ActPull, TCP: true}}, t0))
	if got != "on-restart PATH=tcp ACTION=pull" {
		t.Errorf("重拉：%s", got)
	}
	// 刚起来就断（还没通过一次）：只有 on-down，没有 on-up
	sd := start
	sd.Down, sd.DownAt = true, t0
	if got := names(hookEvents(start, sd, nil, t0)); got != "on-down PATH=udp" {
		t.Errorf("起来就断：%s", got)
	}
}

func TestConfigNewKeys(t *testing.T) {
	p := filepath.Join(t.TempDir(), "c.json")
	c, _ := LoadConfig(p)
	if c.HostsFile != "/etc/hosts" || c.HooksDir != "/etc/moonsage/hooks.d" || !c.BlackholeOn() {
		t.Fatalf("默认值：%+v", c)
	}
	os.WriteFile(p, []byte(`{"hosts_file": "", "hooks_dir": "", "blackhole": false, "interface": "moonsage"}`), 0o600)
	c, err := LoadConfig(p)
	if err != nil {
		t.Fatal(err)
	}
	if c.HostsFile != "" || c.HooksDir != "" || c.BlackholeOn() || c.Interface != "moonsage" {
		t.Fatalf("关掉以后：%+v", c)
	}
}

// 档案的 hosts：有名字就写那一段；档案里没有这一项（旧服务端）不碰；空表清掉。
func TestSystemHostsFollowProfile(t *testing.T) {
	hosts := filepath.Join(t.TempDir(), "hosts")
	os.WriteFile(hosts, []byte("127.0.0.1 localhost\n"), 0o644)
	c := Defaults()
	c.HostsFile, c.HooksDir = hosts, ""
	f := false
	c.Blackhole = &f
	s := newSystem(c, "n1", nil, func(string) {})
	parse := func(extra string) *profile.Profile {
		p, err := profile.Parse([]byte(`{"schema":1,"node":"n1","awg":{"allowed_ips":["10.20.0.0/24"],"endpoints":[{"profile":"main","host":"h","port":1}]},"probe":{"target":"10.20.0.1"}` + extra + `}`))
		if err != nil {
			t.Fatal(err)
		}
		return p
	}
	read := func() string { b, _ := os.ReadFile(hosts); return string(b) }
	s.apply(context.Background(), parse(`,"hosts":{"git.example":"10.20.0.103"}`))
	if !strings.Contains(read(), "10.20.0.103 git.example") {
		t.Fatalf("没写：%q", read())
	}
	s.apply(context.Background(), parse(``))
	if !strings.Contains(read(), "10.20.0.103 git.example") {
		t.Fatalf("没有 hosts 这一项也动了：%q", read())
	}
	s.apply(context.Background(), parse(`,"hosts":{}`))
	if read() != "127.0.0.1 localhost\n" {
		t.Fatalf("空表没清掉：%q", read())
	}
}

// 在家一层（Z11b）：同名盖过档案的 hosts，出门交 nil 回到档案的地址，文件和在家之前一字不差。
func TestSystemHomeLayer(t *testing.T) {
	hosts := filepath.Join(t.TempDir(), "hosts")
	os.WriteFile(hosts, []byte("127.0.0.1 localhost\n"), 0o644)
	c := Defaults()
	c.HostsFile, c.HooksDir = hosts, ""
	f := false
	c.Blackhole = &f
	s := newSystem(c, "n1", nil, func(string) {})
	p, err := profile.Parse([]byte(`{"schema":1,"node":"n1","awg":{"allowed_ips":["10.20.0.0/24"],"endpoints":[{"profile":"main","host":"h","port":1}]},` +
		`"probe":{"target":"10.20.0.1"},"hosts":{"git.example.net":"10.20.0.103","nas.example.net":"10.20.0.103"}}`))
	if err != nil {
		t.Fatal(err)
	}
	s.apply(context.Background(), p)
	read := func() string { b, _ := os.ReadFile(hosts); return string(b) }
	away := read()
	if err := s.setHome(map[string]string{"git.example.net": "192.168.0.101", "hub.example.net": "192.168.0.105"}); err != nil {
		t.Fatal(err)
	}
	got := read()
	for _, want := range []string{"192.168.0.101 git.example.net", "192.168.0.105 hub.example.net", "10.20.0.103 nas.example.net"} {
		if !strings.Contains(got, want) {
			t.Fatalf("在家时少了 %q：%q", want, got)
		}
	}
	if strings.Contains(got, "10.20.0.103 git.example.net") {
		t.Fatalf("同名要盖过档案的：%q", got)
	}
	s.setHome(nil)
	if read() != away {
		t.Fatalf("出门要回到档案的地址：%q", read())
	}
}

func TestHomeConfig(t *testing.T) {
	c := Defaults()
	if !c.HomeOn() || homeOff(c) != "" || c.HomeStatePath() != "/var/lib/moonsage/home.json" {
		t.Fatalf("默认开着：%+v", c)
	}
	p := filepath.Join(t.TempDir(), "c.json")
	os.WriteFile(p, []byte(`{"home_lan": false}`), 0o600)
	if c, err := LoadConfig(p); err != nil || c.HomeOn() || !strings.Contains(homeOff(c), "home_lan") {
		t.Fatalf("关掉：%v %+v", err, c)
	}
	c.HostsFile = ""
	if !strings.Contains(homeOff(c), "hosts_file") {
		t.Fatal("hosts_file 关了改不了解析")
	}
}
