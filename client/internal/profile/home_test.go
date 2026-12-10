package profile

import (
	"encoding/json"
	"strings"
	"testing"
)

// sampleHome 照服务端 resolve + build_profile 的样子（设计 7.1；MAC 用文档保留段）。
func sampleHome() map[string]any {
	return map[string]any{
		"networks": []any{map[string]any{
			"name": "家里", "cidr": "192.168.0.0/24", "gateway": "192.168.0.1", "gateway_mac": "00:00:5e:00:53:01",
			"anchor": map[string]any{"host": "git.example.net", "address": "192.168.0.101", "port": 443},
			"names":  map[string]any{"git.example.net": "192.168.0.101", "hub.example.net": "192.168.0.105"},
		}},
		"register": "http://10.99.0.1:9081/client/v1/home/gateway",
	}
}

func withHome(home any) []byte {
	var m map[string]any
	json.Unmarshal(sample("https://x/y", 443), &m)
	m["home"] = home
	b, _ := json.Marshal(m)
	return b
}

func TestHomeParsed(t *testing.T) {
	p, err := Parse(withHome(sampleHome()))
	if err != nil || p.Home == nil || p.HomeErr != "" {
		t.Fatalf("应该读到 home：%v %q", err, p.HomeErr)
	}
	n := p.Home.Networks[0]
	if n.MAC() != "00:00:5e:00:53:01" || n.Prefix().String() != "192.168.0.0/24" || n.GatewayAddr().String() != "192.168.0.1" ||
		n.Anchor.Host != "git.example.net" || n.Names["hub.example.net"] != "192.168.0.105" {
		t.Fatalf("读错了：%+v", n)
	}
	// 没登记 MAC：null
	h := sampleHome()
	h["networks"].([]any)[0].(map[string]any)["gateway_mac"] = nil
	if p, _ := Parse(withHome(h)); p.Home == nil || p.Home.Networks[0].MAC() != "" {
		t.Fatal("gateway_mac 为 null 时应该读成没登记")
	}
	// 没有 home：和以前一样
	if p, _ := Parse(sample("https://x/y", 443)); p.Home != nil || p.HomeErr != "" {
		t.Fatal("没有 home 段时不该有东西")
	}
}

// home 段读不懂：只当没有这一段、说明原因，整份档案照用（刷新不因此一直失败）。
func TestHomeBadIsIgnored(t *testing.T) {
	net0 := func(h map[string]any) map[string]any { return h["networks"].([]any)[0].(map[string]any) }
	bad := map[string]func(h map[string]any){
		"锚点不在名字里":    func(h map[string]any) { net0(h)["anchor"].(map[string]any)["host"] = "nas.example.net" },
		"锚点地址不是家里地址": func(h map[string]any) { net0(h)["anchor"].(map[string]any)["address"] = "192.168.0.105" },
		"网关不在网段":     func(h map[string]any) { net0(h)["gateway"] = "192.168.1.1" },
		"MAC 没规整":    func(h map[string]any) { net0(h)["gateway_mac"] = "0:0:5e:0:53:1" },
		"名字是通配":      func(h map[string]any) { net0(h)["names"].(map[string]any)["*.example.net"] = "192.168.0.101" },
		"家里地址出了网段":   func(h map[string]any) { net0(h)["names"].(map[string]any)["hub.example.net"] = "10.20.0.111" },
		"网段主机位不是 0":  func(h map[string]any) { net0(h)["cidr"] = "192.168.0.1/24" },
		"没有网络":       func(h map[string]any) { h["networks"] = []any{} },
		"报网关地址不对":    func(h map[string]any) { h["register"] = "ftp://x" },
		"端口不对":       func(h map[string]any) { net0(h)["anchor"].(map[string]any)["port"] = 0 },
		"类型不对":       func(h map[string]any) { h["networks"] = "家里" },
	}
	for name, f := range bad {
		h := sampleHome()
		f(h)
		p, err := Parse(withHome(h))
		if err != nil {
			t.Fatalf("%s：整份档案不该作废：%v", name, err)
		}
		if p.Home != nil || p.HomeErr == "" {
			t.Fatalf("%s：应该当没有 home 并说明原因", name)
		}
	}
}

func TestDiffHome(t *testing.T) {
	a, _ := Parse(sample("https://x/y", 443))
	b, _ := Parse(withHome(sampleHome()))
	if d := Diff(a, b); !strings.Contains(d, "在家直连") || strings.Contains(d, "下次切换线路") {
		t.Fatal(d)
	}
	if d := Diff(a, a); d != "（moonsaged 用到的部分没变）" {
		t.Fatal(d)
	}
}
