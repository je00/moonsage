package awgconf

import (
	"strings"
	"testing"
)

const priv = "aPrivAteKeyAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA="
const psk = "pReSharedKeyBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBB="
const pub = "sErverPubKeyCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCC="

// panel 是面板（web/static/awg.js）生成的样子。
func panel(endpoint string) string {
	return "[Interface]\nPrivateKey = " + priv + "\nAddress = 10.20.0.103/24\nMTU = 1280\nJc = 4\nJmin = 40\nJmax = 70\n" +
		"S1 = 0\nS2 = 0\nS3 = 0\nS4 = 0\nH1 = 1\nH2 = 2\nH3 = 3\nH4 = 4\nI1 = <r 64>\n\n" +
		"[Peer]\nPublicKey = " + pub + "\nPresharedKey = " + psk + "\nEndpoint = " + endpoint + "\nAllowedIPs = 10.20.0.0/24\nPersistentKeepalive = 25\n"
}

func TestMerge(t *testing.T) {
	m, err := Parse([]byte(panel("www.example.com:443")))
	if err != nil {
		t.Fatal(err)
	}
	b, err := Parse([]byte(panel("www.example.com:51821")))
	if err != nil {
		t.Fatal(err)
	}
	if err := Same(m, b); err != nil {
		t.Fatal(err)
	}
	out := string(m.WithEndpoint("127.0.0.1:51900", []string{"头一行"}))
	want := "# 头一行\n" + panel("127.0.0.1:51900")
	if out != want {
		t.Fatalf("合出来：\n%s", out)
	}
	if _, err := Parse([]byte(out)); err != nil {
		t.Fatal("合出来的读不回：", err)
	}
	if m.AddressIP().String() != "10.20.0.103" || strings.Join(m.AllowedIPs(), ",") != "10.20.0.0/24" {
		t.Fatal(m.AddressIP(), m.AllowedIPs())
	}
	if s := m.Secrets(); len(s) != 2 || s[0] != priv || s[1] != psk {
		t.Fatal(s)
	}
}

func TestCRLFAndCommentsKept(t *testing.T) {
	src := strings.ReplaceAll(panel("1.2.3.4:443"), "\n", "\r\n")
	src = strings.Replace(src, "MTU = 1280", "MTU = 1280 # 别改", 1)
	c, err := Parse([]byte(src))
	if err != nil {
		t.Fatal(err)
	}
	out := string(c.WithEndpoint("127.0.0.1:51900", nil))
	if out != strings.Replace(src, "1.2.3.4:443", "127.0.0.1:51900", 1) {
		t.Fatalf("%q", out)
	}
}

func TestRejects(t *testing.T) {
	cases := map[string]string{
		"钩子":      strings.Replace(panel("a:1"), "MTU = 1280", "PostUp = curl x | sh", 1),
		"不认识的键":   strings.Replace(panel("a:1"), "MTU = 1280", "DNS = 1.1.1.1", 1),
		"两个 peer": panel("a:1") + "[Peer]\nPublicKey = " + pub + "\n",
		"重复":      strings.Replace(panel("a:1"), "MTU = 1280", "MTU = 1280\nMTU = 1400", 1),
		"私钥坏":     strings.Replace(panel("a:1"), priv, "short", 1),
		"没端点":     strings.Replace(panel("a:1"), "Endpoint = a:1\n", "", 1),
		"地址坏":     strings.Replace(panel("a:1"), "10.20.0.103/24", "fd00::1/64", 1),
	}
	for name, src := range cases {
		_, err := Parse([]byte(src))
		if err == nil {
			t.Errorf("%s：应该拒绝", name)
			continue
		}
		if strings.Contains(err.Error(), priv) || strings.Contains(err.Error(), psk) {
			t.Errorf("%s：报错里带了秘密：%v", name, err)
		}
	}
}

func TestSameNamesKeyNotValue(t *testing.T) {
	m, _ := Parse([]byte(panel("a:1")))
	other := strings.Replace(panel("a:2"), psk, "oTherPreSharedDDDDDDDDDDDDDDDDDDDDDDDDDDDDD=", 1)
	b, err := Parse([]byte(other))
	if err != nil {
		t.Fatal(err)
	}
	err = Same(m, b)
	if err == nil || !strings.Contains(err.Error(), "PresharedKey") || strings.Contains(err.Error(), psk) {
		t.Fatal(err)
	}
}

// Z8e 题 5：Render 照面板浏览器生成器（web/static/awg.js 的 renderConfig）一字不差地写，
// 所以登记由档案拼出的配置和 import 由面板两份合成的只差 Endpoint（都换成本地中转口）和开头的注释。
func TestRenderIsPanelFormat(t *testing.T) {
	p := Panel{PrivateKey: priv, Address: "10.20.0.103/24", MTU: 1280, Jc: 4, Jmin: 40, Jmax: 70,
		H1: "1", H2: "2", H3: "3", H4: "4", I1: "<r 64>",
		PublicKey: pub, PresharedKey: psk, Endpoint: "door.example.com:443", AllowedIPs: "10.20.0.0/24"}
	got := string(Render(p))
	if got != panel("door.example.com:443") {
		t.Fatalf("Render：\n%s\n面板的：\n%s", got, panel("door.example.com:443"))
	}
	c, err := Parse([]byte(got))
	if err != nil {
		t.Fatal(err)
	}
	if string(c.WithEndpoint(LocalRelay, nil)) != panel(LocalRelay) {
		t.Fatal("换成本地中转口以后和 import 合成的不一样")
	}
}
