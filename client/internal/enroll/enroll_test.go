package enroll

import (
	"bytes"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"flag"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

const testPanel = "http://10.20.0.1:9080"

var update = flag.Bool("update", false, "重写 testdata 里的样本")

// seq 是确定的「随机数」：测试里每次生成都一样（样本、跨语言核对要用）。
type seq byte

func (s *seq) Read(p []byte) (int, error) {
	for i := range p {
		p[i] = byte(*s)
		*s++
	}
	return len(p), nil
}

func b64(b []byte) string { return base64.StdEncoding.EncodeToString(b) }

func mustHex(t *testing.T, s string) []byte {
	t.Helper()
	b, err := hex.DecodeString(s)
	if err != nil {
		t.Fatal(err)
	}
	return b
}

// 题 1：私钥照 wg genkey 钳位，公钥由私钥算得出（RFC 7748 6.1 的 Alice）；两次生成不一样。
func TestKeys(t *testing.T) {
	alicePriv := mustHex(t, "77076d0a7318a57d3c16c17251b26645df4c2f87ebc0992ab177fba51db92c2a")
	alicePub := mustHex(t, "8520f0098930a754748b7ddcb43ef75a0dbf3a0d26381af4eba4a98eaa9b4e6a")
	if got, err := PublicKey(b64(alicePriv)); err != nil || got != b64(alicePub) {
		t.Fatalf("RFC 7748 的 Alice：%s %v", got, err)
	}
	if _, err := PublicKey("不是钥匙"); err == nil {
		t.Fatal("坏私钥没报错")
	}

	var s seq
	k, err := NewKeys(&s)
	if err != nil {
		t.Fatal(err)
	}
	priv, _ := base64.StdEncoding.DecodeString(k.Private)
	if len(priv) != 32 || priv[0]&7 != 0 || priv[31]&0x80 != 0 || priv[31]&0x40 == 0 {
		t.Fatalf("私钥没钳位：%x", priv)
	}
	if pub, _ := PublicKey(k.Private); pub != k.Public {
		t.Fatal("公钥不是由私钥算的")
	}
	if psk, _ := base64.StdEncoding.DecodeString(k.PSK); len(psk) != 32 {
		t.Fatalf("预共享密钥 %d 字节", len(psk))
	}
	k2, _ := NewKeys(&s)
	if k2.Private == k.Private || k2.PSK == k.PSK || k2.PSK == k.Private {
		t.Fatal("两次生成一样")
	}

	tok, err := NewToken(&s)
	if err != nil || len(tok) != 64 || strings.ToLower(tok) != tok {
		t.Fatalf("令牌 %q %v", tok, err)
	}
	if _, err := hex.DecodeString(tok); err != nil {
		t.Fatal("令牌不是十六进制")
	}
	if tok2, _ := NewToken(&s); tok2 == tok {
		t.Fatal("两次令牌一样")
	}
}

// 题 3：指纹是公钥 32 字节 sha256 的前 16 位十六进制（同 control_plane/core.py）；Python 那头用样本再核一遍。
func TestFingerprint(t *testing.T) {
	raw := bytes.Repeat([]byte{1}, 32)
	sum := sha256.Sum256(raw)
	if got := Fingerprint(b64(raw)); got != hex.EncodeToString(sum[:])[:16] {
		t.Fatal(got)
	}
	if Fingerprint("坏的") != "" {
		t.Fatal("坏公钥给出了指纹")
	}
}

// 题 2：登记码恰好五个键、照这个顺序，base64url 不带填充；二维码内容里没有私钥（两种写法都搜）。
func TestCode(t *testing.T) {
	var s seq
	k, _ := NewKeys(&s)
	tok, _ := NewToken(&s)
	code := Code("new-mac", k.Public, k.PSK, tok)
	if strings.ContainsAny(code, "=+/") {
		t.Fatalf("不是不带填充的 base64url：%s", code)
	}
	raw, err := base64.RawURLEncoding.DecodeString(code)
	if err != nil {
		t.Fatal(err)
	}
	want := `{"format":"moonsage-device-v1","name":"new-mac","public_key":"` + k.Public + `","preshared_key":"` + k.PSK +
		`","profile_token":"` + tok + `"}`
	if string(raw) != want {
		t.Fatalf("登记码解开：\n%s\n要：\n%s", raw, want)
	}
	url := ApproveURL("http://10.20.0.1:9080/", code)
	if url != "http://10.20.0.1:9080/network/devices/approve/#"+code {
		t.Fatal(url)
	}
	if got := ApproveURL("", code); got != "" {
		t.Fatal("无面板时控制口不给批准页链接")
	}
	priv, _ := base64.StdEncoding.DecodeString(k.Private)
	for _, secret := range []string{k.Private, hex.EncodeToString(priv), base64.RawURLEncoding.EncodeToString(priv)} {
		if strings.Contains(url, secret) || strings.Contains(string(raw), secret) {
			t.Fatal("二维码内容里有私钥")
		}
	}
}

func TestProfileURL(t *testing.T) {
	if got := ProfileURL("www.moonsage.test", strings.Repeat("a", 64)); got != "https://www.moonsage.test/"+strings.Repeat("a", 64)+"/moonsage-enroll.json" {
		t.Fatal(got)
	}
}

// 第一节 6、决定 2：设备名照服务端节点名规则，前门照主机名规则，面板只认 http(s)://主机[:端口]；不合就拒，不转义。
func TestChecks(t *testing.T) {
	evil := []string{"a'b", `a"b`, `a\b`, "a$(id)", "a`id`", "a\nb", "a;b", "a b", "a‘b", "a’b", "a“b", "a|b", "", "a\x00b"}
	for _, ok := range []string{"mac", "Alice-MacBook.local", "a_b-c.d", strings.Repeat("a", 64), "9x"} {
		if err := CheckName(ok); err != nil {
			t.Errorf("设备名 %q：%v", ok, err)
		}
	}
	for _, bad := range append(evil, "-a", ".a", strings.Repeat("a", 65), "中文", "../x") {
		if CheckName(bad) == nil {
			t.Errorf("设备名 %q 该拒", bad)
		}
	}
	for _, ok := range []string{"door.example.com", "www.moonsage.test", "door.moonsage.test:8443", "127.0.0.1:44321", "203.0.113.5:8444", "localhost"} {
		if err := CheckFront(ok); err != nil {
			t.Errorf("前门 %q：%v", ok, err)
		}
	}
	for _, bad := range append(evil, "https://door.example.com", "door.example.com/x", "DOOR.EXAMPLE.COM", "-a.top", "a..top",
		"a.top:", "a.top:0", "a.top:99999", "a.top:1x", "user@a.top", strings.Repeat("a", 64)+".top") {
		if CheckFront(bad) == nil {
			t.Errorf("前门 %q 该拒", bad)
		}
	}
	for _, ok := range []string{"", "http://10.20.0.1:9080", "https://panel.moonsage.test", "http://10.20.0.1:9080/", "http://localhost:19080"} {
		if err := CheckPanel(ok); err != nil {
			t.Errorf("面板 %q：%v", ok, err)
		}
	}
	for _, bad := range append(evil, "10.20.0.1:9080", "ftp://10.20.0.1", "http://10.20.0.1:9080/network", "http://u@10.20.0.1",
		"http://10.20.0.1:9080?x=1", "http://10.20.0.1:9080#x", "javascript:alert(1)", "http://", "http://a b") {
		if bad != "" && CheckPanel(bad) == nil {
			t.Errorf("面板 %q 该拒", bad)
		}
	}
}

func TestDefaultName(t *testing.T) {
	for in, want := range map[string]string{
		"Alices-MacBook-Pro":    "Alices-MacBook-Pro",
		"Alice's MacBook Pro":   "Alice-s-MacBook-Pro",
		"mac.local":             "mac.local",
		"-x":                    "x",
		"中文名":                   "moonsage-device",
		"":                      "moonsage-device",
		strings.Repeat("a", 70): strings.Repeat("a", 64),
	} {
		got := DefaultName(in)
		if got != want || CheckName(got) != nil {
			t.Errorf("%q → %q，要 %q", in, got, want)
		}
	}
}

// Sample 是给服务端 Python 测试（tests/test_bootstrap.py）读的样本：Go 编、Python 解，两边对得上。只用测试值。
type Sample struct {
	Name, PublicKey, PresharedKey, ProfileToken, Panel, Code, URL, Fingerprint string
}

func TestDeviceCodeSample(t *testing.T) {
	var s seq
	k, _ := NewKeys(&s)
	tok, _ := NewToken(&s)
	code := Code("z8e-sample", k.Public, k.PSK, tok)
	got := Sample{Name: "z8e-sample", PublicKey: k.Public, PresharedKey: k.PSK, ProfileToken: tok, Panel: testPanel,
		Code: code, URL: ApproveURL(testPanel, code), Fingerprint: Fingerprint(k.Public)}
	b, _ := json.MarshalIndent(got, "", "  ")
	b = append(b, '\n')
	path := filepath.Join("testdata", "device-code.json")
	if *update {
		os.MkdirAll("testdata", 0o755)
		if err := os.WriteFile(path, b, 0o644); err != nil {
			t.Fatal(err)
		}
	}
	want, err := os.ReadFile(path)
	if err != nil || !bytes.Equal(want, b) {
		t.Fatalf("样本和 %s 不一样（-update 重出）：\n%s", path, b)
	}
}
