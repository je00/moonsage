package enroll

import (
	"strings"
	"testing"
	"unicode/utf8"

	"rsc.io/qr"
)

// lit 读回字符画：每个字符是上下两个点，亮的是「画出来的」那一半。
func lit(r rune) (top, bottom bool) {
	switch r {
	case '█':
		return true, true
	case '▀':
		return true, false
	case '▄':
		return false, true
	}
	return false, false
}

// 题 4：字符画和编码器出的点阵一致（四周留 2 个点的白边）；深色终端画白点，浅色终端画黑点。
func TestQRMatchesBitmap(t *testing.T) {
	content := ApproveURL(testPanel, strings.Repeat("A", 340))
	code, err := qr.Encode(content, qr.L)
	if err != nil {
		t.Fatal(err)
	}
	for _, light := range []bool{false, true} {
		art, err := QR(content, light)
		if err != nil {
			t.Fatal(err)
		}
		lines := strings.Split(strings.TrimRight(art, "\n"), "\n")
		n := code.Size + 2*quiet
		if len(lines) != (n+1)/2 {
			t.Fatalf("行数 %d，点阵 %d", len(lines), n)
		}
		for i, l := range lines {
			rs := []rune(l)
			if len(rs) != n {
				t.Fatalf("第 %d 行 %d 个字", i, len(rs))
			}
			for x, r := range rs {
				top, bottom := lit(r)
				for k, got := range []bool{top, bottom} {
					y := 2*i + k
					if y >= n {
						continue
					}
					black := x >= quiet && y >= quiet && x < quiet+code.Size && y < quiet+code.Size && code.Black(x-quiet, y-quiet)
					if want := black == light; got != want {
						t.Fatalf("light=%v (%d,%d)：画了 %v，点是黑 %v", light, x, y, got, black)
					}
				}
			}
		}
	}
}

// 题 4：默认面板地址、32 个字的设备名时，字符画不超过 80 列（终端常见的宽）；64 个字也画得出来。
func TestQRWidth(t *testing.T) {
	var s seq
	k, _ := NewKeys(&s)
	tok, _ := NewToken(&s)
	for _, n := range []int{8, 32, 64} {
		url := ApproveURL(testPanel, Code(strings.Repeat("n", n), k.Public, k.PSK, tok))
		art, err := QR(url, false)
		if err != nil {
			t.Fatal(n, err)
		}
		w := utf8.RuneCountInString(strings.SplitN(art, "\n", 2)[0])
		t.Logf("设备名 %d 个字：内容 %d 字符，字符画 %d 列", n, len(url), w)
		if n <= 32 && w > 80 {
			t.Errorf("设备名 %d 个字时字符画 %d 列，超过 80", n, w)
		}
	}
}

// 字符画下面印着登记码原文、面板地址、指纹，二维码扫不出来时照抄也行。
func TestBanner(t *testing.T) {
	var s seq
	st, err := NewState(&s, "new-mac", "www.moonsage.test", testPanel, "/etc/moonsage/awg/moonsage.conf", t0)
	if err != nil {
		t.Fatal(err)
	}
	out, err := Banner(st, false)
	if err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{st.Code(), testPanel + "/network/devices/approve/", st.Fingerprint(), "new-mac"} {
		if !strings.Contains(out, want) {
			t.Errorf("没印 %q：\n%s", want, out)
		}
	}
	if strings.Contains(out, st.PrivateKey) {
		t.Error("印出了私钥")
	}
}
