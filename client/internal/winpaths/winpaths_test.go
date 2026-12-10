package winpaths

import (
	"strings"
	"testing"
)

var l = Layout{ProgramData: `C:\ProgramData`, ProgramFiles: `C:\Program Files\`, System: `C:\Windows\System32`}

// WK4：算出的路径都在 ProgramData、Program Files（或 System32 的 hosts）下，拼得对。
func TestLayout(t *testing.T) {
	want := map[string]string{
		l.Data():      `C:\ProgramData\MoonSage`,
		l.Etc():       `C:\ProgramData\MoonSage\etc`,
		l.AWGDir():    `C:\ProgramData\MoonSage\etc\awg`,
		l.State():     `C:\ProgramData\MoonSage\state`,
		l.Service():   `C:\Program Files\MoonSage\service`,
		l.Moonsaged(): `C:\Program Files\MoonSage\service\moonsaged.exe`,
		l.Moonsage():  `C:\Program Files\MoonSage\service\moonsage.exe`,
		l.Wstunnel():  `C:\Program Files\MoonSage\service\wstunnel.exe`,
		l.Hosts():     `C:\Windows\System32\drivers\etc\hosts`,
	}
	for got, w := range want {
		if got != w {
			t.Errorf("得 %s，要 %s", got, w)
		}
	}
	for _, p := range []string{l.Etc(), l.AWGDir(), l.State()} {
		if !Under(p, l.ProgramData) {
			t.Errorf("%s 不在 ProgramData 下", p)
		}
	}
	for _, p := range []string{l.Moonsaged(), l.Moonsage(), l.Wstunnel()} {
		if !Under(p, `C:\Program Files`) {
			t.Errorf("%s 不在 Program Files 下", p)
		}
	}
	if !strings.HasPrefix(Pipe, `\\.\pipe\ProtectedPrefix\Administrators\`) {
		t.Fatal(Pipe)
	}
}

// WK4：例外表只许放在 Etc 这一层；绕前缀的拼法都不算。
func TestDirectlyIn(t *testing.T) {
	etc := l.Etc()
	cases := map[string]bool{
		etc + `\killswitch-allow.conf`:                  true,
		strings.ToUpper(etc) + `\killswitch-allow.conf`: true, // 不分大小写
		etc + `\awg\x.conf`:                             false,
		etc:                                             false,
		etc + `\`:                                       false,
		etc + `\..\state\x.conf`:                        false,
		etc + `\.\x.conf`:                               false,
		`C:\ProgramData\MoonSage\etcx\killswitch-allow.conf`: false,
		`\\?\` + etc + `\killswitch-allow.conf`:              false,
		`\\server\share\MoonSage\etc\x.conf`:                 false,
		`C:/ProgramData/MoonSage/etc/killswitch-allow.conf`:  false,
		`D:\ProgramData\MoonSage\etc\killswitch-allow.conf`:  false,
		`C:\Users\x\AppData\Local\killswitch-allow.conf`:     false,
	}
	for p, want := range cases {
		if got := DirectlyIn(p, etc); got != want {
			t.Errorf("DirectlyIn(%q)=%v，要 %v", p, got, want)
		}
	}
}

// Under：..、. 段能把前缀比较绕出去，一律不算。
func TestUnderDotDot(t *testing.T) {
	if Under(l.Etc()+`\..\..\..\Windows\System32\x.dll`, l.ProgramData) {
		t.Error(".. 绕出 ProgramData 也算在下面了")
	}
	if Under(l.Data()+`\.\etc`, l.ProgramData) {
		t.Error(". 段也算了")
	}
	if !Under(l.Etc(), l.ProgramData) {
		t.Error("etc 不在 ProgramData 下")
	}
}
