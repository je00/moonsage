package asadmin

import "testing"

func TestOn(t *testing.T) {
	cases := map[string]string{
		"darwin":  "sudo /usr/local/libexec/moonsage/moonsage enroll --new",
		"linux":   "sudo moonsage enroll --new",
		"windows": "moonsage enroll --new（管理员终端里）",
	}
	for goos, want := range cases {
		if got := On(goos, "enroll --new"); got != want {
			t.Errorf("%s：%q，要 %q", goos, got, want)
		}
	}
}

func TestNeedOn(t *testing.T) {
	if got := NeedOn("windows"); got != "要管理员" {
		t.Fatalf("windows: %q", got)
	}
	if got := NeedOn("darwin"); got != "要 root" {
		t.Fatalf("darwin: %q", got)
	}
}
