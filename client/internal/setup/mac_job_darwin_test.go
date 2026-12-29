package setup

import (
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
)

func TestMacPendingJob(t *testing.T) {
	for state, want := range map[string]bool{
		"\tstate = running\n\tlast exit code = (never exited)":         false,
		"\tstate = not running\n\tlast exit code = (never exited)":     false,
		"\tstate = waiting\n\tlast exit code = 2":                      false,
		"\tstate = not running\n\tlast exit code = 0":                  true,
		"\tstate = not running\n\tlast terminating signal = Killed: 9": true,
	} {
		if macJobExited(state) != want {
			t.Errorf("unexpected outcome for %q", state)
		}
	}
}

// Real output on macOS 26: each coalition prints its own state after the job's.
func TestMacJobIgnoresCoalitionState(t *testing.T) {
	b, err := os.ReadFile("testdata/launchctl-print-exited-macos26.txt")
	if err != nil {
		t.Fatal(err)
	}
	exited := string(b)
	const own = "\tstate = not running\n"
	const last = "\tlast exit code = 0\n"
	if strings.Count(exited, own) != 1 || strings.Count(exited, last) != 1 {
		t.Fatal("unexpected testdata")
	}
	for name, c := range map[string]struct {
		job  string
		want bool
	}{
		"exited":          {exited, true},
		"running":         {strings.Replace(exited, own, "\tstate = running\n", 1), false},
		"never ran":       {strings.Replace(exited, last, "\tlast exit code = (never exited)\n", 1), false},
		"trailing space":  {strings.Replace(exited, last, "\tlast exit code = (never exited) \r\n", 1), false},
		"no exit code":    {strings.Replace(exited, last, "", 1), false},
		"no own state":    {strings.Replace(exited, own, "", 1), false},
		"unknown state":   {strings.Replace(exited, own, "\tstate = \n", 1), false},
		"coalitions idle": {strings.ReplaceAll(strings.Replace(exited, own, "\tstate = running\n", 1), "state = active", "state = not running"), false},
		"only coalitions": {strings.ReplaceAll(strings.Replace(exited, own, "", 1), "state = active", "state = not running"), false},
		"empty":           {"", false},
	} {
		if got := macJobExited(c.job); got != c.want {
			t.Errorf("%s: got %v, want %v", name, got, c.want)
		}
	}
}

func TestMacFileACL(t *testing.T) {
	path := filepath.Join(t.TempDir(), "program")
	if err := os.WriteFile(path, nil, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := macNoACL(path); err != nil {
		t.Fatal(err)
	}
	if err := exec.Command("/bin/chmod", "+a", "everyone allow read", path).Run(); err != nil {
		t.Fatal(err)
	}
	if macNoACL(path) == nil {
		t.Fatal("reused a file with an access control list")
	}
}

func TestMacRecoveryPriority(t *testing.T) {
	job := string(macJobPlist("/private/dir", "recover"))
	if !strings.Contains(job, "<key>ProcessType</key><string>Interactive</string>") {
		t.Fatal("recovery must run with the same scheduling priority as moonsaged")
	}
}
