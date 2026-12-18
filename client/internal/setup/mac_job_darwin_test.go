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
		"state = running\nlast exit code = (never exited)":         false,
		"state = not running\nlast exit code = (never exited)":     false,
		"state = waiting\nlast exit code = 2":                      false,
		"state = not running\nlast exit code = 0":                  true,
		"state = not running\nlast terminating signal = Killed: 9": true,
	} {
		if macJobExited(state) != want {
			t.Errorf("unexpected outcome for %q", state)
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
