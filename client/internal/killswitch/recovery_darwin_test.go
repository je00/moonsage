package killswitch

import (
	"strings"
	"testing"
	"time"
)

func TestGuardRecovery(t *testing.T) {
	for _, tc := range []struct {
		state  string
		active bool
	}{
		{"", false},
		{`{"enabled":true,"paused_until":"2026-01-01T00:05:00Z"}`, false},
		{`{"enabled":true,"paused_until":"2025-12-31T23:59:59Z"}`, true},
		{`{"enabled":true}`, true},
		{"corrupt", true},
	} {
		r := newRig(t, tc.state)
		r.sys.pfOn = false
		r.k.GuardRecovery(time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC), []Entry{{Domain: "203.0.113.10", Port: 443, Proto: "tcp"}})
		if !tc.active {
			if len(r.sys.calls) != 0 {
				t.Fatalf("unexpected pf changes: %v", r.sys.calls)
			}
			continue
		}
		if len(r.sys.calls) < 2 || r.sys.calls[0] != "load" || r.sys.calls[1] != "enable-pf" {
			t.Fatalf("pf enabled without the recovery rules: %v", r.sys.calls)
		}
		rules := r.sys.rules
		if !r.sys.pfOn || !strings.Contains(rules, "203.0.113.10") || !strings.Contains(rules, "10.99.0.0/24") || !strings.Contains(rules, "block return out quick all") || strings.Contains(rules, "user root") {
			t.Fatalf("unprotected recovery: %v, rules %s", r.sys.calls, rules)
		}
		state, corrupt := loadDisk(r.k.StatePath)
		if corrupt || !state.Enabled || len(state.Tokens) != 1 {
			t.Fatal("lost pf token")
		}
	}
}
