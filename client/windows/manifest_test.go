package windows

import (
	"strings"
	"testing"
)

func TestEmbeddedDLLHashes(t *testing.T) {
	for _, arch := range []string{"amd64", "arm64"} {
		hashes, err := DLLHashes(arch)
		if err != nil {
			t.Fatal(err)
		}
		for _, dll := range []string{"wintun.dll", "vcruntime140.dll"} {
			if len(hashes[dll]) == 0 {
				t.Errorf("missing %s for %s", dll, arch)
			}
			for _, hash := range hashes[dll] {
				if len(hash) != 64 || hash == strings.Repeat("0", 64) {
					t.Errorf("invalid %s hash for %s: %q", dll, arch, hash)
				}
			}
		}
	}
	if _, err := DLLHashes("386"); err == nil {
		t.Fatal("unknown architecture accepted")
	}
}
