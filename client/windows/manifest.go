// Package windows exposes the DLL digests compiled into the Windows installer.
package windows

import (
	"crypto/sha256"
	_ "embed"
	"encoding/hex"
	"encoding/json"
	"fmt"
)

//go:embed vcruntime.json
var vcruntimeManifest []byte

//go:embed wintun.json
var wintunManifest []byte

// DLLHashes returns the approved DLL digests for an installer architecture.
func DLLHashes(arch string) (map[string][]string, error) {
	hashes := make(map[string][]string, 2)
	for name, raw := range map[string][]byte{"vcruntime140.dll": vcruntimeManifest, "wintun.dll": wintunManifest} {
		var m struct {
			Schema int                 `json:"schema_version"`
			Binary map[string][]string `json:"binary_sha256"`
		}
		if err := json.Unmarshal(raw, &m); err != nil {
			return nil, fmt.Errorf("读不了内嵌的 %s 清单：%w", name, err)
		}
		if m.Schema != 1 || len(m.Binary[arch]) == 0 {
			return nil, fmt.Errorf("内嵌的 %s 清单版本不支持或没有 %s 架构的哈希", name, arch)
		}
		for _, sum := range m.Binary[arch] {
			if b, err := hex.DecodeString(sum); err != nil || len(b) != sha256.Size {
				return nil, fmt.Errorf("内嵌的 %s 清单有无效的 %s 哈希", name, arch)
			}
		}
		hashes[name] = m.Binary[arch]
	}
	return hashes, nil
}
