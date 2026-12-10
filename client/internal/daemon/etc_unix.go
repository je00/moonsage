//go:build !windows

package daemon

import (
	"os"
	"path/filepath"
)

// etcDir 是配置目录（例外表只许放在这一层）。
func etcDir() string { return "/etc/moonsage" }

func allowFileOK(p string) bool { return filepath.Dir(p) == etcDir() }

func platformDefaults(*Config) {}

// defaultCoreNames 是认上网内核的默认名单。
var defaultCoreNames = []string{"verge-mihomo", "verge-mihomo-alpha"}

func readConfigFile(path string) ([]byte, error) { return os.ReadFile(path) }

func checkPlatform(Config) error { return nil }

// missingConfigOK：配置不在就全用默认。
const missingConfigOK = true
