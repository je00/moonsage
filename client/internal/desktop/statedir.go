package desktop

import (
	"encoding/json"
	"errors"
	"os"
)

// StateDir 是 moonsaged.json 里的 state_dir，宽松地取：文件读得出、JSON 读得懂就用它的 state_dir（认不得的键、别的不合格的值
// 都不管）；没写用 def；文件不在用 def；读不出、读不懂用 def，并回一句提醒。--offline 和开机单元共用这一份（审查复看新低 1：
// 原来开机单元在 moonsaged 拒了配置时整份退回默认，改过 state_dir 的机器上就找不到状态文件、不加表，--offline 却写改过的那个）。
func StateDir(cfgPath, def string) (string, string) {
	b, err := os.ReadFile(cfgPath)
	if errors.Is(err, os.ErrNotExist) {
		return def, ""
	}
	var cfg struct {
		StateDir string `json:"state_dir"`
	}
	if err != nil || json.Unmarshal(b, &cfg) != nil {
		return def, cfgPath + " 读不懂：断网保护的状态照默认位置 " + def + " 找"
	}
	if cfg.StateDir == "" {
		return def, ""
	}
	return cfg.StateDir, ""
}
