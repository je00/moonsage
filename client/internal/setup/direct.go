package setup

import "encoding/json"

// withDirectOff 往 import 写的 moonsaged.json 里加 "direct": false（moonsage import --no-direct，90）：
// 只加这一项，别的照 daemonConfig 写的。配置只写和默认不同的几项，所以默认开时不写这个键。
func withDirectOff(cfg []byte) ([]byte, error) {
	m := map[string]any{}
	if err := json.Unmarshal(cfg, &m); err != nil {
		return nil, err
	}
	m["direct"] = false
	b, err := json.MarshalIndent(m, "", "  ")
	return append(b, '\n'), err
}
