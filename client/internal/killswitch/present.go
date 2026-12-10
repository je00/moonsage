package killswitch

import (
	"sort"
	"strings"

	"moonsage/client/internal/wfp"
)

// presentStatic 是 Windows 上 5 秒一次的核对（winSys.Present）：我们子层里静态的那份（K 组）对不对。want 是上次加载成了的那份
// 的 Key（层、权重、名字、内容的指纹，排好序）；nil 是撤了。
//   - 加载着：要一条不差，少了、多了、指纹不同（条件、动作变了）都算不对，整份重加（审查 L3）；
//   - 撤了：看还有没有静态的（还有就再撤）。
//
// persistent 的（G、S 两组）不归这里管。
func presentStatic(got []wfp.Installed, want []string) bool {
	var keys []string
	for _, f := range got {
		if !f.Persistent {
			keys = append(keys, f.Key())
		}
	}
	if want == nil {
		return len(keys) > 0
	}
	sort.Strings(keys)
	return strings.Join(keys, "\n") == strings.Join(want, "\n")
}

// keys 是一份规则的 Key（排好序），加载成了以后记下，核对时比。
func keys(fs []wfp.Filter) []string {
	out := make([]string, 0, len(fs))
	for _, f := range fs {
		out = append(out, f.Key())
	}
	sort.Strings(out)
	return out
}
