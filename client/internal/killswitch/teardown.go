package killswitch

import (
	"context"
	"strings"
)

// Run 跑一条命令（setup 给真的 exec，测试给假的）。
type Run func(ctx context.Context, name string, args ...string) ([]byte, error)

// Teardown 撤掉断网保护留下的（卸载时）：自己 anchor 里的规则和表，状态文件里记着的自己拿的 pf 令牌。
// 不用 -F all：带 -a 也会清全局的状态表。pf 有别人用就照开着（只还自己的令牌）。返回撤不掉的。
func Teardown(ctx context.Context, run Run, statePath string) (problems []string) {
	for _, what := range []string{"rules", "Tables"} {
		if out, err := run(ctx, "pfctl", "-q", "-a", Anchor, "-F", what); err != nil {
			problems = append(problems, "清 pf 的 "+Anchor+"（"+what+"）："+err.Error()+" "+string(out)+
				"（外网可能还断着：sudo pfctl -a "+Anchor+" -F "+what+" 手动撤）")
		}
	}
	for _, t := range Tokens(statePath) {
		// 「token invalid」：pf 那边早就作废了（重启过、被 pfctl -d 过），等于还过了
		if out, err := run(ctx, "pfctl", "-q", "-X", t); err != nil && !strings.Contains(string(out)+err.Error(), "token invalid") {
			problems = append(problems, "还 pf 的令牌 "+t+"："+err.Error()+" "+string(out))
		}
	}
	return problems
}
