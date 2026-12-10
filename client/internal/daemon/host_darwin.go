package daemon

import (
	"context"
	"os/exec"
	"strings"
	"time"
)

// hostsChanged：hosts 那一段改了以后刷 macOS 的 DNS 缓存，不刷的话改过的名字要等缓存过期才生效。
func hostsChanged(log func(string)) func() {
	return func() {
		for _, c := range [][]string{{"dscacheutil", "-flushcache"}, {"killall", "-HUP", "mDNSResponder"}} {
			ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
			out, err := exec.CommandContext(ctx, c[0], c[1:]...).CombinedOutput()
			cancel()
			if err != nil {
				log("刷 DNS 缓存失败（" + strings.Join(c, " ") + "：" + strings.TrimSpace(string(out)) + " " + err.Error() + "），改过的名字要等缓存过期才生效")
			}
		}
	}
}
