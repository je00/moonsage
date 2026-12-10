package daemon

import (
	"bufio"
	"os"
	"strings"
)

// defaultRoute 是默认路由的网卡和网关（/proc/net/route 里目的 00000000 的第一条）。
func defaultRoute() string {
	f, err := os.Open("/proc/net/route")
	if err != nil {
		return ""
	}
	defer f.Close()
	sc := bufio.NewScanner(f)
	for sc.Scan() {
		fs := strings.Fields(sc.Text())
		if len(fs) > 7 && fs[1] == "00000000" && fs[7] == "00000000" {
			return fs[0] + " " + fs[2]
		}
	}
	return ""
}
