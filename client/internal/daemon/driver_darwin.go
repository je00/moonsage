package daemon

import (
	"path/filepath"

	"moonsage/client/internal/awgemb"
	"moonsage/client/internal/awgext"
	"moonsage/client/internal/macnet"
	"moonsage/client/internal/setup"
)

// newDriver 挑 AWG 驱动：配置里有 awg_conf 用内嵌驱动（电脑版，Z8），没有用 awg-quick 管的网卡。
func newDriver(c Config, log func(string)) (AWG, error) {
	if c.AWGConf == "" {
		return &awgext.Driver{Iface: c.Interface, Quick: c.AWGQuick}, nil
	}
	// 黑洞台账放控制口那个目录（卸载照 Paths.Run 找它）：/var/run 重启就清，和黑洞路由一样长
	n := &macnet.Net{Run: macnet.Runner(awgext.Exec), Ledger: filepath.Join(filepath.Dir(c.Socket), macnet.LedgerName)}
	return &awgemb.Driver{Iface: setup.MacIface, Conf: c.AWGConf, Net: n, Log: log}, nil
}
