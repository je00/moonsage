package daemon

import (
	"path/filepath"

	"moonsage/client/internal/awgemb"
	"moonsage/client/internal/awgext"
	"moonsage/client/internal/macnet"
)

// awg1Iface：macOS 上 utun 的号由系统挑（awg0 的号固定，钩子、断网保护按名字认它；awg1 的不用）。
const awg1Iface = "utun"

// awg1Net 用 macnet 配地址（同 awg0 的写法，Z13c 开工先测定：两个 utun 配同一个地址收发都对），不加路由。
func awg1Net(c Config) awgemb.PeersNet {
	return &macnet.Net{Run: macnet.Runner(awgext.Exec), Ledger: filepath.Join(filepath.Dir(c.Socket), macnet.LedgerName)}
}

// awg0Loose：macOS 没有 rp_filter（弱主机模型），两头不同步时两张 utun 本来都收。
func awg0Loose(Config, func(string)) func(bool) bool { return nil }
