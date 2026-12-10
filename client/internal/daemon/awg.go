package daemon

import (
	"context"

	"moonsage/client/internal/awgext"
)

// AWG 是守护进程要的 AWG 驱动（设计 4.2）：读握手和字节、读改对端地址、重拉网卡、重启。
// 外挂驱动（awgext.Driver：系统的 awg、awg-quick）在有可用内核模块的 Linux 上用；
// 电脑版的内嵌驱动（amneziawg-go 在进程里建网卡）也实现这一组。
type AWG interface {
	// Read 读握手、收发字节、对端地址；网卡不在返回错误。
	Read(ctx context.Context) (awgext.Reading, error)
	// Endpoint 只读对端地址。
	Endpoint(ctx context.Context) (string, error)
	// SetEndpoint 改 VPS 那个 peer 的对端地址；newPort 时连本机监听端口一起换（随机）。
	SetEndpoint(ctx context.Context, ep string, newPort bool) error
	// Pull 重拉网卡；之后端口、对端地址回到配置里的样子，调用方按当前线路接上。
	Pull(ctx context.Context) error
	// Restart 是状态机的「重启 AWG」，比 Pull 重。
	Restart(ctx context.Context) error
	// Up 起网卡（守护进程起来时网卡不在就起）。
	Up(ctx context.Context) error
	// UpDesc、RestartDesc 是 Up、Restart 在这个驱动上做什么（日志里写）。
	UpDesc() string
	RestartDesc() string
}

var _ AWG = (*awgext.Driver)(nil)
