# winipcfg（拷来的）

从 [wireguard-windows](https://git.zx2c4.com/wireguard-windows) 6ece77b 的 `tunnel/winipcfg` 原样拷来，许可是 MIT（各文件头的 SPDX 行，版权 WireGuard LLC）。改动只有：

- 每个文件加了 `//go:build windows`（原仓库整个只编 Windows，这里和 mac、Linux 的代码在一个模块里）；
- 不要 32 位那两份（只出 arm64、amd64）；不要 `winipcfg_test.go`（它真去改本机的地址、路由，要管理员），留了核结构体布局的 `types_test*.go`；
- `types.go` 过了 800 行，在 `RouteData` 那里拆成 `types_enum.go` 和 `types.go`，内容没改。

用它的地方：`internal/winnet`（网卡地址、路由、MTU）、`internal/homelan` 的 Windows 版（默认网关）。升级时照同样的办法从上游重拷，别在这里改。
