# TCP 拆分中转与 AWG 443 重定向

## 2026-10-24 修订：TCP 中转下线

TCP 中转（`tcp-split`）整个下线，由公网隧道（wstunnel，[ADR 0006](0006-wstunnel-awg-udp-relay.md)）替代。下面的正文是当时的决策记录，保留不改。

- **原因**：线上只有盒子（`10.20.0.150`）在用中转，而盒子的 AWG 本身就跑在公网隧道 wstunnel 的 awg 通道里：wstunnel 出问题时盒子的 AWG 跟着断，经 AWG 的中转也就用不了，并不能给隧道兜底，留着它只是多一条要维护、要排查的路。AWG 设备之间互相访问，用 AWG 权限直连即可，不需要在 VPS 上再转一道。
- **影响**：「内网访问」页（[ADR 0008](0008-network-access-entry.md)）只剩公网隧道一条路；「TCP 中转」页面、`network.tcp_split.*` 动作和 `network tcp-split` 命令都已删除，旧地址 `/network/tcp-split/` 转到「内网访问」页。任务库里的历史中转任务保留，照常可读（标题显示为“TCP 中转规则”，“返回”指向「内网访问」）。防火墙的 `awg_tcp_ports` 集合和带归属（owner）的自定义端口机制保留，不随中转删除。线上撤除步骤见 [operations.md](../operations.md)「TCP 拆分中转（tcp-split，已下线）」。

VPS（`10.20.0.1`）需要把共享主机 `10.20.0.150` 访问 NAS（`10.20.0.10`）上内网 Web/Git 服务的 TCP 流量拆成两段：客户端 → VPS 一段、VPS → NAS 一段，各自独立做拥塞控制和重传，避免单条长路径在丢包时的吞吐塌陷。功能名为 `tcp-split`。

## 决策

- **数据面使用 socat 模板单元**：每条规则一个 `server-kit-tcp-split@<id>.service`，`socat -b <buffer> -t 30 TCP4-LISTEN:<port>,bind=10.20.0.1,fork,max-children=N[,range=<唯一来源>] TCP4:<上游>:<端口>,nodelay,keepalive`。只监听 AWG 服务端地址，不解 TLS；`DynamicUser`、`IPAddressDeny=any` 加按规则生成的 `IPAddressAllow`（来源网段 + 上游 /32）、内存/任务/文件句柄上限，`Restart=always`。
- **规则事实**保存在 root-only `/etc/server-kit/tcp-split.json`（schema 1，最多 16 条），派生 `/etc/server-kit/tcp-split.d/<id>.env` 和单元 drop-in。上游必须是 `peers.tsv` 中登记的 AWG 节点；监听端口 1024–65535 且不能与现有监听、其他规则、443 重定向目标冲突；来源默认只有 `10.20.0.150/32`，每条规则最多 8 个 AWG 网段内 IPv4 网段。
- **防火墙**沿用自定义端口机制，只在 `awg_tcp_ports` 放行监听端口，并以 `tcp-split:<id>` 记录归属；防火墙页和 `firewall.port.change` 拒绝修改有归属的端口，`tcp-split` 也不会动手工端口。端口事实（ports.json）登记监听，但不把它渲染进基础集合，避免双重来源。
- **普通规则变更**（新增/修改/启用/停用/删除）是 `network.tcp_split.*` 任务，等级 `CONFIRMATION`，需要 `SERVER_KIT_NETWORK_WRITES=1`。预览绑定配置 revision 与 NAT 状态的事实摘要；执行时任一步失败（单元未进入监听、防火墙核验失败）会恢复变更前的配置、单元与防火墙元素。
- **443 重定向单独做成安全事务 `tcp_split_nat`**（`HIGH_RISK` + `ROLLBACK`），而不是普通规则的一个开关：它在独立的 `table ip server_kit_tcp_split_nat` 中写一条 `iifname "awg0" ip daddr 10.20.0.1 tcp dport 443 redirect to :4443`，影响面是所有 AWG 节点访问 VPS 443/TCP 的流量。应用后进入 300 秒回滚窗口（`systemd-run` 计时器兜底），必须从另一条独立会话确认；确认启用时才 `enable server-kit-tcp-split-nat.service` 并写入事实配置，开机由该单元恢复；开机时若存在未确认事务按“自动回滚”处理。代理单元模板默认 `SERVER_KIT_HIGH_RISK_WRITES=0`，此时网页只能预览，由 root 在 CLI 显式带开关执行；主机若已通过 drop-in 打开该开关，网页安全事务页即可直接应用与确认（仍需独立会话确认）。
- 独立表不触碰 `inet server_kit_filter`、`inet server_kit_amneziawg_filter` 和 AWG 自身 NAT；紧急情况下 `nft delete table ip server_kit_tcp_split_nat` 即完全撤销重定向。

## 考虑过的方案

- **方案 A：直接让 socat 监听 10.20.0.1:443**：与 VLESS 的 `0.0.0.0:443` 冲突，且会把高风险的端口抢占和普通规则耦合。
- **把重定向并入 server_kit_filter 或 AWG 的 nat 表**：这些表由其他脚本整体重写，`flush`/重建会让重定向随之丢失或互相覆盖，回滚边界也不清楚。
- **用 nginx stream / haproxy / 内核 IPVS**：额外守护进程和配置面，功能上 socat 已够用（纯 TCP、每规则独立进程、半关闭语义正确）。
- **普通规则也按 ROLLBACK 级处理**：规则只在 AWG 内网地址新增监听和防火墙元素，不改变既有入口；失败自动恢复已足够，回滚窗口反而增加操作负担。

## 后果

- 修改、停用、删除规则以及 `server-kit update-web` 期间该规则上的现有 TCP 连接会中断；Git 客户端需要重试。
- 443 重定向开启后，**所有** AWG 节点访问 `10.20.0.1:443/TCP` 都会被导向 4443；不在该规则来源列表里的节点会被拒绝（此前这条路径到达的是本机 VLESS 监听）。
- 防火墙未运行时规则仍监听，但不登记防火墙元素；重新启用防火墙后执行 `network tcp-split reconcile` 补齐。
- 验证：单元测试使用假系统覆盖变更/失败恢复/事务；`tests/test_tcp_split_nft.sh` 在 `unshare --net` 内加载真实 nft 规则；`tests/test_tcp_split_netns.sh` 在三个 netns 中运行真实 socat，校验 48 MiB 双向 sha256、半关闭、来源拒绝和并发。
