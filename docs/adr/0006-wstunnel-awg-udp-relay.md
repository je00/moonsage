# AWG UDP over TCP（wstunnel）

部分 AmneziaWG 客户端所在网络封锁出站 UDP（仅允许 DNS/UDP 53 等）。需要在 VPS 上提供 **公网 TCP** 入口，用 [wstunnel](https://github.com/erebe/wstunnel) 将 WebSocket/TCP 流量转发到本机 `127.0.0.1:<AWG UDP ListenPort>`，客户端侧再用 wstunnel 把本地 UDP 接到 AWG。

## 决策

- **二进制**：固定版本与 sha256（`management/binaries/wstunnel-linux-amd64.json`），安装路径 `/opt/server-kit/bin/wstunnel`；启用时由 `SERVER_KIT_NETWORK_WRITES=1` 的变更流程校验并安装。
- **服务**：`server-kit-wstunnel.service`，`--restrict-to 127.0.0.1:<udp>` 与 `--restrict-http-upgrade-path-prefix`（路径密钥写在 `/etc/server-kit/wstunnel.path`，不入 git）。可选 TLS：`/etc/server-kit/wstunnel.d/tls.crt` / `tls.key`。单元**不得**使用 `IPAddressDeny=any`（会阻断公网入站）。
- **事实配置**：`/etc/server-kit/wstunnel.json`（启用、端口默认 **8443**（线上 8444）、TLS、是否已确认公网放行、通道）。保留端口见下方修订。
- **普通变更**（启用/停用/改端口）：`network.wstunnel.*` 任务，`CONFIRMATION`，需 `SERVER_KIT_NETWORK_WRITES=1`。
- **公网防火墙**：**独立表** `inet server_kit_wstunnel`（**不**修改、不触碰 `inet server_kit_filter` 运行态）。表内 `input` 链 priority **-10**、`policy accept`，集合 `wstunnel_public_tcp_ports` / `temporary_wstunnel_public_tcp_ports`，对公网接口 TCP 命中集合 **accept**。放行切换为安全事务 `wstunnel_firewall`（`HIGH_RISK` + 300s 回滚 + 独立会话确认）。开机恢复：`server-kit-wstunnel-firewall.service` / `network wstunnel firewall-restore` 按事实配置 idempotent 重建该表。
- **nft 语义（已核对 nft(8) / Netfilter wiki）**：同一 `input` hook 上按 priority 从小到大遍历 base chain。`server_kit_filter` 为 priority **10**、`policy drop`。在更早的 `server_kit_wstunnel`（priority **-10**）里对端口的 **accept 并非终局**：accept（含链默认 `policy accept` 的隐式 accept）只结束当前 base chain，**仍会进入** priority 更大的 `server_kit_filter`；若该 TCP 端口不在 filter 的 `public_tcp_ports` / `temporary_public_tcp_ports` 等放行集合中，仍会被 drop。`server_kit_filter` 模板与运行态**均无** meta mark 放行规则，故**不能**用「早链 set mark、filter 认 mark」绕过。结论：**仅靠独立表里的 accept，无法在不触碰 `inet server_kit_filter` 的前提下真正打开 wstunnel 公网 TCP**；若部署后外网仍连不上，需产品层另行约定（例如允许仅 `nft add element` 增补 filter 已有集合且禁止整表 reload，或一次性在 filter 增加 mark 规则——二者均超出本 ADR「零修改 filter」约束）。本实现仍用独立表承载 wstunnel 集合与事务 idempotent 收敛，与「不重载 filter 模板」的部署阻塞要求一致。

## 2026-10-24 修订：通道热加载、公网放行进主防火墙、客户端命令

以下几条改变了上面的决定，按实测结果改（测试 VPS：Lima Debian 12、真 systemd、wstunnel v11.0.0、真 `server_kit_filter`）。

- **通道写进 `--restrict-config` 限制文件，改通道不重启。** 服务端监视这个文件，原子替换后自动重新加载（实测：进程不变、重启次数 0，变更期间一条经隧道的 TCP 长连接和 AWG UDP 往返都 0 失败；坏文件会保留上一版）。限制文件放在 `/etc/server-kit/wstunnel.d/restrict/`，由 drop-in 的 `BindReadOnlyPaths` 只读挂进单元命名空间（`DynamicUser` 进不了 700 的 `/etc/server-kit`，挂目录而不是挂文件，原子替换后才看得到新文件）。路径密钥随之从进程命令行移进这个文件（以前 `ps` 能看到）。每条放行按协议、/32 目标和端口匹配，与旧的 `--restrict-to` 范围相同，另外 UDP/TCP 不再互通。lib 以日志里的“已重新加载”为准，看到加载失败就恢复上一版；等不到时不重启，报“未确认已生效”（`wstunnel_reload_unconfirmed`），新文件留着，由人决定。
  - 代价：升级后第一次改通道要重启一次。去掉的通道上已连着的不会被切断，只拒新连接——停用 AWG 通道时，正在跑的 VPN 要到客户端重连时才断，网页确认页照实说明。
- **公网放行两张表一起动。** 上面“nft 语义”一节的结论属实：只在独立表里 accept 过不了 `server_kit_filter`，线上 8444 当初是手工加进 `public_tcp_ports` 和 `firewall.nft` 的。现在照 SSH 换端口的做法：试运行时 `open-transaction-temporary` 在主防火墙临时放行（到时自动失效），确认时写事实后 `refresh-ports` + `firewall apply/confirm`，端口按端口清单进出 `firewall.nft`；确认失败恢复事实和两张表。停用服务时同样重算主防火墙。主防火墙没运行时只动自己的表。这放宽了本 ADR 原先“零修改 filter”的约束：不直接改 filter，但会经主防火墙自己的 apply/confirm 重建它。
- **客户端命令改用 `--http-upgrade-path-prefix`。** v10 起客户端不再从 URL 路径取前缀，旧命令（密钥写在 URL 里）服务端回 400。
- **客户端本地端口记在通道的 `local_port` 里**，按同协议去重、不越界；已在用的通道沿用旧算法得出的端口。旧算法让两条目标端口相同的通道撞在同一个本地端口上，客户端起不来、AWG 跟着断。
- **自动回滚计时器修好。** `firewall automatic-rollback` 以前照样校验操作账号，计时器每次都失败（每 10 秒重试），事务一直挂着，直到有人打开页面。
- **失败时照快照逐字节恢复（2026-10-24 复审后改）。** 起初的回滚是把旧配置按新代码再渲染一遍再重启：升级后第一次切换时，原来的 `--restrict-to` 环境文件已经被盖掉、也没有备份，失败原因若就在新方式上（挂载、权限、限制文件被拒），回滚照样失败，wstunnel 一直停着，经隧道接入的盒子从外面救不回来。现在每次变更前先把 `wstunnel.json`、`service.env`、drop-in、限制文件的原文和权限（以及在不在）、单元的启用与运行状态记下来，内存里一份、`/etc/server-kit/wstunnel.d/rollback/`（700，文件 600）一份。失败时：只换过限制文件的，放回原文件等重新加载（等不到再按快照重启）；动过单元的，逐字节放回、删掉原来没有的文件和目录、`daemon-reload`，按原来的状态启用/重启，核对在原端口上听且一秒后还是同一个进程。成功就删掉备份。恢复也失败时报 `wstunnel_restore_failed`，写明现在的状态、备份位置和人工恢复命令 `python3 /opt/server-kit/current/lib/server_kit_wstunnel.py restore-backup`，备份留着，之后的变更报 `wstunnel_restore_pending` 拒绝，免得盖掉唯一的原文。
- **路径密钥不再悄悄重新生成。** 以前 `wstunnel.path` 缺失或格式不对时会生成一个新的，变更报成功、盒子却连不上。现在只要服务配置里已经写着路径密钥（环境文件或限制文件），`wstunnel.path` 必须和它一致，否则在写任何东西之前拒绝（`wstunnel_path_secret_mismatch`）；只有还没用过密钥（第一次启用、或停用后环境文件已删）时才生成。停用不需要密钥，照常能停。
- **保留端口不再写死 2222、4443**，改为固定的 22/443/2053/9080 加上 `tcp-split.json` 里的监听端口；端口清单里 wstunnel 自己那一项不再算“被其他服务占用”（以前停用后再启用会被拒）。
- **TCP 中转下线后（2026-10-24，见 [ADR 0008](0008-network-access-entry.md) 修订）**，保留端口只剩固定的 22/443/2053/9080（2026-10-27 起 2053 救援口下线，只剩 22/443/9080，见 [ADR 0009](0009-public-frontdoor.md)），不再读 `tcp-split.json`；VPS 的 AWG 地址改由 wstunnel 状态的 `awg_address` 给出（读 AWG 配置里的 `AWG_SERVER_IP`），「内网访问」页和架构图用它。客户端本地端口可以登记 1–65535（1024 以下要客户端有权限，例如盒子上 gitea-https 用的 443），自动分配仍只给 1024 以上的。

## 部署

见 [wstunnel-deploy.md](../wstunnel-deploy.md)（含不经过 `update-web` 的手工步骤）。

### 回滚

1. 安全事务回滚或关闭「wstunnel 公网放行」→ 删除/清空 `inet server_kit_wstunnel`。
2. 面板停用 wstunnel → 停 `server-kit-wstunnel.service`。
3. 紧急：`nft delete table inet server_kit_wstunnel`；`systemctl disable --now server-kit-wstunnel.service`。
4. 变更失败且自动恢复也失败（`wstunnel_restore_failed`）：修好原因后运行 `python3 /opt/server-kit/current/lib/server_kit_wstunnel.py restore-backup`，或照 [wstunnel-deploy.md](../wstunnel-deploy.md)「回滚」一节手工把备份拷回去。

## 风险

- 新公网 TCP 口与路径密钥泄露面；`restrict-to` 限制转发目标。
- UDP over TCP + MTU（建议 1280）。
- 二进制供应链：清单 sha256。

## 验证

- `tests/test_wstunnel.py`
- 可选：`tests/test_wstunnel_nft.sh`（本机有 `nft` 时）
