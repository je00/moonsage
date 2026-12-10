# wstunnel 手工部署（无需 `server-kit update-web`）

在已运行 MoonSage 管理面的主机上，从本仓库 `feature/wstunnel` 检出代码后，可按下列步骤部署；**不**依赖 `update-web` 原子发布。

## 前提

- root 权限
- AmneziaWG 已部署（`AWG_PRIMARY_PORT` 可读）
- 出站 HTTPS（首次启用时下载 wstunnel 二进制）

## 1. 安装代码与二进制清单

```bash
REPO=/path/to/moonsage   # 含 lib/server_kit_wstunnel.py 的检出目录
install -d -m 755 /opt/server-kit/bin
# 二进制由启用任务自动安装；也可手工：
# python3 "$REPO/lib/server_kit_wstunnel.py" …  # 或首次在面板启用
```

确认清单存在：`$REPO/management/binaries/wstunnel-linux-amd64.json`。

## 2. systemd 单元（手工渲染）

```bash
AWG_IFACE=awg0   # 与 /etc/amneziawg/manager.conf 一致
sed -e "s/@AWG_IFACE@/${AWG_IFACE}/g" \
  "$REPO/management/systemd/server-kit-wstunnel.service.in" \
  > /etc/systemd/system/server-kit-wstunnel.service

APP_DIR="$REPO"
sed -e "s|@APP_DIR@|${APP_DIR}|g" \
  "$REPO/management/systemd/server-kit-wstunnel-firewall.service.in" \
  > /etc/systemd/system/server-kit-wstunnel-firewall.service

systemctl daemon-reload
```

**不要** `enable` wstunnel 服务，直到面板/CLI 完成启用与公网放行事务。

## 3. 管理代理与 CLI

确保 `server-kit-manager.sh` 与 `lib/server_kit_wstunnel.py` 来自同一检出（`install-server-kit.sh` 或 `PATH` 指向仓库）。

```bash
export SERVER_KIT_MANAGER="$REPO/server-kit-manager.sh"
export WSTUNNEL_HELPER="$REPO/lib/server_kit_wstunnel.py"
export PUBLIC_INTERFACE=eth0   # 无法自动检测时必填
```

## 4. 启用与公网放行（与面板等价）

```bash
# 启用（需 SERVER_KIT_NETWORK_WRITES=1，经 agent 或 root 带开关）
printf '{"revision":"","actor":"root"}' | \
  SERVER_KIT_NETWORK_WRITES=1 server-kit-manager.sh network wstunnel enable --json

# 高风险公网放行（两条会话，300s 内确认）
S1=$(python3 -c 'import secrets; print(secrets.token_hex(32))')
S2=$(python3 -c 'import secrets; print(secrets.token_hex(32))')
printf '{"session_id":"%s","actor":"root"}' "$S1" | \
  SERVER_KIT_HIGH_RISK_WRITES=1 server-kit-manager.sh transaction wstunnel_firewall apply --json
printf '{"session_id":"%s","actor":"root"}' "$S2" | \
  SERVER_KIT_HIGH_RISK_WRITES=1 server-kit-manager.sh transaction wstunnel_firewall confirm --json
```

## 5. 核验

```bash
server-kit-manager.sh network wstunnel status --json
nft list table inet server_kit_wstunnel
systemctl status server-kit-wstunnel.service
```

### 公网放行要两张表都放

`server_kit_wstunnel` 的 input 链 priority 为 **-10**，早于 `server_kit_filter`（**10**、`policy drop`）。早链里的 accept 只结束这条链，报文照样进入 `server_kit_filter` 再裁决一次（2026-10-24 在测试 VPS 上实测：只放 wstunnel 自己的表时公网连不上）。所以公网放行事务现在两张表一起动：试运行期间在 `server_kit_filter` 的 `temporary_public_tcp_ports` 里临时放行（到时自动失效），确认时按端口清单重新生成并确认主防火墙（`debian_security_manager.sh refresh-ports` + `debian_firewall_manager.sh apply/confirm`，和 SSH 换端口确认时一样），`firewall.nft` 里随之带上或去掉这个端口，重启后保持。主防火墙没运行时只动自己的表。`status` 里的 `firewall_base` 写着主防火墙里有没有这个端口，`firewall_open_runtime` 要两张表都放才算“已放行”。

## 通道配置（`channels`）

事实文件 `/etc/server-kit/wstunnel.json` 使用 `channels` 数组（每项：`id`、`name`、`protocol`=`udp|tcp`、`target_host`、`target_port`、`enabled`，可选 `local_port`）。从旧版 `extra_restrict_to` 首次加载时会自动迁移为多条通道并写回文件。

- **改通道不重启**：通道和路径密钥写在限制文件 `/etc/server-kit/wstunnel.d/restrict/restrict.yaml`（644，目录 755，上层 `/etc/server-kit` 仍是 700），单元用 drop-in `server-kit-wstunnel.service.d/10-server-kit-restrict.conf` 把这个目录只读挂到 `/run/server-kit-wstunnel-restrict`，服务端用 `--restrict-config` 读它并监视改动。改通道时只原子替换这个文件，wstunnel 自动重新加载，进程不变、现有连接不断；lib 在日志里等到“Restrictions config file has been reloaded”才算成功，看到加载失败就恢复上一版；5 秒内等不到（例如 journald 限速吞掉了这行）时不重启，报 `wstunnel_reload_unconfirmed`（“未确认已生效”），新文件留着，由人看通道检查或 `journalctl -u server-kit-wstunnel.service` 决定要不要手动重启。改公网端口、TLS、启停照旧重启。
- **升级后第一次改通道会重启一次**：线上旧版用 `--restrict-to` 启动，第一次变更时换成限制文件（之后路径密钥也不再出现在进程命令行里）。
- **失败时逐字节恢复**：每次变更前把 `wstunnel.json`、`wstunnel.d/service.env`、drop-in、限制文件的原文、权限和在不在，以及单元的启用、运行状态备份到 `/etc/server-kit/wstunnel.d/rollback/`（700；`state.json` 记元数据和 sha256，其余文件 600，含路径密钥）。失败时照它放回、删掉原来没有的文件和目录、`daemon-reload`、按原状态重启，核对在原端口上听；成功后删掉备份。第一次切换失败时也就回到原来的 `--restrict-to` 环境文件，不会按新方式再试一遍。
- **路径密钥**：服务配置里已经写着密钥时，`/etc/server-kit/wstunnel.path` 必须和它一致，否则什么都不写、报 `wstunnel_path_secret_mismatch`；按 `service.env` 里 `WSTUNNEL_PATH_PREFIX` 的值写回（600 root）即可。只有第一次启用时才生成。
- **客户端本地端口**：每条通道分配一个、记在 `local_port` 里，同协议不重复、不越界；已在用的三条沿用 51820/10022/10443。增删别的通道不会让已有通道的本地端口变。
- **客户端命令**：路径密钥必须用 `--http-upgrade-path-prefix <密钥>` 传；写在 URL 路径里（旧版面板给出的那种）v11 客户端会忽略，服务端回 400。

## 回滚

### 自动恢复失败（`wstunnel_restore_failed`）

wstunnel 多半停着，经隧道接入的设备都断着（从 AWG 或云控制台登录主机）。备份还在 `/etc/server-kit/wstunnel.d/rollback/`，面板上的隧道变更会被拒（`wstunnel_restore_pending`），直到备份处理掉。

```bash
journalctl -u server-kit-wstunnel.service -n 50 --no-pager   # 先看失败原因
python3 /opt/server-kit/current/lib/server_kit_wstunnel.py restore-backup   # 照备份再恢复一次，成功后删掉备份
```

还不行就手工拷回去：`state.json` 的 `files` 里为 `null` 的原来就没有，要删掉；其余按名字拷回原处（`config` → `/etc/server-kit/wstunnel.json`，`env` → `/etc/server-kit/wstunnel.d/service.env`，`dropin` → `/etc/systemd/system/server-kit-wstunnel.service.d/10-server-kit-restrict.conf`，`restrict` → `/etc/server-kit/wstunnel.d/restrict/restrict.yaml`，权限按 `mode`），然后 `systemctl daemon-reload && systemctl restart server-kit-wstunnel.service`，确认端口在听、盒子连上后 `rm -rf /etc/server-kit/wstunnel.d/rollback`。

### 停用并清理

```bash
# 关闭公网（事务或手工删表）
nft delete table inet server_kit_wstunnel 2>/dev/null || true
systemctl disable --now server-kit-wstunnel.service
rm -f /etc/server-kit/wstunnel.json /etc/server-kit/wstunnel.path
```
