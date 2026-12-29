# MoonSage 开源部署指南

[返回 README](../README.md) · [English Version](deploy-guide.en.md)

本指南面向外部用户，介绍如何在常见云主机（Debian / Ubuntu、amd64 / arm64、NAT 云机）和各类终端设备上，按三层渐进架构从零部署 MoonSage。

## 一、部署前确认：支持矩阵与限制

| 维度 | 说明 |
| --- | --- |
| 服务端系统 | **Debian 12 / 13**、**Ubuntu 22.04 / 24.04**（`amd64` / `arm64`），必须运行 `systemd` |
| 网络要求 | 需要可用公网 IPv4 路由；支持 1:1 NAT 云机与双栈 IPv6 公网入口；**不支持纯 IPv6 主机**（AWG 隧道内部为 IPv4） |
| 按域名直通 | Debian 12/13 与 Ubuntu 24.04 支持；**Ubuntu 22.04 不支持前门「按域名直通」** |
| Secure Boot | **开启 Secure Boot 的主机预检会拒绝安装**（未签名的 AWG DKMS 模块会被内核拦截）。请先在固件/云控制台关闭 Secure Boot，或自行配置 MOK 签名后追加 `--allow-secure-boot` |
| GCP OS Login | 开启 OS Login 的 GCP 虚拟机，在执行 SSH 加固事务前，务必先在管理用户的 `~/.ssh/authorized_keys` 写入本地 SSH 公钥并另开终端验证登录 |
| 客户端 | 桌面端：macOS（Apple 芯片 / Intel）、Linux（amd64 / arm64 `.deb`，Ubuntu 24.04 / Debian 13+）、Windows x64；命令行：Linux/macOS/Windows；通用 NAS：Linux Docker Compose |
| 未真机核验项 | 首发已在 GCP 全新 Ubuntu 24.04 amd64 云机实测安装、防火墙、离线与公网 IP HTTPS 配对、第二层 VLESS，以及 Secure Boot 主机被预检拒绝；以下场景尚未在真机实测（仅完成代码与虚拟/离线测试）：公网 IPv6 云主机、开启 Secure Boot 并自配 MOK 签名的主机 |

### 云安全组放行清单

| 端口 | 协议 | 用途与建议 |
| --- | --- | --- |
| 当前 SSH 端口（默认 `22`） | TCP | 必须放行；SSH 迁移加固期间同时放行目标新端口（默认 `62222`） |
| AWG 主端口（默认 `443`）与备用端口 | UDP | 必须放行，实际端口以 `init` 输出为准 |
| `443`（可选） | TCP | 仅在启用第二/三层代理（VLESS REALITY）或公网前门时放行 |
| `80`（可选、按需） | TCP | 仅在使用无域名裸 IP Let's Encrypt HTTP-01 自动签发证书时放行（签发和续期都要从公网连到；公网 IP 证书有效期约 160 小时）；不放行 80 时可改用离线档案导入 |
| 订阅/档案端口（默认 `8444`，可选） | TCP | 启用第二层 Clash 订阅后放行：订阅下载和公网 IP HTTPS 一键配对都走它 |
| 管理面板（默认 `9080`） | TCP | **不要对公网放行**，仅经 SSH 隧道或 AWG 内网访问 |

## 二、服务端安装与初始化

### 方式 A：一条命令安装（推荐，使用公开 Release）

```bash
# 1. 下载校验并安装全局命令 moonsage-server
curl -fsSL https://github.com/je00/moonsage/releases/latest/download/install.sh | sudo bash

# 2. 交互式初始化（按提示设置管理员账号、密码与面板端口）
sudo moonsage-server init
```

如果需要一条命令完成安装加初始化：

```bash
# 有交互终端（自动生成密码并仅在控制终端显示一次）
curl -fsSL https://github.com/je00/moonsage/releases/latest/download/install.sh | \
  sudo bash -s -- --yes --owner admin

# 无终端 / cloud-init 环境（密码文件须 root 所有、权限 600）
sudo install -m 600 -o root -g root /dev/null /root/moonsage-admin.pass
printf '%s\n' '<你的强密码>' | sudo tee /root/moonsage-admin.pass >/dev/null
curl -fsSL https://github.com/je00/moonsage/releases/latest/download/install.sh | \
  sudo bash -s -- --yes --owner admin --password-file /root/moonsage-admin.pass
```

常用初始化参数：`--web-port`、`--public-ip`（NAT 云机可显式指定公网 IPv4，默认自动探测）、`--awg-port`、`--awg-backup-port`、`--ssh-user`（指定非 root sudo 管理员用户）、`--no-high-risk-writes`（仅允许面板预览高风险运维事务，默认全新安装开放写入）、`--allow-secure-boot`。

### 方式 B：从源码安装

```bash
sudo apt-get update
sudo apt-get install -y git ca-certificates python3
sudo git clone https://github.com/je00/moonsage.git /opt/moonsage-src
cd /opt/moonsage-src
sudo bash install-server-kit.sh install
sudo moonsage-server preflight
sudo moonsage-server init
```

> 若提示缺少内核头文件，请先安装与 `uname -r` 匹配的 `linux-headers-*` 后重新执行 `sudo moonsage-server init`。

## 三、三层渐进部署路线

### 第一层：纯内网模式（无域名、无机场，含 P2P 打洞直连）

1. **打开管理面板**：在本机另开终端建立 SSH 隧道，浏览器打开 `http://127.0.0.1:9080` 登录：
   ```bash
   ssh -N -o ExitOnForwardFailure=yes -L 127.0.0.1:9080:10.20.0.1:9080 -p <SSH_PORT> <SSH_USER>@<VPS_IP>
   ```
2. **完成设备配对（无域名裸机配对）**：
   - 先在服务器运行 `sudo moonsage-server files install-profile` 配置档案发布。没有域名、只有第一层时，它配成**离线档案**发布。
   - 在设备上运行 `sudo moonsage enroll --offline`（桌面端在登记向导里点「离线导入」），把登记码贴进面板「内网节点」批准，或在服务器运行 `sudo moonsage-server approve --yes` 从标准输入交登记码。批准后在面板下载签名档案（命令行批准时照它打出的路径取），交给设备，30 分钟内用 `sudo moonsage enroll --profile <档案文件>` 或桌面端离线导入，导入后删掉档案文件。
   - 想要扫码/粘贴登记码后自动入网（公网 IP HTTPS 一键配对），先启用第二层的 Clash 订阅：它用 TCP 80 向 Let's Encrypt 签发公网 IP 短期证书，之后配对地址填 `<VPS_IP>:<订阅端口>`（默认 `8444`），如 `sudo moonsage enroll --front 203.0.113.5:8444`；有稳定域名时填域名。
3. **验证内网与 P2P 直连**：
   - 首台设备入网后，先在浏览器直接打开 `http://10.20.0.1:9080` 确认 AWG 链路正常，再关闭 SSH 隧道。
   - 接入两台以上设备后，`moonsaged` 会自动通过 VPS 协调尝试 **AWG P2P 打洞直连**（可在桌面端「内网」页或 `moonsage devices` 查看直连状态与延时；若受网络限制无法直连，自动经 VPS 转发）。
   - 纯内网模式下日常上网仍走设备本机网络，桌面端与命令行断网保护默认置灰不可开启并提示原因。
4. **宿主机防火墙与 Mosh**：在面板「安全事务」依次预览并应用 SSH 迁移/加固与宿主机 nftables 防火墙（须从第二条独立终端确认，超时自动回滚）；需要弱网 SSH 时可在向导开启 Mosh。

### 第二层：单机代理模式（无需第三方机场）

1. 在面板「部署向导」启用 **VLESS REALITY** 与 **Clash 订阅**，**无需填写第三方机场链接或独立出口**。
2. 在「直连与 DNS」按使用环境选择「国内跨境」或「国际通用」预设，或自定义 DoH / STUN / 分流规则。
3. 刷新客户端档案后，桌面端将自动解锁代理分流与**断网保护**（防止代理断开时公网流量泄漏）。
4. 新开的 `443/TCP` 和订阅端口要进防火墙：云安全组放行它们（签证书还要 TCP 80），再在面板「安全事务」重新应用一次宿主机防火墙（候选规则会自动带上已启用的服务端口，同样要从独立连接确认）。

### 第三层：多跳进阶模式（可选）

- **第三方机场与多出口**：在「代理资源」添加机场订阅或命名出口节点，按设备分配出口。
- **动态域名（DDNS）**：支持 **Cloudflare**、**DuckDNS** 与 **DNSPod**，应对 VPS 更换公网 IP。
- **公网前门与诱饵站**：启用公网前门后，所有代理/订阅/TCP 备用线路收敛至 `443/TCP`；普通访问可返回极简默认静态模板、自定义本机静态目录或反代任意上游站点。
- **按域名 SNI 直通**（Debian 12/13、Ubuntu 24.04）：将内网设备的自建 HTTPS 服务按子域名原样穿透对外暴露，参见 [按域名直通接入说明](passthrough.md)。

## 四、客户端与通用 NAS 部署

### 桌面端（macOS / Linux / Windows）

从 [je00/moonsage-app Releases](https://github.com/je00/moonsage-app/releases) 下载对应安装包（也可在服务端面板「下载客户端」页同步清单后查看版本与 SHA-256）：

- **macOS**：`MoonSage_<版本>_aarch64.dmg`（Apple 芯片）或 `MoonSage_<版本>_x64.dmg`（Intel）。0.8.0 起已签名、公证，拖入「应用程序」双击就能打开。0.7.0 未公证：核对 `SHA256SUMS` 后先双击一次（会被拦下），再到 **「系统设置」→「隐私与安全性」** 点 MoonSage 那条的 **「仍要打开」** 放行（命令行：`xattr -dr com.apple.quarantine /Applications/MoonSage.app`）。
- **Linux 桌面**：`MoonSage_<版本>_amd64.deb` 或 `MoonSage_<版本>_arm64.deb`（支持 Ubuntu 24.04、Debian 13 起），使用 `sudo apt install ./MoonSage_<版本>_<架构>.deb` 安装。
- **Windows**：`MoonSage_<版本>_x64-setup.exe`。安装包未代码签名，核对 `SHA256SUMS` 后在 SmartScreen 弹框点 **「更多信息」→「仍要运行」**。
  - **Defender 误报 `wstunnel.exe`（0.7.0 起已知）**：开着实时保护的 Windows 11（2026-12 的特征库）会把随包的 `wstunnel.exe`（开源 WebSocket 隧道 [erebe/wstunnel](https://github.com/erebe/wstunnel)，供 TCP 备用线路用）判为 `HackTool:Win32/Proxy!AMTB` 并隔离，安装停在「放 MoonSage 内网服务的程序没成（退出码 1）」。核对 `SHA256SUMS` 无误后，以管理员身份打开 PowerShell，只放行这一项检测（`6` 是「允许」），再双击安装包选 **「添加/重新安装组件」** 装完：
    ```powershell
    Add-MpPreference -ThreatIDDefaultAction_Ids 2147951353 -ThreatIDDefaultAction_Actions 6
    ```

### Linux 命令行客户端（amd64 / arm64）

```bash
# 下载对应架构包与 SHA256SUMS 后先核对校验和
sha256sum --ignore-missing -c SHA256SUMS
tar -xzf moonsage-linux-amd64-<版本>.tar.gz
sudo sh moonsage-linux-amd64-<版本>/moonsage-install.sh
```

- 启动时优先使用内核 AmneziaWG 模块；若宿主机未安装或无法加载内核模块，`moonsaged` 自动使用内嵌 `amneziawg-go` 驱动建立隧道。
- 控制口自动授权 `sudo` 组（无 `sudo` 组时授权 `wheel` 组），桌面管理员用户无需 `sudo` 即可查看状态与日志。
- 详细参数与离线导入命令见 [client/README.md](../client/README.md)。

### 通用 Docker Compose NAS

任何支持 Docker Engine、Docker Compose 与 `/dev/net/tun` 的 Linux NAS（amd64 / arm64）均可通过仓库内通用 Compose 方案从零配对，不依赖特定品牌系统或宿主机 `docker.sock`：

```bash
cd client/nas
cp .env.example .env 2>/dev/null || printf 'MOONSAGE_NAME=my-nas\nMOONSAGE_FRONT=<VPS_IP_OR_DOMAIN>:443\n' > .env
docker compose up -d --build
docker compose exec moonsage moonsage enroll
```

完整网络模式、反向路径过滤（`rp_filter`）与卸载步骤见 [client/nas/README.md](../client/nas/README.md)。

## 五、日常运维与更新

- **服务端更新**：拉取新版本源码或下载新版本源码包后执行 `sudo bash ./moonsage-server update`；更新自动核验健康检查，失败时尝试代码回退（不覆盖 `/etc/server-kit` 配置）。
- **常用诊断命令**：
  ```bash
  sudo moonsage-server status           # 管理面板状态
  sudo moonsage-server manager status   # 托管服务与监听端口总览
  sudo moonsage-server manager audit    # 配置与安全审计
  sudo moonsage-server recovery         # SSH 或云救援控制台回滚菜单
  ```
- 更多进阶运维操作见 [运维指南](operations.md) 与 [公网换 IP 恢复步骤](public-ip-change-runbook.md)。
