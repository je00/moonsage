# MoonSage

自建私有内网与可按需叠加代理套件：以中心 VPS 星形协调，支持 **AmneziaWG (AWG) + P2P 低延时打洞直连**、自动回退 VPS 中转与三层渐进部署，在内网管理面板集中管理设备、权限与服务。

[简体中文](README.md) · [English](README.en.md) · [开源部署指南](docs/deploy-guide.md) · [桌面端仓库](https://github.com/je00/moonsage-app)

![AWG 组网：支持 P2P 打洞低延时直连，无法直连时自动经 VPS 中转兜底；按目标、TCP/UDP 和端口范围精细授权；纯内网与单机代理模式均无需域名或第三方机场。](docs/images/network-map-zh.svg)

## 核心特性

- **AWG + P2P 低延时打洞直连**：设备通过中心 VPS 协调打洞，条件允许时直接低延时互通（例如笔记本与家中电脑/NAS 直连）；跨严苛 NAT 无法直连时自动回退 VPS 中转，UDP 受阻时自动切换经 `wstunnel` 的 TCP 备用线路。
- **三层渐进部署，按需启用**：
  1. **纯内网模式**（无域名裸 VPS 即可跑通）：一台裸云主机一条命令完成服务端部署，即可开启宿主机防火墙、使用 Mosh、通过离线档案完成设备配对（启用第二层订阅服务后可用公网 IP HTTPS 一键配对）并建立内网与 P2P 直连。日常公网流量走设备自身网络；断网保护仅在配置代理后启用，纯内网模式下界面置灰并提示原因。
  2. **单机代理模式**：无需购买第三方机场或独立出口，直接在同一台 VPS 上启用 VLESS REALITY 出站与分流订阅。
  3. **多跳进阶模式**：按需叠加第三方机场订阅、多出口转发、Cloudflare / DuckDNS / DNSPod 动态域名、自定义前门诱饵站（极简默认模板、本机静态目录或反代任意上游）、按域名 SNI 直通与自定义 DoH / STUN / 分流规则（内置「国内跨境」与「国际通用」预设）。
- **全平台客户端与通用 NAS**：提供 [MoonSage 桌面端](https://github.com/je00/moonsage-app)（macOS Apple 芯片 / Intel、Linux x86_64 / ARM64 `.deb`、Windows x64）、命令行守护进程 `moonsaged`（Linux 无内核模块时自动启用内嵌 `amneziawg-go` 驱动兜底）以及平台无关的 [Docker Compose 通用 NAS 部署](client/nas/README.md)。
- **安全与可回滚运维**：管理面板仅监听内网，SSH 迁移、认证加固与 nftables 防火墙均采用带超时自动回滚的独立事务；浏览器端本地生成设备私钥，VPS 仅保存公钥与预共享密钥。

## 服务端支持矩阵与限制

| 项目 | 支持范围与说明 |
| --- | --- |
| 操作系统与架构 | **Debian 12 / 13 与 Ubuntu 22.04 / 24.04**，架构 **amd64 / arm64**，需运行 systemd |
| 网络与 NAT | 需要可用 IPv4 路由；支持 1:1 NAT 云机与双栈 IPv6 公网入口；**不支持纯 IPv6 主机**（AWG 隧道内使用 IPv4） |
| 前门按域名直通 | Debian 12/13 与 Ubuntu 24.04 支持；**Ubuntu 22.04** 不支持前门「按域名直通」（系统 nginx 1.18 stream 模块不含 `realip`） |
| Secure Boot | **开启 Secure Boot 的主机预检默认拒绝**（内核会拦截未签名 AWG DKMS 模块）；需先关闭 Secure Boot，或自行配置 MOK 签名后追加 `--allow-secure-boot` |
| GCP OS Login | 开启 OS Login 的 GCP 主机在执行 SSH 加固前，须先在管理用户的 `authorized_keys` 中放入一把可用本地公钥并验证登录 |
| 尚未真机核验项 | 首发在 GCP 全新 Ubuntu 24.04 amd64 云机（1:1 NAT、非 root sudo 用户）实测过一条命令安装、防火墙、离线与公网 IP HTTPS 配对、第二层 VLESS，并实测了 Secure Boot 主机被预检拒绝；以下组合已在离线/虚拟环境或代码层覆盖，但**尚未在真机上完成实测**：带公网 IPv6 的云主机、开启 Secure Boot 并自配 MOK 签名的主机 |

## 快速部署

详细分步说明（含 Ubuntu/ARM64/NAT/通用 Docker NAS 与三层进阶配置）见 [开源部署指南](docs/deploy-guide.md)。

### 1. 一条命令安装服务端（推荐）

从 [GitHub Releases](https://github.com/je00/moonsage/releases) 获取当前版本的 `install.sh`（脚本内置该版本服务端源码包的固定 SHA-256，校验不通过立即中止）：

```bash
# 仅安装命令，随后交互式初始化
curl -fsSL https://github.com/je00/moonsage/releases/latest/download/install.sh | sudo bash
sudo moonsage-server init
```

也可在同一次运行中完成初始化（无终端/cloud-init 环境须同时提供 `--yes` 与权限 `600`、属主 `root` 的 `--password-file`）：

```bash
# 带控制终端自动初始化（随机密码仅显示一次）
curl -fsSL https://github.com/je00/moonsage/releases/latest/download/install.sh | sudo bash -s -- --yes --owner admin

# 无终端 / 自动化环境
curl -fsSL https://github.com/je00/moonsage/releases/latest/download/install.sh | \
  sudo bash -s -- --yes --owner admin --password-file /root/moonsage-admin.pass
```

> 也可以从源码安装：克隆本仓库后执行 `sudo bash install-server-kit.sh install && sudo moonsage-server preflight && sudo moonsage-server init`。云安全组需放行当前 SSH TCP 端口以及初始化输出的 AWG 主/备 UDP 端口（默认主端口 `443`）；管理面板 `9080/TCP` **不要**对公网开放。

### 2. 登录内网管理面板并配对设备

在自己电脑上通过 SSH 隧道打开面板（将 `SSH_PORT`、`SSH_USER`、`YOUR_VPS_IP` 替换为实际值）：

```bash
ssh -N -o ExitOnForwardFailure=yes -L 127.0.0.1:9080:10.20.0.1:9080 -p SSH_PORT SSH_USER@YOUR_VPS_IP
```

浏览器访问 `http://127.0.0.1:9080` 登录控制台：
- **桌面设备（macOS / Linux / Windows）**：下载安装 [MoonSage 桌面端](https://github.com/je00/moonsage-app/releases)，通过配对向导扫码或粘贴登记码一键入网。无域名时先在服务器运行 `sudo moonsage-server files install-profile` 配置档案发布：只有纯内网时是离线档案（设备 `sudo moonsage enroll --offline`，批准后把面板下载的签名档案交给设备导入）；启用第二层 Clash 订阅后改由公网 IP HTTPS 发布，配对地址填 `<VPS_IP>:<订阅端口>`（默认 `8444`）。
- **Linux 服务器 / 无界面主机**：下载 [Release 客户端包](https://github.com/je00/moonsage/releases) 安装 `moonsaged` 与 `moonsage`，运行 `sudo moonsage enroll` 入网；无内核 AWG 模块时自动使用内嵌 `amneziawg-go` 驱动。
- **通用 Linux NAS（Docker）**：参见 [client/nas/README.md](client/nas/README.md) 通过 Docker Compose 从零配对。

验证直接经内网访问 `http://10.20.0.1:9080` 后，即可关闭 SSH 转发；之后可在面板按需开启第二层「单机代理模式」或第三层「多跳进阶模式」，以及通过「访问权限」精细控制节点互通范围。

![访问权限配置示意：按目标、协议、端口范围批量添加规则](docs/images/console-desktop.png)

### 3. 查看节点拓扑与连接状态

在面板「内网节点 → 连接视图」可查看全部节点的 3D 拓扑、授权关系与实时流量速率（[速率说明](docs/node-telemetry.md)）：

![本地模拟的节点连接图：AWG 与 VLESS 节点状态、授权目标及端口与速率卡片](docs/images/topology.png)

## 安装包签名与校验

### 签名现状与系统放行

- **Windows（未代码签名）**：Windows 命令行包与桌面端安装包均**没有代码签名**，首次运行可能触发 SmartScreen 提示「Windows 已保护你的电脑」。请先按下方步骤核对 `SHA256SUMS`，确认无误后点击 **「更多信息」→「仍要运行」**。
- **macOS（首版未签名、未公证）**：首个公开发布版本的 macOS 桌面端 `.dmg` 与命令行包**尚未经过 Apple Developer 签名与公证**，从浏览器下载后首次打开会被系统拦截。请先核对 `SHA256SUMS`，再按以下方式放行（正式签名公证启用后将更新说明）：
  - **桌面端 `.dmg`（推荐图形界面）**：打开 `.dmg` 将 `MoonSage` 拖入「应用程序」后先尝试双击一次，再打开 **「系统设置」→「隐私与安全性」**，在下方找到 MoonSage 被阻止的提示点击 **「仍要打开」** 并输入密码。
  - **命令行备用**：桌面端可执行 `xattr -dr com.apple.quarantine /Applications/MoonSage.app`；命令行包在解包前执行 `xattr -d com.apple.quarantine moonsage-macos-*.tar.gz`（使用 `curl` 在终端下载不受隔离标记影响）。
- **Linux**：`.deb` 与 `.tar.gz` 包提供 SHA-256 校验和与 GitHub 构建来源证明。

### 核对 `SHA256SUMS` 与构建来源证明

从对应 Release 页面同时下载目标文件与 `SHA256SUMS` 到同一目录：

```bash
# Linux
sha256sum --ignore-missing -c SHA256SUMS

# macOS
shasum -a 256 --ignore-missing -c SHA256SUMS
```

Windows（PowerShell，将输出与 `SHA256SUMS` 对应行比对，不区分大小写）：

```powershell
(Get-FileHash .\moonsage-windows-amd64-<版本>.zip -Algorithm SHA256).Hash
```

所有 Release 产物同时附带 GitHub Actions 构建来源证明，可使用 GitHub CLI 核验：

```bash
gh attestation verify <下载的文件> --repo je00/moonsage
```

### 团队角色

当前项目的代码作者、代码审查与发布批准均由维护者 **`je00`** 担任。

### 隐私与网络连接说明

MoonSage **不包含任何遥测、统计或崩溃上报**，所有配置、密钥与日志仅保存在用户自己的服务器与设备上。按代码实际行为，程序仅在以下场景对外建立网络连接：

- **用户自建服务端与用户配置地址**：客户端连接用户指定的 MoonSage 服务端、P2P STUN 服务器、以及用户自行配置的代理出口、机场订阅、DNS/DoH 与 DDNS 服务商。
- **服务端客户端包同步**：默认从 GitHub Releases（`je00/moonsage` 与 `je00/moonsage-app`）获取发布清单与安装包；可在服务端将 `SERVER_KIT_CLIENT_PACKAGE_SOURCE` 设为 `mirror`（仅从自配镜像下载包体，清单仍取自 GitHub）或 `offline`（完全离线不连外网）。
- **桌面端更新检查**：默认关闭自动检查；用户手动检查或开启后，连接 GitHub Releases（`je00/moonsage-app`）及用户在设置中填写的可选镜像地址。详见桌面端仓库的 `PRIVACY.md`。

## 更多文档

- [开源部署指南](docs/deploy-guide.md) · [English Deployment Guide](docs/deploy-guide.en.md)
- [运维指南](docs/operations.md) · [按域名直通接入](docs/passthrough.md) · [公网换 IP 恢复](docs/public-ip-change-runbook.md)
- [管理平面安全设计](docs/management-plane-design.md) · [客户端架构与命令行说明](client/README.md) · [通用 Docker NAS 部署](client/nas/README.md)
- [术语表](GLOSSARY.md) · [贡献指南](CONTRIBUTING.md) · [安全策略](SECURITY.md)

> 服务端管理面板与命令行界面目前以中文为主，完整多语言界面留待后续版本。**切勿在公开 Issue 或讨论中泄露配置文件、订阅链接、密钥或备份文件。**

## 许可证

本项目采用 **GNU General Public License v3.0 (GPL-3.0)** 开源，详见 [LICENSE](LICENSE)。
