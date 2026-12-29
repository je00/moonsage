<div align="center">
  <img src="web/static/moonsage/mark.svg" alt="MoonSage" width="76" height="76">
  <h1>MoonSage</h1>
  <p>自建私有内网与可按需叠加代理套件：中心 VPS 星形协调、AWG P2P 低延时直连、三层渐进部署</p>
  <p>
    <a href="LICENSE"><img src="https://img.shields.io/badge/License-GPL--3.0-1c7091?style=flat-square" alt="License: GPL-3.0"></a>
    <a href="https://github.com/je00/moonsage/releases"><img src="https://img.shields.io/github/v/release/je00/moonsage?style=flat-square&color=26754e&label=Release" alt="Latest Release"></a>
    <img src="https://img.shields.io/badge/Platform-Linux%20%7C%20macOS%20%7C%20Windows-182c39?style=flat-square" alt="Platform: Linux | macOS | Windows">
  </p>
  <p>
    <strong>简体中文</strong> ·
    <a href="README.en.md">English</a> ·
    <a href="docs/deploy-guide.md">开源部署指南</a> ·
    <a href="https://github.com/je00/moonsage-app">桌面端仓库</a> ·
    <a href="https://github.com/je00/moonsage/releases">Releases</a>
  </p>
</div>

---

## 产品概览

MoonSage 将个人电脑、服务器与家庭 NAS 组成安全可控的私有内网：以一台中心 VPS 进行星形协调，支持 **AmneziaWG (AWG) + P2P 低延时打洞直连**、严苛 NAT 自动回退 VPS 中转与三层渐进代理能力，并在仅监听内网的管理面板中集中管理设备、访问权限与运维事务。

![MoonSage 组网架构：中心 VPS 星形协调、AWG P2P 打洞直连与自动回退 VPS 中转，支持 VLESS 单向授权访问；纯内网与单机代理模式均无需域名或第三方机场。](docs/images/network-map-zh.svg)

## 核心特性

- **AWG + P2P 低延时直连**：设备经中心 VPS 协调打洞直连（如外出笔记本直连家中主机或 NAS）；跨严苛 NAT 自动回退 VPS 中转，UDP 受阻时自动切换 `wstunnel` TCP 备用线路。
- **三层渐进部署，按需启用**：从无域名裸机纯内网模式起步，按需开启同机代理出口或进阶多跳前门，避免一开始堆砌复杂依赖。
- **全平台客户端与通用 NAS**：提供 [MoonSage 桌面端](https://github.com/je00/moonsage-app)（macOS / Linux / Windows）、Linux 守护进程 `moonsaged`（无内核模块自动回退内嵌 `amneziawg-go`）与平台无关的 [Docker Compose 通用 NAS 方案](client/nas/README.md)。
- **内网隔离与可回滚运维**：管理面板仅监听内网，SSH 迁移加固与 nftables 防火墙均带超时自动回滚；设备私钥在本地生成，VPS 仅保存公钥与预共享密钥。
- **精细授权与 3D 拓扑监控**：支持按目标、TCP/UDP 与端口范围批量配置节点权限，在暗色 3D 月球连接视图中一目了然地查看拓扑、权限与实时流量速率。

## 三层渐进部署对比

| 模式 | 适用场景 | 前置条件 | 核心能力 | 发布方式与配对 |
| --- | --- | --- | --- | --- |
| **纯内网模式** | 多设备私有组网、远程连家中主机 / NAS | 一台裸 VPS，无需域名或第三方机场 | AWG 组网与 P2P 直连、宿主机防火墙、Mosh；日常上网走设备自身网络 | 无域名裸机配对（离线档案导入） |
| **单机代理模式** | 私有内网 + 同一台 VPS 提供代理出口与分流 | 同上，无需域名或第三方机场 | 在纯内网基础上启用本机 VLESS REALITY 出站、Clash 分流订阅与断网保护 | 公网 IP HTTPS 一键配对（默认 `8444` 端口）或离线档案 |
| **多跳进阶模式** | 多出口分流、固定域名接入与内网服务对外发布 | 按需准备域名或第三方出口 | 第三方机场订阅、独立出口转发、DDNS（Cloudflare / DuckDNS / DNSPod）、公网前门与诱饵站、按域名 SNI 直通与自定义规则 | 域名 HTTPS / 公网 IP HTTPS |

> 纯内网模式下日常公网流量走设备自身网络；断网保护仅在配置代理后解锁，纯内网模式下界面置灰并提示原因。

## 快速开始

完整参数说明（含 `cloud-init` / `--password-file` 无交互部署、源码安装、云安全组端口清单与无域名裸机配对细节）见 [开源部署指南](docs/deploy-guide.md)。

### 1. 一条命令安装并初始化服务端

从 [GitHub Releases](https://github.com/je00/moonsage/releases) 运行官方 `install.sh`（内置该版本源码包固定 SHA-256，校验失败立即中止）：

```bash
curl -fsSL https://github.com/je00/moonsage/releases/latest/download/install.sh | sudo bash
sudo moonsage-server init
```

> 云安全组请放行当前 SSH TCP 端口与 `init` 输出的 AWG 主/备 UDP 端口（默认主端口 `443`）；管理面板 `9080/TCP` **不要**对公网开放。若需一步自动初始化（`--yes --owner admin`）、`cloud-init` 密码文件或源码安装，见 [开源部署指南](docs/deploy-guide.md)「二、服务端安装与初始化」。

### 2. 通过 SSH 隧道登录面板并配对设备

在自己电脑上建立本地转发（将 `SSH_PORT`、`SSH_USER`、`YOUR_VPS_IP` 替换为实际值）：

```bash
ssh -N -o ExitOnForwardFailure=yes -L 127.0.0.1:9080:10.20.0.1:9080 -p SSH_PORT SSH_USER@YOUR_VPS_IP
```

浏览器打开 `http://127.0.0.1:9080` 登录控制台，按设备类型完成入网：

- **桌面设备（macOS / Linux / Windows）**：安装 [MoonSage 桌面端](https://github.com/je00/moonsage-app/releases)，扫码或粘贴登记码入网；无域名时先在服务端运行 `sudo moonsage-server files install-profile`（纯内网走离线档案导入，启用第二层订阅后走公网 IP HTTPS 一键配对，详见 [开源部署指南](docs/deploy-guide.md)）。
- **Linux 服务器 / 无界面主机**：从 [GitHub Releases](https://github.com/je00/moonsage/releases) 安装 `moonsaged` / `moonsage`，运行 `sudo moonsage enroll`。
- **通用 Linux NAS（Docker）**：参见 [client/nas/README.md](client/nas/README.md) 通过 Docker Compose 配对。

![MoonSage 暗色管理面板：节点设置、订阅管理与按目标和端口批量配置访问权限](docs/images/console-desktop.png)

### 3. 切至内网直连并查看 3D 拓扑

首台设备入网后，直接访问 `http://10.20.0.1:9080` 确认内网联通即可关闭 SSH 隧道；之后可在面板按需开启单机代理模式或多跳进阶模式。在 **内网节点 → 连接视图** 可查看全部节点的 3D 月球拓扑、授权关系与实时速率（[速率说明](docs/node-telemetry.md)）：

![MoonSage 暗色 3D 月球拓扑视图：AWG 与 VLESS 节点状态、授权目标端口与实时流量速率](docs/images/topology.png)

## 支持概览与环境限制

| 维度 | 支持范围与说明 |
| --- | --- |
| 服务端系统与架构 | **Debian 12 / 13 与 Ubuntu 22.04 / 24.04**，`amd64` / `arm64`，需运行 `systemd` |
| 网络与 NAT | 需可用 IPv4 路由；支持 1:1 NAT 云机与双栈 IPv6 公网入口；**不支持纯 IPv6 主机**（AWG 隧道内使用 IPv4） |
| 前门按域名直通 | Debian 12/13 与 Ubuntu 24.04 支持；**Ubuntu 22.04 不支持**（系统 nginx 1.18 stream 模块不含 `realip`） |
| Secure Boot | **开启 Secure Boot 的主机预检默认拒绝**（内核会拦截未签名 AWG DKMS 模块）；需关闭 Secure Boot，或自配 MOK 签名后加 `--allow-secure-boot` |
| GCP OS Login | 开启 OS Login 的 GCP 主机在执行 SSH 加固前，须先在管理用户 `~/.ssh/authorized_keys` 放入本地公钥并验证登录 |
| 桌面端客户端 | macOS（Apple 芯片 / Intel）、Linux `.deb`（Ubuntu 24.04 / Debian 13+，`amd64` / `arm64`）、Windows x64（[moonsage-app](https://github.com/je00/moonsage-app/releases)） |
| 命令行与通用 NAS | Linux / macOS / Windows 命令行客户端（Linux 无内核模块自动回退内嵌 `amneziawg-go`）；通用 Linux Docker Compose NAS（[client/nas/README.md](client/nas/README.md)） |

## 安全、校验与隐私

- **零遥测与本地密钥**：MoonSage **不包含任何遥测、统计或崩溃上报**，配置、密钥与日志仅保存在用户自己的服务器与设备上；设备私钥均在本地生成。
- **安装包签名现状**：macOS 产物从 0.8.0 起用 Apple Developer ID 签名（Team ID `AFN2B7QTQS`），桌面端 `.dmg` 经过 Apple 公证；Windows 产物与 0.7.0 的 macOS 产物**没有代码签名**。每个 Release 都带 `SHA256SUMS` 与 GitHub 构建来源证明，安装前请先核对校验和。
- **团队角色**：当前项目的代码作者、代码审查与发布批准均由维护者 **`je00`** 担任。

<details>
<summary>展开查看：系统放行步骤（Windows / macOS）、SHA256SUMS 与构建来源校验、外连清单</summary>

### 系统放行步骤

- **Windows（未代码签名）**：首次运行可能触发 SmartScreen 提示「Windows 已保护你的电脑」。先核对 `SHA256SUMS`，确认无误后点击 **「更多信息」→「仍要运行」**。
  - **Defender 误报 `wstunnel.exe`（0.7.0 起已知）**：开着实时保护的 Windows 11（2026-12 的特征库）会把随包的 `wstunnel.exe`（开源 WebSocket 隧道 [erebe/wstunnel](https://github.com/erebe/wstunnel)，供 TCP 备用线路用）判为 `HackTool:Win32/Proxy!AMTB` 并隔离，安装停在「放 MoonSage 内网服务的程序没成（退出码 1）」。核对 `SHA256SUMS` 无误后，以管理员身份打开 PowerShell，只放行这一项检测（`6` 是「允许」），再双击安装包选 **「添加/重新安装组件」** 装完：
    ```powershell
    Add-MpPreference -ThreatIDDefaultAction_Ids 2147951353 -ThreatIDDefaultAction_Actions 6
    ```
- **macOS（0.8.0 起已签名、公证）**：从浏览器下载 `.dmg`，把 `MoonSage` 拖入「应用程序」再双击；系统问是否打开从互联网下载的 App 时点「打开」，不用另外放行。浏览器下载的命令行包也能直接运行。
  - 0.7.0 没有签名和公证，第一次打开会被系统拦下：先核对 `SHA256SUMS`，双击一次，再到 **「系统设置」→「隐私与安全性」** 点 MoonSage 那条的 **「仍要打开」**（命令行：`xattr -dr com.apple.quarantine /Applications/MoonSage.app`；浏览器下载的命令行包在解包前执行 `xattr -d com.apple.quarantine moonsage-macos-*.tar.gz`）。

### 核对 `SHA256SUMS` 与构建来源证明

从同一 Release 页面下载目标文件与 `SHA256SUMS` 到同一目录：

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

核验 GitHub Actions 构建来源证明：

```bash
gh attestation verify <下载的文件> --repo je00/moonsage
```

### 外连网络行为说明

按代码实际行为，MoonSage 仅在以下场景对外建立连接：

- **用户自建服务端与自配地址**：连接用户指定的 MoonSage 服务端、P2P STUN 服务器以及自行配置的代理出口、机场订阅、DNS/DoH 与 DDNS 服务商。
- **服务端客户端包同步**：默认从 GitHub Releases（`je00/moonsage` 与 `je00/moonsage-app`）获取发布清单与安装包；可将 `SERVER_KIT_CLIENT_PACKAGE_SOURCE` 设为 `mirror`（包体走自配镜像，清单仍取自 GitHub）或 `offline`（完全离线不连外网）。
- **桌面端更新检查**：默认关闭自动检查；手动触发或开启后连接 GitHub Releases（`je00/moonsage-app`）及设置中可选镜像地址，详见桌面端仓库 `PRIVACY.md`。

</details>

## 更多文档与许可证

- **部署与运维**：[开源部署指南](docs/deploy-guide.md) · [English Deployment Guide](docs/deploy-guide.en.md) · [运维指南](docs/operations.md) · [按域名直通接入](docs/passthrough.md) · [公网换 IP 恢复](docs/public-ip-change-runbook.md)
- **架构与客户端**：[管理平面安全设计](docs/management-plane-design.md) · [节点流量速率说明](docs/node-telemetry.md) · [客户端架构与命令行说明](client/README.md) · [通用 Docker NAS 部署](client/nas/README.md)
- **协作与规范**：[术语表](GLOSSARY.md) · [贡献指南](CONTRIBUTING.md) · [安全策略](SECURITY.md)

> 服务端管理面板与命令行界面目前以中文为主，完整多语言界面留待后续版本。**切勿在公开 Issue 或讨论中泄露配置文件、订阅链接、密钥或备份文件。**

本项目采用 **GNU General Public License v3.0 (GPL-3.0)** 开源，详见 [LICENSE](LICENSE)。
