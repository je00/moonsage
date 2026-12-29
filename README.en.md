<div align="center">
  <img src="web/static/moonsage/mark.svg" alt="MoonSage" width="76" height="76">
  <h1>MoonSage</h1>
  <p>Self-hosted private intranet &amp; optional proxy suite: central VPS star hub, low-latency AWG P2P direct links, three-tier progressive setup</p>
  <p>
    <a href="LICENSE"><img src="https://img.shields.io/badge/License-GPL--3.0-1c7091?style=flat-square" alt="License: GPL-3.0"></a>
    <a href="https://github.com/je00/moonsage/releases"><img src="https://img.shields.io/github/v/release/je00/moonsage?style=flat-square&color=26754e&label=Release" alt="Latest Release"></a>
    <img src="https://img.shields.io/badge/Platform-Linux%20%7C%20macOS%20%7C%20Windows-182c39?style=flat-square" alt="Platform: Linux | macOS | Windows">
  </p>
  <p>
    <a href="README.md">简体中文</a> ·
    <strong>English</strong> ·
    <a href="docs/deploy-guide.en.md">Deployment Guide</a> ·
    <a href="https://github.com/je00/moonsage-app">Desktop App</a> ·
    <a href="https://github.com/je00/moonsage/releases">Releases</a>
  </p>
</div>

---

## Overview

MoonSage connects your laptops, servers, and home NAS into a private network coordinated by a central VPS star hub. It combines **AmneziaWG (AWG) + low-latency P2P hole-punching direct links**, automatic VPS relay fallback behind strict NATs, and optional progressive proxy tiers — all managed from a private web dashboard.

![MoonSage architecture: central VPS star hub with AWG P2P hole-punching direct links, automatic VPS relay fallback, and one-way VLESS access; Tier 1 intranet and Tier 2 single-VPS proxy need no domain or third-party proxy provider.](docs/images/network-map-en.svg)

## Highlights

- **AWG + P2P Low-Latency Direct Links**: Devices coordinate through your central VPS to punch direct peer-to-peer tunnels (such as laptop to home workstation/NAS), falling back automatically to the VPS relay behind strict NATs and to `wstunnel` TCP when UDP is blocked.
- **Three-Tier Progressive Deployment**: Start with a bare-VPS private intranet with zero domain or proxy prerequisites, then enable single-VPS proxy or multi-hop frontdoor features only when needed.
- **Cross-Platform Clients & Generic NAS**: Ships with [MoonSage Desktop](https://github.com/je00/moonsage-app) (macOS / Linux / Windows), the `moonsaged` Linux daemon (with embedded `amneziawg-go` fallback when kernel modules are unavailable), and a platform-agnostic [Docker Compose NAS setup](client/nas/README.md).
- **Private-Only Control & Rollback Safety**: The dashboard listens exclusively on the private interface; SSH migration, auth hardening, and nftables firewall updates run as auto-rollback transactions. Device private keys are generated locally and never stored on the VPS.
- **Fine-Grained Rules & 3D Topology**: Batch-configure per-target, TCP/UDP, and port-range permissions and inspect live traffic rates and access paths in the dark 3D lunar topology view.

## Three-Tier Progressive Setup

| Tier | Best For | Prerequisites | Core Capabilities | Profile Publishing & Pairing |
| --- | --- | --- | --- | --- |
| **Tier 1 — Private Intranet** | Private mesh across laptops, servers, and home NAS | One bare VPS, no domain or 3rd-party proxy | AWG mesh & P2P direct links, host firewall, Mosh; regular Internet traffic stays on local network | Bare-IP / domainless pairing (offline signed profile import) |
| **Tier 2 — Single-VPS Proxy** | Private intranet + built-in proxy exit on the same VPS | Same as above, no domain or 3rd-party proxy | Adds built-in VLESS REALITY exit, Clash split-routing subscriptions, and kill switch | Bare-IP HTTPS one-click pairing (default port `8444`) or offline profile |
| **Tier 3 — Multi-Hop & Frontdoor** | Multi-exit routing, custom domain, and exposing LAN HTTPS apps | Domain or upstream exits as needed | Upstream subscriptions, custom exits, DDNS (Cloudflare / DuckDNS / DNSPod), frontdoor decoy site, SNI passthrough, custom DoH/STUN/routing rules | Domain HTTPS / bare-IP HTTPS |

> In Tier 1 (Private Intranet), normal Internet traffic stays on each device's local network; the kill switch stays disabled with an explanation until proxy routing is configured.

## Quick Start

For full options (`cloud-init` / `--password-file` automation, source installs, cloud firewall ports, and offline/bare-IP pairing steps), see the [Deployment Guide](docs/deploy-guide.en.md).

### 1. Install & Initialize the Server in One Command

Run the release `install.sh` from [GitHub Releases](https://github.com/je00/moonsage/releases) (pins the exact SHA-256 of the release source tarball and aborts on mismatch):

```bash
curl -fsSL https://github.com/je00/moonsage/releases/latest/download/install.sh | sudo bash
sudo moonsage-server init
```

> Allow your current SSH TCP port and the AWG primary/backup UDP ports printed by `init` (default primary `443`) in your cloud firewall; keep dashboard port `9080/TCP` **private**. For one-shot init (`--yes --owner admin`), `cloud-init` `--password-file`, or source installation, see the [Deployment Guide](docs/deploy-guide.en.md) ("2. Server Installation & Initialization").

### 2. Open the Private Dashboard via SSH Tunnel & Pair Devices

Create a local SSH forward from your computer (replace `SSH_PORT`, `SSH_USER`, and `YOUR_VPS_IP`):

```bash
ssh -N -o ExitOnForwardFailure=yes -L 127.0.0.1:9080:10.20.0.1:9080 -p SSH_PORT SSH_USER@YOUR_VPS_IP
```

Open `http://127.0.0.1:9080` in your browser, sign in, and enroll your devices:

- **Desktop (macOS / Linux / Windows)**: Install [MoonSage Desktop](https://github.com/je00/moonsage-app/releases) and pair via QR or enrollment code. Without a domain, run `sudo moonsage-server files install-profile` on the server first (offline profile import for Tier 1; bare-IP HTTPS pairing once Tier 2 subscription is enabled — see the [Deployment Guide](docs/deploy-guide.en.md)).
- **Linux Servers / Headless Hosts**: Download the client archive from [GitHub Releases](https://github.com/je00/moonsage/releases), install `moonsaged` / `moonsage`, and run `sudo moonsage enroll`.
- **Generic Linux NAS (Docker)**: Follow [client/nas/README.md](client/nas/README.md) to enroll with Docker Compose.

![MoonSage dark dashboard: node settings, subscription controls, and batch access-rule management](docs/images/console-desktop.png)

### 3. Switch to Direct Private Access & Inspect 3D Topology

Once your first device joins, verify direct access to `http://10.20.0.1:9080` over AWG and close the SSH tunnel. Enable Tier 2 or Tier 3 anytime from the dashboard, and open **内网节点 → 连接视图** (Nodes → Connections) to inspect the 3D lunar topology, allowed targets, and live traffic rates ([Rate details](docs/node-telemetry.md)):

![MoonSage dark 3D lunar topology view: AWG and VLESS node status, allowed target ports, and live traffic rates](docs/images/topology.png)

## Support Overview & Limitations

| Area | Supported Scope & Limitations |
| --- | --- |
| Server OS & Architecture | **Debian 12 / 13** and **Ubuntu 22.04 / 24.04**, `amd64` / `arm64`, `systemd` required |
| Networking & NAT | Working IPv4 route required; supports 1:1 NAT cloud VMs and dual-stack IPv6 public entry; **IPv6-only hosts are not supported** (AWG tunnel uses IPv4) |
| Frontdoor SNI Passthrough | Supported on Debian 12/13 and Ubuntu 24.04; **not supported on Ubuntu 22.04** (bundled nginx 1.18 stream module lacks `realip`) |
| Secure Boot | **Hosts with Secure Boot enabled are rejected by preflight** (unsigned AWG DKMS modules cannot load); disable Secure Boot, or enroll a MOK key and pass `--allow-secure-boot` |
| GCP OS Login | On GCP VMs with OS Login enabled, add a local SSH public key to the admin user's `~/.ssh/authorized_keys` and verify login before running SSH hardening |
| Desktop Clients | macOS (Apple Silicon / Intel), Linux `.deb` (Ubuntu 24.04 / Debian 13+, `amd64` / `arm64`), Windows x64 ([moonsage-app](https://github.com/je00/moonsage-app/releases)) |
| CLI & Generic NAS | Linux / macOS / Windows CLI (`moonsaged` auto-falls back to embedded `amneziawg-go` on Linux); generic Linux Docker Compose NAS ([client/nas/README.md](client/nas/README.md)) |

## Code signing policy

- **Zero Telemetry & Local Keys**: MoonSage contains **no telemetry, analytics, or crash reporting**. Configuration, keys, and logs remain strictly on your own server and devices, and device private keys are generated locally.
- **Current Signing Status**: Since 0.8.0, macOS builds are signed with an Apple Developer ID (Team ID `AFN2B7QTQS`) and the desktop `.dmg` is notarized by Apple. Windows builds and the 0.7.0 macOS builds are **not code-signed**. Every release ships with `SHA256SUMS` and GitHub build provenance attestations. Always verify checksums before installing.
- **Team Roles**: Author, code reviewer, and release approver roles are all currently held by maintainer **`je00`**.

<details>
<summary>Expand: OS bypass instructions (Windows / macOS), SHA256SUMS &amp; attestation verification, outbound network behavior</summary>

### OS Bypass Instructions

- **Windows (unsigned)**: SmartScreen may display *"Windows protected your PC"*. Verify `SHA256SUMS` first, then click **"More info" → "Run anyway"**.
  - **Defender flags `wstunnel.exe` (known since 0.7.0)**: on Windows 11 with real-time protection on (December 2026 signatures), Defender quarantines the bundled `wstunnel.exe` (the open-source WebSocket tunnel [erebe/wstunnel](https://github.com/erebe/wstunnel), used for the TCP fallback line) as `HackTool:Win32/Proxy!AMTB`, and setup stops with "moonsage install exit code 1". After verifying `SHA256SUMS`, open PowerShell as administrator, allow only this detection (`6` means Allow), then run the installer again and choose **"Add/Reinstall components"**:
    ```powershell
    Add-MpPreference -ThreatIDDefaultAction_Ids 2147951353 -ThreatIDDefaultAction_Actions 6
    ```
- **macOS (signed & notarized since 0.8.0)**: Download the `.dmg` in a browser, drag `MoonSage` into Applications and double-click it; when macOS asks whether to open an app downloaded from the Internet, click **"Open"**. Nothing else needs to be allowed. The command-line archive runs as is after a browser download too.
  - 0.7.0 is not signed or notarized, so macOS blocks its first launch: verify `SHA256SUMS`, double-click it once, then click **"Open Anyway"** next to the MoonSage message in **System Settings → Privacy & Security** (CLI: `xattr -dr com.apple.quarantine /Applications/MoonSage.app`; for browser-downloaded CLI archives, run `xattr -d com.apple.quarantine moonsage-macos-*.tar.gz` before extracting).

### Verifying `SHA256SUMS` & Build Attestations

Download both the release artifact and `SHA256SUMS` from the same release into one directory:

```bash
# Linux
sha256sum --ignore-missing -c SHA256SUMS

# macOS
shasum -a 256 --ignore-missing -c SHA256SUMS
```

Windows (PowerShell — compare against the matching line in `SHA256SUMS`, case-insensitive):

```powershell
(Get-FileHash .\moonsage-windows-amd64-<version>.zip -Algorithm SHA256).Hash
```

Verify GitHub Actions build provenance with GitHub CLI:

```bash
gh attestation verify <downloaded-file> --repo je00/moonsage
```

### Privacy & Outbound Network Connections

Based on actual code behavior, outbound connections occur only for:

- **Your own MoonSage server & user-configured endpoints**: Your MoonSage server, configured P2P STUN servers, and any proxy exits, subscriptions, DNS/DoH, or DDNS providers you configure.
- **Server client-package sync**: By default, `moonsage-server` syncs release manifests and archives from GitHub Releases (`je00/moonsage` and `je00/moonsage-app`). Set `SERVER_KIT_CLIENT_PACKAGE_SOURCE` to `mirror` (downloads archives from your configured mirror while reading manifests from GitHub) or `offline` (no outbound requests).
- **Desktop App update check**: Auto-check is off by default; when triggered or enabled, it contacts GitHub Releases (`je00/moonsage-app`) and any optional mirror URL in Settings. See `PRIVACY.md` in the desktop repository.

</details>

## Further Reading & License

- **Deployment & Operations**: [Deployment Guide (English)](docs/deploy-guide.en.md) · [开源部署指南（中文）](docs/deploy-guide.md) · [Operations Guide (ZH)](docs/operations.md) · [SNI Passthrough (ZH)](docs/passthrough.md) · [Public IP Change Runbook (ZH)](docs/public-ip-change-runbook.md)
- **Architecture & Clients**: [Management Plane Security Design (ZH)](docs/management-plane-design.md) · [Node Traffic Rates (ZH)](docs/node-telemetry.md) · [Client Daemon Guide (ZH)](client/README.md) · [Docker Compose NAS (ZH)](client/nas/README.md)
- **Community & Governance**: [Glossary (ZH)](GLOSSARY.md) · [Contributing](CONTRIBUTING.md) · [Security Policy](SECURITY.md)

> The server dashboard and CLI UI are currently primarily in Chinese; full server UI localization is planned for a future release. **Never share configuration files, subscription URLs, private keys, or backups in public issues.**

Licensed under the **GNU General Public License v3.0 (GPL-3.0)**. See [LICENSE](LICENSE).
