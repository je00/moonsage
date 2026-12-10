# MoonSage

A self-hosted private intranet and optional proxy suite combining a central VPS star hub with **AmneziaWG (AWG) + low-latency P2P hole-punching direct links**, automatic VPS relay fallback, and three-tier progressive deployment managed from a private web dashboard.

[简体中文](README.md) · [English](README.en.md) · [Deployment Guide](docs/deploy-guide.en.md) · [Desktop App Repo](https://github.com/je00/moonsage-app)

![AWG mesh: supports low-latency P2P hole-punching direct links with automatic VPS relay fallback; fine-grained target, TCP/UDP, and port-range permissions; Tier 1 intranet and Tier 2 single-VPS proxy need no domain or third-party proxy provider.](docs/images/network-map-en.svg)

## Highlights

- **AWG + P2P Low-Latency Direct Links**: Devices join a private network via your central VPS and automatically punch direct peer-to-peer AWG tunnels when reachable (for example, direct low-latency links between a laptop and home workstation/NAS). Behind strict NATs, traffic automatically falls back to the VPS relay, and when UDP is blocked, clients fail over to TCP via `wstunnel`.
- **Three-Tier Progressive Deployment**:
  1. **Tier 1 — Private Intranet & P2P Direct (Bare VPS, No Domain Needed)**: Deploy on a single bare VPS with one command to enable the host firewall, Mosh, device pairing (offline profiles; one-click bare-IP HTTPS pairing once the Tier 2 subscription service is enabled), and P2P mesh networking. Normal Internet traffic stays on each device's local network; the kill switch is disabled with an explanation until proxy routing is configured.
  2. **Tier 2 — Single-VPS Proxy**: Turn on a built-in VLESS REALITY proxy exit and split-routing subscriptions on the same VPS — no third-party proxy provider or separate exit host required.
  3. **Tier 3 — Multi-hop & Frontdoor**: Optionally add upstream proxy subscriptions, custom exit servers, Cloudflare / DuckDNS / DNSPod DDNS, a customizable frontdoor decoy site (minimal default template, custom static directory, or reverse proxy), SNI passthrough, and custom DoH / STUN / routing rules (with built-in domestic cross-border and international presets).
- **Cross-Platform Clients & Generic NAS**: Includes [MoonSage Desktop](https://github.com/je00/moonsage-app) (macOS Apple Silicon & Intel, Linux amd64 & arm64 `.deb`, Windows x64), the `moonsaged` CLI daemon (with an embedded `amneziawg-go` fallback on Linux hosts without kernel AWG modules), and a platform-agnostic [Docker Compose NAS setup](client/nas/README.md).
- **Safe, Rollback-Capable Operations**: The dashboard listens only on the private interface; SSH migration, SSH auth hardening, and nftables firewall changes run as independent transactions with automatic rollback on timeout. Client private keys are generated locally in the browser or on the device; the VPS never stores them.

## Server Support Matrix & Limitations

| Area | Supported Scope & Limitations |
| --- | --- |
| OS & Architecture | **Debian 12 / 13** and **Ubuntu 22.04 / 24.04**, **amd64 / arm64**, systemd required |
| Networking & NAT | Working IPv4 route required; supports 1:1 NAT cloud VMs and dual-stack IPv6 public entry; **IPv6-only hosts are not supported** (AWG tunnel uses IPv4) |
| Frontdoor SNI Passthrough | Supported on Debian 12/13 and Ubuntu 24.04; **not supported on Ubuntu 22.04** (bundled nginx 1.18 stream module lacks `realip`) |
| Secure Boot | **Hosts with Secure Boot enabled are rejected by preflight** (unsigned AWG DKMS modules cannot load); disable Secure Boot, or enroll your own MOK key for DKMS and pass `--allow-secure-boot` |
| GCP OS Login | On GCP instances with OS Login enabled, add a local SSH public key to the admin user's `authorized_keys` and verify login before running SSH hardening |
| Not Yet Hardware-Verified | The first release was verified on a fresh GCP Ubuntu 24.04 amd64 VM (1:1 NAT, non-root sudo user): one-command install, firewall, offline and bare-IP HTTPS pairing, Tier 2 VLESS, plus the preflight refusal on a Secure Boot host. Covered in code/offline/VM checks, but **not yet verified on real physical/cloud machines**: public-IPv6 cloud hosts and Secure Boot hosts with your own MOK signing |

## Quick Start

For full instructions (Ubuntu/ARM64/NAT/generic Docker NAS and Tier 1–3 setup), see the [Deployment Guide](docs/deploy-guide.en.md).

### 1. One-Command Server Install (Recommended)

Run the release `install.sh` from [GitHub Releases](https://github.com/je00/moonsage/releases). It pins the exact SHA-256 of the release source tarball and aborts if verification fails:

```bash
# Install commands only, then run interactive setup
curl -fsSL https://github.com/je00/moonsage/releases/latest/download/install.sh | sudo bash
sudo moonsage-server init
```

To install and initialize in one step (non-interactive / cloud-init environments must provide both `--yes` and a root-owned `0600` `--password-file`):

```bash
# Interactive terminal (prints generated admin password once)
curl -fsSL https://github.com/je00/moonsage/releases/latest/download/install.sh | sudo bash -s -- --yes --owner admin

# Non-interactive / automated environment
curl -fsSL https://github.com/je00/moonsage/releases/latest/download/install.sh | \
  sudo bash -s -- --yes --owner admin --password-file /root/moonsage-admin.pass
```

> Source install alternative: clone this repository and run `sudo bash install-server-kit.sh install && sudo moonsage-server preflight && sudo moonsage-server init`. Allow your current SSH TCP port and the AWG primary/backup UDP ports (default primary `443`) in your cloud firewall; keep dashboard port `9080/TCP` **private**.

### 2. Sign In to the Private Dashboard & Pair Devices

Open an SSH tunnel from your computer (replace `SSH_PORT`, `SSH_USER`, and `YOUR_VPS_IP`):

```bash
ssh -N -o ExitOnForwardFailure=yes -L 127.0.0.1:9080:10.20.0.1:9080 -p SSH_PORT SSH_USER@YOUR_VPS_IP
```

Open `http://127.0.0.1:9080` in your browser and sign in:
- **Desktop (macOS / Linux / Windows)**: Install [MoonSage Desktop](https://github.com/je00/moonsage-app/releases) and pair via QR code or enrollment code. Without a domain, first run `sudo moonsage-server files install-profile` on the server to set up profile publishing: with Tier 1 only it publishes offline profiles (run `sudo moonsage enroll --offline` on the device, approve it, then import the signed profile downloaded from the dashboard); once the Tier 2 Clash subscription is enabled it publishes over bare-IP HTTPS and the pairing address is `<VPS_IP>:<subscription port>` (default `8444`).
- **Linux Servers / Headless Hosts**: Download a client archive from [GitHub Releases](https://github.com/je00/moonsage/releases), install `moonsaged`/`moonsage`, and run `sudo moonsage enroll`. If kernel AmneziaWG is unavailable, `moonsaged` automatically uses its embedded `amneziawg-go` driver.
- **Generic Linux NAS (Docker)**: Follow [client/nas/README.md](client/nas/README.md) to enroll via Docker Compose.

Once you can reach `http://10.20.0.1:9080` directly over AWG, close the SSH tunnel. Enable Tier 2 (Single-VPS Proxy) or Tier 3 (Multi-hop & Frontdoor) from the dashboard whenever needed.

![Access rules preview: add target, protocol, and port-range rules in batches](docs/images/console-desktop.png)

### 3. Inspect Node Topology & Live Traffic

Open **内网节点 → 连接视图** (Nodes → Connections) in the dashboard to inspect the 3D topology, access rules, and live traffic rates ([Rate details](docs/node-telemetry.md)):

![Local demo topology view: AWG and VLESS nodes, allowed targets, ports, and live traffic rates](docs/images/topology.png)

## Code signing policy

### Signing Status & OS Bypass Instructions

- **Windows (unsigned)**: Windows CLI archives and Desktop installers are **not code-signed**. Windows SmartScreen may display *"Windows protected your PC"*. Verify the file against `SHA256SUMS` first, then click **"More info" → "Run anyway"**.
- **macOS (first release unsigned & unnotarized)**: First-release macOS Desktop `.dmg` installers and CLI archives are **not yet signed or notarized with an Apple Developer ID**. After verifying `SHA256SUMS`:
  - **Desktop `.dmg` (recommended GUI steps)**: Open the `.dmg`, drag `MoonSage` into Applications, try opening it once, then go to **System Settings → Privacy & Security**, scroll to the MoonSage message, click **"Open Anyway"**, and authenticate.
  - **CLI fallback**: For Desktop, run `xattr -dr com.apple.quarantine /Applications/MoonSage.app`. For CLI archives downloaded via browser, run `xattr -d com.apple.quarantine moonsage-macos-*.tar.gz` before extracting (archives downloaded via `curl` in a terminal do not receive the quarantine attribute).
  - These instructions will be updated once Apple Developer notarization is enabled.
- **Linux**: `.deb` and `.tar.gz` releases ship with `SHA256SUMS` and GitHub build provenance attestations.

### Verifying `SHA256SUMS` & Build Attestations

Download both the release file and `SHA256SUMS` from the same release into one directory:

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

### Team Roles

Author, code reviewer, and release approver roles are all currently held by maintainer **`je00`**.

### Privacy & Network Connections

MoonSage contains **no telemetry, analytics, or crash reporting**. Configuration, keys, and logs remain strictly on your own server and devices. Based on actual code behavior, outbound connections occur only for:

- **Your own MoonSage server & user-configured endpoints**: Clients connect to your MoonSage server, configured P2P STUN servers, and any proxy exits, subscriptions, DNS/DoH, or DDNS providers you configure.
- **Server client-package sync**: By default, `moonsage-server` syncs release manifests and archives from GitHub Releases (`je00/moonsage` and `je00/moonsage-app`). Set `SERVER_KIT_CLIENT_PACKAGE_SOURCE` to `mirror` (downloads archives from your configured mirror while still reading manifests from GitHub) or `offline` (no outbound requests).
- **Desktop App update check**: Auto-check is off by default; when triggered or enabled, it contacts GitHub Releases (`je00/moonsage-app`) and any optional mirror URL configured in Settings. See `PRIVACY.md` in the desktop repository for details.

## Further Reading

- [Deployment Guide (English)](docs/deploy-guide.en.md) · [开源部署指南（中文）](docs/deploy-guide.md)
- [Operations Guide (ZH)](docs/operations.md) · [SNI Passthrough (ZH)](docs/passthrough.md) · [Public IP Change Runbook (ZH)](docs/public-ip-change-runbook.md)
- [Management Plane Security Design (ZH)](docs/management-plane-design.md) · [Client Daemon Guide (ZH)](client/README.md) · [Docker Compose NAS (ZH)](client/nas/README.md)
- [Glossary (ZH)](GLOSSARY.md) · [Contributing](CONTRIBUTING.md) · [Security Policy](SECURITY.md)

> The server dashboard and CLI UI are currently primarily in Chinese; full server UI localization is planned for a future release. **Never share configuration files, subscription URLs, private keys, or backups in public issues.**

## License

Licensed under the **GNU General Public License v3.0 (GPL-3.0)**. See [LICENSE](LICENSE).
