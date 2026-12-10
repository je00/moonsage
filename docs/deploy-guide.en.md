# MoonSage Open-Source Deployment Guide

[Back to README](../README.en.md) · [中文版](deploy-guide.md)

This guide walks external users through deploying MoonSage from scratch on common cloud VMs (Debian / Ubuntu, amd64 / arm64, NAT instances) and client devices using the three-tier progressive model.

## 1. Support Matrix & Limitations

| Area | Details |
| --- | --- |
| Server OS | **Debian 12 / 13** and **Ubuntu 22.04 / 24.04** (`amd64` / `arm64`), `systemd` required |
| Networking | Working IPv4 route required; supports 1:1 NAT cloud VMs and dual-stack IPv6 public entry; **IPv6-only hosts are not supported** (AWG tunnel carries IPv4) |
| SNI Passthrough | Supported on Debian 12/13 and Ubuntu 24.04; **not supported on Ubuntu 22.04** (nginx 1.18 stream module lacks `realip`) |
| Secure Boot | **Preflight rejects hosts with Secure Boot enabled** (unsigned AWG DKMS modules cannot load). Disable Secure Boot, or sign DKMS with your own MOK key and pass `--allow-secure-boot` |
| GCP OS Login | On GCP instances with OS Login enabled, place a local SSH public key in the admin user's `~/.ssh/authorized_keys` and verify login before SSH hardening |
| Clients | Desktop: macOS (Apple Silicon / Intel), Linux (amd64 / arm64 `.deb`, Ubuntu 24.04 / Debian 13+), Windows x64; CLI: Linux/macOS/Windows; Generic NAS: Linux Docker Compose |
| Not Yet Hardware-Verified | Covered by code/offline/VM checks, **not yet verified on real cloud/physical hardware**: `amd64` Ubuntu cloud hosts, public-IPv6 cloud hosts, and Secure Boot hosts |

### Cloud Firewall Checklist

| Port | Protocol | Purpose |
| --- | --- | --- |
| Current SSH port (default `22`) | TCP | Allow; during SSH migration also allow the new public SSH port (default `62222`) |
| AWG primary (default `443`) & backup port | UDP | Allow; confirm exact ports from `init` output |
| `443` (optional) | TCP | Required only when enabling Tier 2/3 proxy (VLESS REALITY) or public frontdoor |
| `80` (optional) | TCP | Needed only for bare-IP Let's Encrypt HTTP-01 certificates; otherwise use offline profile import |
| Dashboard (default `9080`) | TCP | **Keep closed to the public Internet**; access via SSH tunnel or AWG only |

## 2. Server Installation & Initialization

### Option A: One-Command Install (Recommended)

```bash
# 1. Verify and install the global moonsage-server command
curl -fsSL https://github.com/je00/moonsage/releases/latest/download/install.sh | sudo bash

# 2. Interactive initialization
sudo moonsage-server init
```

Install and initialize in a single run:

```bash
# Interactive terminal (auto-generated password printed once)
curl -fsSL https://github.com/je00/moonsage/releases/latest/download/install.sh | \
  sudo bash -s -- --yes --owner admin

# Non-interactive / cloud-init (password file must be root-owned mode 0600)
sudo install -m 600 -o root -g root /dev/null /root/moonsage-admin.pass
printf '%s\n' '<your-strong-password>' | sudo tee /root/moonsage-admin.pass >/dev/null
curl -fsSL https://github.com/je00/moonsage/releases/latest/download/install.sh | \
  sudo bash -s -- --yes --owner admin --password-file /root/moonsage-admin.pass
```

Common `init` flags: `--web-port`, `--public-ip` (optional override on NAT VMs; auto-detected by default), `--awg-port`, `--awg-backup-port`, `--ssh-user` (non-root sudo admin user), `--no-high-risk-writes` (restrict high-risk dashboard actions to preview-only; fresh installs enable writes by default), `--allow-secure-boot`.

### Option B: Install from Source

```bash
sudo apt-get update
sudo apt-get install -y git ca-certificates python3
sudo git clone https://github.com/je00/moonsage.git /opt/moonsage-src
cd /opt/moonsage-src
sudo bash install-server-kit.sh install
sudo moonsage-server preflight
sudo moonsage-server init
```

> If preflight or init reports missing kernel headers, install `linux-headers-$(uname -r)` and re-run `sudo moonsage-server init`.

## 3. Three-Tier Progressive Setup

### Tier 1: Private Intranet & P2P Direct (Bare VPS, No Domain)

1. **Open the private dashboard** through an SSH tunnel and sign in at `http://127.0.0.1:9080`:
   ```bash
   ssh -N -o ExitOnForwardFailure=yes -L 127.0.0.1:9080:10.20.0.1:9080 -p <SSH_PORT> <SSH_USER>@<VPS_IP>
   ```
2. **Pair devices without a domain**:
   - Start enrollment on your device (Desktop App enrollment wizard or `sudo moonsage enroll --front <VPS_IP>`), then approve the device in the dashboard (or via `sudo moonsage-server approve --yes` on the server).
   - If TCP port 80 is reachable and bare-IP HTTPS issuance is enabled, the device automatically fetches its authenticated profile over HTTPS. Otherwise, export the **offline profile** from the dashboard and import it via `sudo moonsage enroll --profile <file>` or the Desktop App offline import flow.
3. **Verify intranet & P2P direct links**:
   - Confirm you can open `http://10.20.0.1:9080` directly over AWG, then close the SSH tunnel.
   - Once two or more devices are paired, `moonsaged` coordinates **AWG P2P hole-punching** automatically (inspect status/latency in the Desktop App Intranet page or `moonsage devices`; unreachable peers automatically fall back to VPS relay).
   - In Tier 1, regular Internet traffic uses each device's local connection and the kill switch stays disabled with an explanatory message.
4. **Host firewall & Mosh**: Run the SSH migration/hardening and nftables firewall transactions from the dashboard's Security section (each requires confirmation from a second independent connection and rolls back automatically on timeout). Enable Mosh from the setup wizard if desired.

### Tier 2: Single-VPS Proxy (No Third-Party Proxy Provider)

1. In the dashboard setup wizard, enable **VLESS REALITY** and **Clash Subscriptions** without entering any upstream proxy provider URL or external exit.
2. Under Direct & DNS settings, pick either the **Domestic Cross-Border** or **International** preset, or customize DoH, STUN, and routing rules.
3. Refresh your device profile to unlock proxy routing and the **kill switch** in MoonSage Desktop / `moonsaged`.

### Tier 3: Multi-hop & Frontdoor (Optional)

- **Upstream providers & custom exits**: Add proxy subscriptions or named exit nodes and assign them per device.
- **DDNS**: Supports **Cloudflare**, **DuckDNS**, and **DNSPod** for dynamic VPS IPs.
- **Public frontdoor & decoy site**: Consolidate proxy, profile/subscription delivery, and TCP fallback onto `443/TCP` while serving a minimal default template, a custom local static directory, or a reverse-proxied upstream site to ordinary visitors.
- **SNI passthrough** (Debian 12/13, Ubuntu 24.04): Expose HTTPS services running on AWG devices under their own subdomains without terminating TLS on the VPS (see [docs/passthrough.md](passthrough.md)).

## 4. Clients & Generic NAS

### Desktop App (macOS / Linux / Windows)

Download installers from [je00/moonsage-app Releases](https://github.com/je00/moonsage-app/releases):

- **macOS**: `MoonSage_<version>_aarch64.dmg` (Apple Silicon) or `MoonSage_<version>_x64.dmg` (Intel). First release is unnotarized — verify `SHA256SUMS`, then allow via **System Settings → Privacy & Security → Open Anyway** (CLI fallback: `xattr -dr com.apple.quarantine /Applications/MoonSage.app`).
- **Linux Desktop**: `MoonSage_<version>_amd64.deb` or `MoonSage_<version>_arm64.deb` (Ubuntu 24.04 / Debian 13+), installed via `sudo apt install ./MoonSage_<version>_<arch>.deb`.
- **Windows**: `MoonSage_<version>_x64-setup.exe`. Unsigned — verify `SHA256SUMS`, then click **More info → Run anyway** in SmartScreen.

### Linux CLI Client (amd64 / arm64)

```bash
sha256sum --ignore-missing -c SHA256SUMS
tar -xzf moonsage-linux-amd64-<version>.tar.gz
sudo sh moonsage-linux-amd64-<version>/moonsage-install.sh
```

- Uses kernel AmneziaWG when available and automatically falls back to the embedded `amneziawg-go` driver when no kernel module is present.
- Grants control-socket read access to `sudo` (or `wheel` when `sudo` does not exist).

### Generic Docker Compose NAS

Any Linux NAS (amd64 / arm64) with Docker Engine, Docker Compose, and `/dev/net/tun` can enroll cleanly without vendor-specific scripts or mounting `docker.sock`:

```bash
cd client/nas
printf 'MOONSAGE_NAME=my-nas\nMOONSAGE_FRONT=<VPS_IP_OR_DOMAIN>:443\n' > .env
docker compose up -d --build
docker compose exec moonsage moonsage enroll
```

See [client/nas/README.md](../client/nas/README.md) for host vs. shared-container networking, `rp_filter`, and clean uninstall steps.

## 5. Updates & Maintenance

- **Server updates**: Pull or unpack the new release source and run `sudo bash ./moonsage-server update`. Health checks run automatically and attempt code rollback on failure without overwriting `/etc/server-kit`.
- **Diagnostics**:
  ```bash
  sudo moonsage-server status           # Dashboard status
  sudo moonsage-server manager status   # Managed services and listening ports
  sudo moonsage-server manager audit    # Configuration & security audit
  sudo moonsage-server recovery         # Recovery menu via SSH or cloud console
  ```
