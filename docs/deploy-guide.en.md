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
| Not Yet Hardware-Verified | The first release was verified on a fresh GCP Ubuntu 24.04 amd64 VM (install, firewall, offline and bare-IP HTTPS pairing, Tier 2 VLESS, and the preflight refusal on a Secure Boot host). Covered by code/offline/VM checks, **not yet verified on real cloud/physical hardware**: public-IPv6 cloud hosts and Secure Boot hosts with your own MOK signing |

### Cloud Firewall Checklist

| Port | Protocol | Purpose |
| --- | --- | --- |
| Current SSH port (default `22`) | TCP | Allow; during SSH migration also allow the new public SSH port (default `62222`) |
| AWG primary (default `443`) & backup port | UDP | Allow; confirm exact ports from `init` output |
| `443` (optional) | TCP | Required only when enabling Tier 2/3 proxy (VLESS REALITY) or public frontdoor |
| `80` (optional) | TCP | Needed only for bare-IP Let's Encrypt HTTP-01 certificates (both issuance and renewal must reach it; bare-IP certificates last about 160 hours); otherwise use offline profile import |
| Subscription/profile port (default `8444`, optional) | TCP | Open once the Tier 2 Clash subscription is enabled: subscription downloads and one-click bare-IP HTTPS pairing use it |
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
   - First run `sudo moonsage-server files install-profile` on the server to set up profile publishing. Without a domain and with Tier 1 only, it publishes **offline profiles**.
   - On the device run `sudo moonsage enroll --offline` (or click "Offline import" in the Desktop App enrollment wizard), then approve the enrollment code in the dashboard's Intranet Nodes page, or run `sudo moonsage-server approve --yes` on the server and pass the code on stdin. Download the signed profile from the dashboard after approval (the CLI prints its path instead), hand it to the device, and import it within 30 minutes via `sudo moonsage enroll --profile <file>` or the Desktop App offline import, then delete the file.
   - For one-click pairing (scan or paste the code and the device joins by itself over bare-IP HTTPS), enable the Tier 2 Clash subscription first: it obtains a short-lived Let's Encrypt IP certificate over TCP 80, after which the pairing address is `<VPS_IP>:<subscription port>` (default `8444`), e.g. `sudo moonsage enroll --front 203.0.113.5:8444`; use your domain instead if you have a stable one.
3. **Verify intranet & P2P direct links**:
   - Confirm you can open `http://10.20.0.1:9080` directly over AWG, then close the SSH tunnel.
   - Once two or more devices are paired, `moonsaged` coordinates **AWG P2P hole-punching** automatically (inspect status/latency in the Desktop App Intranet page or `moonsage devices`; unreachable peers automatically fall back to VPS relay).
   - In Tier 1, regular Internet traffic uses each device's local connection and the kill switch stays disabled with an explanatory message.
4. **Host firewall & Mosh**: Run the SSH migration/hardening and nftables firewall transactions from the dashboard's Security section (each requires confirmation from a second independent connection and rolls back automatically on timeout). Enable Mosh from the setup wizard if desired.

### Tier 2: Single-VPS Proxy (No Third-Party Proxy Provider)

1. In the dashboard setup wizard, enable **VLESS REALITY** and **Clash Subscriptions** without entering any upstream proxy provider URL or external exit.
2. Under Direct & DNS settings, pick either the **Domestic Cross-Border** or **International** preset, or customize DoH, STUN, and routing rules.
3. Refresh your device profile to unlock proxy routing and the **kill switch** in MoonSage Desktop / `moonsaged`.
4. The new `443/TCP` and subscription ports must pass the firewalls: allow them in the cloud security group (plus TCP 80 for the certificate), then re-apply the host firewall from the dashboard's Security section (the candidate rules pick up enabled service ports automatically; confirm from an independent connection as before).

### Tier 3: Multi-hop & Frontdoor (Optional)

- **Upstream providers & custom exits**: Add proxy subscriptions or named exit nodes and assign them per device.
- **DDNS**: Supports **Cloudflare**, **DuckDNS**, and **DNSPod** for dynamic VPS IPs.
- **Public frontdoor & decoy site**: Consolidate proxy, profile/subscription delivery, and TCP fallback onto `443/TCP` while serving a minimal default template, a custom local static directory, or a reverse-proxied upstream site to ordinary visitors.
- **SNI passthrough** (Debian 12/13, Ubuntu 24.04): Expose HTTPS services running on AWG devices under their own subdomains without terminating TLS on the VPS (see [docs/passthrough.md](passthrough.md)).

## 4. Clients & Generic NAS

### Desktop App (macOS / Linux / Windows)

Download installers from [je00/moonsage-app Releases](https://github.com/je00/moonsage-app/releases):

- **macOS**: `MoonSage_<version>_aarch64.dmg` (Apple Silicon) or `MoonSage_<version>_x64.dmg` (Intel). Signed and notarized since 0.8.0 — drag it into Applications and double-click. 0.7.0 is unnotarized: verify `SHA256SUMS`, try opening it once (it gets blocked), then click **Open Anyway** next to the MoonSage message in **System Settings → Privacy & Security** (CLI: `xattr -dr com.apple.quarantine /Applications/MoonSage.app`).
- **Linux Desktop**: `MoonSage_<version>_amd64.deb` or `MoonSage_<version>_arm64.deb` (Ubuntu 24.04 / Debian 13+), installed via `sudo apt install ./MoonSage_<version>_<arch>.deb`.
- **Windows**: `MoonSage_<version>_x64-setup.exe`. Unsigned — verify `SHA256SUMS`, then click **More info → Run anyway** in SmartScreen.
  - **Defender flags `wstunnel.exe` (known since 0.7.0)**: on Windows 11 with real-time protection on (December 2026 signatures), Defender quarantines the bundled `wstunnel.exe` (the open-source WebSocket tunnel [erebe/wstunnel](https://github.com/erebe/wstunnel), used for the TCP fallback line) as `HackTool:Win32/Proxy!AMTB`, and setup stops with "moonsage install exit code 1". After verifying `SHA256SUMS`, open PowerShell as administrator, allow only this detection (`6` means Allow), then run the installer again and choose **"Add/Reinstall components"**:
    ```powershell
    Add-MpPreference -ThreatIDDefaultAction_Ids 2147951353 -ThreatIDDefaultAction_Actions 6
    ```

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
