#!/usr/bin/env bash

set -euo pipefail

# AmneziaWG 服务端管理器。

AWG_DIR="${AWG_DIR:-/etc/amneziawg}"
AWG_QUICK_CONFIG_DIR="${AWG_QUICK_CONFIG_DIR:-/etc/amnezia/amneziawg}"
AWG_IFACE="${AWG_IFACE:-awg0}"
AWG_SUBNET_CIDR="${AWG_SUBNET_CIDR:-10.20.0.0/24}"
AWG_SERVER_IP="${AWG_SERVER_IP:-}"
AWG_PRIMARY_PORT="${AWG_PRIMARY_PORT:-443}"
AWG_BACKUP_PORT1="${AWG_BACKUP_PORT1:-}"
AWG_BACKUP_PORT2="${AWG_BACKUP_PORT2:-}"
AWG_MTU="${AWG_MTU:-1280}"
AWG_PUBLIC_IP="${AWG_PUBLIC_IP:-}"
AWG_PPA_SERIES="${AWG_PPA_SERIES:-}"
OS_RELEASE_PATH="${OS_RELEASE_PATH:-/etc/os-release}"
AWG_PPA_FINGERPRINT="75C9DD72C799870E310542E24166F2C257290828"
AWG_PPA_KEY_URL="${AWG_PPA_KEY_URL:-https://keyserver.ubuntu.com/pks/lookup?op=get&search=0x${AWG_PPA_FINGERPRINT}}"
AWG_PPA_URL="${AWG_PPA_URL:-https://ppa.launchpadcontent.net/amnezia/ppa/ubuntu}"

SERVER_KIT_DIR="${SERVER_KIT_DIR:-/etc/server-kit}"
PORTS_PATH="${PORTS_PATH:-${SERVER_KIT_DIR}/ports.json}"
AWG_ACCESS_PATH_EXPLICIT="$([[ -n "${AWG_ACCESS_PATH+x}" ]] && echo 1 || echo 0)"
AWG_ACCESS_PENDING_PATH_EXPLICIT="$([[ -n "${AWG_ACCESS_PENDING_PATH+x}" ]] && echo 1 || echo 0)"
AWG_ACCESS_PATH="${AWG_ACCESS_PATH:-${SERVER_KIT_DIR}/awg-access.json}"
AWG_ACCESS_PENDING_PATH="${AWG_ACCESS_PENDING_PATH:-${SERVER_KIT_DIR}/awg-access.pending.json}"
MODULES_DIR="${MODULES_DIR:-/lib/modules}"
# 上报口记的待确认网关、线路上报（X16 同名导入时清这台的那份）
HOME_GATEWAYS_PATH="${HOME_GATEWAYS_PATH:-/var/lib/server-kit-client-report/home-gateways.json}"
CLIENT_REPORTS_PATH="${CLIENT_REPORTS_PATH:-/var/lib/server-kit-client-report/reports.json}"
DRY_RUN="${DRY_RUN:-0}"
# 登记是空的也生成规则（X13）：只有 install_and_run 用 local 打开。这里直接赋值、不从环境读（审查低 3）：
# 外面 export 了同名变量也会被盖掉，install 以外的操作照样拒绝空登记。
INSTALL_RENDER_EMPTY=0

refresh_paths() {
  STATE_FILE="${AWG_DIR}/manager.conf"
  CONF="${AWG_DIR}/${AWG_IFACE}.conf"
  PEER_DB="${AWG_DIR}/peers.tsv"
  DISABLED_PEER_DB="${AWG_DIR}/peers.disabled.tsv"
  PEER_CREDENTIAL_DB="${AWG_DIR}/peer-credentials.tsv"
  ENROLLMENT_STATE="${AWG_DIR}/enrollments.json"
  SERVER_KEY_FILE="${AWG_DIR}/server_private.key"
  NFT_RULES_PATH="${AWG_DIR}/server-kit-amneziawg.nft"
  AUTO_REBOOT_CONFIG="${SERVER_KIT_DIR}/52server-kit-no-auto-reboot.conf"
  AUDIT_PATH="${SERVER_KIT_DIR}/amneziawg-audit.log"
  NODE_CLEANUP_PATH="${AWG_DIR}/node-cleanup.json"   # 删掉的设备待收拾的清单（X16，lib/server_kit_node_cleanup.py）
  NODE_DOMAINS_PATH="${SERVER_KIT_DIR}/node-domains.json"
  HOME_LAN_PATH="${SERVER_KIT_DIR}/home-lan.json"
  CLASH_PUBLICATION_STATE="${SERVER_KIT_DIR}/clash-publications.json"
  VLESS_POLICY="${SERVER_KIT_DIR}/vless-access.json"
  CLASH_INPUT_CONFIG="${SERVER_KIT_DIR}/clash-inputs.json"
  SERVER_RELAY_CONFIG="${SERVER_KIT_DIR}/server-relay.json"
  AWG_QUICK_COMPAT_CONF="${AWG_QUICK_CONFIG_DIR}/${AWG_IFACE}.conf"
  if [[ "${AWG_ACCESS_PATH_EXPLICIT}" != "1" ]]; then
    AWG_ACCESS_PATH="${SERVER_KIT_DIR}/awg-access.json"
  fi
  if [[ "${AWG_ACCESS_PENDING_PATH_EXPLICIT}" != "1" ]]; then
    AWG_ACCESS_PENDING_PATH="${SERVER_KIT_DIR}/awg-access.pending.json"
  fi
}
refresh_paths

red() { printf '\033[31m%s\033[0m\n' "$*"; }
green() { printf '\033[32m%s\033[0m\n' "$*"; }
yellow() { printf '\033[33m%s\033[0m\n' "$*"; }
bold() { printf '\033[1m%s\033[0m\n' "$*"; }

require_root() {
  if [[ "${EUID}" -ne 0 && "${DRY_RUN}" != "1" ]]; then
    echo "请使用 root 运行此脚本。" >&2
    exit 1
  fi
}

check_debian() {
  if [[ "${DRY_RUN}" == "1" ]]; then
    return 0
  fi
  if [[ ! -r "${OS_RELEASE_PATH}" ]]; then
    echo "无法识别当前系统。" >&2
    exit 1
  fi
  # shellcheck disable=SC1091
  source "${OS_RELEASE_PATH}"
  if [[ "${ID:-}" != "debian" ]] && [[ "${ID_LIKE:-}" != *"debian"* ]]; then
    echo "此脚本仅支持 Debian 或 Debian 系发行版。" >&2
    exit 1
  fi
}

ensure_layout() {
  install -d -m 700 "${AWG_DIR}"
  install -d -m 700 "${SERVER_KIT_DIR}" "${SERVER_KIT_DIR}/run"
  [[ -f "${PEER_DB}" ]] || install -m 600 /dev/null "${PEER_DB}"
  [[ -f "${DISABLED_PEER_DB}" ]] || install -m 600 /dev/null "${DISABLED_PEER_DB}"
  [[ -f "${PEER_CREDENTIAL_DB}" ]] || install -m 600 /dev/null "${PEER_CREDENTIAL_DB}"
}

ensure_awg_quick_compat_link() {
  install -d -m 700 "${AWG_QUICK_CONFIG_DIR}"
  if [[ -e "${AWG_QUICK_COMPAT_CONF}" && ! -L "${AWG_QUICK_COMPAT_CONF}" ]]; then
    echo "兼容配置路径已存在且不是软连接：${AWG_QUICK_COMPAT_CONF}" >&2
    return 1
  fi
  ln -sfn -- "${CONF}" "${AWG_QUICK_COMPAT_CONF}"
}

record_audit() {
  local action="$1"
  local subject="${2:--}"
  local address="${3:--}"
  ensure_layout
  printf '%s action=%s subject=%s address=%s\n' \
    "$(date -u +%Y-%m-%dT%H:%M:%SZ)" "${action}" "${subject}" "${address}" >> "${AUDIT_PATH}"
  chmod 600 "${AUDIT_PATH}"
  python3 - "${AUDIT_PATH}" <<'PYTHON'
import datetime
import os
import sys

path = sys.argv[1]
cutoff = datetime.datetime.now(datetime.timezone.utc) - datetime.timedelta(days=14)
kept = []
with open(path, encoding="utf-8") as source:
    for line in source:
        try:
            created = datetime.datetime.fromisoformat(line.split(" ", 1)[0].replace("Z", "+00:00"))
        except ValueError:
            continue
        if created >= cutoff:
            kept.append(line)
temporary = f"{path}.tmp.{os.getpid()}"
with open(temporary, "w", encoding="utf-8", newline="\n") as output:
    output.writelines(kept)
os.chmod(temporary, 0o600)
os.replace(temporary, path)
PYTHON
}

enforce_client_key_lockdown() {
  local helper="${SCRIPT_DIR}/lib/server_kit_client_keys.py"
  [[ "${SERVER_KIT_TESTING:-0}" != "1" ]] || return 0
  [[ -r "${helper}" ]] || {
    echo "缺少 AWG 节点凭据安全检查模块。" >&2
    return 1
  }
  python3 "${helper}" verify >/dev/null || {
    echo "AWG 节点凭据安全检查未通过，拒绝修改或启动 AWG。" >&2
    python3 "${helper}" status >&2 || true
    return 1
  }
}

show_audit() {
  [[ -r "${AUDIT_PATH}" ]] || { echo "暂无 AWG 审计记录：${AUDIT_PATH}"; return 0; }
  tail -n 100 "${AUDIT_PATH}"
}

validate_port() {
  local port="$1"
  [[ "${port}" =~ ^[0-9]+$ ]] && (( 10#${port} >= 1 && 10#${port} <= 65535 ))
}

validate_low_udp_port() {
  local port="$1"
  validate_port "${port}" && (( 10#${port} >= 1 && 10#${port} <= 9999 ))
}

validate_peer_name() {
  [[ "$1" =~ ^[A-Za-z0-9][A-Za-z0-9._-]{0,62}$ ]]
}

validate_ipv4() {
  python3 - "$1" <<'PYTHON'
import ipaddress
import sys

try:
    address = ipaddress.ip_address(sys.argv[1])
except ValueError:
    raise SystemExit(1)
raise SystemExit(0 if address.version == 4 else 1)
PYTHON
}

subnet_value() {
  local action="$1"
  local value="${2:-}"
  python3 - "${AWG_SUBNET_CIDR}" "${AWG_SERVER_IP}" "${action}" "${value}" <<'PYTHON'
import ipaddress
import sys

network_text, server_text, action, value = sys.argv[1:]
network = ipaddress.ip_network(network_text, strict=False)
if action == "server":
    if network.version != 4 or network.num_addresses < 4:
        raise SystemExit(1)
    print(next(network.hosts()))
    raise SystemExit(0)
server = ipaddress.ip_address(server_text)
if network.version != 4 or server not in network or server in (network.network_address, network.broadcast_address):
    raise SystemExit(1)
if action == "prefix":
    print(network.prefixlen)
elif action == "contains-client":
    address = ipaddress.ip_address(value)
    if address not in network or address in {network.network_address, network.broadcast_address, server}:
        raise SystemExit(1)
elif action == "map-last":
    old = ipaddress.ip_address(value)
    address = ipaddress.ip_address(int(network.network_address) + int(str(old).split(".")[-1]))
    if address not in network or address in {network.network_address, network.broadcast_address, server}:
        raise SystemExit(1)
    print(address)
else:
    raise SystemExit(1)
PYTHON
}

if [[ -z "${AWG_SERVER_IP}" ]]; then
  AWG_SERVER_IP=10.20.0.1
  if [[ "${AWG_SUBNET_CIDR}" != "10.20.0.0/24" ]]; then
    if ! AWG_SERVER_IP="$(subnet_value server)"; then
      echo "无法确定 AmneziaWG 网段的服务端地址：${AWG_SUBNET_CIDR}" >&2
      return 1 2>/dev/null || exit 1
    fi
  fi
fi

validate_settings() {
  validate_ipv4 "${AWG_SERVER_IP}" || {
    echo "AmneziaWG 服务端地址无效：${AWG_SERVER_IP}" >&2
    return 1
  }
  subnet_value prefix >/dev/null || {
    echo "AmneziaWG 网段或服务端地址不匹配：${AWG_SUBNET_CIDR} / ${AWG_SERVER_IP}" >&2
    return 1
  }
  validate_low_udp_port "${AWG_PRIMARY_PORT}" || {
    echo "主入口必须是 1–9999 的 UDP 端口：${AWG_PRIMARY_PORT}" >&2
    return 1
  }
  validate_low_udp_port "${AWG_BACKUP_PORT1}" || {
    echo "备用入口必须是 1–9999 的 UDP 端口：${AWG_BACKUP_PORT1}" >&2
    return 1
  }
  if [[ -n "${AWG_BACKUP_PORT2}" ]] && ! validate_low_udp_port "${AWG_BACKUP_PORT2}"; then
    echo "兼容备用入口必须是 1–9999 的 UDP 端口：${AWG_BACKUP_PORT2}" >&2
    return 1
  fi
  if [[ "${AWG_PRIMARY_PORT}" == "${AWG_BACKUP_PORT1}" ||
        ( -n "${AWG_BACKUP_PORT2}" && "${AWG_PRIMARY_PORT}" == "${AWG_BACKUP_PORT2}" ) ||
        ( -n "${AWG_BACKUP_PORT2}" && "${AWG_BACKUP_PORT1}" == "${AWG_BACKUP_PORT2}" ) ]]; then
    echo "AmneziaWG UDP 入口不能重复。" >&2
    return 1
  fi
  [[ "${AWG_MTU}" =~ ^[0-9]+$ ]] && (( AWG_MTU >= 1180 && AWG_MTU <= 1420 )) || {
    echo "AWG MTU 必须位于 1180–1420：${AWG_MTU}" >&2
    return 1
  }
}

save_state() {
  local temp_path=""
  ensure_layout
  temp_path="$(mktemp "${AWG_DIR}/.manager.XXXXXX")"
  {
    printf 'AWG_IFACE=%q\n' "${AWG_IFACE}"
    printf 'AWG_SUBNET_CIDR=%q\n' "${AWG_SUBNET_CIDR}"
    printf 'AWG_SERVER_IP=%q\n' "${AWG_SERVER_IP}"
    printf 'AWG_PUBLIC_IP=%q\n' "${AWG_PUBLIC_IP}"
    printf 'AWG_PRIMARY_PORT=%q\n' "${AWG_PRIMARY_PORT}"
    printf 'AWG_BACKUP_PORT1=%q\n' "${AWG_BACKUP_PORT1}"
    printf 'AWG_BACKUP_PORT2=%q\n' "${AWG_BACKUP_PORT2}"
    printf 'AWG_MTU=%q\n' "${AWG_MTU}"
    printf 'AWG_JC=%q\n' "${AWG_JC}"
    printf 'AWG_JMIN=%q\n' "${AWG_JMIN}"
    printf 'AWG_JMAX=%q\n' "${AWG_JMAX}"
    printf 'AWG_S1=%q\n' "${AWG_S1}"
    printf 'AWG_S2=%q\n' "${AWG_S2}"
    printf 'AWG_S3=%q\n' "${AWG_S3}"
    printf 'AWG_S4=%q\n' "${AWG_S4}"
    printf 'AWG_H1=%q\n' "${AWG_H1}"
    printf 'AWG_H2=%q\n' "${AWG_H2}"
    printf 'AWG_H3=%q\n' "${AWG_H3}"
    printf 'AWG_H4=%q\n' "${AWG_H4}"
    printf 'AWG_I1=%q\n' "${AWG_I1}"
  } > "${temp_path}"
  install -m 600 "${temp_path}" "${STATE_FILE}"
  rm -f -- "${temp_path}"
}

load_state() {
  if [[ ! -r "${STATE_FILE}" ]]; then
    return 0
  fi
  # 状态文件由 root 以 600 权限生成，只包含脚本自己的 shell 转义赋值。
  # shellcheck disable=SC1090
  source "${STATE_FILE}"
  refresh_paths
}

random_unused_low_port() {
  python3 - "$@" <<'PYTHON'
import secrets
import socket
import sys

reserved = {int(value) for value in sys.argv[1:] if value}
for _ in range(512):
    port = secrets.randbelow(9999 - 1024 + 1) + 1024
    if port in reserved:
        continue
    sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    try:
        sock.bind(("0.0.0.0", port))
    except OSError:
        sock.close()
        continue
    sock.close()
    print(port)
    raise SystemExit(0)
raise SystemExit("无法找到空闲的低位 UDP 端口")
PYTHON
}

ensure_obfuscation_parameters() {
  local values=()
  if [[ -n "${AWG_JC:-}" && -n "${AWG_H4:-}" && -n "${AWG_I1:-}" ]]; then
    return 0
  fi
  mapfile -t values < <(python3 - <<'PYTHON'
import secrets

jc = secrets.randbelow(5) + 4
jmin = secrets.randbelow(65) + 64
jmax = jmin + secrets.randbelow(193) + 64
s1 = secrets.randbelow(33) + 24
s2 = secrets.randbelow(33) + 24
while s1 + 56 == s2:
    s2 = secrets.randbelow(33) + 24
s3 = secrets.randbelow(25) + 16
s4 = secrets.randbelow(13) + 4

starts = []
while len(starts) < 4:
    # 独立 Windows 客户端错误地以 INT32_MAX 校验 H 范围；统一用 9 位值规避。
    candidate = secrets.randbelow(800_000_000) + 100_000_000
    if all(abs(candidate - item) > 8192 for item in starts):
        starts.append(candidate)
ranges = [f"{item}-{item + secrets.randbelow(1024) + 256}" for item in starts]
prefix = secrets.token_hex(8)
i1 = f"<b 0x{prefix}><r {secrets.randbelow(49) + 16}>"
for value in (jc, jmin, jmax, s1, s2, s3, s4, *ranges, i1):
    print(value)
PYTHON
  )
  AWG_JC="${values[0]}"
  AWG_JMIN="${values[1]}"
  AWG_JMAX="${values[2]}"
  AWG_S1="${values[3]}"
  AWG_S2="${values[4]}"
  AWG_S3="${values[5]}"
  AWG_S4="${values[6]}"
  AWG_H1="${values[7]}"
  AWG_H2="${values[8]}"
  AWG_H3="${values[9]}"
  AWG_H4="${values[10]}"
  AWG_I1="${values[11]}"
}

detect_public_ip() {
  python3 "${SCRIPT_DIR}/lib/server_kit_public_endpoint.py" public-ipv4 || printf '\n'
}

configure_install_settings() {
  local value=""
  AWG_PUBLIC_IP="${AWG_PUBLIC_IP:-$(detect_public_ip)}"
  AWG_BACKUP_PORT1="${AWG_BACKUP_PORT1:-$(random_unused_low_port "${AWG_PRIMARY_PORT}")}"
  if [[ -t 0 && "${DRY_RUN}" != "1" && "${AWG_NONINTERACTIVE:-0}" != "1" && ! -r "${STATE_FILE}" ]]; then
    echo "开始配置 AmneziaWG 服务端。"
    read -r -p "服务器公网 IPv4 [${AWG_PUBLIC_IP}]: " value
    AWG_PUBLIC_IP="${value:-${AWG_PUBLIC_IP}}"
    read -r -p "主 UDP 入口 [${AWG_PRIMARY_PORT}]: " value
    AWG_PRIMARY_PORT="${value:-${AWG_PRIMARY_PORT}}"
    read -r -p "备用 UDP 入口 1 [${AWG_BACKUP_PORT1}]: " value
    AWG_BACKUP_PORT1="${value:-${AWG_BACKUP_PORT1}}"
  fi
  validate_ipv4 "${AWG_PUBLIC_IP}" || {
    echo "服务器公网 IPv4 无效：${AWG_PUBLIC_IP:-<空>}" >&2
    return 1
  }
  validate_settings
}

# 内核类型：uname -r 去掉版本号剩下的那段，Debian 的头文件、内核元包按它起名。
#   6.12.115+deb13.1-amd64 → amd64；6.1.0-56-cloud-amd64 → cloud-amd64；6.12.48+deb13-cloud-arm64 → cloud-arm64。
# 认不出来时打印空串。
kernel_flavor() {
  local release="${1:-$(uname -r)}"
  local flavor=""
  flavor="$(sed -E 's/^[0-9]+\.[0-9]+(\.[0-9]+)?(\+deb[0-9]+(\.[0-9]+)*)?(-[0-9]+)?-//' <<<"${release}")"
  [[ "${flavor}" != "${release}" && "${flavor}" =~ ^[a-z0-9][a-z0-9-]*$ ]] && printf '%s\n' "${flavor}"
}

awg_ppa_series() (
  if [[ -n "${AWG_PPA_SERIES}" ]]; then
    printf '%s\n' "${AWG_PPA_SERIES}"
    return
  fi
  # shellcheck disable=SC1090
  source "${OS_RELEASE_PATH}" || return 1
  case "${ID:-}" in
    ubuntu) printf '%s\n' "${VERSION_CODENAME:?系统缺少 VERSION_CODENAME}" ;;
    debian) printf 'focal\n' ;;
    *) echo "不支持的 AmneziaWG 软件源系统：${ID:-未知}" >&2; return 1 ;;
  esac
)

install_kernel_headers() {
  local current_headers="linux-headers-$(uname -r)" flavor=""
  flavor="$(kernel_flavor || true)"
  if ! apt-cache show "${current_headers}" >/dev/null 2>&1; then
    echo "找不到当前内核的头文件 ${current_headers}，请安装对应头文件后重试。" >&2
    return 1
  fi
  DEBIAN_FRONTEND=noninteractive apt-get install -y "${current_headers}" || return 1
  if [[ -n "${flavor}" ]] && apt-cache show "linux-headers-${flavor}" >/dev/null 2>&1; then
    DEBIAN_FRONTEND=noninteractive apt-get install -y "linux-headers-${flavor}"
  else
    echo "找不到头文件元包（内核类型 ${flavor:-认不出}），内核升级后要重跑安装。" >&2
  fi
}

install_dependencies() {
  local flavor="" series=""
  if [[ "${DRY_RUN}" == "1" ]]; then
    return 0
  fi
  flavor="$(kernel_flavor || true)"
  if command -v awg >/dev/null 2>&1 && command -v awg-quick >/dev/null 2>&1 &&
     modinfo amneziawg >/dev/null 2>&1; then
    # 装过的机器不在这里动包；只提醒：没有头文件元包，以后升了内核，新内核没头文件，DKMS 编不了模块，重启后 AWG 起不来。
    if [[ -n "${flavor}" ]] && ! dpkg-query -W -f='${Status}' "linux-headers-${flavor}" 2>/dev/null | grep -q '^install ok installed$'; then
      echo "提醒：没装头文件元包 linux-headers-${flavor}；以后升了内核，新内核编不了 AmneziaWG 模块。建议：apt-get install linux-headers-${flavor}" >&2
    fi
    return 0
  fi

  series="$(awg_ppa_series)" || return 1
  echo "将使用核对指纹的 AmneziaWG Launchpad PPA（${series}）。"
  apt-get update
  DEBIAN_FRONTEND=noninteractive apt-get install -y \
    ca-certificates curl dkms gnupg nftables python3 qrencode

  install_kernel_headers || return 1

  local key_temp=""
  local fingerprint=""
  key_temp="$(mktemp)"
  curl -fsSL "${AWG_PPA_KEY_URL}" | gpg --dearmor > "${key_temp}"
  fingerprint="$(gpg --show-keys --with-colons "${key_temp}" 2>/dev/null |
    awk -F: '$1 == "fpr" {print $10; exit}')"
  if [[ "${fingerprint}" != "${AWG_PPA_FINGERPRINT}" ]]; then
    rm -f -- "${key_temp}"
    echo "Amnezia PPA 签名指纹不匹配，拒绝安装。" >&2
    return 1
  fi
  install -m 644 "${key_temp}" /usr/share/keyrings/amnezia-archive-keyring.gpg
  rm -f -- "${key_temp}"
  printf 'deb [signed-by=/usr/share/keyrings/amnezia-archive-keyring.gpg] %s %s main\n' \
    "${AWG_PPA_URL}" "${series}" > /etc/apt/sources.list.d/amnezia.list
  apt-get update
  DEBIAN_FRONTEND=noninteractive apt-get install -y amneziawg

  command -v awg >/dev/null 2>&1 || { echo "未安装 awg。" >&2; return 1; }
  command -v awg-quick >/dev/null 2>&1 || { echo "未安装 awg-quick。" >&2; return 1; }
  modprobe amneziawg
  modinfo amneziawg >/dev/null
}

disable_unattended_reboot() {
  local target="/etc/apt/apt.conf.d/52server-kit-no-auto-reboot"
  if [[ "${DRY_RUN}" == "1" ]]; then
    target="${AUTO_REBOOT_CONFIG}"
    install -d -m 700 "$(dirname -- "${target}")"
  fi
  printf '%s\n' \
    '// 此文件由 server-kit 管理：内核模块检查通过后再人工重启。' \
    'Unattended-Upgrade::Automatic-Reboot "false";' > "${target}"
  chmod 644 "${target}"
}

normalize_key() {
  local key="${1//$'\r'/}"
  key="${key//$'\n'/}"
  if [[ "${key}" =~ ^[A-Za-z0-9+/]{43}$ ]]; then
    key="${key}="
  fi
  [[ "${key}" =~ ^[A-Za-z0-9+/]{43}=$ ]] || return 1
  printf '%s\n' "${key}"
}

ensure_server_key() {
  local key=""
  if [[ -r "${SERVER_KEY_FILE}" ]]; then
    key="$(normalize_key "$(<"${SERVER_KEY_FILE}")")" || {
      echo "服务端私钥格式无效：${SERVER_KEY_FILE}" >&2
      return 1
    }
  else
    key="$(awg genkey)"
    key="$(normalize_key "${key}")" || return 1
    printf '%s\n' "${key}" | install -m 600 /dev/stdin "${SERVER_KEY_FILE}"
  fi
  SERVER_PRIVATE_KEY="${key}"
  SERVER_PUBLIC_KEY="$(printf '%s' "${key}" | awg pubkey)"
  SERVER_PUBLIC_KEY="$(normalize_key "${SERVER_PUBLIC_KEY}")" || return 1
}

peer_name_exists() {
  awk -F '\t' -v name="$1" '$1 == name {found=1} END {exit !found}' "${PEER_DB}"
}

disabled_peer_name_exists() {
  awk -F '\t' -v name="$1" '$1 == name {found=1} END {exit !found}' "${DISABLED_PEER_DB}"
}

any_peer_name_exists() {
  peer_name_exists "$1" || disabled_peer_name_exists "$1"
}

peer_ip_exists() {
  awk -F '\t' -v ip="$1" '$2 == ip {found=1} END {exit !found}' "${PEER_DB}" "${DISABLED_PEER_DB}"
}

peer_ip_by_name() {
  awk -F '\t' -v name="$1" '$1 == name {print $2; exit}' "${PEER_DB}"
}

peer_credential_record() {
  awk -F '\t' -v name="$1" '$1 == name {print; exit}' "${PEER_CREDENTIAL_DB}"
}

peer_custody() {
  local record=""
  record="$(peer_credential_record "$1")"
  if [[ -n "${record}" ]]; then
    printf '%s\n' "${record##*$'\t'}"
  else
    printf 'unknown\n'
  fi
}

validate_peer_credentials() {
  local line_number=0
  local name=""
  local public_key=""
  local psk=""
  local custody=""
  local extra=""
  declare -A names=()
  while IFS=$'\t' read -r name public_key psk custody extra; do
    line_number=$((line_number + 1))
    [[ -n "${name}${public_key}${psk}${custody}${extra:-}" ]] || continue
    if [[ -n "${extra:-}" ]] || ! validate_peer_name "${name}" ||
       ! normalize_key "${public_key}" >/dev/null || ! normalize_key "${psk}" >/dev/null ||
       [[ "${custody}" != "client" ]]; then
      echo "节点凭据第 ${line_number} 行格式无效。" >&2
      return 1
    fi
    any_peer_name_exists "${name}" || {
      echo "节点凭据引用了不存在的节点：${name}" >&2
      return 1
    }
    [[ -z "${names[${name}]:-}" ]] || {
      echo "节点凭据重复：${name}" >&2
      return 1
    }
    names["${name}"]=1
  done < "${PEER_CREDENTIAL_DB}"
}

validate_peer_db() {
  local line_number=0
  local name=""
  local ip=""
  declare -A names=()
  declare -A ips=()
  while IFS=$'\t' read -r name ip extra; do
    line_number=$((line_number + 1))
    [[ -n "${name}${ip}${extra:-}" ]] || continue
    if [[ -n "${extra:-}" ]] || ! validate_peer_name "${name}"; then
      echo "节点清单第 ${line_number} 行格式无效。" >&2
      return 1
    fi
    subnet_value contains-client "${ip}" >/dev/null || {
      echo "节点 ${name} 的 IP 不属于可用客户端范围：${ip}" >&2
      return 1
    }
    if [[ -n "${names[${name}]:-}" || -n "${ips[${ip}]:-}" ]]; then
      echo "节点名称或 IP 重复：${name} / ${ip}" >&2
      return 1
    fi
    names["${name}"]=1
    ips["${ip}"]=1
  done < "${PEER_DB}"
}

next_available_ip() {
  python3 - "${AWG_SUBNET_CIDR}" "${AWG_SERVER_IP}" "${PEER_DB}" "${DISABLED_PEER_DB}" <<'PYTHON'
import ipaddress
import sys

network = ipaddress.ip_network(sys.argv[1], strict=False)
server = ipaddress.ip_address(sys.argv[2])
used = {server}
for path in sys.argv[3:]:
    try:
        with open(path, encoding="utf-8") as source:
            for line in source:
                parts = line.rstrip("\n").split("\t")
                if len(parts) >= 2:
                    used.add(ipaddress.ip_address(parts[1]))
    except FileNotFoundError:
        pass
for address in network.hosts():
    if address not in used:
        print(address)
        raise SystemExit(0)
raise SystemExit("网段中没有可分配的地址")
PYTHON
}

write_awg_interface_fields() {
  cat <<EOF
Jc = ${AWG_JC}
Jmin = ${AWG_JMIN}
Jmax = ${AWG_JMAX}
S1 = ${AWG_S1}
S2 = ${AWG_S2}
S3 = ${AWG_S3}
S4 = ${AWG_S4}
H1 = ${AWG_H1}
H2 = ${AWG_H2}
H3 = ${AWG_H3}
H4 = ${AWG_H4}
I1 = ${AWG_I1}
EOF
}

profile_port() {
  case "$1" in
    main) printf '%s\n' "${AWG_PRIMARY_PORT}" ;;
    backup1) printf '%s\n' "${AWG_BACKUP_PORT1}" ;;
    backup2) printf '%s\n' "${AWG_BACKUP_PORT2}" ;;
    *) echo "端点名称必须是 main、backup1 或 backup2。" >&2; return 1 ;;
  esac
}

render_configuration() {
  local prefix=""
  local server_temp=""
  local name=""
  local ip=""
  local public_key=""
  local psk=""
  local credential=""
  local custody=""
  declare -A public_keys=()
  declare -A preshared_keys=()

  enforce_client_key_lockdown
  validate_peer_db
  validate_peer_credentials
  ensure_server_key
  prefix="$(subnet_value prefix)"

  while IFS=$'\t' read -r name ip; do
    [[ -n "${name}" ]] || continue
    credential="$(peer_credential_record "${name}")"
    [[ -n "${credential}" ]] || {
      echo "节点 ${name} 缺少安全凭据记录；请使用 import-public 或 enroll。" >&2
      return 1
    }
    IFS=$'\t' read -r _ public_key psk custody <<< "${credential}"
    [[ "${custody}" == "client" ]] || {
      echo "节点 ${name} 的凭据不符合安全要求，拒绝生成配置。" >&2
      return 1
    }
    public_key="$(normalize_key "${public_key}")" || return 1
    psk="$(normalize_key "${psk}")" || return 1
    public_keys["${name}"]="${public_key}"
    preshared_keys["${name}"]="${psk}"
  done < "${PEER_DB}"

  render_nft_rules

  # 临时文件里有服务端私钥和 PSK：写不全就删掉。写的那段放在 if 里（set -e 管不到），所以每一步自己判。
  # 不用 EXIT 钩子：strict 的子进程里 $(trap -p EXIT) 拿到的是父进程的钩子，换回去会把它装进子进程。
  server_temp="$(mktemp "${AWG_DIR}/.${AWG_IFACE}.XXXXXX")"
  if ! write_server_configuration "${prefix}" > "${server_temp}"; then
    rm -f -- "${server_temp}"
    echo "写不出 ${AWG_IFACE} 配置。" >&2
    return 1
  fi

  local installed=0
  install_if_changed "${server_temp}" "${CONF}" 600 || installed=$?
  [[ "${installed}" != 2 ]] || { echo "写不进 ${CONF}。" >&2; return 1; }
}

add_external_peer() {
  local name="${1:-}"
  local ip="${2:-}"
  local public_key="${3:-}"
  local initial_mode="${4:-unrestricted}"
  local psk=""
  local snapshot=""
  local access_helper="${SCRIPT_DIR}/lib/awg_access.py"
  local listed=1
  [[ -n "${name}" ]] || { echo "请提供节点名称。" >&2; return 1; }
  [[ "${initial_mode}" == "unrestricted" || "${initial_mode}" == "restricted" ]] || {
    echo "节点初始权限无效。" >&2
    return 1
  }
  validate_peer_name "${name}" || { echo "节点名称无效：${name}" >&2; return 1; }
  public_key="$(normalize_key "${public_key}")" || {
    echo "客户端公钥格式无效。" >&2
    return 1
  }
  IFS= read -r psk || true
  psk="$(normalize_key "${psk}")" || {
    echo "请通过标准输入提供有效的预共享密钥。" >&2
    return 1
  }
  load_state
  ensure_layout
  validate_settings
  any_peer_name_exists "${name}" && { echo "节点已存在：${name}" >&2; return 1; }
  ip="${ip:-$(next_available_ip)}"
  subnet_value contains-client "${ip}" >/dev/null || { echo "节点 IP 无效：${ip}" >&2; return 1; }
  peer_ip_exists "${ip}" && { echo "节点 IP 已使用：${ip}" >&2; return 1; }
  # 同名的旧设备还没收拾完（X16）：它的订阅令牌还挂在订阅配置里，之后刷新会按名字沿用，旧链接就取到新设备的订阅。
  # 先排空（manager 导入前自己会排），排空以前不导入。清单读不出来也不导入。
  if [[ -e "${NODE_CLEANUP_PATH}" ]]; then
    listed=0
    python3 "${SCRIPT_DIR}/lib/server_kit_node_cleanup.py" has --state "${NODE_CLEANUP_PATH}" --name "${name}" 2>/dev/null ||
      listed=$?
  fi
  case "${listed}" in   # 1 不在清单里，0 在，别的是清单读不出来
    1) ;;
    0) echo "导入节点失败：同名的旧设备还没收拾完（订阅、取档案令牌）。先跑" \
         "SERVER_KIT_NETWORK_WRITES=1 server-kit-manager.sh network node cleanup --json，再导入。节点没导入。" >&2
       return 1 ;;
    *) echo "导入节点失败：待收拾清单 ${NODE_CLEANUP_PATH} 读不出来。修好它再导入（挪走的话，里面那几台要用" \
         "server-kit-manager.sh network node cleanup <名字> --json 补记）。节点没导入。" >&2
       return 1 ;;
  esac
  # 同名的旧设备删掉后按名字留下的设置先清掉（X16）：节点域名、在家直连、待确认网关和上报、停发和纯净模式、出口选择，
  # 新设备不接手；清不掉就不导入（在家直连读不懂只警告：生成档案时也当它没有，主线 11-19）。这时它还不是节点，清的只是
  # 没主的旧设置，后面导入失败也不用退回。访问策略照 66 在下面的事务里 forget。
  python3 "${SCRIPT_DIR}/lib/server_kit_node_cleanup.py" forget-settings --name "${name}" --lenient home_lan \
    --peers "${PEER_DB}" --peers "${DISABLED_PEER_DB}" --vless-policy "${VLESS_POLICY}" \
    --node-domains "${NODE_DOMAINS_PATH}" --home-lan "${HOME_LAN_PATH}" \
    --home-gateways "${HOME_GATEWAYS_PATH}" --reports "${CLIENT_REPORTS_PATH}" \
    --publication-state "${CLASH_PUBLICATION_STATE}" --clash-inputs "${CLASH_INPUT_CONFIG}" || {
      echo "导入节点失败：同名旧设备按名字留下的设置清不掉（见上）。节点没导入。" >&2
      return 1
    }
  # 服务端转发身份换一份新盐（X16）：同名的旧设备留着的订阅里那个 UUID 不再有效。写不进去就不导入，不退回只按名字算。
  python3 "${SCRIPT_DIR}/lib/server_kit_relay.py" new-identity --config "${SERVER_RELAY_CONFIG}" --name "${name}" \
    --peers "${PEER_DB}" --peers "${DISABLED_PEER_DB}" --vless-policy "${VLESS_POLICY}" || {
    echo "导入节点失败：服务端转发身份写不进 ${SERVER_RELAY_CONFIG}，或名字和已有的只差大小写（见上）。节点没导入。" >&2
    return 1
  }
  snapshot="$(begin_node_change)" || { echo "导入节点失败，没动。" >&2; return 1; }
  if ! printf '%s\t%s\n' "${name}" "${ip}" >> "${PEER_DB}" || \
     ! printf '%s\t%s\t%s\tclient\n' "${name}" "${public_key}" "${psk}" >> "${PEER_CREDENTIAL_DB}" || \
     ! python3 "${access_helper}" \
      --active "${AWG_ACCESS_PATH}" --pending "${AWG_ACCESS_PENDING_PATH}" \
      --peers "${PEER_DB}" --server-ip "${AWG_SERVER_IP}" --network-cidr "${AWG_SUBNET_CIDR}" forget "${name}" || \
     ! { [[ "${initial_mode}" != "restricted" ]] || python3 "${access_helper}" \
      --active "${AWG_ACCESS_PATH}" --pending "${AWG_ACCESS_PENDING_PATH}" \
      --peers "${PEER_DB}" --server-ip "${AWG_SERVER_IP}" --network-cidr "${AWG_SUBNET_CIDR}" \
      change mode "${name}" restricted; } || \
     ! python3 "${access_helper}" \
      --active "${AWG_ACCESS_PATH}" --pending "${AWG_ACCESS_PENDING_PATH}" \
      --peers "${PEER_DB}" --server-ip "${AWG_SERVER_IP}" --network-cidr "${AWG_SUBNET_CIDR}" commit; then
    fail_node_change "${snapshot}" "导入节点失败"
    return 1
  fi
  strict render_and_apply "${snapshot}"
  if [[ "${STRICT_STATUS}" != 0 ]]; then
    fail_node_change "${snapshot}" "导入节点失败"
    return 1
  fi
  end_node_change "${snapshot}"
  record_audit import-public "${name}" "${ip}" || echo "警告：已导入节点，但写入审计失败。" >&2
  green "已导入节点：${name} (${ip})"
}

show_enrollment_context() {
  local suggested=""
  local prefix=""
  local endpoint_host=""
  load_state
  ensure_layout
  validate_settings
  ensure_server_key
  if [[ "${1:-}" != "profile" ]]; then
    suggested="$(next_available_ip)"
  fi
  prefix="$(subnet_value prefix)"
  endpoint_host="$(python3 "${SCRIPT_DIR}/lib/server_kit_public_endpoint.py" get \
    --config "${SERVER_KIT_DIR}/public-endpoint.json")" || {
      echo "稳定公网入口事实无效，拒绝生成新节点配置。" >&2
      return 1
    }
  endpoint_host="${endpoint_host:-${AWG_PUBLIC_IP}}"
  python3 - "${AWG_SUBNET_CIDR}" "${AWG_SERVER_IP}" "${suggested}" \
    "${SERVER_PUBLIC_KEY}" "${endpoint_host}" "${AWG_PRIMARY_PORT}" \
    "${AWG_BACKUP_PORT1}" "${AWG_BACKUP_PORT2}" "${AWG_MTU}" "${prefix}" \
    "${AWG_JC}" "${AWG_JMIN}" "${AWG_JMAX}" "${AWG_S1}" "${AWG_S2}" \
    "${AWG_S3}" "${AWG_S4}" "${AWG_H1}" "${AWG_H2}" "${AWG_H3}" \
    "${AWG_H4}" "${AWG_I1}" <<'PYTHON'
import json
import sys

(
    network, server_ip, suggested, server_public_key, host,
    main, backup1, backup2, mtu, prefix, jc, jmin, jmax,
    s1, s2, s3, s4, h1, h2, h3, h4, i1,
) = sys.argv[1:]
endpoints = [
    {"profile": "main", "host": host, "port": int(main)},
    {"profile": "backup1", "host": host, "port": int(backup1)},
]
if backup2:
    endpoints.append({"profile": "backup2", "host": host, "port": int(backup2)})

result = {
    "schema_version": 1,
    "network": network,
    "server_ip": server_ip,
    "suggested_address": suggested,
    "prefix": int(prefix),
    "server_public_key": server_public_key,
    "mtu": int(mtu),
    "endpoints": endpoints,
    "obfuscation": {
        "Jc": int(jc), "Jmin": int(jmin), "Jmax": int(jmax),
        "S1": int(s1), "S2": int(s2), "S3": int(s3), "S4": int(s4),
        "H1": h1, "H2": h2, "H3": h3, "H4": h4, "I1": i1,
    },
}
json.dump(result, sys.stdout, ensure_ascii=False, separators=(",", ":"))
print()
PYTHON
}

enroll_peer() {
  local name="${1:-}"
  local ip="${2:-}"
  local public_key="${3:-}"
  local psk=""
  local helper="${SCRIPT_DIR}/lib/awg_enrollment.py"
  local -a offline_option=()
  if [[ "${4:-}" == "--offline" ]]; then offline_option=(--offline); fi
  IFS= read -r psk || true
  [[ -r "${helper}" ]] || { echo "缺少首次握手状态模块。" >&2; return 1; }
  # add_external_peer、remove_peer 都要平调（strict）：放在 if、|| 里的话，它们里面的 strict 也管不住半路失败。
  strict add_external_peer "${name}" "${ip}" "${public_key}" restricted <<< "${psk}"
  [[ "${STRICT_STATUS}" == 0 ]] || return 1
  # 首次握手前只允许建立隧道，不允许通过隧道访问 VPS 或其他节点。
  if ! python3 "${helper}" start --state "${ENROLLMENT_STATE}" \
      --name "${name}" --public-key "${public_key}" "${offline_option[@]}"; then
    strict remove_peer "${name}" >/dev/null
    if [[ "${STRICT_STATUS}" != 0 ]]; then
      echo "无法建立首次握手确认，撤销刚导入的节点 ${name} 也没成；它现在不受首次握手限时，请删掉它。" >&2
      return 1
    fi
    echo "无法建立首次握手确认，节点已撤销。" >&2
    return 1
  fi
  record_audit enrollment-start "${name}" "${ip}" || echo "警告：已开始首次握手确认，但写入审计失败。" >&2
}

enrollment_pending() {
  [[ -r "${ENROLLMENT_STATE}" ]] || return 1
  python3 - "${ENROLLMENT_STATE}" "$1" <<'PYTHON'
import json
import sys
try:
    with open(sys.argv[1], encoding="utf-8") as source:
        items = json.load(source).get("items", {})
except (OSError, ValueError, AttributeError):
    raise SystemExit(0)  # 读不出首次握手状态时按“可能在等待”处理，拒绝换密钥
raise SystemExit(0 if not isinstance(items, dict) or sys.argv[2] in items else 1)
PYTHON
}

# 原地换密钥：只替换这个节点的公钥和预共享密钥（私钥仍在客户端生成），
# 名称、虚拟 IP、访问策略、订阅、出口和域名都不动；旧配置立即失效。
rekey_peer() {
  local name="${1:-}"
  local public_key="${2:-}"
  local psk=""
  local record=""
  local current_key=""
  local ip=""
  local snapshot=""
  local temp_db=""
  [[ -n "${name}" ]] || { echo "请提供节点名称。" >&2; return 1; }
  validate_peer_name "${name}" || { echo "节点名称无效：${name}" >&2; return 1; }
  public_key="$(normalize_key "${public_key}")" || {
    echo "客户端公钥格式无效。" >&2
    return 1
  }
  IFS= read -r psk || true
  psk="$(normalize_key "${psk}")" || {
    echo "请通过标准输入提供有效的预共享密钥。" >&2
    return 1
  }
  load_state
  ensure_layout
  validate_settings
  any_peer_name_exists "${name}" || { echo "节点不存在：${name}" >&2; return 1; }
  if enrollment_pending "${name}"; then
    echo "节点正在等待首次握手，不能换密钥。" >&2
    return 1
  fi
  record="$(peer_credential_record "${name}")"
  [[ -n "${record}" ]] || { echo "节点 ${name} 缺少凭据记录，不能换密钥。" >&2; return 1; }
  IFS=$'\t' read -r _ current_key _ _ <<< "${record}"
  ensure_server_key
  if [[ "${public_key}" == "${current_key}" ]]; then
    echo "新公钥与当前公钥相同。" >&2
    return 1
  fi
  if [[ "${public_key}" == "${SERVER_PUBLIC_KEY}" ]] || \
     awk -F '\t' -v key="${public_key}" '$2 == key {found=1} END {exit !found}' "${PEER_CREDENTIAL_DB}"; then
    echo "新公钥已被其他节点或服务端使用。" >&2
    return 1
  fi
  ip="$(awk -F '\t' -v name="${name}" '$1 == name {print $2; exit}' "${PEER_DB}" "${DISABLED_PEER_DB}")"
  snapshot="$(begin_node_change)" || { echo "换密钥失败，没动。" >&2; return 1; }
  temp_db="$(mktemp "${AWG_DIR}/.credentials.XXXXXX")" || { end_node_change "${snapshot}"; echo "换密钥失败，没动。" >&2; return 1; }
  # 预共享密钥经环境变量交给 awk，不进进程参数（ps 能看到 argv）。
  if ! REKEY_KEY="${public_key}" REKEY_PSK="${psk}" awk -F '\t' -v OFS='\t' -v name="${name}" \
       '$1 == name {$2 = ENVIRON["REKEY_KEY"]; $3 = ENVIRON["REKEY_PSK"]} {print}' \
       "${PEER_CREDENTIAL_DB}" > "${temp_db}" || \
     ! install -m 600 "${temp_db}" "${PEER_CREDENTIAL_DB}"; then
    rm -f -- "${temp_db}"
    fail_node_change "${snapshot}" "换密钥失败"
    return 1
  fi
  rm -f -- "${temp_db}"
  # 应用后再核对服务端配置和内核里的 peer 确实换成了新公钥；退回后反过来核原公钥回来了、新公钥没了。
  strict render_and_apply "${snapshot}"
  if [[ "${STRICT_STATUS}" != 0 ]] || ! rekey_applied "${name}" "${public_key}" "${current_key}"; then
    fail_node_change "${snapshot}" "换密钥失败" rekey_applied "${name}" "${current_key}" "${public_key}"
    return 1
  fi
  end_node_change "${snapshot}"
  record_audit rekey "${name}" "${ip:--}" || echo "警告：已换密钥，但写入审计失败。" >&2
  clear_revoked_connections "${ip}"
  green "已更换节点密钥：${name}"
}

# 已启用的节点：服务端配置和运行中的 awg0 都必须只有新公钥、没有旧公钥。
# 禁用的节点不在服务端配置里，只换凭据库即可。
rekey_applied() {
  local name="$1"
  local expected="$2"
  local replaced="$3"
  local peers=""
  peer_name_exists "${name}" || return 0
  grep -Fqx "PublicKey = ${expected}" "${CONF}" || return 1
  if grep -Fqx "PublicKey = ${replaced}" "${CONF}"; then
    return 1
  fi
  [[ "${DRY_RUN}" != "1" ]] || return 0
  peers="$(awg show "${AWG_IFACE}" peers)" || return 1
  grep -Fqx -- "${expected}" <<< "${peers}" || return 1
  if grep -Fqx -- "${replaced}" <<< "${peers}"; then
    return 1
  fi
  return 0
}

reconcile_enrollments() {
  local helper="${SCRIPT_DIR}/lib/awg_enrollment.py"
  local handshakes="{}"
  local plan=""
  local action=""
  local name=""
  local access_helper="${SCRIPT_DIR}/lib/awg_access.py"
  local snapshot=""
  local failed=0
  load_state
  ensure_layout
  [[ -r "${helper}" ]] || { echo "缺少首次握手状态模块。" >&2; return 1; }
  if [[ "${DRY_RUN}" != "1" ]] && ip link show "${AWG_IFACE}" >/dev/null 2>&1; then
    handshakes="$(awg show "${AWG_IFACE}" latest-handshakes 2>/dev/null | python3 -c '
import json, sys
values = {}
for line in sys.stdin:
    fields = line.split()
    if len(fields) == 2 and fields[1].isdigit():
        values[fields[0]] = int(fields[1])
json.dump(values, sys.stdout, separators=(",", ":"))
')"
  fi
  # 即使授权暂时不能提交，也要保存这一轮观察到的准时握手。登记窗口仍照原期限判定。
  plan="$(printf '%s\n' "${handshakes}" | python3 "${helper}" plan --state "${ENROLLMENT_STATE}")" || return 1
  if snapshot="$(pending_node_change)"; then   # 照旧拍底整份拷回会把之后的改动退回去：先不动节点，等人收拾
    pending_node_change_refused "${snapshot}"
    plan='{"actions": []}'
    failed=1
  fi
  while IFS=$'\t' read -r action name; do
    action="${action%$'\r'}"
    name="${name%$'\r'}"
    [[ -n "${action}" ]] || continue
    # 一台失败不挡别的：照实记下、退回，这次不标记，下次对账（定时器）再试；最后返回 1。
    if [[ "${action}" == "commit" ]]; then
      snapshot="$(begin_node_change)" || {
        echo "入网确认 ${name} 没做，下次对账再试。" >&2
        failed=1
        continue
      }
      if ! python3 "${access_helper}" \
          --active "${AWG_ACCESS_PATH}" --pending "${AWG_ACCESS_PENDING_PATH}" \
          --peers "${PEER_DB}" --server-ip "${AWG_SERVER_IP}" --network-cidr "${AWG_SUBNET_CIDR}" \
          change mode "${name}" unrestricted || \
         ! python3 "${access_helper}" \
          --active "${AWG_ACCESS_PATH}" --pending "${AWG_ACCESS_PENDING_PATH}" \
          --peers "${PEER_DB}" --server-ip "${AWG_SERVER_IP}" --network-cidr "${AWG_SUBNET_CIDR}" commit; then
        fail_node_change "${snapshot}" "入网确认 ${name} 失败（下次对账再试）"
        failed=1
        continue
      fi
      strict render_and_apply "${snapshot}"
      if [[ "${STRICT_STATUS}" != 0 ]]; then
        fail_node_change "${snapshot}" "入网确认 ${name} 失败（下次对账再试）"
        failed=1
        continue
      fi
      end_node_change "${snapshot}"
      python3 "${helper}" complete --state "${ENROLLMENT_STATE}" --name "${name}" --outcome active >/dev/null
      record_audit enrollment-commit "${name}" "handshake" || echo "警告：${name} 已确认，但写入审计失败。" >&2
    elif [[ "${action}" == "expire" ]]; then
      if any_peer_name_exists "${name}"; then
        strict remove_peer "${name}" >/dev/null
        if [[ "${STRICT_STATUS}" != 0 ]]; then
          echo "首次握手超时的 ${name} 没删掉，这次不记过期，下次对账再试。" >&2
          failed=1
          continue
        fi
      fi
      python3 "${helper}" complete --state "${ENROLLMENT_STATE}" --name "${name}" --outcome expired >/dev/null
      record_audit enrollment-expire "${name}" "timeout" || echo "警告：${name} 已过期删除，但写入审计失败。" >&2
    fi
  done < <(python3 - "${plan}" <<'PYTHON'
import json
import sys
for item in json.loads(sys.argv[1]).get("actions", []):
    print(f"{item['action']}\t{item['name']}")
PYTHON
)
  python3 "${helper}" overview --state "${ENROLLMENT_STATE}"
  [[ "${failed}" == 0 ]] || return 1
}

show_enrollments() {
  local helper="${SCRIPT_DIR}/lib/awg_enrollment.py"
  load_state
  ensure_layout
  python3 "${helper}" overview --state "${ENROLLMENT_STATE}"
}

apply_configuration() {
  if [[ "${DRY_RUN}" == "1" ]]; then
    return 0
  fi
  check_configuration
  enable_forwarding
  if systemctl is-active --quiet "awg-quick@${AWG_IFACE}.service"; then
    load_configuration
  else
    mark_runtime_touched
    systemctl enable --now "awg-quick@${AWG_IFACE}.service"
  fi
  systemctl is-active --quiet "awg-quick@${AWG_IFACE}.service"
}

refresh_ports_registry() {
  [[ "${SERVER_KIT_TESTING:-0}" != "1" ]] || return 0
  if command -v debian_security_manager.sh >/dev/null 2>&1; then
    debian_security_manager.sh refresh-ports --quiet >/dev/null 2>&1 || true
  elif [[ -x "${SCRIPT_DIR:-}/debian_security_manager.sh" ]]; then
    "${SCRIPT_DIR}/debian_security_manager.sh" refresh-ports --quiet >/dev/null 2>&1 || true
  fi
}

install_and_run() {
  local INSTALL_RENDER_EMPTY=1   # 首次安装登记是空的（X13）：生成 awg0 进来的一律丢
  load_state
  disable_unattended_reboot
  install_dependencies
  ensure_layout
  configure_install_settings
  ensure_obfuscation_parameters
  save_state
  render_configuration
  ensure_awg_quick_compat_link
  persist_forwarding || { echo "写不进 $(forwarding_conf_path)，重启后不会打开 IPv4 转发。" >&2; return 1; }
  enable_forwarding
  apply_configuration
  ensure_conntrack_module || echo "警告：没加载上 nf_conntrack_netlink；收权限后不会清旧连接，规则照样生效。" >&2
  refresh_ports_registry
  record_audit install "${AWG_IFACE}" "${AWG_SERVER_IP}"
  green "AmneziaWG 已安装完成。"
  echo "接口：${AWG_IFACE} / ${AWG_SERVER_IP}"
  echo "入口：${AWG_PRIMARY_PORT}/UDP、${AWG_BACKUP_PORT1}/UDP"
  echo "节点：当前为空，请在管理网页生成，或执行 import-public 添加普通节点。"
}

remove_peer() {
  local name="${1:-}"
  local temp_db=""
  local snapshot=""
  local removed_ip=""
  local db=""
  [[ -n "${name}" ]] || { echo "请提供节点名称。" >&2; return 1; }
  load_state
  ensure_layout
  any_peer_name_exists "${name}" || { echo "节点不存在：${name}" >&2; return 1; }
  removed_ip="$(awk -F '\t' -v name="${name}" '$1 == name {print $2; exit}' "${PEER_DB}" "${DISABLED_PEER_DB}")"
  snapshot="$(begin_node_change)" || { echo "删除节点失败，没动。" >&2; return 1; }
  for db in "${PEER_DB}" "${DISABLED_PEER_DB}" "${PEER_CREDENTIAL_DB}"; do
    if ! temp_db="$(mktemp "${AWG_DIR}/.peers.XXXXXX")" || \
       ! awk -F '\t' -v name="${name}" '$1 != name' "${db}" > "${temp_db}" || \
       ! install -m 600 "${temp_db}" "${db}"; then
      rm -f -- "${temp_db}"
      fail_node_change "${snapshot}" "删除节点失败"
      return 1
    fi
    rm -f -- "${temp_db}"
  done
  strict render_and_apply "${snapshot}"
  if [[ "${STRICT_STATUS}" != 0 ]]; then
    fail_node_change "${snapshot}" "删除节点失败"
    return 1
  fi
  end_node_change "${snapshot}"
  # 记进待收拾清单（X16）：它的订阅、档案、取档案令牌、首次握手记录、节点域名、在家直连由
  # server-kit-manager.sh network node cleanup 收拾（manager 删设备时当场排空；入网对账到点交给沙箱外排空）。
  # 记不进只警告：删设备不能因此退回。
  python3 "${SCRIPT_DIR}/lib/server_kit_node_cleanup.py" mark --state "${NODE_CLEANUP_PATH}" --name "${name}" || \
    echo "警告：节点已删除，但没记进待收拾清单；它的订阅、取档案令牌等要跑 server-kit-manager.sh network node cleanup ${name} --json 收拾。" >&2
  # 节点已经从登记、awg0、规则里拿掉了。下面清它留在访问策略里的条目（生成规则时不在登记里的本来就不生成），
  # 失败只警告：撤设备不能因为清遗留策略失败整个退回、让设备接着连。
  if python3 "${SCRIPT_DIR}/lib/awg_access.py" \
      --active "${AWG_ACCESS_PATH}" --pending "${AWG_ACCESS_PENDING_PATH}" \
      --peers "${PEER_DB}" --server-ip "${AWG_SERVER_IP}" --network-cidr "${AWG_SUBNET_CIDR}" forget "${name}" && \
     python3 "${SCRIPT_DIR}/lib/awg_access.py" \
      --active "${AWG_ACCESS_PATH}" --pending "${AWG_ACCESS_PENDING_PATH}" \
      --peers "${PEER_DB}" --server-ip "${AWG_SERVER_IP}" --network-cidr "${AWG_SUBNET_CIDR}" commit; then
    if ! render_nft_rules || \
       { [[ "${DRY_RUN}" != "1" ]] && ! nft -f "${NFT_RULES_PATH}"; }; then
      echo "警告：节点已删除，访问策略已清理，但实时规则刷新失败；重启 AWG 服务后会自动恢复一致。" >&2
    fi
  else
    rm -f -- "${AWG_ACCESS_PENDING_PATH}"
    echo "警告：节点已删除，但遗留访问策略清理失败。" >&2
  fi
  record_audit remove "${name}" "-" || echo "警告：已删除节点，但写入审计失败。" >&2
  clear_revoked_connections "${removed_ip}"
  green "已删除节点 ${name}。"
}

set_peer_enabled() {
  local name="${1:-}"
  local enabled="${2:-}"
  local source_db=""
  local target_db=""
  local record=""
  local snapshot=""
  local temp_db=""
  [[ -n "${name}" ]] || { echo "请提供节点名称。" >&2; return 1; }
  load_state
  ensure_layout
  if [[ "${enabled}" == "1" ]]; then
    source_db="${DISABLED_PEER_DB}"
    target_db="${PEER_DB}"
    disabled_peer_name_exists "${name}" || { echo "节点未处于禁用状态：${name}" >&2; return 1; }
  else
    source_db="${PEER_DB}"
    target_db="${DISABLED_PEER_DB}"
    peer_name_exists "${name}" || { echo "节点未处于启用状态：${name}" >&2; return 1; }
  fi
  record="$(awk -F '\t' -v name="${name}" '$1 == name {print; exit}' "${source_db}")"
  snapshot="$(begin_node_change)" || { echo "节点状态切换失败，没动。" >&2; return 1; }
  if ! temp_db="$(mktemp "${AWG_DIR}/.peers.XXXXXX")" || \
     ! awk -F '\t' -v name="${name}" '$1 != name' "${source_db}" > "${temp_db}" || \
     ! install -m 600 "${temp_db}" "${source_db}" || \
     ! printf '%s\n' "${record}" >> "${target_db}"; then
    rm -f -- "${temp_db}"
    fail_node_change "${snapshot}" "节点状态切换失败"
    return 1
  fi
  rm -f -- "${temp_db}"
  strict render_and_apply "${snapshot}"
  if [[ "${STRICT_STATUS}" != 0 ]]; then
    fail_node_change "${snapshot}" "节点状态切换失败"
    return 1
  fi
  end_node_change "${snapshot}"
  record_audit "$([[ "${enabled}" == "1" ]] && echo enable || echo disable)" "${name}" "${record#*$'\t'}" ||
    echo "警告：节点状态已切换，但写入审计失败。" >&2
  [[ "${enabled}" == "1" ]] || clear_revoked_connections "${record#*$'\t'}"
  green "已$([[ "${enabled}" == "1" ]] && echo 启用 || echo 禁用)节点：${name}"
}

list_peers() {
  local name=""
  local ip=""
  local public_key=""
  local handshake=""
  local custody=""
  load_state
  ensure_layout
  echo "=== 当前普通 AmneziaWG 节点 ==="
  if [[ ! -s "${PEER_DB}" ]]; then
    echo "暂无节点。"
    return 0
  fi
  while IFS=$'\t' read -r name ip; do
    handshake=""
    if [[ "${DRY_RUN}" != "1" ]] && ip link show "${AWG_IFACE}" >/dev/null 2>&1; then
      custody="$(peer_custody "${name}")"
      public_key="$(peer_credential_record "${name}")"
      IFS=$'\t' read -r _ public_key _ _ <<< "${public_key}"
      handshake="$(awg show "${AWG_IFACE}" latest-handshakes 2>/dev/null |
        awk -v wanted="${public_key}" '$1 == wanted {print $2; exit}' 2>/dev/null || true)"
      if [[ "${handshake}" =~ ^[0-9]+$ ]] && (( handshake > 0 )); then
        handshake="最近握手 $(date -d "@${handshake}" '+%F %T' 2>/dev/null || printf '%s' "${handshake}")"
      else
        handshake="尚未握手"
      fi
    fi
    custody="$(peer_custody "${name}")"
    printf '%-24s %-15s %s\n' "${name}" "${ip}" "${handshake:-配置已生成}"
  done < "${PEER_DB}"
}

show_endpoints() {
  load_state
  echo "=== AmneziaWG 公网入口 ==="
  echo "main:    ${AWG_PUBLIC_IP}:${AWG_PRIMARY_PORT}/UDP"
  echo "backup1: ${AWG_PUBLIC_IP}:${AWG_BACKUP_PORT1}/UDP"
  [[ -z "${AWG_BACKUP_PORT2}" ]] || \
    echo "backup2: ${AWG_PUBLIC_IP}:${AWG_BACKUP_PORT2}/UDP（兼容旧配置）"
  echo
  echo "服务端只能显示各入口聚合计数；当前客户端选择应在客户端配置中确认。"
  if [[ "${DRY_RUN}" != "1" ]] && nft list table ip server_kit_amneziawg_nat >/dev/null 2>&1; then
    nft list table ip server_kit_amneziawg_nat
  fi
}

show_obfuscation() {
  load_state
  [[ -n "${AWG_JC:-}" ]] || { echo "尚未生成混淆参数。" >&2; return 1; }
  echo "=== AmneziaWG 2.0 混淆摘要 ==="
  echo "Jc/Jmin/Jmax: ${AWG_JC}/${AWG_JMIN}/${AWG_JMAX}"
  echo "S1-S4: ${AWG_S1}/${AWG_S2}/${AWG_S3}/${AWG_S4}"
  echo "H1-H4: 已生成四组互不重叠范围"
  echo "I1: 已生成本部署专属模板"
  echo "完整参数：${STATE_FILE}（仅 root 可读）"
}

set_backup_port() {
  local profile="$1"
  local requested_port="$2"
  local old_port=""
  local state_backup=""

  [[ "${profile}" == "backup1" ]] || {
    echo "可修改的备用入口只能是 backup1。" >&2
    return 1
  }
  validate_low_udp_port "${requested_port}" || {
    echo "AWG 备用入口必须是 1–9999 的 UDP 端口。" >&2
    return 1
  }
  requested_port="$((10#${requested_port}))"
  load_state
  check_registry || { echo "节点登记读不出可信的名单，备用入口没动。" >&2; return 1; }
  old_port="$(profile_port "${profile}")"
  [[ "${old_port}" != "${requested_port}" ]] || { echo "新端口与当前端口相同。" >&2; return 1; }
  if [[ "${requested_port}" == "${AWG_PRIMARY_PORT}" ||
        "${requested_port}" == "${AWG_BACKUP_PORT2}" ]]; then
    echo "AWG 公网 UDP 入口必须互不相同。" >&2
    return 1
  fi
  state_backup="$(mktemp "${AWG_DIR}/.manager-port.XXXXXX")"
  cp -- "${STATE_FILE}" "${state_backup}"
  trap 'rm -f -- "${state_backup:-}"' RETURN
  AWG_BACKUP_PORT1="${requested_port}"
  save_state
  if ! render_nft_rules || \
     { [[ "${DRY_RUN}" != "1" ]] && ! nft --check -f "${NFT_RULES_PATH}"; } || \
     { [[ "${DRY_RUN}" != "1" ]] && ! nft -f "${NFT_RULES_PATH}"; }; then
    install -m 600 -- "${state_backup}" "${STATE_FILE}"
    load_state
    render_nft_rules >/dev/null 2>&1 || true
    [[ "${DRY_RUN}" == "1" ]] || nft -f "${NFT_RULES_PATH}" >/dev/null 2>&1 || true
    echo "备用入口切换失败，已恢复 ${old_port}/UDP。" >&2
    return 1
  fi
  rm -f -- "${state_backup}"
  state_backup=""
  trap - RETURN
  refresh_ports_registry
  record_audit "set-${profile}-port" "${old_port}" "${requested_port}"
  green "AWG ${profile} 已从 ${old_port}/UDP 改为 ${requested_port}/UDP；主隧道未重启。"
}

remove_backup_port() {
  local profile="$1"
  local removed_port=""
  local state_backup=""

  [[ "${profile}" == "backup1" || "${profile}" == "backup2" ]] || {
    echo "备用入口只能是 backup1 或 backup2。" >&2
    return 1
  }
  load_state
  check_registry || { echo "节点登记读不出可信的名单，备用入口没动。" >&2; return 1; }
  removed_port="$(profile_port "${profile}")"
  [[ -n "${removed_port}" ]] || {
    echo "AWG ${profile} 当前未启用。" >&2
    return 1
  }
  if [[ "${profile}" == "backup1" && -z "${AWG_BACKUP_PORT2}" ]]; then
    echo "至少必须保留一个 AWG 备用入口。" >&2
    return 1
  fi

  state_backup="$(mktemp "${AWG_DIR}/.manager-remove-port.XXXXXX")"
  cp -- "${STATE_FILE}" "${state_backup}"
  trap 'rm -f -- "${state_backup:-}"' RETURN
  if [[ "${profile}" == "backup1" ]]; then
    AWG_BACKUP_PORT1="${AWG_BACKUP_PORT2}"
    AWG_BACKUP_PORT2=""
  else
    AWG_BACKUP_PORT2=""
  fi
  save_state
  if ! render_nft_rules || \
     { [[ "${DRY_RUN}" != "1" ]] && ! nft --check -f "${NFT_RULES_PATH}"; } || \
     { [[ "${DRY_RUN}" != "1" ]] && ! nft -f "${NFT_RULES_PATH}"; }; then
    install -m 600 -- "${state_backup}" "${STATE_FILE}"
    load_state
    render_nft_rules >/dev/null 2>&1 || true
    [[ "${DRY_RUN}" == "1" ]] || nft -f "${NFT_RULES_PATH}" >/dev/null 2>&1 || true
    echo "备用入口移除失败，已恢复 ${removed_port}/UDP。" >&2
    return 1
  fi
  rm -f -- "${state_backup}"
  state_backup=""
  trap - RETURN
  refresh_ports_registry
  record_audit "remove-${profile}-port" "${removed_port}" "-"
  green "已移除 AWG ${profile} 的 ${removed_port}/UDP；保留 ${AWG_BACKUP_PORT1}/UDP，主隧道未重启。"
}

kernel_check() {
  local failed=0
  local running_kernel=""
  local default_kernel=""
  local default_target=""
  local kernel=""
  local kernel_dir=""
  local dkms_output=""
  local kernels=()
  if [[ "${DRY_RUN}" == "1" ]]; then
    echo "内核检查通过（测试模式）。"
    return 0
  fi
  command -v awg >/dev/null 2>&1 || { echo "缺少 awg。" >&2; failed=1; }
  command -v awg-quick >/dev/null 2>&1 || { echo "缺少 awg-quick。" >&2; failed=1; }
  command -v dkms >/dev/null 2>&1 || { echo "缺少 dkms。" >&2; failed=1; }

  running_kernel="${RUNNING_KERNEL:-$(uname -r)}"
  default_kernel="${DEFAULT_KERNEL:-}"
  if [[ -z "${default_kernel}" && -e /vmlinuz ]]; then
    default_target="$(readlink -f /vmlinuz 2>/dev/null || true)"
    [[ "${default_target##*/}" == vmlinuz-* ]] && \
      default_kernel="${default_target##*/vmlinuz-}"
  fi
  kernels=("${running_kernel}")
  if [[ -n "${default_kernel}" && "${default_kernel}" != "${running_kernel}" ]]; then
    kernels+=("${default_kernel}")
  fi

  dkms_output="$(dkms status 2>/dev/null || true)"
  for kernel in "${kernels[@]}"; do
    kernel_dir="${MODULES_DIR}/${kernel}"
    if [[ ! -d "${kernel_dir}" ]]; then
      echo "内核 ${kernel} 缺少模块目录。" >&2
      failed=1
      continue
    fi
    if [[ ! -e "${kernel_dir}/build" ]]; then
      echo "内核 ${kernel} 缺少构建目录。" >&2
      failed=1
    fi
    modinfo -k "${kernel}" amneziawg >/dev/null 2>&1 || {
      echo "内核 ${kernel} 找不到 amneziawg 模块。" >&2
      failed=1
    }
    awk -v wanted="${kernel}" '
      index($0, "amneziawg/") == 1 &&
      index($0, ", " wanted ",") > 0 &&
      /: installed$/ { found=1 }
      END { exit !found }
    ' <<< "${dkms_output}" || {
      echo "DKMS 未报告内核 ${kernel} 的 amneziawg 模块已安装。" >&2
      failed=1
    }
  done
  (( failed == 0 )) || return 1
  green "内核检查通过，可以人工安排重启。"
}

start_service() {
  load_state
  systemctl enable --now "awg-quick@${AWG_IFACE}.service"
}

stop_service() {
  load_state
  systemctl stop "awg-quick@${AWG_IFACE}.service" || true
  if command -v nft >/dev/null 2>&1; then
    nft list table inet server_kit_amneziawg_filter >/dev/null 2>&1 && \
      nft delete table inet server_kit_amneziawg_filter || true
    nft list table ip server_kit_amneziawg_nat >/dev/null 2>&1 && \
      nft delete table ip server_kit_amneziawg_nat || true
  fi
  echo "AmneziaWG 已停止，临时 nftables 规则已清理；配置和密钥均未删除。"
}

restart_service() {
  load_state
  systemctl restart "awg-quick@${AWG_IFACE}.service"
}

status_service() {
  load_state
  systemctl --no-pager --full status "awg-quick@${AWG_IFACE}.service"
  awg show "${AWG_IFACE}"
}

usage() {
  cat <<EOF
说明：install 只安装 AmneziaWG；普通节点私钥必须在客户端生成。

安装与节点：
  bash $0 install
  printf '<预共享密钥>\\n' | bash $0 import-public <名称> <客户端公钥> [10.20.0.x]
  printf '<预共享密钥>\\n' | bash $0 enroll <名称> <客户端公钥> [10.20.0.x]
  printf '<新预共享密钥>\\n' | bash $0 rekey <名称> <客户端新公钥>   # 原地换密钥，名称和 IP 不变
  bash $0 remove <名称>
  bash $0 enable <名称>
  bash $0 disable <名称>
  bash $0 list
  bash $0 endpoints
  bash $0 set-backup-port backup1 <1-9999>
  bash $0 remove-backup-port <backup1|backup2>
  bash $0 show-obfuscation
  bash $0 audit

访问控制（目标与端口独立；省略端口表示全部端口）：
  bash $0 access-allow <节点> <目标节点|vps|all> [端口列表或范围，如22,8000-8010] [tcp|udp]
  bash $0 access-deny <节点> <目标节点|vps|all> [端口列表或范围，如22,8000-8010] [all|tcp|udp]
  bash $0 peer-ports <on|off>    节点之间不放行临时端口 49152-65535（远控软件不经 VPS 绕路直连）
  bash $0 peer-ports-status      查看上面这个开关、拦截次数和最近被拦的连接（JSON）
  bash $0 apply-rules            照当前策略重新生成、装上防火墙规则（不改策略、不清连接）
  bash $0 conntrack-module       加载 nf_conntrack_netlink 并写进开机加载（收权限后清连接要它）
  bash $0 clear-connections      按当前策略清一遍经 VPS 转发、已不放行的连接，打印结果（平时收权限会自动清）
  bash $0 restore-sync           备份恢复、回滚以后：照恢复后的登记和策略重配 AWG（awg syncconf、规则）再清连接（server-kit-manager.sh 自动调）
  bash $0 interface-diff         只读：比正在跑的 awg0 和盘上的配置，打印「一致」或哪些字段不同（不带值）

服务：
  bash $0 start|stop|restart|status
  bash $0 kernel-check

注意：主入口与备用入口共用同一身份，任何时刻只能启用一份客户端配置。
EOF
}

main() {
  require_root
  check_debian
  case "${1:-}" in
    import-public|enroll|rekey|enrollment-reconcile|remove|delete|enable|disable|set-backup-port|remove-backup-port|\
    access-mode|peer-ports|access-allow-batch|access-allow|access-deny|restore-sync)
      take_change_lock "$1" || return 1 ;;
  esac
  case "${1:-}" in
    install) install_and_run ;;
    import-public) add_external_peer "${2:-}" "${4:-}" "${3:-}" ;;
    enroll)
      [[ $# -le 4 || ( $# -eq 5 && "${5}" == "--offline" ) ]] || return 1
      enroll_peer "${2:-}" "${4:-}" "${3:-}" "${5:-}"
      ;;
    rekey)
      [[ -n "${2:-}" && -n "${3:-}" && -z "${4:-}" ]] || {
        echo "用法：printf '<预共享密钥>\\n' | rekey <名称> <客户端新公钥>" >&2
        return 1
      }
      rekey_peer "${2}" "${3}"
      ;;
    enrollment-context) show_enrollment_context ;;
    profile-context) show_enrollment_context profile ;;
    enrollment-reconcile) reconcile_enrollments ;;
    enrollment-status) show_enrollments ;;
    cleanup-audit)   # X16：server-kit-manager.sh 排空待收拾清单时记审计（pending 没收拾成和原因、manual 要人工挪回的
      # 目录、done 重试成了）
      # 名字照待收拾清单那份（lib/server_kit_node_cleanup.py 的 NAME_PATTERN）核，许 64 个字符：VLESS 客户端的名字
      # 可以这么长（X19 审查低 3），AWG 自己的 validate_peer_name 只许 63 个
      [[ "${2:-}" =~ ^(pending|done|manual)$ ]] && [[ "${3:-}" =~ ^[A-Za-z0-9][A-Za-z0-9_.-]{0,63}$ ]] &&
        [[ "${4:--}" =~ ^[A-Za-z0-9_./+-]{1,200}$ ]] || {
        echo "用法：cleanup-audit <pending|done|manual> <名称> [原因或目录]" >&2
        return 1
      }
      record_audit "node-cleanup-${2}" "${3}" "${4:--}"
      ;;
    remove|delete) remove_peer "${2:-}" ;;
    enable) set_peer_enabled "${2:-}" 1 ;;
    disable) set_peer_enabled "${2:-}" 0 ;;
    list) list_peers ;;
    endpoints) show_endpoints ;;
    set-backup-port)
      [[ -n "${2:-}" && -n "${3:-}" && -z "${4:-}" ]] || {
        echo "用法：set-backup-port backup1 <1-9999>" >&2
        return 1
      }
      set_backup_port "${2}" "${3}"
      ;;
    remove-backup-port)
      [[ -n "${2:-}" && -z "${3:-}" ]] || {
        echo "用法：remove-backup-port <backup1|backup2>" >&2
        return 1
      }
      remove_backup_port "${2}"
      ;;
    show-obfuscation) show_obfuscation ;;
    access-mode) change_access_policy mode "${2:-}" "${3:-}" ;;
    peer-ports)
      [[ $# -eq 2 && ( "${2}" == "on" || "${2}" == "off" ) ]] || { echo "用法：peer-ports <on|off>" >&2; return 1; }
      change_access_policy peer-ports "${2}"
      ;;
    peer-ports-status)
      [[ $# -eq 1 ]] || { echo "用法：peer-ports-status" >&2; return 1; }
      show_peer_ports_status
      ;;
    access-allow-batch)
      [[ -n "${2:-}" && $# -eq 2 ]] || { echo "用法：access-allow-batch <节点>（JSON 规则从标准输入读取）" >&2; return 1; }
      change_access_policy allow-batch "${2}"
      ;;
    access-allow)
      if [[ -z "${4:-}" ]]; then
        change_access_policy allow "${2:-}" "${3:-}"
      else
        change_access_policy allow "${2:-}" "${3:-}" "${4:-}" "${5:-tcp}"
      fi
      ;;
    access-deny)
      if [[ -z "${5:-}" ]]; then
        change_access_policy deny "${2:-}" "${3:-}"
      else
        change_access_policy deny "${2:-}" "${3:-}" "${4:-}" "${5:-}"
      fi
      ;;
    audit) show_audit ;;
    apply-rules) apply_rules_command ;;
    conntrack-module) load_state && ensure_conntrack_module ;;
    clear-connections) clear_connections_command ;;
    restore-sync) sync_after_restore ;;
    interface-diff) interface_diff_command ;;
    kernel-check) kernel_check ;;
    start) start_service ;;
    stop) stop_service ;;
    restart) restart_service ;;
    status) status_service ;;
    help|-h|--help) usage ;;
    *) usage; exit 1 ;;
  esac
}

if [[ "${BASH_SOURCE[0]}" == "$0" ]]; then
  SCRIPT_PATH="$(realpath -m -- "$0")"
  SCRIPT_DIR="$(dirname -- "${SCRIPT_PATH}")"
  # shellcheck source=lib/awg_node_change.sh
  source "${SCRIPT_DIR}/lib/awg_node_change.sh"
  # shellcheck source=lib/awg_access.sh
  source "${SCRIPT_DIR}/lib/awg_access.sh"
  main "$@"
else
  SCRIPT_PATH="${BASH_SOURCE[0]}"
  SCRIPT_DIR="$(cd "$(dirname -- "${SCRIPT_PATH}")" && pwd)"
  # shellcheck source=lib/awg_node_change.sh
  source "${SCRIPT_DIR}/lib/awg_node_change.sh"
  # shellcheck source=lib/awg_access.sh
  source "${SCRIPT_DIR}/lib/awg_access.sh"
fi
