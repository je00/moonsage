#!/usr/bin/env bash

set -euo pipefail

SCRIPT_PATH="${BASH_SOURCE[0]}"
while [[ -L "${SCRIPT_PATH}" ]]; do
  SCRIPT_LINK_DIR="$(cd -P -- "$(dirname -- "${SCRIPT_PATH}")" && pwd)"
  SCRIPT_PATH="$(readlink -- "${SCRIPT_PATH}")"
  [[ "${SCRIPT_PATH}" == /* ]] || SCRIPT_PATH="${SCRIPT_LINK_DIR}/${SCRIPT_PATH}"
done
SCRIPT_DIR="$(cd -P -- "$(dirname -- "${SCRIPT_PATH}")" && pwd)"

SERVICE_NAME="xray"
CONFIG_DIR="/usr/local/etc/xray"
CONFIG_PATH="${CONFIG_DIR}/config.json"
XRAY_BIN="/usr/local/bin/xray"
XRAY_VERSION="26.11.9"
DEFAULT_PORT="443"
DEFAULT_SERVER_NAME="www.amazon.com"
VLESS_INSTALL_NONINTERACTIVE="${VLESS_INSTALL_NONINTERACTIVE:-0}"
VLESS_INSTALL_PORT="${VLESS_INSTALL_PORT:-}"
VLESS_INSTALL_SERVER_NAME="${VLESS_INSTALL_SERVER_NAME:-}"
PUBLIC_STATE_FILE="/etc/default/vless-manager-public"
PUBLIC_INBOUND_TAG="vless-public"
# 2026-10 以前还有一个 2053 的 Reality 救援入站；公网只留 443 以后（ADR 0009）不再有它，
# 改公网入站时顺手把它删掉。
RETIRED_RESCUE_INBOUND_TAG="vless-public-rescue"
SERVER_KIT_DIR="${SERVER_KIT_DIR:-/etc/server-kit}"
NODE_DOMAINS_PATH="${NODE_DOMAINS_PATH:-${SERVER_KIT_DIR}/node-domains.json}"
VLESS_ACCESS_PATH="${VLESS_ACCESS_PATH:-${SERVER_KIT_DIR}/vless-access.json}"
VLESS_ACCESS_PENDING_PATH="${VLESS_ACCESS_PENDING_PATH:-${SERVER_KIT_DIR}/vless-access.pending.json}"
VLESS_ACCESS_AUDIT_PATH="${VLESS_ACCESS_AUDIT_PATH:-/var/log/server-kit/vless-access.log}"
VLESS_ACCESS_HELPER="${VLESS_ACCESS_HELPER:-${SCRIPT_DIR}/lib/vless_access.py}"
SERVER_RELAY_HELPER="${SERVER_RELAY_HELPER:-${SCRIPT_DIR}/lib/server_kit_relay.py}"
SERVER_RELAY_CONFIG="${SERVER_RELAY_CONFIG:-${SERVER_KIT_DIR}/server-relay.json}"
EXIT_DNS_HELPER="${EXIT_DNS_HELPER:-${SCRIPT_DIR}/lib/server_kit_exit_dns.py}"
EXIT_DNS_DIR="${EXIT_DNS_DIR:-${SERVER_KIT_DIR}/exit-dns}"
EXIT_DNS_SYSTEMD_DIR="${EXIT_DNS_SYSTEMD_DIR:-/etc/systemd/system}"
EXIT_DNS_TRANSACTION_ROOT="${EXIT_DNS_TRANSACTION_ROOT:-/var/lib/server-kit/exit-dns-transactions}"
EXIT_DNS_SYSTEMCTL_BIN="${EXIT_DNS_SYSTEMCTL_BIN:-/usr/bin/systemctl}"
CLASH_INPUT_CONFIG="${CLASH_INPUT_CONFIG:-${SERVER_KIT_DIR}/clash-inputs.json}"
CLASH_SERVICE_CONFIG="${CLASH_SERVICE_CONFIG:-/etc/secure-file-service/clash-config.json}"
CLASH_PAYLOAD_DIR="${CLASH_PAYLOAD_DIR:-/var/lib/secure-file-service/clash-subscriptions}"   # 现发布的订阅（X17 退役前核）
FILE_MANAGER="${FILE_MANAGER:-${SCRIPT_DIR}/debian_file_manager.sh}"
FRONTDOOR_HELPER="${FRONTDOOR_HELPER:-${SCRIPT_DIR}/lib/server_kit_frontdoor.py}"
FRONTDOOR_CONFIG="${FRONTDOOR_CONFIG:-${SERVER_KIT_DIR}/frontdoor.json}"
FIREWALL_MANAGER="${FIREWALL_MANAGER:-${SCRIPT_DIR}/debian_firewall_manager.sh}"
SECURITY_MANAGER="${SECURITY_MANAGER:-${SCRIPT_DIR}/debian_security_manager.sh}"
AWG_PEER_DB="${AWG_PEER_DB:-/etc/amneziawg/peers.tsv}"
# 删掉的设备按名字留下的东西（X16）：新建客户端前查待收拾清单、清旧设置
NODE_CLEANUP_HELPER="${NODE_CLEANUP_HELPER:-${SCRIPT_DIR}/lib/server_kit_node_cleanup.py}"
NODE_CLEANUP_PATH="${NODE_CLEANUP_PATH:-$(dirname -- "${AWG_PEER_DB}")/node-cleanup.json}"
HOME_LAN_PATH="${HOME_LAN_PATH:-${SERVER_KIT_DIR}/home-lan.json}"
HOME_GATEWAYS_PATH="${HOME_GATEWAYS_PATH:-/var/lib/server-kit-client-report/home-gateways.json}"
CLIENT_REPORTS_PATH="${CLIENT_REPORTS_PATH:-/var/lib/server-kit-client-report/reports.json}"
CLASH_PUBLICATION_STATE="${CLASH_PUBLICATION_STATE:-${SERVER_KIT_DIR}/clash-publications.json}"
MANAGEMENT_LOCK_PATH="${MANAGEMENT_LOCK_PATH:-/run/server-kit/management-change.lock}"
AWG_STATE_FILE="${AWG_STATE_FILE:-/etc/amneziawg/manager.conf}"
AWG_NETWORK="${AWG_NETWORK:-10.20.0.0/24}"
PUBLIC_SSH_VERIFIED_PATH="${PUBLIC_SSH_VERIFIED_PATH:-${SERVER_KIT_DIR}/run/awg-public-ssh-verified}"
VLESS_SSH_GATE_TTL="${VLESS_SSH_GATE_TTL:-900}"
VLESS_SKIP_SSH_GATE="${VLESS_SKIP_SSH_GATE:-0}"
SYSTEMD_RUN_BIN="${SYSTEMD_RUN_BIN:-/usr/bin/systemd-run}"
# X20 拨号挡法（lib/xray_dial_guard.py）：开关、xray 单元的 drop-in、自动退回。drop-in 指向不随发布换的 current。
DIAL_GUARD_HELPER="${DIAL_GUARD_HELPER:-${SCRIPT_DIR}/lib/xray_dial_guard.py}"
DIAL_GUARD_APP_DIR="${DIAL_GUARD_APP_DIR:-/opt/server-kit/current}"
DIAL_GUARD_STATE_PATH="${DIAL_GUARD_STATE_PATH:-${SERVER_KIT_DIR}/xray-dial-guard.json}"
DIAL_GUARD_DROPIN_PATH="${DIAL_GUARD_DROPIN_PATH:-/etc/systemd/system/xray.service.d/50-server-kit-dial-guard.conf}"
DIAL_GUARD_AUDIT_PATH="${DIAL_GUARD_AUDIT_PATH:-/var/log/server-kit/management-actions.jsonl}"
DIAL_GUARD_ROLLBACK_SECONDS="${DIAL_GUARD_ROLLBACK_SECONDS:-600}"
DIAL_GUARD_ROLLBACK_UNIT="${DIAL_GUARD_ROLLBACK_UNIT:-server-kit-xray-dial-guard-rollback}"
DIAL_GUARD_NFT_BIN="${DIAL_GUARD_NFT_BIN:-nft}"
DIAL_GUARD_SYSTEMCTL_BIN="${DIAL_GUARD_SYSTEMCTL_BIN:-systemctl}"

require_root() {
  if [[ "${EUID}" -ne 0 ]]; then
    echo "请使用 root 运行此脚本。"
    exit 1
  fi
}

check_debian() {
  if [[ ! -r /etc/os-release ]]; then
    echo "无法识别当前系统。"
    exit 1
  fi

  # shellcheck disable=SC1091
  source /etc/os-release
  if [[ "${ID:-}" != "debian" ]] && [[ "${ID_LIKE:-}" != *"debian"* ]]; then
    echo "此脚本仅支持 Debian 或 Debian 系发行版。"
    exit 1
  fi
}

prompt_optional() {
  local prompt_text="$1"
  local value=""
  read -r -p "${prompt_text}" value
  printf '%s\n' "${value}"
}

validate_port() {
  local port="$1"
  [[ "${port}" =~ ^[0-9]+$ ]] && (( ${#port} <= 5 )) &&
    (( 10#${port} >= 1 && 10#${port} <= 65535 ))
}

validate_domain() {
  local domain="$1"
  local label=""
  local labels=()

  if (( ${#domain} > 253 )) || [[ "${domain}" != *.* ]] ||
     [[ ! "${domain}" =~ ^[A-Za-z0-9.-]+$ ]] || [[ "${domain}" == .* ]] ||
     [[ "${domain}" == *. ]] || [[ "${domain}" == *..* ]]; then
    return 1
  fi

  IFS='.' read -r -a labels <<< "${domain}"
  for label in "${labels[@]}"; do
    if (( ${#label} < 1 || ${#label} > 63 )) ||
       [[ "${label}" == -* ]] || [[ "${label}" == *- ]]; then
      return 1
    fi
  done
}

prompt_server_name() {
  local server_name=""

  while true; do
    server_name="$(prompt_optional "请输入 REALITY 伪装域名 [默认 ${DEFAULT_SERVER_NAME}]: ")"
    server_name="${server_name:-${DEFAULT_SERVER_NAME}}"

    if validate_domain "${server_name}"; then
      printf '%s\n' "${server_name,,}"
      return
    fi

    echo "域名无效，请输入不带协议和端口的完整域名。" >&2
  done
}

validate_uuid() {
  local uuid="$1"
  [[ "${uuid}" =~ ^[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}$ ]]
}

prompt_uuid() {
  local uuid=""

  while true; do
    uuid="$(prompt_optional "请输入 VLESS UUID [直接回车自动生成]: ")"
    if [[ -z "${uuid}" ]]; then
      "${XRAY_BIN}" uuid
      return
    fi

    if validate_uuid "${uuid}"; then
      printf '%s\n' "${uuid,,}"
      return
    fi

    echo "UUID 格式无效，请重新输入。" >&2
  done
}

install_dependencies() {
  local package=""
  local missing_packages=()

  export DEBIAN_FRONTEND=noninteractive
  for package in curl ca-certificates python3 openssl iproute2 unzip; do
    if ! dpkg -s "${package}" >/dev/null 2>&1; then
      missing_packages+=("${package}")
    fi
  done

  if (( ${#missing_packages[@]} > 0 )); then
    apt-get update
    apt-get install -y "${missing_packages[@]}"
  fi

  if [[ -x "${XRAY_BIN}" ]] && systemctl cat "${SERVICE_NAME}.service" >/dev/null 2>&1; then
    echo "检测到 Xray-core 已安装，跳过安装步骤。"
    return
  fi

  install_pinned_xray
}

install_pinned_xray() (
  local archive="" digest="" directory=""
  case "$(dpkg --print-architecture)" in
    amd64)
      archive=Xray-linux-64.zip
      digest=b651f7e1d9966ee2c1b1ee1bf8b52c72771824d3065dce96bbc8bcc19ed95f82 ;;
    arm64)
      archive=Xray-linux-arm64-v8a.zip
      digest=64ed6858982a7f5eb85d88b811089063bd4f17561f4c8f44e0f1dc8e6f6430be ;;
    *) echo "当前架构没有已校验的 Xray 发布包。" >&2; return 1 ;;
  esac
  directory="$(mktemp -d)" || return 1
  trap 'rm -rf -- "${directory}"' EXIT
  echo "正在安装 Xray-core ${XRAY_VERSION}……"
  curl --proto '=https' --proto-redir '=https' -fL --retry 3 --connect-timeout 10 --max-time 120 \
    "https://github.com/XTLS/Xray-core/releases/download/v${XRAY_VERSION}/${archive}" \
    -o "${directory}/release.zip" || return 1
  if ! printf '%s  %s\n' "${digest}" "${directory}/release.zip" | sha256sum --check --status; then
    echo "Xray 发布包 SHA-256 校验失败，停止安装。" >&2
    return 1
  fi
  unzip -q "${directory}/release.zip" xray geoip.dat geosite.dat -d "${directory}" || return 1
  getent group xray >/dev/null || groupadd --system xray || return 1
  id xray >/dev/null 2>&1 || useradd --system --gid xray --no-create-home --shell /usr/sbin/nologin xray || return 1
  install -d -m 755 /usr/local/bin /usr/local/share/xray "${CONFIG_DIR}" || return 1
  install -m 644 "${directory}/geoip.dat" "${directory}/geosite.dat" /usr/local/share/xray/ || return 1
  install -m 755 "${directory}/xray" "${XRAY_BIN}" || return 1
  if ! systemctl cat "${SERVICE_NAME}.service" >/dev/null 2>&1; then
    install -m 644 /dev/stdin "/etc/systemd/system/${SERVICE_NAME}.service" <<'UNIT' || return 1
[Unit]
Description=Xray Service
After=network.target nss-lookup.target

[Service]
User=xray
Group=xray
Environment=XRAY_LOCATION_ASSET=/usr/local/share/xray
AmbientCapabilities=CAP_NET_BIND_SERVICE CAP_NET_ADMIN
CapabilityBoundingSet=CAP_NET_BIND_SERVICE CAP_NET_ADMIN
NoNewPrivileges=yes
UMask=0077
ExecStart=/usr/local/bin/xray run -config /usr/local/etc/xray/config.json
Restart=on-failure
RuntimeDirectory=xray

[Install]
WantedBy=multi-user.target
UNIT
    systemctl daemon-reload || return 1
  fi
)

parse_x25519_field() {
  local field_type="$1"
  local key_output="$2"

  awk -v field_type="${field_type}" '
    {
      line = $0
      sub(/\r$/, "", line)
      separator = index(line, ":")
      if (separator == 0) {
        next
      }

      label = substr(line, 1, separator - 1)
      value = substr(line, separator + 1)
      gsub(/\033\[[0-9;]*[[:alpha:]]/, "", label)
      gsub(/[[:space:]()_-]/, "", label)
      label = tolower(label)
      sub(/^[[:space:]]+/, "", value)
      sub(/[[:space:]]+$/, "", value)

      if (field_type == "private" && label == "privatekey") {
        print value
        exit
      }

      if (field_type == "public" &&
          (label == "password" || label == "passwordpublickey" || label == "publickey")) {
        print value
        exit
      }
    }
  ' <<< "${key_output}"
}

show_x25519_labels() {
  local key_output="$1"
  awk -F':' 'NF > 1 {print $1 ": <密钥值已隐藏>"}' <<< "${key_output}" >&2
}

generate_reality_keypair() {
  local key_output=""
  local private_key=""
  local public_key=""

  if ! key_output="$("${XRAY_BIN}" x25519 2>&1)"; then
    echo "Xray 生成 REALITY 密钥失败：" >&2
    printf '%s\n' "${key_output}" >&2
    return 1
  fi

  private_key="$(parse_x25519_field "private" "${key_output}")"
  public_key="$(parse_x25519_field "public" "${key_output}")"

  if [[ -z "${private_key}" || -z "${public_key}" ]]; then
    echo "无法解析 Xray 生成的 REALITY 密钥。" >&2
    echo "检测到的输出字段：" >&2
    show_x25519_labels "${key_output}"
    return 1
  fi

  printf '%s %s\n' "${private_key}" "${public_key}"
}

# 候选要带 .json 扩展名：Xray 26.11 起 -config 不认没扩展名的文件，加 -format=json 也不行。
install_tested_config() {
  local temp_config="$1"
  local quiet="${2:-0}"
  local service_user=""
  local service_group=""
  local backup_path=""

  "${XRAY_BIN}" run -test -format=json -config "${temp_config}"

  service_user="$(systemctl show "${SERVICE_NAME}.service" -p User --value 2>/dev/null || true)"
  service_user="${service_user:-root}"
  if ! id "${service_user}" >/dev/null 2>&1; then
    service_user="root"
  fi
  service_group="$(id -gn "${service_user}")"

  if [[ -r "${CONFIG_PATH}" ]]; then
    backup_path="${CONFIG_PATH}.bak.$(date +%Y%m%d%H%M%S)"
    cp -a "${CONFIG_PATH}" "${backup_path}"
    [[ "${quiet}" == "1" ]] || echo "旧 Xray 配置已备份：${backup_path}"
  fi
  install -m 640 -o root -g "${service_group}" "${temp_config}" "${CONFIG_PATH}"
}

save_public_state() {
  local port="$1"
  local uuid="$2"
  local server_name="$3"
  local public_key="$4"
  local short_id="$5"
  local listen_address="$6"
  local kept=""

  # 只带过两个键（审查一低 3、二低 1）：手加的 VLESS_PUBLIC_CLIENT_ADDRESS（vps_self_addresses、订阅骨架读它）、退役标记
  # VLESS_PUBLIC_MID_LEGACY_RETIRED。别的一律按新值重写：export、行首空格的旧行留着会在 source 时盖掉新值。
  if [[ -r "${PUBLIC_STATE_FILE}" ]]; then
    kept="$(grep -E '^(VLESS_PUBLIC_CLIENT_ADDRESS|VLESS_PUBLIC_MID_LEGACY_RETIRED)=' "${PUBLIC_STATE_FILE}" || true)"
  fi
  (
    umask 077
    {
      cat <<EOF
VLESS_PUBLIC_PORT="${port}"
VLESS_PUBLIC_UUID="${uuid}"
VLESS_PUBLIC_SERVER_NAME="${server_name}"
VLESS_PUBLIC_REALITY_KEY="${public_key}"
VLESS_PUBLIC_SHORT_ID="${short_id}"
VLESS_PUBLIC_LISTEN_ADDRESS="${listen_address}"
EOF
      [[ -z "${kept}" ]] || printf '%s\n' "${kept}"
    } > "${PUBLIC_STATE_FILE}"
  )
  chmod 600 "${PUBLIC_STATE_FILE}"
}

load_public_state() {
  if [[ -r "${PUBLIC_STATE_FILE}" ]]; then
    # shellcheck disable=SC1090
    source "${PUBLIC_STATE_FILE}"
  fi
}

write_public_inbound() {
  local uuid="$1"
  local port="$2"
  local listen_address="$3"
  local server_name="$4"
  local private_key="$5"
  local short_id="$6"
  local temp_config=""

  mkdir -p "${CONFIG_DIR}"
  temp_config="$(mktemp "${CONFIG_DIR}/.vless-public.XXXXXX.json")"
  trap 'rm -f "${temp_config}"' RETURN

  python3 - "${CONFIG_PATH}" "${temp_config}" "${uuid}" "${port}" \
    "${listen_address}" "${server_name}" "${private_key}" "${short_id}" \
    "${PUBLIC_INBOUND_TAG}" "${RETIRED_RESCUE_INBOUND_TAG}" "${SCRIPT_DIR}" "${AWG_STATE_FILE}" "${PUBLIC_STATE_FILE}" <<'PYTHON'
import json
import os
import sys
from pathlib import Path

(
    source_path,
    target_path,
    uuid,
    port,
    listen,
    server_name,
    private_key,
    short_id,
    public_tag,
    retired_tag,
    repo,
    awg_state,
    public_state,
) = sys.argv[1:]
sys.path.insert(0, repo)
from lib.server_kit_mid_identity import MID_BLOCK_TAG, guard_targets, insert_legacy_guard, tag_legacy_clients
from lib.server_kit_public_endpoint import vps_self_addresses
from lib.xray_dial_guard import apply_dial_marks

try:
    with open(source_path, encoding="utf-8") as config_file:
        config = json.load(config_file)
except FileNotFoundError:
    config = {
        "log": {"loglevel": "warning"},
        "inbounds": [],
        "outbounds": [
            {"protocol": "freedom", "tag": "direct"},
            {"protocol": "blackhole", "tag": "block"},
        ],
    }

inbounds = config.setdefault("inbounds", [])

def addresses_overlap(first, second):
    wildcards = {"0.0.0.0", "::", ""}
    return first == second or first in wildcards or second in wildcards

managed_tags = {public_tag, retired_tag}
for inbound in inbounds:
    if inbound.get("tag") in managed_tags:
        continue
    if int(inbound.get("port", -1)) == int(port) and addresses_overlap(
        str(inbound.get("listen", "")), listen
    ):
        raise SystemExit(
            f"监听冲突：{inbound.get('listen', '0.0.0.0')}:{port} 已被现有入站使用"
        )

def public_inbound(tag, inbound_port):
    return {
        "tag": tag,
        "listen": listen,
        "port": int(inbound_port),
        "protocol": "vless",
        "settings": {
            "clients": [
                {
                    "id": uuid,
                    "level": 0,
                    "flow": "xtls-rprx-vision",
                }
            ],
            "decryption": "none",
        },
        "streamSettings": {
            "method": "raw",
            "security": "reality",
            "realitySettings": {
                "show": False,
                "target": f"{server_name}:443",
                "xver": 0,
                "serverNames": [server_name],
                "privateKey": private_key,
                "shortIds": [short_id],
            },
        },
        # 不开嗅探（X17）：routeOnly 下 Host、SNI 写别的域名能让路由按它比、拨号按原名连，绕过挡法；
        # 规则也不按域名、协议匹配。relay-refresh 时也会去掉旧配置里的。
    }

retained = [item for item in inbounds if item.get("tag") not in managed_tags]
config["inbounds"] = retained + [public_inbound(public_tag, port)]
routing = config.setdefault("routing", {})
rules = routing.setdefault("rules", [])
emails = tag_legacy_clients([config["inbounds"][-1]])
addresses, warnings = vps_self_addresses(Path(awg_state), Path(public_state))
for warning in warnings:
    print(warning, file=sys.stderr)
rules[:] = [rule for rule in rules if not (rule.get("outboundTag") == MID_BLOCK_TAG and rule.get("user") == emails)]
insert_legacy_guard(config, emails, guard_targets(addresses), MID_BLOCK_TAG)
apply_dial_marks(config)

with open(target_path, "w", encoding="utf-8", newline="\n") as config_file:
    json.dump(config, config_file, ensure_ascii=False, indent=2)
    config_file.write("\n")
    config_file.flush()
    os.fsync(config_file.fileno())
PYTHON

  install_tested_config "${temp_config}"
  rm -f "${temp_config}"
  trap - RETURN
}

set_public_server_name() {
  local server_name="${1:-}"
  local temp_config=""

  if [[ -z "${server_name}" ]]; then
    server_name="$(prompt_server_name)"
  else
    server_name="${server_name,,}"
    if ! validate_domain "${server_name}"; then
      echo "域名无效，请输入不带协议和端口的完整域名。" >&2
      return 1
    fi
  fi

  [[ -r "${CONFIG_PATH}" ]] || {
    echo "未找到配置文件 ${CONFIG_PATH}。" >&2
    return 1
  }
  if python3 -c 'import json, sys; d = json.load(open(sys.argv[1])); sys.exit(0 if d.get("enabled") and d.get("exclusive") else 1)' \
      "${FRONTDOOR_CONFIG}" 2>/dev/null; then
    # 只走前门时订阅、隧道都靠 443 后面的前门；伪装站改走外部，它们就全进不来了。
    echo "公网前门设成了“只走前门”：先关掉它（network frontdoor configure 传 exclusive: false），再改伪装站。" >&2
    return 1
  fi
  if ! "${XRAY_BIN}" tls ping "${server_name}" >/dev/null 2>&1; then
    echo "${server_name} 未通过 Xray TLS 检查，拒绝修改。" >&2
    return 1
  fi

  temp_config="$(mktemp "${CONFIG_DIR}/.vless-public-sni.XXXXXX.json")"
  trap 'rm -f "${temp_config}"' RETURN
  python3 - "${CONFIG_PATH}" "${temp_config}" "${PUBLIC_INBOUND_TAG}" \
    "${RETIRED_RESCUE_INBOUND_TAG}" "${server_name}" <<'PYTHON'
import json
import os
import sys

source_path, target_path, public_tag, retired_tag, server_name = sys.argv[1:]
with open(source_path, encoding="utf-8") as config_file:
    config = json.load(config_file)

config["inbounds"] = [item for item in config.get("inbounds", []) if item.get("tag") != retired_tag]
matched = 0
for inbound in config.get("inbounds", []):
    if inbound.get("tag") != public_tag:
        continue
    reality = inbound.get("streamSettings", {}).get("realitySettings")
    if not reality:
        raise SystemExit("公网入站不是 REALITY 配置")
    reality["target"] = f"{server_name}:443"
    reality["serverNames"] = [server_name]
    # 从公网前门改回外部伪装站：外部站点不认 PROXY 协议头。
    reality["xver"] = 0
    matched += 1
if not matched:
    raise SystemExit("未找到公网 VLESS 入站，请先执行 install")

with open(target_path, "w", encoding="utf-8", newline="\n") as config_file:
    json.dump(config, config_file, ensure_ascii=False, indent=2)
    config_file.write("\n")
    config_file.flush()
    os.fsync(config_file.fileno())
PYTHON

  install_tested_config "${temp_config}"
  systemctl restart "${SERVICE_NAME}"
  rm -f "${temp_config}"
  trap - RETURN

  load_public_state
  save_public_state "${VLESS_PUBLIC_PORT}" "${VLESS_PUBLIC_UUID}" \
    "${server_name}" "${VLESS_PUBLIC_REALITY_KEY}" "${VLESS_PUBLIC_SHORT_ID}" \
    "${VLESS_PUBLIC_LISTEN_ADDRESS}"
  if [[ -d "${SERVER_KIT_DIR}" ]]; then
    (umask 077; clash_public_config > "${SERVER_KIT_DIR}/public-vless-clash.yaml")
  fi
  echo "公网 REALITY 伪装站已改为 ${server_name}，UUID 和密钥保持不变。"
}

# 把 Reality 的伪装目标改成本机的公网前门（ADR 0009）：认不出的连接转给前门，前门用本机域名的真证书答，
# 再按路径分给 wstunnel 和订阅下载。前门先得在答，改完从 443 再验一遍，不对就换回原配置。
# 原来的 serverNames 默认留着：还没换订阅的客户端（包括经 AWG 用 10.20.0.1:443 的救援节点）照常能连；
# 客户端都换成前门域名以后，再用 --only-frontdoor-name 去掉旧名字。
set_public_frontdoor() {
  local keep_old_names="1"
  local temp_config=""
  local backup_config=""
  local fqdn=""
  local frontdoor_port=""

  case "${1:-}" in
    "") ;;
    --only-frontdoor-name) keep_old_names="0" ;;
    *) echo "用法: set-public-frontdoor [--only-frontdoor-name]" >&2; return 1 ;;
  esac
  [[ -r "${CONFIG_PATH}" ]] || { echo "未找到配置文件 ${CONFIG_PATH}。" >&2; return 1; }
  [[ -r "${FRONTDOOR_HELPER}" ]] || { echo "缺少公网前门组件 ${FRONTDOOR_HELPER}。" >&2; return 1; }
  if ! FRONTDOOR_CONFIG="${FRONTDOOR_CONFIG}" python3 "${FRONTDOOR_HELPER}" probe >/dev/null; then
    echo "公网前门没有启用或没有按预期应答，拒绝修改。" >&2
    return 1
  fi
  read -r fqdn frontdoor_port < <(python3 - "${FRONTDOOR_CONFIG}" <<'PYTHON'
import json
import sys

with open(sys.argv[1], encoding="utf-8") as config_file:
    config = json.load(config_file)
print(config["fqdn"], config.get("listen_port", 9443))
PYTHON
)
  validate_domain "${fqdn}" || { echo "前门域名无效。" >&2; return 1; }
  load_public_state

  temp_config="$(mktemp "${CONFIG_DIR}/.vless-public-frontdoor.XXXXXX.json")"
  backup_config="$(mktemp "${CONFIG_DIR}/.vless-public-frontdoor-before.XXXXXX")"
  trap 'rm -f "${temp_config}" "${backup_config}"' RETURN
  cp -a -- "${CONFIG_PATH}" "${backup_config}"
  python3 - "${CONFIG_PATH}" "${temp_config}" "${PUBLIC_INBOUND_TAG}" \
    "${RETIRED_RESCUE_INBOUND_TAG}" "${fqdn}" "${frontdoor_port}" "${keep_old_names}" <<'PYTHON'
import json
import os
import sys

source_path, target_path, public_tag, retired_tag, fqdn, port, keep_old_names = sys.argv[1:]
with open(source_path, encoding="utf-8") as config_file:
    config = json.load(config_file)

# 公网只留 443：原来的 2053 救援入站一并删掉
config["inbounds"] = [item for item in config.get("inbounds", []) if item.get("tag") != retired_tag]
matched = 0
for inbound in config.get("inbounds", []):
    if inbound.get("tag") != public_tag:
        continue
    reality = inbound.get("streamSettings", {}).get("realitySettings")
    if not reality:
        raise SystemExit("公网入站不是 REALITY 配置")
    reality.pop("dest", None)
    reality["target"] = f"127.0.0.1:{int(port)}"
    # 前门只听本机、要求 PROXY 协议头，里面是客户端的真实地址（按来源算名额靠它）。
    reality["xver"] = 1
    old_names = [name for name in reality.get("serverNames", []) if name != fqdn] if keep_old_names == "1" else []
    reality["serverNames"] = [fqdn, *old_names]
    matched += 1
if not matched:
    raise SystemExit("未找到公网 VLESS 入站，请先执行 install")

with open(target_path, "w", encoding="utf-8", newline="\n") as config_file:
    json.dump(config, config_file, ensure_ascii=False, indent=2)
    config_file.write("\n")
    config_file.flush()
    os.fsync(config_file.fileno())
PYTHON

  install_tested_config "${temp_config}"
  systemctl restart "${SERVICE_NAME}"
  if ! FRONTDOOR_CONFIG="${FRONTDOOR_CONFIG}" python3 "${FRONTDOOR_HELPER}" probe \
       --reality-port "${VLESS_PUBLIC_PORT:-${DEFAULT_PORT}}" >/dev/null; then
    echo "从 ${VLESS_PUBLIC_PORT:-${DEFAULT_PORT}} 端口经 Reality 连不到前门，已换回原配置。" >&2
    install -m 640 -o root -g "$(stat -c %G "${CONFIG_PATH}")" "${backup_config}" "${CONFIG_PATH}"
    systemctl restart "${SERVICE_NAME}"
    rm -f "${temp_config}" "${backup_config}"
    trap - RETURN
    return 1
  fi
  rm -f "${temp_config}" "${backup_config}"
  trap - RETURN

  save_public_state "${VLESS_PUBLIC_PORT}" "${VLESS_PUBLIC_UUID}" \
    "${fqdn}" "${VLESS_PUBLIC_REALITY_KEY}" "${VLESS_PUBLIC_SHORT_ID}" \
    "${VLESS_PUBLIC_LISTEN_ADDRESS}"
  if [[ -d "${SERVER_KIT_DIR}" ]]; then
    (umask 077; clash_public_config > "${SERVER_KIT_DIR}/public-vless-clash.yaml")
  fi
  echo "公网 REALITY 伪装目标已改为本机公网前门（${fqdn}），UUID 和密钥保持不变；新订阅的 servername 是 ${fqdn}。"
  if [[ "${keep_old_names}" == "1" ]]; then
    echo "原来的伪装域名仍可连接；客户端都换了订阅以后，再执行 set-public-frontdoor --only-frontdoor-name 去掉。"
  fi
}

enable_service() {
  systemctl daemon-reload
  systemctl enable "${SERVICE_NAME}"
  systemctl restart "${SERVICE_NAME}"
}

start_service() {
  systemctl start "${SERVICE_NAME}"
  systemctl --no-pager --full status "${SERVICE_NAME}" || true
}

stop_service() {
  systemctl stop "${SERVICE_NAME}"
  systemctl --no-pager --full status "${SERVICE_NAME}" || true
}

status_service() {
  systemctl --no-pager --full status "${SERVICE_NAME}"
}

get_public_ip() {
  python3 "${SCRIPT_DIR}/lib/server_kit_public_endpoint.py" public-ipv4 || printf '%s\n' '<服务器IP>'
}

get_config_server_address() {
  local listen_address=""
  local stable_endpoint=""

  stable_endpoint="$(python3 "${SCRIPT_DIR}/lib/server_kit_public_endpoint.py" get \
    --config "${SERVER_KIT_DIR}/public-endpoint.json")" || {
      echo "稳定公网入口事实无效，拒绝生成公网 VLESS 客户端配置。" >&2
      return 1
    }
  if [[ -n "${stable_endpoint}" ]]; then
    printf '%s\n' "${stable_endpoint}"
    return
  fi

  listen_address="$(read_config_field "inbounds.0.listen")"
  if [[ "${listen_address}" == "0.0.0.0" ]] || [[ "${listen_address}" == "::" ]]; then
    get_public_ip
  else
    printf '%s\n' "${listen_address}"
  fi
}

read_config_field() {
  local field_path="$1"

  python3 - "${CONFIG_PATH}" "${field_path}" <<'PY'
import json
import sys

with open(sys.argv[1], encoding="utf-8") as config_file:
    value = json.load(config_file)

for part in sys.argv[2].split("."):
    if part.isdigit():
        value = value[int(part)]
    else:
        value = value[part]

if isinstance(value, bool):
    print(str(value).lower())
elif value is None:
    print("")
else:
    print(value)
PY
}

read_vless_user_field() {
  local field_name="$1"
  local value=""

  # Xray 26.3.27 只识别入站 clients；较新版本同时兼容 clients 和 users。
  value="$(read_config_field "inbounds.0.settings.clients.0.${field_name}" 2>/dev/null || true)"
  if [[ -z "${value}" ]]; then
    value="$(read_config_field "inbounds.0.settings.users.0.${field_name}" 2>/dev/null || true)"
  fi
  printf '%s\n' "${value}"
}

yaml_quote() {
  python3 -c 'import json, sys; print(json.dumps(sys.argv[1], ensure_ascii=False))' "$1"
}

install_public_inbound() {
  if python3 -c 'import json, sys; d = json.load(open(sys.argv[1])); sys.exit(0 if d.get("enabled") and d.get("exclusive") else 1)' \
      "${FRONTDOOR_CONFIG}" 2>/dev/null; then
    echo "公网前门设成了“只走前门”：重新 install 会把伪装目标改回外部站点，先关掉只走前门。" >&2
    return 1
  fi
  local port=""
  local uuid=""
  local listen_address=""
  local server_name=""
  local private_key=""
  local public_key=""
  local short_id=""

  install_dependencies || return 1
  listen_address="0.0.0.0"

  if [[ "${VLESS_INSTALL_NONINTERACTIVE}" == "1" ]]; then
    port="${VLESS_INSTALL_PORT:-${DEFAULT_PORT}}"
  else
    port="$(prompt_optional "请输入公网 VLESS 端口 [默认 ${DEFAULT_PORT}]: ")"
    port="${port:-${DEFAULT_PORT}}"
  fi
  if ! validate_port "${port}"; then
    echo "端口无效: ${port}" >&2
    return 1
  fi
  port="$((10#${port}))"

  if [[ "${VLESS_INSTALL_NONINTERACTIVE}" == "1" ]]; then
    uuid="$("${XRAY_BIN}" uuid)"
    server_name="${VLESS_INSTALL_SERVER_NAME:-${DEFAULT_SERVER_NAME}}"
    validate_domain "${server_name}" || { echo "REALITY 伪装域名无效。" >&2; return 1; }
    server_name="${server_name,,}"
  else
    uuid="$(prompt_uuid)"
    server_name="$(prompt_server_name)"
  fi
  read -r private_key public_key < <(generate_reality_keypair)
  short_id="$(openssl rand -hex 8)"
  if ! "${XRAY_BIN}" tls ping "${server_name}" >/dev/null 2>&1; then
    echo "警告：无法确认 ${server_name} 的 TLS 可用性；服务仍将继续配置。" >&2
  fi

  write_public_inbound "${uuid}" "${port}" "${listen_address}" \
    "${server_name}" "${private_key}" "${short_id}"
  save_public_state "${port}" "${uuid}" "${server_name}" "${public_key}" \
    "${short_id}" "${listen_address}"
  # 重装入站换了新的通用客户端 UUID：退役标记作废（X17）
  sed -i '/^VLESS_PUBLIC_MID_LEGACY_RETIRED=/d' "${PUBLIC_STATE_FILE}"
  enable_service

  echo
  echo "公网 VLESS REALITY 已启用。"
  echo
  clash_public_config
}

ensure_vless_access_helper() {
  if [[ ! -r "${VLESS_ACCESS_HELPER}" ]]; then
    echo "缺少 VLESS 权限模块：${VLESS_ACCESS_HELPER}" >&2
    return 1
  fi
  command -v python3 >/dev/null 2>&1 || {
    echo "缺少 python3，无法管理 VLESS 客户端权限。" >&2
    return 1
  }
  install -d -m 700 "${SERVER_KIT_DIR}" "$(dirname -- "${VLESS_ACCESS_AUDIT_PATH}")"
}

vless_access_helper() {
  ensure_vless_access_helper
  python3 "${VLESS_ACCESS_HELPER}" \
    --active "${VLESS_ACCESS_PATH}" \
    --pending "${VLESS_ACCESS_PENDING_PATH}" \
    --peer-db "${AWG_PEER_DB}" \
    --awg-state "${AWG_STATE_FILE}" \
    --xray-public-state "${PUBLIC_STATE_FILE}" \
    --node-domains "${NODE_DOMAINS_PATH}" \
    "$@"
}

public_ssh_verification_valid() {
  local verified=""
  [[ "${VLESS_SKIP_SSH_GATE}" == "1" ]] && return 0
  [[ -r "${PUBLIC_SSH_VERIFIED_PATH}" ]] || return 1
  verified="$(<"${PUBLIC_SSH_VERIFIED_PATH}")"
  [[ "${verified}" =~ ^[0-9]+$ ]] || return 1
  (( $(date +%s) - verified <= VLESS_SSH_GATE_TTL ))
}

require_public_ssh_verification() {
  public_ssh_verification_valid && return 0
  cat >&2 <<EOF
拒绝应用：尚未完成有效的公网 SSH 双会话验证。
请从已连入 AWG 的管理面板提交受限 VLESS 的节点或访问变更。
EOF
  return 1
}

audit_vless_access() {
  if [[ ! -r "${VLESS_ACCESS_AUDIT_PATH}" ]]; then
    echo "暂无 VLESS 权限审计记录：${VLESS_ACCESS_AUDIT_PATH}"
    return 0
  fi
  tail -n 100 "${VLESS_ACCESS_AUDIT_PATH}"
}

record_vless_access_apply() {
  local client_count="0"
  local policy_hash=""
  client_count="$(python3 - "${VLESS_ACCESS_PATH}" <<'PYTHON'
import json
import sys

with open(sys.argv[1], encoding="utf-8") as policy_file:
    print(len(json.load(policy_file).get("clients", {})))
PYTHON
)"
  policy_hash="$(sha256sum "${VLESS_ACCESS_PATH}" | awk '{print $1}')"
  printf '%s action=apply clients=%s policy_sha256=%s\n' \
    "$(date -u +%Y-%m-%dT%H:%M:%SZ)" "${client_count}" "${policy_hash}" \
    >> "${VLESS_ACCESS_AUDIT_PATH}"
  python3 - "${VLESS_ACCESS_AUDIT_PATH}" <<'PYTHON'
import datetime
import os
import sys

path = sys.argv[1]
cutoff = datetime.datetime.now(datetime.timezone.utc) - datetime.timedelta(days=14)
kept = []
with open(path, encoding="utf-8") as source:
    for line in source:
        timestamp = line.split(" ", 1)[0]
        try:
            created = datetime.datetime.fromisoformat(timestamp.replace("Z", "+00:00"))
        except ValueError:
            continue
        if created >= cutoff:
            kept.append(line)
temporary = f"{path}.tmp.{os.getpid()}"
with open(temporary, "w", encoding="utf-8", newline="\n") as output:
    output.writelines(kept)
    output.flush()
    os.fsync(output.fileno())
os.chmod(temporary, 0o600)
os.replace(temporary, path)
PYTHON
  chmod 600 "${VLESS_ACCESS_AUDIT_PATH}"
}

activate_xray_candidate() {
  local candidate="$1"
  local backup="$2"
  local restart_service="${3:-1}"
  local service_user=""
  local service_group=""
  local capability=""

  "${XRAY_BIN}" run -test -format=json -config "${candidate}" || return 1
  # X20：打不上 mark 时 xray 只记日志、照样不带 mark 拨出去（GCP E1 实测），不断代理，所以照装、只警告。判法只有
  # xray_dial_guard 一份；它不在、出错都不挡装配置。
  if grep -q '"mark"' -- "${candidate}"; then
    capability="$(dial_guard_status --json --config "${candidate}" 2>/dev/null |
      python3 -c 'import json,sys; print(json.load(sys.stdin)["capability"])' 2>/dev/null || true)"
    [[ "${capability}" == True ]] || echo "警告：xray 单元没有 CAP_NET_ADMIN（或读不出单元），配置里拨号挡法的 mark" \
      "打不上，挡法不生效；代理照常。查 debian_vless_manager.sh dial-guard status。" >&2
  fi
  service_user="$(systemctl show "${SERVICE_NAME}.service" -p User --value 2>/dev/null || true)"
  service_user="${service_user:-root}"
  id "${service_user}" >/dev/null 2>&1 || service_user="root"
  service_group="$(id -gn "${service_user}")"
  cp -a -- "${CONFIG_PATH}" "${backup}" || return 1
  if ! install -m 640 -o root -g "${service_group}" "${candidate}" "${CONFIG_PATH}"; then
    cp -a -- "${backup}" "${CONFIG_PATH}" || {
      echo 'SERVER_KIT_DIAGNOSTIC:permission_recovery_required' >&2
      echo "恢复旧配置失败，需要人工核验；备份：${backup}" >&2
    }
    return 1
  fi

  if [[ "${restart_service}" != "1" ]]; then
    return 0
  fi
  if ! systemctl restart "${SERVICE_NAME}" || ! systemctl is-active --quiet "${SERVICE_NAME}"; then
    if cp -a -- "${backup}" "${CONFIG_PATH}" && systemctl restart "${SERVICE_NAME}" && systemctl is-active --quiet "${SERVICE_NAME}"; then
      echo "新配置启动失败，已恢复旧配置：${backup}" >&2
    else
      echo 'SERVER_KIT_DIAGNOSTIC:permission_recovery_required' >&2
      echo "新配置启动失败且旧配置恢复未完成，需要人工核验；备份：${backup}" >&2
    fi
    return 1
  fi
}

dial_guard_status() {   # [--json] [--config 别的配置]：后给的 --config 盖过前面的
  python3 "${DIAL_GUARD_HELPER}" status --config "${CONFIG_PATH}" --state "${DIAL_GUARD_STATE_PATH}" \
    --nft "${DIAL_GUARD_NFT_BIN}" --systemctl "${DIAL_GUARD_SYSTEMCTL_BIN}" --service "${SERVICE_NAME}" \
    --dropin "${DIAL_GUARD_DROPIN_PATH}" "$@"
}

dial_guard() {   # enable|confirm|disable [--automatic]|status [--json]：全在 lib/xray_dial_guard.py
  case "${1:-}" in
    enable|confirm|disable) ;;
    status) shift; dial_guard_status "$@"; return ;;
    *) echo "用法：$0 dial-guard enable|confirm|disable [--automatic]|status [--json]" >&2; return 1 ;;
  esac
  python3 "${DIAL_GUARD_HELPER}" "$@" --config "${CONFIG_PATH}" --state "${DIAL_GUARD_STATE_PATH}" \
    --audit "${DIAL_GUARD_AUDIT_PATH}" --nft "${DIAL_GUARD_NFT_BIN}" --systemctl "${DIAL_GUARD_SYSTEMCTL_BIN}" \
    --service "${SERVICE_NAME}" --dropin "${DIAL_GUARD_DROPIN_PATH}" --app-dir "${DIAL_GUARD_APP_DIR}" \
    --systemd-run "${SYSTEMD_RUN_BIN}" --rollback-seconds "${DIAL_GUARD_ROLLBACK_SECONDS}" \
    --rollback-unit "${DIAL_GUARD_ROLLBACK_UNIT}" --manager "${DIAL_GUARD_APP_DIR}/debian_vless_manager.sh"
}

# X19：apply 提交以后，删掉的客户端记进待收拾清单（X16 那份）：manager 删设备时当场排空，命令行删的由入网对账到点排空
# （按名字存的设置、转发身份的盐，再整份刷新：订阅、令牌没了，里面的 relay-refresh 撤掉 xray 里它的 MID 和转发身份）。
# 只能在提交之后记：排空时还在现行策略里的名字会被当成现有设备、不清就销掉。记不进只警告，客户端已经撤了，不退回。
# 停用、启用：命令行不刷 xray，它的 MID 和转发身份等下一次 relay-refresh（manager 的停用、启用自己刷）。
note_vless_membership_changes() {   # $1 vless_access.py changes 的输出（「动作<TAB>名字」一行一个）
  local action="" name="" toggled=0 listed=0
  local -a removed=() arguments=()
  while IFS=$'\t' read -r action name; do
    case "${action}" in
      removed) removed+=("${name}"); arguments+=(--name "${name}") ;;
      enabled|disabled) toggled=1 ;;
    esac
  done <<< "$1"
  if ((${#removed[@]})) && ! python3 "${NODE_CLEANUP_HELPER}" mark --state "${NODE_CLEANUP_PATH}" "${arguments[@]}"; then
    # mark 一个一个记、各写一次：记到一半失败时，前面的已经在清单里了。逐个核，只报真没记上的（X19 审查低 4）
    for name in "${removed[@]}"; do
      listed=0
      python3 "${NODE_CLEANUP_HELPER}" has --state "${NODE_CLEANUP_PATH}" --name "${name}" 2>/dev/null || listed=$?
      [[ "${listed}" != 0 ]] || continue
      echo "警告：VLESS 客户端 ${name} 已删除，但没记进待收拾清单 ${NODE_CLEANUP_PATH}；它的订阅、转发身份等要跑" \
        "SERVER_KIT_NETWORK_WRITES=1 server-kit-manager.sh network node cleanup ${name} --json 收拾。" >&2
    done
  fi
  if [[ "${toggled}" == 1 ]]; then
    echo "提示：停用、启用的客户端，它的 MID 和转发身份要等下一次 relay-refresh 才撤掉、加回；现在就要的话跑" \
      "debian_vless_manager.sh relay-refresh。" >&2
  fi
  return 0
}

apply_vless_access() {
  local candidate=""
  local backup=""
  local policy_backup=""
  local policy_existed=0
  local changes=""
  local snapshot=""

  ensure_vless_access_helper || return 1
  [[ -r "${CONFIG_PATH}" ]] || {
    echo "Xray 配置不存在：${CONFIG_PATH}" >&2
    return 1
  }
  [[ -r "${VLESS_ACCESS_PENDING_PATH}" ]] || {
    echo "没有待应用策略。请先执行客户端、兼容模式或访问权限变更。" >&2
    return 1
  }
  require_public_ssh_verification || return 1
  # 候选先拷一份快照，算删了谁、渲染、提交都用它（X19 审查低 6）：写候选的命令不拿锁，这几秒里候选被改了的话，
  # 提交的、渲染进 xray 的、记进待收拾清单的还是同一份；后来的改动留在候选里，下次 apply 再提交
  snapshot="$(mktemp "${VLESS_ACCESS_PENDING_PATH}.apply.XXXXXX")" || return 1
  if ! cp -- "${VLESS_ACCESS_PENDING_PATH}" "${snapshot}" ||
     ! changes="$(VLESS_ACCESS_PENDING_PATH="${snapshot}" vless_access_helper changes)"; then   # 提交以后照它记删了谁
    rm -f -- "${snapshot}"
    return 1
  fi

  candidate="$(mktemp "${CONFIG_DIR}/.vless-access.XXXXXX.json")" || { rm -f -- "${snapshot}"; return 1; }
  backup="${CONFIG_PATH}.bak.$(date +%Y%m%d%H%M%S)"
  policy_backup="$(mktemp "${VLESS_ACCESS_PATH}.backup.XXXXXX")" || { rm -f -- "${candidate}" "${snapshot}"; return 1; }
  trap 'rm -f -- "${candidate}" "${policy_backup}" "${snapshot}"; trap - RETURN' RETURN
  if [[ -e "${VLESS_ACCESS_PATH}" ]]; then
    policy_existed=1
    cp -p -- "${VLESS_ACCESS_PATH}" "${policy_backup}" || return 1
  fi
  VLESS_ACCESS_PENDING_PATH="${snapshot}" vless_access_helper render \
    --config "${CONFIG_PATH}" \
    --output "${candidate}" \
    --public-tag "${PUBLIC_INBOUND_TAG}" \
    --awg-network "${AWG_NETWORK}" >/dev/null || return 1
  activate_xray_candidate "${candidate}" "${backup}" "1" || return 1

  if ! vless_access_helper commit --snapshot "${snapshot}"; then
    if [[ "${policy_existed}" == "1" ]]; then
      cp -p -- "${policy_backup}" "${VLESS_ACCESS_PATH}" || {
        trap - RETURN
        rm -f -- "${snapshot}"
        echo 'SERVER_KIT_DIAGNOSTIC:permission_recovery_required' >&2
        echo "无法恢复活动策略；保留备份：${policy_backup}" >&2; return 1;
      }
    else
      rm -f -- "${VLESS_ACCESS_PATH}"
    fi
    if cp -a -- "${backup}" "${CONFIG_PATH}" && systemctl restart "${SERVICE_NAME}" && systemctl is-active --quiet "${SERVICE_NAME}"; then
      echo "无法提交活动策略，已恢复旧 Xray 配置。" >&2
    else
      trap - RETURN
      rm -f -- "${candidate}" "${snapshot}"
      echo 'SERVER_KIT_DIAGNOSTIC:permission_recovery_required' >&2
      echo "活动策略提交失败且 Xray 恢复未完成，需要人工核验；备份：${backup}；策略：${policy_backup}" >&2
    fi
    return 1
  fi
  record_vless_access_apply || echo "警告：服务已生效，但写入权限审计失败。" >&2
  note_vless_membership_changes "${changes}"
  [[ "${VLESS_SKIP_SSH_GATE}" == "1" ]] || rm -f -- "${PUBLIC_SSH_VERIFIED_PATH}"
  rm -f -- "${candidate}" "${policy_backup}" "${snapshot}"
  trap - RETURN
  echo "VLESS 权限策略已应用，Xray 运行正常。"
  echo "活动策略：${VLESS_ACCESS_PATH}"
  echo "配置备份：${backup}"
}

refresh_vless_domains() {
  local candidate=""
  local backup=""
  local restart_service="0"

  ensure_vless_access_helper
  [[ -r "${CONFIG_PATH}" ]] || {
    echo "Xray 配置不存在：${CONFIG_PATH}" >&2
    return 1
  }
  candidate="$(mktemp "${CONFIG_DIR}/.vless-domains.XXXXXX.json")"
  backup="${CONFIG_PATH}.bak.$(date +%Y%m%d%H%M%S)"
  trap 'rm -f -- "${candidate}"' RETURN
  vless_access_helper render \
    --active-only \
    --config "${CONFIG_PATH}" \
    --output "${candidate}" \
    --public-tag "${PUBLIC_INBOUND_TAG}" \
    --awg-network "${AWG_NETWORK}" >/dev/null
  systemctl is-active --quiet "${SERVICE_NAME}" && restart_service="1"
  activate_xray_candidate "${candidate}" "${backup}" "${restart_service}" || return 1
  rm -f -- "${candidate}"
  trap - RETURN
  echo "VLESS 内网域名已刷新，Xray 运行正常。"
}

# 服务端转发的生命周期（relay-*、mid-legacy-retire）在 lib/vless_server_relay.sh（X19 按职责拆出）
# shellcheck source=lib/vless_server_relay.sh
source "${SCRIPT_DIR}/lib/vless_server_relay.sh"

list_network_nodes() {
  local name=""
  local ip=""
  local count=0
  echo "=== 普通 AmneziaWG 节点（双向互访）==="
  if [[ -s "${AWG_PEER_DB}" ]]; then
    while IFS=$'\t' read -r name ip; do
      [[ -n "${name}" ]] || continue
      printf '%-24s %-15s %s\n' "${name}" "${ip}" "普通节点"
      count=$((count + 1))
    done < "${AWG_PEER_DB}"
  fi
  (( count > 0 )) || echo "暂无普通节点。"

  echo
  echo "=== VLESS 节点（无固定内网 IP，仅能发起访问）==="
  vless_access_helper list
  echo
  echo "说明：普通节点可双向互访；VLESS 节点只能访问明确放行的目标。"
}

usage() {
  cat <<'EOF'
用法:
  bash debian_vless_manager.sh install      安装或更新公网 VLESS REALITY
  bash debian_vless_manager.sh set-public-sni [域名] 修改公网 REALITY 伪装站，不重置密钥
  bash debian_vless_manager.sh set-public-frontdoor [--only-frontdoor-name] 伪装目标改为本机公网前门（先启用前门），不重置密钥，默认保留旧伪装域名
  bash debian_vless_manager.sh start        启动服务
  bash debian_vless_manager.sh stop         停止服务
  bash debian_vless_manager.sh restart      重启服务
  bash debian_vless_manager.sh status       查看服务状态
  bash debian_vless_manager.sh info         查看当前配置信息
  bash debian_vless_manager.sh clash [name] 输出公网 REALITY 节点配置
  bash debian_vless_manager.sh relay-enable [端口] 启用服务端 Shadowsocks 中转（默认 2083）
  bash debian_vless_manager.sh relay-refresh       按当前 SOCKS5 出口刷新中转
  bash debian_vless_manager.sh relay-dns           同步全部出口的强制 DNS（新增自动开启，删除自动清理）
  bash debian_vless_manager.sh relay-vless-enable  在现有 REALITY 入站增加独立转发身份
  bash debian_vless_manager.sh relay-shadowsocks-disable 删除 Shadowsocks 入站及防火墙规则
  bash debian_vless_manager.sh client-add <名称> [UUID] 新建独立 VLESS 客户端
  bash debian_vless_manager.sh client-remove <名称>     删除 VLESS 客户端
  bash debian_vless_manager.sh client-enable <名称>     启用 VLESS 客户端
  bash debian_vless_manager.sh client-disable <名称>    禁用 VLESS 客户端
  bash debian_vless_manager.sh client-compat-enable <名称>  启用旧版 Stash 订阅语法
  bash debian_vless_manager.sh client-compat-disable <名称> 关闭旧版 Stash 订阅语法
  bash debian_vless_manager.sh client-list              查看客户端及内网权限
  bash debian_vless_manager.sh nodes                    查看全部 AWG/VLESS 节点
  bash debian_vless_manager.sh client-show <名称> [--reveal] 查看单个客户端
  bash debian_vless_manager.sh allow <客户端> <节点|all> [端口列表或范围，如22,8000-8010] [tcp|udp|tcp,udp]
  bash debian_vless_manager.sh deny <客户端> <节点|all>  删除内网放行
  bash debian_vless_manager.sh plan                      预览待应用变化
  bash debian_vless_manager.sh apply                     校验、应用并失败回滚
  bash debian_vless_manager.sh refresh-domains           同步节点域名到 Xray DNS
  bash debian_vless_manager.sh access-audit              查看权限应用审计
  bash debian_vless_manager.sh dial-guard enable|confirm|disable|status  xray 拨号挡本机私网（nft，开启带自动退回）
  bash debian_vless_manager.sh mid-legacy-retire         退役共用 MID 身份（每台都换上自己的订阅以后再跑）

说明:
  1. install 会通过 XTLS 官方安装脚本自动安装 Xray-core。
  2. VLESS 固定使用公网 REALITY 入站，不再维护旧内网无加密入站。
  3. 配置文件位于 /usr/local/etc/xray/config.json。
  4. 权限修改先写入待应用文件；apply 前必须完成公网 SSH 双会话验证。
  5. 节点名 all 表示全部内网节点；省略端口表示全部端口；vps 表示 AWG 服务端。
  6. 其他节点名称读取 /etc/amneziawg/peers.tsv。
  7. 公网 VLESS 入站监听 0.0.0.0。
EOF
}

read_public_inbound() {
  python3 - "${CONFIG_PATH}" "${PUBLIC_INBOUND_TAG}" <<'PYTHON'
import json
import sys

with open(sys.argv[1], encoding="utf-8") as config_file:
    config = json.load(config_file)
for inbound in config.get("inbounds", []):
    if inbound.get("tag") == sys.argv[2]:
        reality = inbound["streamSettings"]["realitySettings"]
        client = inbound["settings"]["clients"][0]
        print(inbound["listen"])
        print(inbound["port"])
        print(client["id"])
        print(reality["serverNames"][0])
        print(reality["shortIds"][0])
        raise SystemExit(0)
raise SystemExit("未找到公网 VLESS 入站，请先执行 install")
PYTHON
}

clash_public_config() {
  local node_name="${1:-}"
  local values=()
  local server_ip=""
  local port=""
  local uuid=""
  local server_name=""
  local short_id=""
  local public_key=""

  mapfile -t values < <(read_public_inbound)
  server_ip="$(get_config_server_address)"
  port="${values[1]%$'\r'}"
  uuid="${values[2]%$'\r'}"
  server_name="${values[3]%$'\r'}"
  short_id="${values[4]%$'\r'}"
  load_public_state
  public_key="${VLESS_PUBLIC_REALITY_KEY:-}"
  if [[ -z "${public_key}" ]]; then
    echo "缺少公网 REALITY 公钥状态，请重新执行 install。" >&2
    return 1
  fi
  node_name="${node_name:-vless-public-${server_ip}}"

  cat <<EOF
# ============================================================
# 公网 VLESS REALITY 节点
# ============================================================
proxies:
  - name: $(yaml_quote "${node_name}.443")
    type: vless
    server: $(yaml_quote "${server_ip}")
    port: ${port}
    uuid: $(yaml_quote "${uuid}")
    network: tcp
    udp: true
    tls: true
    flow: xtls-rprx-vision
    servername: $(yaml_quote "${server_name}")
    client-fingerprint: chrome
    reality-opts:
      public-key: $(yaml_quote "${public_key}")
      short-id: $(yaml_quote "${short_id}")
      support-x25519mlkem768: true
    packet-encoding: xudp
proxy-groups:
  - name: MID
    type: select
    proxies:
      - $(yaml_quote "${node_name}.443")
# ============================================================
EOF
}

info_public_service() {
  local values=()
  mapfile -t values < <(read_public_inbound)
  echo "=== 公网 VLESS REALITY ==="
  echo "监听地址: ${values[0]}"
  echo "端口: ${values[1]}"
  load_public_state
  echo "服务器名称（SNI）: ${values[3]}"
  echo "入站标签: ${PUBLIC_INBOUND_TAG}"
  echo "配置文件: ${CONFIG_PATH}"
  echo
  status_service
}

info_service() {
  if [[ ! -r "${CONFIG_PATH}" ]]; then
    echo "未找到配置文件 ${CONFIG_PATH}，请先执行 install。"
    exit 1
  fi

  local server_ip=""
  local port=""
  local method=""
  local security=""
  local flow=""
  local listen_address=""
  local server_name=""
  local target=""

  server_ip="$(get_config_server_address)"
  port="$(read_config_field "inbounds.0.port")"
  listen_address="$(read_config_field "inbounds.0.listen")"
  method="$(read_config_field "inbounds.0.streamSettings.method")"
  security="$(read_config_field "inbounds.0.streamSettings.security")"
  flow="$(read_vless_user_field "flow")"
  if [[ "${security}" == "reality" ]]; then
    server_name="$(read_config_field "inbounds.0.streamSettings.realitySettings.serverNames.0")"
    target="$(read_config_field "inbounds.0.streamSettings.realitySettings.target")"
  fi

  echo "=== VLESS 当前配置 ==="
  echo "服务器地址: ${server_ip}"
  echo "监听地址: ${listen_address}"
  echo "端口: ${port}"
  echo "传输方式: ${method}"
  echo "流控: ${flow:-无}"
  echo "传输安全: ${security}"
  if [[ "${security}" == "reality" ]]; then
    echo "服务器名称（SNI）: ${server_name}"
    echo "REALITY 目标: ${target}"
  else
    echo "警告：当前入站不是受支持的 REALITY 模式"
  fi
  echo "配置文件: ${CONFIG_PATH}"
  echo
  status_service
}

# 写 server-relay.json 的（新建客户端换转发身份盐、改转发配置）和 apply（X19 记待收拾清单）拿管理变更锁（和 server-kit-manager.sh 同一把，fd 9），
# X16：和面板导入同时读改写 server-relay.json 时，后写的会冲掉先写的盐，同名的旧设备又能转发。manager 拿着锁再调
# 本脚本时设了 SERVER_KIT_CHANGE_LOCK_HELD=1：同一个文件新开一次去 flock 会和它自己冲突，这时不再拿。
take_change_lock() {   # $1 做什么（提示里用）
  [[ "${SERVER_KIT_CHANGE_LOCK_HELD:-0}" != "1" ]] || return 0
  install -d -m 755 -- "$(dirname -- "${MANAGEMENT_LOCK_PATH}")" || return 1   # 和 manager 一样，别人进得去
  exec 9>"${MANAGEMENT_LOCK_PATH}" || return 1
  flock -n 9 || { echo "已有管理变更正在执行（${MANAGEMENT_LOCK_PATH}），等它做完再 $1。" >&2; return 1; }
}

main() {
  require_root
  check_debian

  local action="${1:-}"
  case "${action}" in
    client-add|apply|relay-enable|relay-dns|relay-vless-enable|relay-shadowsocks-disable|mid-legacy-retire)
      take_change_lock "${action}" || exit 1 ;;
    dial-guard)
      [[ "${2:-}" != enable ]] || take_change_lock "开拨号挡法" || exit 1 ;;
  esac
  case "${action}" in
    install)
      install_public_inbound
      ;;
    set-public-sni)
      set_public_server_name "${2:-}"
      ;;
    set-public-frontdoor)
      set_public_frontdoor "${2:-}"
      ;;
    relay-enable)
      [[ $# -le 2 ]] || { echo "relay-enable 最多接受一个端口参数。" >&2; exit 1; }
      enable_server_relay "${2:-2083}"
      ;;
    relay-refresh)
      [[ $# -eq 1 ]] || { echo "relay-refresh 不接受额外参数。" >&2; exit 1; }
      refresh_server_relay
      ;;
    relay-dns)
      shift
      configure_server_relay_dns "$@"
      ;;
    relay-vless-enable)
      [[ $# -eq 1 ]] || { echo "relay-vless-enable 不接受额外参数。" >&2; exit 1; }
      enable_vless_server_relay
      ;;
    relay-shadowsocks-disable)
      [[ $# -eq 1 ]] || { echo "relay-shadowsocks-disable 不接受额外参数。" >&2; exit 1; }
      disable_shadowsocks_server_relay
      ;;
    mid-legacy-retire)
      [[ $# -eq 1 ]] || { echo "mid-legacy-retire 不接受额外参数。" >&2; exit 1; }
      retire_mid_legacy
      ;;
    start)
      start_service
      ;;
    stop)
      stop_service
      ;;
    restart)
      systemctl restart "${SERVICE_NAME}"
      status_service
      ;;
    status)
      status_service
      ;;
    info)
      info_service
      ;;
    clash)
      clash_public_config "${2:-}"
      ;;
    client-add)
      [[ -n "${2:-}" ]] || { echo "请提供客户端名称。" >&2; exit 1; }
      # 和 AWG 节点同名的不建（X16）：下面换转发身份盐会换掉那台在用设备的转发 UUID。VLESS 同名的由 client-add 拒
      for registry in "${AWG_PEER_DB}" "$(dirname -- "${AWG_PEER_DB}")/peers.disabled.tsv"; do
        [[ -e "${registry}" ]] || continue
        if awk -F '\t' -v name="${2}" '$1 == name {found = 1} END {exit !found}' "${registry}"; then
          echo "节点名称已被 AmneziaWG 使用；两类节点必须使用不同名称。" >&2
          exit 1
        fi
      done
      # 同名的已删设备还没收拾完（或清单读不出来）不建：它按名字留下的设置、订阅令牌还挂着（manager 新建前会先排空）
      if [[ -e "${NODE_CLEANUP_PATH}" ]]; then
        listed=0
        python3 "${NODE_CLEANUP_HELPER}" has --state "${NODE_CLEANUP_PATH}" --name "${2}" 2>/dev/null || listed=$?
        case "${listed}" in
          1) ;;
          0) echo "同名的旧设备还没收拾完，客户端没建；先跑" \
               "SERVER_KIT_NETWORK_WRITES=1 server-kit-manager.sh network node cleanup --json。" >&2
             exit 1 ;;
          *) echo "待收拾清单 ${NODE_CLEANUP_PATH} 读不出来，客户端没建：修好它再建（挪走的话，里面那几台要用" \
               "server-kit-manager.sh network node cleanup <名字> --json 补记）。" >&2
             exit 1 ;;
        esac
      fi
      # 显式判退出码：同名的被拒以后不能接着清设置、换盐（调用方放在条件里时 set -e 不起作用）
      had_pending=0
      [[ ! -e "${VLESS_ACCESS_PENDING_PATH}" ]] || had_pending=1
      if [[ -n "${3:-}" ]]; then
        vless_access_helper client-add "${2}" --uuid "${3}" || exit 1
      else
        vless_access_helper client-add "${2}" || exit 1
      fi
      # 下面两步失败都把候选策略里刚加的这个客户端撤掉：之后有人 apply 也建不出一个没清旧设置、没换盐的客户端。
      # 候选策略是这次才有的就整份删掉，不留一份和现行一样的候选挡着面板
      # 打出撤成没有那半句；撤不掉照实说（审查三小 4，原来就有候选的那一支只有命令行会走）
      undo_client_add() {
        if [[ "${had_pending}" == 0 ]] && rm -f -- "${VLESS_ACCESS_PENDING_PATH}"; then
          printf '%s' "候选策略里也撤了"
        elif [[ "${had_pending}" != 0 ]] && vless_access_helper client-remove "$1" >/dev/null 2>&1; then
          printf '%s' "候选策略里也撤了"
        else
          printf '%s' "可候选策略 ${VLESS_ACCESS_PENDING_PATH} 里没撤掉 $1：apply 前先放弃候选，或者删掉这个客户端"
        fi
      }
      # 同名旧设备按名字留下的设置先清掉（X16，审查二中）：停发、纯净模式、出口选择这些 VLESS 客户端也认；清不掉不建
      # （在家直连读不懂只警告）
      python3 "${NODE_CLEANUP_HELPER}" forget-settings --name "${2}" --lenient home_lan \
        --peers "${AWG_PEER_DB}" --peers "$(dirname -- "${AWG_PEER_DB}")/peers.disabled.tsv" \
        --vless-policy "${VLESS_ACCESS_PATH}" --node-domains "${NODE_DOMAINS_PATH}" --home-lan "${HOME_LAN_PATH}" \
        --home-gateways "${HOME_GATEWAYS_PATH}" --reports "${CLIENT_REPORTS_PATH}" \
        --publication-state "${CLASH_PUBLICATION_STATE}" --clash-inputs "${CLASH_INPUT_CONFIG}" || {
        echo "同名旧设备按名字留下的设置清不掉（见上），客户端没建，$(undo_client_add "${2}")。" >&2
        exit 1
      }
      # 服务端转发身份换一份新盐（X16）：同名删掉过的设备留着的订阅里那个 UUID 不再有效；写不进去这次新建失败，
      # 不退回只按名字算
      python3 "${SERVER_RELAY_HELPER}" new-identity --config "${SERVER_RELAY_CONFIG}" --name "${2}" \
        --peers "${AWG_PEER_DB}" --peers "$(dirname -- "${AWG_PEER_DB}")/peers.disabled.tsv" \
        --vless-policy "${VLESS_ACCESS_PATH}" --vless-policy "${VLESS_ACCESS_PENDING_PATH}" || {
        echo "服务端转发身份写不进 ${SERVER_RELAY_CONFIG}，或名字和已有的只差大小写（见上），客户端没建，$(undo_client_add "${2}")。" >&2
        exit 1
      }
      ;;
    client-remove)
      [[ -n "${2:-}" ]] || { echo "请提供客户端名称。" >&2; exit 1; }
      vless_access_helper client-remove "${2}"
      ;;
    client-enable|client-disable|client-compat-enable|client-compat-disable)
      [[ -n "${2:-}" ]] || { echo "请提供客户端名称。" >&2; exit 1; }
      vless_access_helper "${1}" "${2}"
      ;;
    client-list)
      vless_access_helper list
      ;;
    nodes)
      list_network_nodes
      ;;
    client-show)
      [[ -n "${2:-}" ]] || { echo "请提供客户端名称。" >&2; exit 1; }
      if [[ "${3:-}" == "--reveal" ]]; then
        vless_access_helper show "${2}" --reveal
      else
        vless_access_helper show "${2}"
      fi
      ;;
    allow)
      [[ -n "${2:-}" && -n "${3:-}" ]] || {
        echo "用法：$0 allow <客户端> <节点|all> [端口列表或范围，如22,8000-8010]" >&2
        exit 1
      }
      vless_access_helper allow "${2}" "${3}" "${4:-}" "${5:-tcp}"
      ;;
    allow-batch)
      [[ -n "${2:-}" && $# -eq 2 ]] || { echo "用法：allow-batch <客户端>（JSON 规则从标准输入读取）" >&2; return 1; }
      vless_access_helper allow-batch "${2}"
      ;;
    deny)
      [[ -n "${2:-}" && -n "${3:-}" ]] || {
        echo "用法：$0 deny <客户端> <节点> [端口列表或范围，如22,8000-8010] [all|tcp|udp]" >&2
        exit 1
      }
      if [[ -n "${4:-}" || -n "${5:-}" ]]; then
        vless_access_helper deny "${2}" "${3}" "${4:-}" "${5:-}"
      else
        vless_access_helper deny "${2}" "${3}"
      fi
      ;;
    plan)
      vless_access_helper plan
      ;;
    apply)
      apply_vless_access
      ;;
    refresh-domains)
      refresh_vless_domains
      ;;
    access-audit)
      audit_vless_access
      ;;
    dial-guard)
      shift
      dial_guard "$@" || exit 1
      ;;
    *)
      usage
      exit 1
      ;;
  esac
}

if [[ "${BASH_SOURCE[0]}" == "$0" ]]; then
  main "$@"
fi
