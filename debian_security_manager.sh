#!/usr/bin/env bash

set -euo pipefail

SERVER_KIT_DIR="${SERVER_KIT_DIR:-/etc/server-kit}"
PORTS_PATH="${PORTS_PATH:-${SERVER_KIT_DIR}/ports.json}"
SECURITY_CONFIG_PATH="${SECURITY_CONFIG_PATH:-${SERVER_KIT_DIR}/security.json}"
SSH_TRANSACTION_PATH="${SSH_TRANSACTION_PATH:-${SERVER_KIT_DIR}/ssh-transaction.json}"
SSH_BACKUP_DIR="${SSH_BACKUP_DIR:-${SERVER_KIT_DIR}/backups/ssh}"
SSH_DROPIN_PATH="${SSH_DROPIN_PATH:-/etc/ssh/sshd_config.d/20-server-kit-listen.conf}"
SSH_ORDERING_PATH="${SSH_ORDERING_PATH:-/etc/systemd/system/ssh.service.d/20-server-kit-ordering.conf}"
SSH_AUTH_TRANSACTION_PATH="${SSH_AUTH_TRANSACTION_PATH:-${SERVER_KIT_DIR}/ssh-auth-transaction.json}"
SSH_AUTH_BACKUP_DIR="${SSH_AUTH_BACKUP_DIR:-${SERVER_KIT_DIR}/backups/ssh-auth}"
SSH_AUTH_DROPIN_PATH="${SSH_AUTH_DROPIN_PATH:-/etc/ssh/sshd_config.d/30-server-kit-auth.conf}"
ROOT_AUTHORIZED_KEYS_PATH="${ROOT_AUTHORIZED_KEYS_PATH:-}"
SSHD_MAIN_CONFIG="${SSHD_MAIN_CONFIG:-/etc/ssh/sshd_config}"
SSHD_CONFIG_DIR="${SSHD_CONFIG_DIR:-$(dirname -- "${SSH_DROPIN_PATH}")}"
IPV6_SYSCTL_DIR="${IPV6_SYSCTL_DIR:-/proc/sys/net/ipv6}"
SSH_KEY_PENDING_DIR="${SSH_KEY_PENDING_DIR:-/run/server-kit/ssh-key-pending}"
SSH_SERVICE="${SSH_SERVICE:-ssh.service}"
SSH_PUBLIC_PORT_DEFAULT="${SSH_PUBLIC_PORT_DEFAULT:-62222}"
AWG_INTERFACE="${AWG_INTERFACE:-awg0}"
AWG_STATE_PATH="${AWG_STATE_PATH:-/etc/amneziawg/manager.conf}"
MOSH_STATE_PATH="${MOSH_STATE_PATH:-${SERVER_KIT_DIR}/mosh.conf}"
MANAGEMENT_STATE_PATH="${MANAGEMENT_STATE_PATH:-${SERVER_KIT_DIR}/management.conf}"
ROLLBACK_SECONDS="${ROLLBACK_SECONDS:-300}"
ROLLBACK_UNIT="server-kit-ssh-rollback"
SSH_AUTH_ROLLBACK_UNIT="server-kit-ssh-auth-rollback"
SS_BIN="${SS_BIN:-/usr/bin/ss}"
SSHD_BIN="${SSHD_BIN:-/usr/sbin/sshd}"
SYSTEMCTL_BIN="${SYSTEMCTL_BIN:-/usr/bin/systemctl}"

SCRIPT_PATH="${BASH_SOURCE[0]}"
while [[ -L "${SCRIPT_PATH}" ]]; do
  SCRIPT_LINK_DIR="$(cd -P -- "$(dirname -- "${SCRIPT_PATH}")" && pwd)"
  SCRIPT_PATH="$(readlink -- "${SCRIPT_PATH}")"
  [[ "${SCRIPT_PATH}" == /* ]] || SCRIPT_PATH="${SCRIPT_LINK_DIR}/${SCRIPT_PATH}"
done
SCRIPT_DIR="$(cd -P -- "$(dirname -- "${SCRIPT_PATH}")" && pwd)"
SCRIPT_PATH="${SCRIPT_DIR}/$(basename -- "${SCRIPT_PATH}")"
SSH_KEYS_HELPER="${SSH_KEYS_HELPER:-${SCRIPT_DIR}/lib/server_kit_ssh_keys.py}"
PORT_FACTS_HELPER="${PORT_FACTS_HELPER:-${SCRIPT_DIR}/lib/server_kit_port_facts.py}"
FIREWALL_MANAGER="${FIREWALL_MANAGER:-${SCRIPT_DIR}/debian_firewall_manager.sh}"
FIREWALL_TRANSACTION_PATH="${FIREWALL_TRANSACTION_PATH:-${SERVER_KIT_DIR}/firewall-transaction.json}"
PUBLIC_ENDPOINT_HELPER="${PUBLIC_ENDPOINT_HELPER:-${SCRIPT_DIR}/lib/server_kit_public_endpoint.py}"
source "${SCRIPT_DIR}/lib/atomic_file_replace.sh"
source "${SCRIPT_DIR}/lib/server_kit_ssh_admin.sh"
source "${SCRIPT_DIR}/lib/server_kit_ssh_listeners.sh"
source "${SCRIPT_DIR}/lib/server_kit_ssh_hardening.sh"

require_root() {
  if [[ "${EUID}" -ne 0 ]]; then
    echo "请用 sudo moonsage-server ssh 运行。" >&2
    exit 1
  fi
}

check_debian() {
  if [[ ! -r /etc/os-release ]]; then
    echo "无法识别当前系统。" >&2
    exit 1
  fi
  # shellcheck disable=SC1091
  source /etc/os-release
  if [[ "${ID:-}" != "debian" ]] && [[ "${ID_LIKE:-}" != *"debian"* ]]; then
    echo "此脚本仅支持 Debian 或 Debian 系发行版。" >&2
    exit 1
  fi
}

validate_ipv4() {
  python3 - "$1" <<'PYTHON'
import ipaddress
import sys

try:
    value = ipaddress.ip_address(sys.argv[1])
except ValueError:
    raise SystemExit(1)
raise SystemExit(0 if value.version == 4 else 1)
PYTHON
}

validate_port() {
  local port="$1"
  [[ "${port}" =~ ^[0-9]{1,5}$ ]] && (( 10#${port} >= 1 && 10#${port} <= 65535 ))
}

read_shell_value() {
  local path="$1"
  local key="$2"
  python3 - "${path}" "${key}" <<'PYTHON'
import shlex
import sys

path, wanted = sys.argv[1:]
try:
    lines = open(path, encoding="utf-8").readlines()
except OSError:
    raise SystemExit(1)
for raw_line in lines:
    line = raw_line.strip()
    if not line or line.startswith("#") or "=" not in line:
        continue
    key, value = line.split("=", 1)
    if key != wanted:
        continue
    try:
        parts = shlex.split(value, posix=True)
    except ValueError:
        raise SystemExit(1)
    if len(parts) == 1:
        print(parts[0])
        raise SystemExit(0)
raise SystemExit(1)
PYTHON
}

detect_public_ipv4() {
  python3 "${PUBLIC_ENDPOINT_HELPER}" public-ipv4
}

detect_amneziawg_ipv4() {
  local address="" interface=""
  address="$(read_shell_value "${AWG_STATE_PATH}" AWG_SERVER_IP 2>/dev/null || true)"
  if [[ -z "${address}" ]]; then
    interface="$(read_shell_value "${AWG_STATE_PATH}" AWG_IFACE 2>/dev/null || true)"
    address="$(ip -o -4 address show dev "${interface:-${AWG_INTERFACE}}" 2>/dev/null |
      awk '{print $4}' | cut -d/ -f1 | head -n 1)"
  fi
  printf '%s\n' "${address}"
}

address_is_local() {
  ip -o -4 address show | awk '{print $4}' | cut -d/ -f1 | grep -Fxq -- "$1"
}

write_ssh_auth_dropin() (
  local root_policy="${1-prohibit-password}" temp_path=""
  install -d -m 755 "$(dirname -- "${SSH_AUTH_DROPIN_PATH}")" || return 1
  temp_path="$(mktemp "$(dirname -- "${SSH_AUTH_DROPIN_PATH}")/.30-server-kit-auth.XXXXXX")" || return 1
  trap 'rm -f -- "${temp_path}"' EXIT
  {
    printf '%s\n' \
      '# 此文件由 debian_security_manager.sh 管理，请勿直接修改。' \
      'PubkeyAuthentication yes' \
      'PasswordAuthentication no' \
      'KbdInteractiveAuthentication no' \
      'AuthenticationMethods publickey' \
      'MaxAuthTries 3'
    if [[ -n "${root_policy}" ]]; then printf 'PermitRootLogin %s\n' "${root_policy}"; fi
  } > "${temp_path}" || return 1
  replace_file_atomically "${temp_path}" "${SSH_AUTH_DROPIN_PATH}" 600 root root
)

write_ssh_ordering_dropin() {
  local temp_path="" interface=""
  interface="$(read_shell_value "${AWG_STATE_PATH}" AWG_IFACE 2>/dev/null || true)"
  interface="${interface:-${AWG_INTERFACE}}"
  [[ "${interface}" =~ ^[A-Za-z0-9_.:-]{1,15}$ ]] || return 1
  install -d -m 755 "$(dirname -- "${SSH_ORDERING_PATH}")"
  temp_path="$(mktemp "$(dirname -- "${SSH_ORDERING_PATH}")/.20-server-kit-ordering.XXXXXX")"
  {
    echo '# 此文件由 debian_security_manager.sh 管理，确保隧道地址先于 SSH 监听出现。'
    echo '[Unit]'
    echo "Wants=awg-quick@${interface}.service"
    echo "After=network-online.target awg-quick@${interface}.service"
  } > "${temp_path}"
  install -m 644 -o root -g root "${temp_path}" "${SSH_ORDERING_PATH}"
  rm -f -- "${temp_path}"
  "${SYSTEMCTL_BIN}" daemon-reload
}

write_security_config() {
  local status="$1"
  local public_ip="$2"
  local public_port="$3"
  local amneziawg_ip="$4"
  local temp_path="" address_family=inet
  if grep -Fxq "ListenAddress [::]:${public_port}" "${SSH_DROPIN_PATH}"; then address_family=any; fi

  install -d -m 700 "${SERVER_KIT_DIR}"
  temp_path="$(mktemp "${SERVER_KIT_DIR}/.security.XXXXXX")"
  python3 - "${temp_path}" "${status}" "${public_ip}" "${public_port}" \
    "${amneziawg_ip}" "${SSH_DROPIN_PATH}" "${address_family}" <<'PYTHON'
import json
import os
import sys

path, status, public_ip, public_port, amneziawg_ip, dropin, address_family = sys.argv[1:]
config = {
    "schema_version": 2,
    "ssh": {
        "status": status,
        "address_family": address_family,
        "amneziawg_address": amneziawg_ip,
        "amneziawg_port": 22,
        "public_address": public_ip,
        "public_bind_addresses": ["0.0.0.0", "::"] if address_family == "any" else ["0.0.0.0"],
        "public_port": int(public_port),
            "config_path": dropin,
    },
}
with open(path, "w", encoding="utf-8", newline="\n") as output:
    json.dump(config, output, ensure_ascii=False, indent=2)
    output.write("\n")
    output.flush()
    os.fsync(output.fileno())
PYTHON
  install -m 600 -o root -g root "${temp_path}" "${SECURITY_CONFIG_PATH}"
  rm -f -- "${temp_path}"
}

read_transaction_field() {
  local field="$1"
  python3 - "${SSH_TRANSACTION_PATH}" "${field}" <<'PYTHON'
import json
import sys

with open(sys.argv[1], encoding="utf-8") as source:
    value = json.load(source)
result = value.get(sys.argv[2], "")
if isinstance(result, bool):
    print("true" if result else "false")
else:
    print(result)
PYTHON
}

create_transaction() {
  local public_ip="$1"
  local public_port="$2"
  local amneziawg_ip="$3" unit="${4:-$(ssh_active_unit)}"
  local backup_path=""
  local security_backup_path=""
  local existed="false"
  local security_existed="false"
  local timestamp=""
  local temp_path=""

  install -d -m 700 "${SERVER_KIT_DIR}" "${SSH_BACKUP_DIR}"
  timestamp="$(date -u +%Y%m%dT%H%M%SZ)"
  if [[ -f "${SSH_DROPIN_PATH}" ]]; then
    existed="true"
    backup_path="${SSH_BACKUP_DIR}/20-server-kit-listen.conf.${timestamp}"
    install -m 600 -o root -g root "${SSH_DROPIN_PATH}" "${backup_path}"
  fi
  if [[ -f "${SECURITY_CONFIG_PATH}" ]]; then
    security_existed="true"
    security_backup_path="${SSH_BACKUP_DIR}/security.json.${timestamp}"
    install -m 600 -o root -g root "${SECURITY_CONFIG_PATH}" "${security_backup_path}"
  fi
  temp_path="$(mktemp "${SERVER_KIT_DIR}/.ssh-transaction.XXXXXX")"
  python3 - "${temp_path}" "${public_ip}" "${public_port}" "${amneziawg_ip}" \
    "${existed}" "${backup_path}" "${security_existed}" "${security_backup_path}" "${unit}" <<'PYTHON'
import json
import os
import sys
from datetime import datetime, timezone

path, public_ip, public_port, amneziawg_ip, existed, backup_path, security_existed, security_backup_path, unit = sys.argv[1:]
value = {
    "status": "staged",
    "created_at": datetime.now(timezone.utc).isoformat(),
    "public_ip": public_ip,
    "ssh_unit": unit,
    "public_port": int(public_port),
    "amneziawg_ip": amneziawg_ip,
    "dropin_existed": existed == "true",
    "backup_path": backup_path,
    "security_config_existed": security_existed == "true",
    "security_backup_path": security_backup_path,
}
with open(path, "w", encoding="utf-8", newline="\n") as output:
    json.dump(value, output, ensure_ascii=False, indent=2)
    output.write("\n")
    output.flush()
    os.fsync(output.fileno())
PYTHON
  install -m 600 -o root -g root "${temp_path}" "${SSH_TRANSACTION_PATH}"
  rm -f -- "${temp_path}"
}

restore_transaction_backup() {
  local existed=""
  local backup_path=""
  local security_existed=""
  local security_backup_path=""
  existed="$(read_transaction_field dropin_existed)"
  backup_path="$(read_transaction_field backup_path)"
  security_existed="$(read_transaction_field security_config_existed)"
  security_backup_path="$(read_transaction_field security_backup_path)"
  if [[ "${existed}" == "true" ]]; then
    if [[ -z "${backup_path}" || ! -f "${backup_path}" ]]; then
      echo "SSH 回滚备份不存在：${backup_path}" >&2
      return 1
    fi
    install -m 600 -o root -g root "${backup_path}" "${SSH_DROPIN_PATH}"
  else
    rm -f -- "${SSH_DROPIN_PATH}"
  fi
  if [[ "${security_existed}" == "true" ]]; then
    if [[ -z "${security_backup_path}" || ! -f "${security_backup_path}" ]]; then
      echo "SSH 安全元数据回滚备份不存在：${security_backup_path}" >&2
      return 1
    fi
    install -m 600 -o root -g root "${security_backup_path}" "${SECURITY_CONFIG_PATH}"
  else
    rm -f -- "${SECURITY_CONFIG_PATH}"
  fi
}

create_ssh_auth_transaction() {
  local backup_path="" unit="${1:-$(ssh_active_unit)}"
  local existed="false"
  local timestamp=""
  local temp_path=""

  install -d -m 700 "${SERVER_KIT_DIR}" "${SSH_AUTH_BACKUP_DIR}"
  timestamp="$(date -u +%Y%m%dT%H%M%SZ)"
  if [[ -f "${SSH_AUTH_DROPIN_PATH}" ]]; then
    existed="true"
    backup_path="${SSH_AUTH_BACKUP_DIR}/30-server-kit-auth.conf.${timestamp}"
    install -m 600 -o root -g root "${SSH_AUTH_DROPIN_PATH}" "${backup_path}"
  fi
  temp_path="$(mktemp "${SERVER_KIT_DIR}/.ssh-auth-transaction.XXXXXX")"
  python3 - "${temp_path}" "${existed}" "${backup_path}" "${unit}" <<'PYTHON'
import json
import os
import sys
from datetime import datetime, timezone

path, existed, backup_path, unit = sys.argv[1:]
value = {
    "status": "staged",
    "ssh_unit": unit,
    "created_at": datetime.now(timezone.utc).isoformat(),
    "dropin_existed": existed == "true",
    "backup_path": backup_path,
}
with open(path, "w", encoding="utf-8", newline="\n") as output:
    json.dump(value, output, ensure_ascii=False, indent=2)
    output.write("\n")
    output.flush()
    os.fsync(output.fileno())
PYTHON
  install -m 600 -o root -g root "${temp_path}" "${SSH_AUTH_TRANSACTION_PATH}"
  rm -f -- "${temp_path}"
}

read_ssh_auth_transaction_field() {
  local field="$1"
  python3 - "${SSH_AUTH_TRANSACTION_PATH}" "${field}" <<'PYTHON'
import json
import sys

with open(sys.argv[1], encoding="utf-8") as source:
    value = json.load(source).get(sys.argv[2], "")
if isinstance(value, bool):
    print("true" if value else "false")
else:
    print(value)
PYTHON
}

restore_ssh_auth_transaction_backup() {
  local existed=""
  local backup_path=""
  existed="$(read_ssh_auth_transaction_field dropin_existed)"
  backup_path="$(read_ssh_auth_transaction_field backup_path)"
  if [[ "${existed}" == "true" ]]; then
    if [[ -z "${backup_path}" || ! -f "${backup_path}" ]]; then
      echo "SSH 认证回滚备份不存在：${backup_path}" >&2
      return 1
    fi
    install -m 600 -o root -g root "${backup_path}" "${SSH_AUTH_DROPIN_PATH}"
  else
    rm -f -- "${SSH_AUTH_DROPIN_PATH}"
  fi
}

cancel_rollback() {
  "${SYSTEMCTL_BIN}" stop "${ROLLBACK_UNIT}.timer" "${ROLLBACK_UNIT}.service" \
    >/dev/null 2>&1 || true
  "${SYSTEMCTL_BIN}" reset-failed "${ROLLBACK_UNIT}.service" >/dev/null 2>&1 || true
}

schedule_rollback() {
  cancel_rollback
  systemd-run --quiet --unit="${ROLLBACK_UNIT}" --on-active="${ROLLBACK_SECONDS}s" \
    --timer-property=AccuracySec=1s "${SCRIPT_PATH}" rollback-ssh --automatic
}

cancel_ssh_auth_rollback() {
  "${SYSTEMCTL_BIN}" stop "${SSH_AUTH_ROLLBACK_UNIT}.timer" \
    "${SSH_AUTH_ROLLBACK_UNIT}.service" >/dev/null 2>&1 || true
  "${SYSTEMCTL_BIN}" reset-failed "${SSH_AUTH_ROLLBACK_UNIT}.service" \
    >/dev/null 2>&1 || true
}

schedule_ssh_auth_rollback() {
  cancel_ssh_auth_rollback
  systemd-run --quiet --unit="${SSH_AUTH_ROLLBACK_UNIT}" \
    --on-active="${ROLLBACK_SECONDS}s" --timer-property=AccuracySec=1s \
    "${SCRIPT_PATH}" rollback-ssh-auth --automatic
}

rollback_ssh_auth() {
  local automatic="${1:-}"
  if [[ ! -r "${SSH_AUTH_TRANSACTION_PATH}" ]]; then
    [[ "${automatic}" == "--automatic" ]] || echo "当前没有待回滚的 SSH 认证加固。"
    return 0
  fi
  restore_ssh_auth_transaction_backup || return 1
  validate_and_reload_ssh "$(read_ssh_auth_transaction_field ssh_unit)" || return 1
  rm -f -- "${SSH_AUTH_TRANSACTION_PATH}"
  cancel_ssh_auth_rollback
  if [[ "${automatic}" == "--automatic" ]]; then
    echo "SSH 认证加固未在时限内确认，已自动恢复原配置。"
  else
    echo "SSH 认证配置已回滚。"
  fi
}

rollback_ssh() {
  local automatic="${1:-}"
  local public_port=""
  if [[ ! -r "${SSH_TRANSACTION_PATH}" ]]; then
    [[ "${automatic}" == "--automatic" ]] || echo "当前没有待回滚的 SSH 切换。"
    return 0
  fi
  public_port="$(read_transaction_field public_port)"
  if [[ -r "${FIREWALL_TRANSACTION_PATH}" ]]; then
    bash "${FIREWALL_MANAGER}" rollback >/dev/null 2>&1 || {
      echo "防火墙事务回滚失败，拒绝继续切换 SSH。" >&2
      return 1
    }
  fi
  bash "${FIREWALL_MANAGER}" close-transaction-temporary \
    "${public_port}" --yes >/dev/null 2>&1 || true
  restore_transaction_backup || return 1
  validate_and_reload_ssh "$(read_transaction_field ssh_unit)" || return 1
  rm -f -- "${SSH_TRANSACTION_PATH}"
  cancel_rollback
  refresh_ports --quiet || true
  if [[ "${automatic}" == "--automatic" ]]; then
    echo "SSH 新端口未在时限内确认，已自动恢复原配置。"
  else
    echo "SSH 配置已回滚。"
  fi
}

read_security_ssh_field() {
  local field="$1"
  [[ -r "${SECURITY_CONFIG_PATH}" ]] || return 0
  python3 - "${SECURITY_CONFIG_PATH}" "${field}" <<'PYTHON'
import json
import sys

with open(sys.argv[1], encoding="utf-8") as source:
    print(json.load(source).get("ssh", {}).get(sys.argv[2], ""))
PYTHON
}

ssh_plan() {
  local public_ip="${1:-}" public_port="${2:-}" amneziawg_ip="" effective="" family="仅 IPv4"
  if [[ -z "${public_ip}" ]]; then public_ip="$(detect_public_ipv4)" || return 1; fi
  amneziawg_ip="$(detect_amneziawg_ipv4)"
  public_port="${public_port:-$(ssh_default_public_port "${amneziawg_ip}")}"
  effective="$(ssh_effective_config)" || return 1
  if ssh_uses_ipv6 "${effective}"; then family="IPv4 和 IPv6"; fi
  echo "=== SSH 监听切换计划 ==="
  echo "AmneziaWG：${amneziawg_ip:-<尚未安装>}:22"
  echo "公网：${public_ip}:${public_port}"
  echo "地址族：${family}"
  echo "配置文件：${SSH_DROPIN_PATH}"
  echo "自动回滚：${ROLLBACK_SECONDS} 秒"
  echo "切换中会保留现有 SSH 监听。云机请先在云防火墙放行新公网端口。"
}

ssh_auth_plan() {
  local user="" count=""
  user="$(ssh_admin_user)"
  count="$(ssh_authorized_key_count "${user}")" || return 1
  echo "=== SSH 认证加固计划 ==="
  echo "SSH 管理用户 ${user} 公钥数量：${count}"
  echo "认证配置：${SSH_AUTH_DROPIN_PATH}"
  echo "PasswordAuthentication：no"
  echo "KbdInteractiveAuthentication：no"
  echo "PermitRootLogin：已关闭时保留，允许密码时收紧为仅公钥"
  echo "AuthenticationMethods：publickey"
  echo "MaxAuthTries：3"
  echo "自动回滚：${ROLLBACK_SECONDS} 秒"
  echo
  echo "监听地址和端口保持原样。应用后立即新建公网和 AWG SSH 连接。"
}

match_ssh_auth_dropin() {
  local user="$1" effective="" root_effective="" keyword="" wanted="" actual="" files=""
  effective="$(ssh_effective_auth "${user}")" || return 1
  root_effective="${effective}"
  if [[ "${user}" != root ]]; then root_effective="$(ssh_effective_auth root)" || return 1; fi
  while read -r keyword wanted; do
    [[ -n "${keyword}" ]] || continue
    actual="$(ssh_auth_value "${effective}" "${keyword,,}")"
    if [[ "${keyword}" == PermitRootLogin ]]; then
      actual="$(ssh_auth_value "${root_effective}" permitrootlogin)"
      if [[ "${actual}" == without-password ]]; then actual=prohibit-password; fi
    fi
    if [[ "${actual}" != "${wanted}" ]]; then
      files="$(sshd_directive_sources "${keyword}" "${SSH_AUTH_DROPIN_PATH}")"
      printf 'SSH 有效值 %s=%s，期望 %s。请检查抢先设置的文件：%s\n' \
        "${keyword}" "${actual:-<空>}" "${wanted}" "${files:-${SSHD_MAIN_CONFIG}}" >&2
      return 1
    fi
  done < <(awk '$1 !~ /^#/ && NF' "${SSH_AUTH_DROPIN_PATH}")
  ssh_auth_is_hardened
}

prepare_ssh_auth_dropin() {
  local user="$1" effective="" root_policy=""
  write_ssh_auth_dropin "" || return 1
  effective="$(ssh_effective_auth root)" || return 1
  root_policy="$(ssh_auth_value "${effective}" permitrootlogin)"
  if [[ "${user}" == root && ( "${root_policy}" == no || "${root_policy}" == forced-commands-only ) ]]; then
    echo "当前 SSH 配置禁止 root 正常登录，请使用可 sudo 的非 root SSH 管理用户。" >&2
    return 1
  fi
  if [[ "${user}" == root || "${root_policy}" == yes ]]; then
    write_ssh_auth_dropin prohibit-password || return 1
  fi
  "${SSHD_BIN}" -t && match_ssh_auth_dropin "${user}"
}

harden_ssh_auth() {
  local key_count="" user="" unit="" public_ip="" public_port="" awg_ip=""
  if [[ -r "${SSH_AUTH_TRANSACTION_PATH}" ]]; then
    echo "已有待确认的 SSH 认证加固，请先确认或回滚。" >&2
    return 1
  fi
  unit="$(ssh_active_unit)"
  if ! "${SYSTEMCTL_BIN}" is-active --quiet "${unit}"; then
    echo "${unit} 当前未运行，拒绝修改认证配置。" >&2
    return 1
  fi
  user="$(ssh_admin_user)"
  if [[ "${user}" == root && -n "${ROOT_AUTHORIZED_KEYS_PATH}" ]]; then
    local SSH_AUTHORIZED_KEYS_PATH="${ROOT_AUTHORIZED_KEYS_PATH}"
  fi
  key_count="$(ssh_authorized_key_count "${user}")" || return 1
  if [[ ! "${key_count}" =~ ^[0-9]+$ ]] || (( key_count < 1 )); then
    echo "SSH 管理用户 ${user} 没有可用的 authorized_keys，拒绝关闭密码认证。" >&2
    return 1
  fi
  create_ssh_auth_transaction "${unit}"
  if ! prepare_ssh_auth_dropin "${user}" || ! schedule_ssh_auth_rollback; then
    restore_ssh_auth_transaction_backup || return 1
    rm -f -- "${SSH_AUTH_TRANSACTION_PATH}"
    echo "SSH 认证配置未能校验或安排回滚，已恢复原文件。" >&2
    return 1
  fi
  if ! validate_and_reload_ssh "${unit}" || ! ssh_auth_is_hardened; then
    rollback_ssh_auth || return 1
    echo "SSH 认证加固未能生效，已回滚。" >&2
    return 1
  fi

  public_ip="$(read_security_ssh_field public_address)"
  public_port="$(read_security_ssh_field public_port)"
  awg_ip="$(read_security_ssh_field amneziawg_address)"
  echo "SSH 已进入仅密钥认证的待确认阶段。请从独立终端验证："
  if [[ -n "${public_ip}" && -n "${public_port}" ]]; then
    echo "  公网：ssh -p ${public_port} ${user}@${public_ip}"
  else
    echo "  公网：用当前公网地址、端口和 SSH 管理用户 ${user} 新开连接"
  fi
  echo "  AWG：ssh ${user}@${awg_ip:-$(detect_amneziawg_ipv4)}"
  echo "验证后运行：sudo moonsage-server ssh confirm-ssh-auth --yes"
  echo "若 ${ROLLBACK_SECONDS} 秒内未确认，将自动恢复原认证配置。"
}

confirm_ssh_auth() {
  local confirm="${1:-}"
  if [[ ! -r "${SSH_AUTH_TRANSACTION_PATH}" ]]; then
    echo "没有处于待确认状态的 SSH 认证加固，可能已经自动回滚。" >&2
    return 1
  fi
  if [[ "${confirm}" != "--yes" ]]; then
    echo "请先验证公网和 AWG 两条新 SSH 连接，再加 --yes。" >&2
    return 1
  fi
  if ! ssh_auth_is_hardened; then
    rollback_ssh_auth
    echo "SSH 有效认证参数不符合预期，已回滚。" >&2
    return 1
  fi
  rm -f -- "${SSH_AUTH_TRANSACTION_PATH}"
  cancel_ssh_auth_rollback
  echo "SSH 认证加固已确认：管理用户使用公钥登录。"
}

install_ssh() {
  local public_ip="${1:-}" public_port="${2:-}" amneziawg_ip="" value="" unit="" effective=""
  if [[ -r "${SSH_TRANSACTION_PATH}" || -r "${FIREWALL_TRANSACTION_PATH}" ]]; then
    echo "已有待确认的 SSH 或防火墙事务，请先确认或回滚。" >&2
    return 1
  fi
  unit="$(ssh_active_unit)"
  if ! "${SYSTEMCTL_BIN}" is-active --quiet "${unit}"; then
    echo "${unit} 当前未运行，拒绝修改监听配置。" >&2
    return 1
  fi
  if [[ -z "${public_ip}" ]]; then public_ip="$(detect_public_ipv4)" || return 1; fi
  amneziawg_ip="$(detect_amneziawg_ipv4)"
  if [[ -z "${public_port}" ]]; then
    public_port="$(ssh_default_public_port "${amneziawg_ip}")"
    if [[ -t 0 ]]; then
      read -r -p "公网 SSH 端口 [${public_port}]: " value
      public_port="${value:-${public_port}}"
    fi
  fi
  if ! validate_ipv4 "${public_ip}"; then
    echo "公网 IPv4 无效：${public_ip}" >&2
    return 1
  fi
  if ! validate_ipv4 "${amneziawg_ip}" || ! address_is_local "${amneziawg_ip}"; then
    echo "未检测到本机 AmneziaWG IPv4：${amneziawg_ip:-<空>}" >&2
    return 1
  fi
  if ! validate_port "${public_port}" || (( 10#${public_port} < 1024 )); then
    echo "公网 SSH 端口必须是 1024–65535：${public_port}" >&2
    return 1
  fi
  public_port="$((10#${public_port}))"
  if (( public_port >= 32768 && public_port <= 60999 )); then
    echo "端口 ${public_port} 位于临时端口范围 32768–60999，请选择其他高位端口。" >&2
    return 1
  fi
  effective="$(ssh_effective_config)" || return 1
  if ssh_port_has_other_service "${public_port}" "${effective}" "${unit}"; then
    echo "TCP ${public_port} 已被其他程序占用，无法改为通配 SSH 监听。" >&2
    return 1
  fi

  create_transaction "${public_ip}" "${public_port}" "${amneziawg_ip}" "${unit}"
  if ! bash "${FIREWALL_MANAGER}" open-transaction-temporary \
    "${public_port}" "${ROLLBACK_SECONDS}" --yes >/dev/null; then
    restore_transaction_backup
    rm -f -- "${SSH_TRANSACTION_PATH}"
    echo "无法临时放行新公网 SSH 端口，未修改 SSH。" >&2
    return 1
  fi
  if ! write_ssh_dropin staged "${public_ip}" "${public_port}" "${amneziawg_ip}" || ! "${SSHD_BIN}" -t; then
    bash "${FIREWALL_MANAGER}" close-transaction-temporary \
      "${public_port}" --yes >/dev/null 2>&1 || true
    restore_transaction_backup
    rm -f -- "${SSH_TRANSACTION_PATH}"
    echo "新 SSH 配置校验失败，已恢复原文件。" >&2
    return 1
  fi
  if ! schedule_rollback; then
    bash "${FIREWALL_MANAGER}" close-transaction-temporary \
      "${public_port}" --yes >/dev/null 2>&1 || true
    restore_transaction_backup
    rm -f -- "${SSH_TRANSACTION_PATH}"
    echo "无法设置自动回滚，未重新加载 SSH。" >&2
    return 1
  fi
  if ! validate_and_reload_ssh "${unit}"; then
    rollback_ssh || return 1
    echo "SSH 重新加载失败，已回滚。" >&2
    return 1
  fi
  sleep 1
  if ! ssh_listens_live; then
    rollback_ssh
    echo "新监听未全部生效，已回滚。" >&2
    return 1
  fi
  write_security_config staged "${public_ip}" "${public_port}" "${amneziawg_ip}"
  refresh_ports --quiet || true

  echo
  echo "SSH 新端口已进入待确认阶段，原监听仍然保留。云机请在云防火墙放行新端口。"
  echo "请立即在另一窗口执行："
  echo "  ssh -p ${public_port} $(ssh_admin_user)@${public_ip}"
  echo
  echo "验证成功后运行："
  echo "  sudo moonsage-server ssh confirm-ssh --yes"
  echo "若 ${ROLLBACK_SECONDS} 秒内未确认，原 SSH 配置会自动恢复。"
}

confirm_ssh() (
  local confirm="${1:-}" staged="" unit="" extra_listeners=""
  local public_ip=""
  local public_port=""
  local amneziawg_ip=""

  if [[ ! -r "${SSH_TRANSACTION_PATH}" ]]; then
    echo "没有处于待确认状态的 SSH 切换，可能已经自动回滚。" >&2
    return 1
  fi
  if [[ "${confirm}" != "--yes" ]]; then
    echo "请先从独立终端验证新公网端口，再运行 confirm-ssh --yes。" >&2
    return 1
  fi
  public_ip="$(read_transaction_field public_ip)"
  public_port="$(read_transaction_field public_port)"
  amneziawg_ip="$(read_transaction_field amneziawg_ip)"

  unit="$(read_transaction_field ssh_unit)"
  staged="$(mktemp "$(dirname -- "${SSH_DROPIN_PATH}")/.ssh-staged.XXXXXX")"
  trap 'rm -f -- "${staged}"' EXIT
  cp -- "${SSH_DROPIN_PATH}" "${staged}"
  if ! write_ssh_dropin final "${public_ip}" "${public_port}" "${amneziawg_ip}" ||
     ! ssh_final_config_matches "${public_port}" "${amneziawg_ip}"; then
    replace_file_atomically "${staged}" "${SSH_DROPIN_PATH}" 600 root root || return 1
    echo "未切到最终配置，已保留切换中的监听和回滚计时。" >&2
    return 1
  fi
  if ! validate_and_reload_ssh "${unit}"; then
    rollback_ssh || return 1
    echo "最终 SSH 配置未能生效，已恢复原配置。" >&2
    return 1
  fi
  sleep 1
  extra_listeners="$("${SS_BIN}" -H -lnt 2>/dev/null |
    awk -v awg="${amneziawg_ip}:22" '$4 ~ /:22$/ && $4 != awg {print $4}')"
  if ! ssh_listens_live "$(ssh_final_listens "${public_port}" "${amneziawg_ip}")" || [[ -n "${extra_listeners}" ]]; then
    rollback_ssh || return 1
    echo "最终监听检查失败，已恢复原配置。" >&2
    return 1
  fi
  write_ssh_ordering_dropin
  write_security_config active "${public_ip}" "${public_port}" "${amneziawg_ip}"
  refresh_ports --quiet
  if ! bash "${FIREWALL_MANAGER}" apply --yes >/dev/null; then
    rollback_ssh
    echo "新 SSH 监听已恢复：防火墙候选规则未能安全应用。" >&2
    return 1
  fi
  if ! bash "${FIREWALL_MANAGER}" confirm --yes >/dev/null; then
    rollback_ssh
    echo "新 SSH 监听已恢复：防火墙规则未能确认。" >&2
    return 1
  fi
  bash "${FIREWALL_MANAGER}" close-transaction-temporary \
    "${public_port}" --yes >/dev/null 2>&1 || true
  rm -f -- "${SSH_TRANSACTION_PATH}"
  cancel_rollback

  echo "SSH 监听切换完成。"
  echo "AmneziaWG：${amneziawg_ip}:22"
  echo "公网：${public_ip}:${public_port}"
  echo "SSH 只在 AWG 地址保留 22 端口。"
)

reconcile_ssh_security() {
  local public_ip=""
  local public_port=""
  local amneziawg_ip=""
  [[ ! -r "${SSH_TRANSACTION_PATH}" ]] || {
    echo "SSH 监听事务仍在进行，拒绝校准元数据。" >&2
    return 1
  }
  public_ip="$(detect_public_ipv4)"
  amneziawg_ip="$(detect_amneziawg_ipv4)"
  public_port="$(awk '
    $1 == "ListenAddress" && $2 ~ /^0\.0\.0\.0:[0-9]+$/ {
      split($2, parts, ":")
      if (parts[2] != "22") { print parts[2]; exit }
    }
  ' "${SSH_DROPIN_PATH}")"
  validate_ipv4 "${public_ip}" || {
    echo "无法校准：公网 IPv4 无效。" >&2
    return 1
  }
  validate_ipv4 "${amneziawg_ip}" && address_is_local "${amneziawg_ip}" || {
    echo "无法校准：AmneziaWG IPv4 无效。" >&2
    return 1
  }
  validate_port "${public_port}" || {
    echo "无法校准：SSH 公网高位监听不存在。" >&2
    return 1
  }
  ssh_final_config_matches "${public_port}" "${amneziawg_ip}" &&
    ssh_listens_live "$(ssh_final_listens "${public_port}" "${amneziawg_ip}")" || {
    echo "无法校准：当前 SSH 监听与预期不一致。" >&2
    return 1
  }
  write_security_config active "${public_ip}" "${public_port}" "${amneziawg_ip}"
  refresh_ports --quiet
  echo "SSH 安全元数据已按当前有效监听校准。"
}

repair_ssh_listeners() {
  local public_ip=""
  local public_port=""
  local amneziawg_ip=""

  [[ -r "${SECURITY_CONFIG_PATH}" ]] || {
    echo "尚未安装 server-kit SSH 安全配置。" >&2
    return 1
  }
  public_ip="$(read_security_ssh_field public_address)"
  public_port="$(read_security_ssh_field public_port)"
  amneziawg_ip="$(read_security_ssh_field amneziawg_address)"
  if ! validate_ipv4 "${amneziawg_ip}" || ! address_is_local "${amneziawg_ip}"; then
    echo "AmneziaWG 地址尚未就绪：${amneziawg_ip}" >&2
    return 1
  fi
  write_ssh_ordering_dropin
  validate_and_reload_ssh
  sleep 1
  if ! ssh_final_config_matches "${public_port}" "${amneziawg_ip}" ||
     ! ssh_listens_live "$(ssh_final_listens "${public_port}" "${amneziawg_ip}")"; then
    echo "SSH 监听未恢复到配置的地址和端口。" >&2
    return 1
  fi
  refresh_ports --quiet
  echo "SSH 监听已修复，并已设置隧道服务优先启动。"
}

refresh_ports() {
  local quiet="${1:-}"
  local temp_path=""
  [[ -r "${PORT_FACTS_HELPER}" ]] || {
    echo "缺少端口事实组件：${PORT_FACTS_HELPER}" >&2
    return 1
  }
  install -d -m 700 "${SERVER_KIT_DIR}"
  prepare_sshd_runtime || return 1
  temp_path="$(mktemp "${SERVER_KIT_DIR}/.ports.XXXXXX")"
  # --previous：端口事实没变时照抄上一版的字节（连 generated_at 一起），install 回去哈希不变，发布时的受保护文件比对不会误判。
  if ! python3 "${PORT_FACTS_HELPER}" collect \
    --output "${temp_path}" \
    --previous "${PORTS_PATH}" \
    --security "${SECURITY_CONFIG_PATH}" \
    --awg "${AWG_STATE_PATH}" \
    --mosh "${MOSH_STATE_PATH}" \
    --management "${MANAGEMENT_STATE_PATH}" \
    --ss "${SS_BIN}" \
    --sshd "${SSHD_BIN}" \
    --systemctl "${SYSTEMCTL_BIN}"; then
    rm -f -- "${temp_path}"
    return 1
  fi
  replace_file_atomically "${temp_path}" "${PORTS_PATH}" 600 root root
  rm -f -- "${temp_path}"
  if [[ "${quiet}" != "--quiet" ]]; then
    echo "端口清单已更新：${PORTS_PATH}"
  fi
}

show_ports() {
  refresh_ports --quiet
  python3 "${PORT_FACTS_HELPER}" project show --ports "${PORTS_PATH}"
}

audit_ports() {
  refresh_ports --quiet
  python3 "${PORT_FACTS_HELPER}" project audit --ports "${PORTS_PATH}"
}
manage_ssh_key() {
  local operation="$1"
  local token="${2:-}"
  local confirmation="${3:-}"
  local format="${4:-}" user="" account="" uid="" gid="" home="" authorized="" candidates=""
  [[ -r "${SSH_KEYS_HELPER}" ]] || { echo "缺少 SSH 公钥管理组件。" >&2; return 1; }
  user="$(ssh_admin_user)"
  account="$(ssh_admin_account "${user}")" || return 1
  IFS=: read -r _ _ uid gid _ home _ <<< "${account}"
  if [[ "${user}" == root && -n "${ROOT_AUTHORIZED_KEYS_PATH}" ]]; then
    authorized="${ROOT_AUTHORIZED_KEYS_PATH}"
  else
    candidates="$(ssh_authorized_key_files "${user}")" || return 1
    while IFS= read -r path; do
      if [[ "${path%/*}" == "${home}/.ssh" && "${path##*/}" =~ ^[A-Za-z0-9_.-]+$ &&
            "${path##*/}" != "." && "${path##*/}" != ".." ]]; then
        authorized="${authorized:-${path}}"
        if [[ -f "${path}" ]]; then authorized="${path}"; break; fi
      fi
    done <<< "${candidates}"
  fi
  [[ -n "${authorized}" ]] || {
    echo "SSH 管理用户 ${user} 的 AuthorizedKeysFile 必须位于其 .ssh 目录，面板才能管理。" >&2
    return 1
  }
  local -x SERVER_KIT_SSH_KEY_OWNER="${uid}:${gid}"
  case "${operation}" in
    list)
      [[ "${token:-}" == "--json" ]] || { echo "SSH 公钥清单只支持 --json。" >&2; return 1; }
      python3 "${SSH_KEYS_HELPER}" list "${authorized}" "${SSH_KEY_PENDING_DIR}"
      ;;
    preview)
      [[ "${token:-}" == "--json" ]] || { echo "SSH 公钥预览只支持 --json。" >&2; return 1; }
      python3 "${SSH_KEYS_HELPER}" preview "${authorized}" "${SSH_KEY_PENDING_DIR}"
      ;;
    add)
      [[ "${confirmation}" == "--yes" && "${format}" == "--json" ]] || {
        echo "添加 SSH 公钥必须提供暂存标识、--yes 和 --json。" >&2
        return 1
      }
      python3 "${SSH_KEYS_HELPER}" add "${authorized}" "${SSH_KEY_PENDING_DIR}" "${token}"
      ;;
    delete)
      [[ "${confirmation}" == "--yes" && "${format}" == "--json" ]] || {
        echo "删除 SSH 公钥必须提供公钥标识、--yes 和 --json。" >&2
        return 1
      }
      python3 "${SSH_KEYS_HELPER}" delete "${authorized}" "${SSH_KEY_PENDING_DIR}" "${token}"
      ;;
    rename)
      [[ "${confirmation}" == "--yes" && "${format}" == "--json" ]] || {
        echo "修改 SSH 客户端名称必须提供公钥标识、--yes 和 --json。" >&2
        return 1
      }
      python3 "${SSH_KEYS_HELPER}" rename "${authorized}" "${SSH_KEY_PENDING_DIR}" "${token}"
      ;;
    *) echo "SSH 公钥动作无效。" >&2; return 1 ;;
  esac
}

usage() {
  cat <<EOF
说明：安全管理器负责 SSH 监听切换和 MoonSage 端口清单，并通过独立防火墙事务安全同步公网端口。

SSH：
  moonsage-server ssh ssh-plan [公网IP] [端口]        查看切换计划
  moonsage-server ssh install-ssh [公网IP] [端口]     开放新端口并启动 ${ROLLBACK_SECONDS} 秒回滚计时
  moonsage-server ssh confirm-ssh --yes              独立连接验证后移除原公网 SSH 监听
  moonsage-server ssh rollback-ssh                   立即恢复切换前配置
  moonsage-server ssh repair-ssh-listeners           修复重启时隧道地址尚未就绪的问题
  moonsage-server ssh reconcile-ssh-security         按当前有效监听校准 SSH 安全元数据

SSH 认证：
  moonsage-server ssh ssh-auth-plan                  查看仅密钥登录计划
  moonsage-server ssh harden-ssh-auth                应用认证加固并启动自动回滚
  moonsage-server ssh confirm-ssh-auth --yes         验证两条新连接后确认
  moonsage-server ssh rollback-ssh-auth              立即恢复加固前配置

SSH 公钥：
  moonsage-server ssh list-root-keys --json          仅显示 SSH 管理用户的公钥指纹与备注
  moonsage-server ssh preview-root-key --json        从标准输入校验并暂存一条公钥
  moonsage-server ssh add-root-key <标识> --yes --json
                                          确认后原子添加暂存公钥
  moonsage-server ssh delete-root-key <公钥标识> --yes --json
                                          删除公钥，最后一把有效公钥受保护
  moonsage-server ssh rename-root-key <公钥标识> --yes --json
                                          从标准输入读取并修改客户端名称

端口清单：
  moonsage-server ssh ports                          查看当前套件端口
  moonsage-server ssh refresh-ports                  重建 ${PORTS_PATH}
  moonsage-server ssh audit-ports                    检查监听漂移和未托管端口

重要：install-ssh 不会立即移除原公网 SSH 监听。必须先从另一终端验证新端口，再确认收口。
EOF
}

main() {
  require_root
  check_debian
  case "${1:-}" in
    install-ssh|confirm-ssh|rollback-ssh|repair-ssh-listeners|reconcile-ssh-security|harden-ssh-auth|confirm-ssh-auth|rollback-ssh-auth)
      local lock_fd
      install -d -m 700 "${SERVER_KIT_DIR}" || return 1
      exec {lock_fd}>"${SERVER_KIT_DIR}/.ssh-change.lock"
      flock -w 30 "${lock_fd}" || { echo "另一次 SSH 配置操作仍在运行。" >&2; return 1; }
      ;;
  esac
  case "${1:-}" in
    ssh-plan)
      ssh_plan "${2:-}" "${3:-}"
      ;;
    ssh-default-port)
      ssh_default_public_port "$(detect_amneziawg_ipv4)"
      ;;
    install-ssh)
      install_ssh "${2:-}" "${3:-}"
      ;;
    confirm-ssh)
      confirm_ssh "${2:-}"
      ;;
    rollback-ssh)
      rollback_ssh "${2:-}"
      ;;
    repair-ssh-listeners)
      repair_ssh_listeners
      ;;
    reconcile-ssh-security)
      reconcile_ssh_security
      ;;
    ssh-auth-plan)
      ssh_auth_plan
      ;;
    harden-ssh-auth)
      harden_ssh_auth
      ;;
    confirm-ssh-auth)
      confirm_ssh_auth "${2:-}"
      ;;
    rollback-ssh-auth)
      rollback_ssh_auth "${2:-}"
      ;;
    list-root-keys)
      manage_ssh_key list "${2:-}"
      ;;
    preview-root-key)
      manage_ssh_key preview "${2:-}"
      ;;
    add-root-key)
      manage_ssh_key add "${2:-}" "${3:-}" "${4:-}"
      ;;
    delete-root-key)
      manage_ssh_key delete "${2:-}" "${3:-}" "${4:-}"
      ;;
    rename-root-key)
      manage_ssh_key rename "${2:-}" "${3:-}" "${4:-}"
      ;;
    ports)
      show_ports
      ;;
    refresh-ports)
      refresh_ports "${2:-}"
      ;;
    audit-ports)
      audit_ports
      ;;
    help|-h|--help)
      usage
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
