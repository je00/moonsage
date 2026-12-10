# shellcheck shell=bash

init_options_help() {
  printf '%s\n' 'moonsage-server init [--yes] [--owner 用户名] [--password-file 路径] [--web-port 端口]' \
    '  [--public-ip IPv4] [--awg-port 端口] [--awg-backup-port 端口] [--ssh-user 用户]' \
    '  [--no-high-risk-writes] [--allow-secure-boot]'
}

parse_init_options() {
  INIT_YES=no INIT_OWNER="" INIT_PASSWORD_FILE="" INIT_WEB_PORT="" INIT_PUBLIC_IP=""
  INIT_AWG_PORT="" INIT_AWG_BACKUP_PORT="" INIT_SSH_USER="" INIT_READ_ONLY=no
  INIT_PREFLIGHT_OPTIONS=()
  while (($#)); do
    case "$1" in
      --yes) INIT_YES=yes ;;
      --no-high-risk-writes) INIT_READ_ONLY=yes ;;
      --allow-secure-boot) INIT_PREFLIGHT_OPTIONS=(--allow-secure-boot) ;;
      --owner|--password-file|--web-port|--public-ip|--awg-port|--awg-backup-port|--ssh-user)
        [[ -n "${2:-}" && "$2" != --* ]] || { fail "$1 需要一个值。"; return 1; }
        case "$1" in
          --owner) INIT_OWNER="$2" ;;
          --password-file) INIT_PASSWORD_FILE="$2" ;;
          --web-port) INIT_WEB_PORT="$2" ;;
          --public-ip) INIT_PUBLIC_IP="$2" ;;
          --awg-port) INIT_AWG_PORT="$2" ;;
          --awg-backup-port) INIT_AWG_BACKUP_PORT="$2" ;;
          --ssh-user) INIT_SSH_USER="$2" ;;
        esac
        shift ;;
      *) fail "不认识的初始化参数：$1"; return 1 ;;
    esac
    shift
  done
}

prompt_value() {
  local terminal="$1" prompt="$2" default_value="$3" value=""
  printf '%s [%s]：' "${prompt}" "${default_value}" >&"${terminal}"
  IFS= read -r -u "${terminal}" value || return 1
  printf '%s\n' "${value:-${default_value}}"
}

read_init_password() {
  "${PYTHON_BIN}" - "$1" <<'PYTHON'
import os
import stat
import sys

try:
    with os.fdopen(os.open(sys.argv[1], os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK), encoding="utf-8") as source:
        info = os.fstat(source.fileno())
        if not stat.S_ISREG(info.st_mode) or info.st_uid != 0 or stat.S_IMODE(info.st_mode) != 0o600:
            raise ValueError
        password = source.readline(4097).rstrip("\r\n")
        if not password or len(password) > 4096 or "\0" in password:
            raise ValueError
except (OSError, ValueError) as error:
    raise SystemExit("--password-file 必须是 root 所有、权限 600、含有密码的普通文件。") from error
print(password)
PYTHON
}

validate_init_values() {
  local port=""
  [[ "${INIT_OWNER}" =~ ^[A-Za-z0-9_@.+-]{1,150}$ ]] || { fail "管理员用户名格式不正确。"; return 1; }
  [[ "${INIT_WEB_PORT}" =~ ^[1-9][0-9]{3,4}$ ]] && (( INIT_WEB_PORT >= 1024 && INIT_WEB_PORT <= 65535 )) ||
    { fail "管理端口必须是 1024–65535。"; return 1; }
  if [[ -n "${INIT_PUBLIC_IP}" ]] && ! "${PYTHON_BIN}" -I - "${REPO_DIR}/lib" "${INIT_PUBLIC_IP}" <<'PYTHON'
import sys
sys.path.insert(0, sys.argv[1])
from server_kit_public_endpoint import _global_public_ipv4
raise SystemExit(0 if _global_public_ipv4(sys.argv[2]) else 1)
PYTHON
  then
    fail "--public-ip 必须是可路由的公网 IPv4。"
    return 1
  fi
  for port in "${INIT_AWG_PORT}" "${INIT_AWG_BACKUP_PORT}"; do
    [[ -z "${port}" || "${port}" =~ ^[1-9][0-9]{0,3}$ ]] ||
      { fail "AmneziaWG UDP 端口必须是 1–9999。"; return 1; }
  done
  if [[ -n "${INIT_AWG_PORT}" && "${INIT_AWG_PORT}" == "${INIT_AWG_BACKUP_PORT}" ]]; then
    fail "AmneziaWG UDP 入口不能重复。"
    return 1
  fi
}

prompt_awg_settings() {
  local terminal="$1" detected="" backup=""
  if [[ -z "${INIT_PUBLIC_IP}" && -z "${AWG_PUBLIC_IP:-}" ]]; then
    detected="$("${PYTHON_BIN}" "${REPO_DIR}/lib/server_kit_public_endpoint.py" public-ipv4 || true)"
    INIT_PUBLIC_IP="$(prompt_value "${terminal}" "服务器公网 IPv4" "${detected}")" || return 1
    # 接受自动探测结果时仍让 AWG 走解析器，避免把临时出口固定进管理配置。
    if [[ "${INIT_PUBLIC_IP}" == "${detected}" ]]; then INIT_PUBLIC_IP=""; fi
  fi
  if [[ -z "${INIT_AWG_PORT}" ]]; then
    INIT_AWG_PORT="$(prompt_value "${terminal}" "主 UDP 入口" "${AWG_PRIMARY_PORT:-443}")" || return 1
  fi
  if [[ -z "${INIT_AWG_BACKUP_PORT}" ]]; then
    backup="${AWG_BACKUP_PORT1:-}"
    if [[ -z "${backup}" ]]; then
      backup="$(bash -c 'source "$1"; random_unused_low_port "$2"' _ "${AWG_MANAGER}" "${INIT_AWG_PORT}")" || return 1
    fi
    INIT_AWG_BACKUP_PORT="$(prompt_value "${terminal}" "备用 UDP 入口" "${backup}")" || return 1
  fi
}
