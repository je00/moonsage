# shellcheck shell=bash

read_assignment() {
  local path="$1"
  local key="$2"
  [[ -r "${path}" ]] || return 1
  sed -n "s/^${key}=//p" "${path}" | tail -n 1 | sed -e 's/^['\"'\'']//;s/['\"'\'']$//'
}

validate_awg_ipv4() {
  "${PYTHON_BIN}" - "$1" <<'PYTHON'
import ipaddress
import sys

try:
    address = ipaddress.IPv4Address(sys.argv[1])
except ValueError:
    raise SystemExit(1)
allowed = ("10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16", "100.64.0.0/10")
raise SystemExit(0 if any(address in ipaddress.IPv4Network(net) for net in allowed) else 1)
PYTHON
}

write_management_config() (
  local temp_path="" assignment="" keys=""
  for assignment in "$@"; do
    keys+=" ${assignment%%=*}"
  done
  temp_path="$(mktemp "${SERVER_KIT_DIR}/.management.XXXXXX")" || return 1
  trap 'rm -f -- "${temp_path}"' EXIT
  if [[ -r "${WEB_CONFIG}" ]]; then
    awk -F= -v keys="${keys} " 'index(keys, " " $1 " ") == 0' "${WEB_CONFIG}" > "${temp_path}" || return 1
  fi
  printf '%s\n' "$@" >> "${temp_path}" || return 1
  replace_file_atomically "${temp_path}" "${WEB_CONFIG}" 600 root root
)

save_web_config() {
  local awg_ip="$1" web_port="$2" admin_peer="$3" owner_name="$4"
  shift 4
  local admin_value="" owner_value=""
  printf -v admin_value '%q' "${admin_peer}"
  printf -v owner_value '%q' "${owner_name}"
  write_management_config MANAGEMENT_ENABLED=yes "MANAGEMENT_AWG_IP=${awg_ip}" \
    "MANAGEMENT_PORT=${web_port}" "MANAGEMENT_ADMIN_PEER=${admin_value}" \
    "MANAGEMENT_OWNER=${owner_value}" "$@"
}

get_high_risk_writes() {
  if [[ "$(read_assignment "${WEB_CONFIG}" HIGH_RISK_WRITES 2>/dev/null || true)" == 1 ]]; then
    printf '1\n'
  else
    printf '0\n'
  fi
}

prepare_ssh_admin_directory() {
  local user="$1" account="" uid="" gid="" home=""
  account="$(ssh_admin_account "${user}")" || return 1
  IFS=: read -r _ _ uid gid _ home _ <<< "${account}"
  "${PYTHON_BIN}" - "${home}" "${uid}" "${gid}" <<'PYTHON'
import os
import sys
from pathlib import Path

home, uid, gid = sys.argv[1:]
try:
    if Path(home).resolve(strict=True) != Path(home):
        raise OSError("家目录不能经由软链或上级路径")
    flags = os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW
    home_fd = os.open(home, flags)
    try:
        os.mkdir(".ssh", 0o700, dir_fd=home_fd)
    except FileExistsError:
        pass
    ssh_fd = os.open(".ssh", flags, dir_fd=home_fd)
    os.fchown(ssh_fd, int(uid), int(gid))
    os.fchmod(ssh_fd, 0o700)
except OSError as error:
    raise SystemExit(f"无法准备 SSH 管理用户目录 {home}/.ssh：{error}") from error
print(f"{home}/.ssh")
PYTHON
}
