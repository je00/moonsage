# shellcheck shell=bash

ssh_active_unit() {
  if "${SYSTEMCTL_BIN}" is-active --quiet ssh.socket; then
    printf 'ssh.socket\n'
  else
    printf '%s\n' "${SSH_SERVICE}"
  fi
}

validate_and_reload_ssh() {
  local unit="${1:-}"
  unit="${unit:-$(ssh_active_unit)}"
  prepare_sshd_runtime || return 1
  "${SSHD_BIN}" -t || return 1
  if [[ "${unit}" == ssh.socket ]]; then
    "${SYSTEMCTL_BIN}" daemon-reload || return 1
    "${SYSTEMCTL_BIN}" restart ssh.socket || return 1
  else
    "${SYSTEMCTL_BIN}" reload "${unit}" || return 1
  fi
  "${SYSTEMCTL_BIN}" is-active --quiet "${unit}"
}

sshd_listens() {
  awk '$1 == "listenaddress" {print $2}' <<< "$1"
}

sshd_directive_sources() {
  local directive="$1" excluded="$2" file=""
  for file in "${SSHD_MAIN_CONFIG}" "${SSHD_CONFIG_DIR}"/*.conf; do
    if [[ "${file}" != "${excluded}" && -f "${file}" ]] &&
       grep -Eiq "^[[:space:]]*${directive}([[:space:]]|=)" "${file}"; then
      printf '%s\n' "${file}"
    fi
  done
}

ssh_uses_ipv6() {
  local effective="$1" settings=""
  [[ -d "${IPV6_SYSCTL_DIR}" ]] || return 1
  if [[ -r "${IPV6_SYSCTL_DIR}/conf/all/disable_ipv6" ]] &&
     [[ "$(<"${IPV6_SYSCTL_DIR}/conf/all/disable_ipv6")" == 1 ]]; then
    return 1
  fi
  if grep -Fxq 'addressfamily inet' <<< "${effective}"; then
    # 老版本自己的 inet 指令会随 drop-in 被替换。
    settings="$(sshd_directive_sources AddressFamily "${SSH_DROPIN_PATH}")"
    [[ -z "${settings}" && -r "${SSH_DROPIN_PATH}" ]] &&
      grep -Eiq '^[[:space:]]*AddressFamily[[:space:]=]+inet([[:space:]]|$)' "${SSH_DROPIN_PATH}"
    return
  fi
}

write_ssh_dropin() (
  local mode="$1" public_port="$3" amneziawg_ip="$4" effective="" previous="" temp_path="" ipv6=no
  effective="$(ssh_effective_config)" || return 1
  if ssh_uses_ipv6 "${effective}"; then ipv6=yes; fi
  if [[ "${mode}" == staged ]]; then
    previous="$(sshd_listens "${effective}")"
  else
    previous="${amneziawg_ip}:22"
  fi
  install -d -m 755 "$(dirname -- "${SSH_DROPIN_PATH}")" || return 1
  temp_path="$(mktemp "$(dirname -- "${SSH_DROPIN_PATH}")/.20-server-kit-listen.XXXXXX")" || return 1
  trap 'rm -f -- "${temp_path}"' EXIT
  {
    printf '%s\n' '# 此文件由 debian_security_manager.sh 管理，请勿直接修改。'
    {
      printf '%s\n' "${previous}" "0.0.0.0:${public_port}"
      if [[ "${ipv6}" == yes ]]; then printf '[::]:%s\n' "${public_port}"; fi
    } | awk -v ipv6="${ipv6}" 'NF && (ipv6 == "yes" || $1 !~ /^\[/) && !seen[$1]++ {print "ListenAddress " $1}'
  } > "${temp_path}" || return 1
  replace_file_atomically "${temp_path}" "${SSH_DROPIN_PATH}" 600 root root
)

configured_ssh_listens() {
  awk '$1 == "ListenAddress" {print $2}' "${SSH_DROPIN_PATH}"
}

ssh_listens_live() {
  local expected="${1:-}" sockets="" endpoint=""
  if [[ -z "${expected}" ]]; then expected="$(configured_ssh_listens)" || return 1; fi
  sockets="$("${SS_BIN}" -H -lnt 2>/dev/null | awk '{print $4}')" || return 1
  while IFS= read -r endpoint; do
    [[ -n "${endpoint}" ]] && grep -Fxq -- "${endpoint}" <<< "${sockets}" || return 1
  done <<< "${expected}"
}

ssh_final_listens() {
  local port="$1" awg_ip="$2"
  printf '%s:22\n0.0.0.0:%s\n' "${awg_ip}" "${port}"
  if grep -Fxq "ListenAddress [::]:${port}" "${SSH_DROPIN_PATH}"; then printf '[::]:%s\n' "${port}"; fi
}

ssh_final_config_matches() {
  local port="$1" awg_ip="$2" effective="" expected="" observed="" files=""
  effective="$(ssh_effective_config)" || return 1
  expected="$(ssh_final_listens "${port}" "${awg_ip}" | LC_ALL=C sort -u)"
  observed="$(sshd_listens "${effective}" | LC_ALL=C sort -u)"
  if [[ "${expected}" != "${observed}" ]]; then
    files="$(sshd_directive_sources ListenAddress "${SSH_DROPIN_PATH}")"
    printf 'SSH 有效监听与最终配置不一致。请检查 ListenAddress：%s\n' "${files:-${SSHD_MAIN_CONFIG}}" >&2
    return 1
  fi
}

ssh_port_has_other_service() {
  local port="$1" effective="$2" unit="$3" sockets="" endpoint="" owners=""
  local configured=""
  sockets="$("${SS_BIN}" -H -lntp 2>/dev/null | awk -v suffix=":${port}" '$4 ~ (suffix "$")')" || return 0
  configured="$(sshd_listens "${effective}")"
  while read -r _ _ _ endpoint _ owners; do
    [[ -n "${endpoint}" ]] || continue
    [[ "${owners}" == *'"sshd"'* ]] && continue
    if [[ "${unit}" == ssh.socket && "${owners}" == *'"systemd"'* ]] &&
       grep -Fxq -- "${endpoint}" <<< "${configured}"; then
      continue
    fi
    return 0
  done <<< "${sockets}"
  return 1
}

ssh_default_public_port() {
  local effective="" awg_ip="$1" endpoints="" port=""
  effective="$(ssh_effective_config 2>/dev/null || true)"
  endpoints="$(sshd_listens "${effective}")"
  port="$(awk -v awg="${awg_ip}:22" '
    $0 != awg && $0 !~ /^127\./ && $0 !~ /^\[::1\]:/ {
      port = $0
      sub(/^.*:/, "", port)
      if (port != 22 && !seen[port]++) {count++; chosen=port}
    }
    END {if (count == 1) print chosen}
  ' <<< "${endpoints}")"
  printf '%s\n' "${port:-${SSH_PUBLIC_PORT_DEFAULT}}"
}
