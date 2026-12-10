# shellcheck shell=bash

prepare_sshd_runtime() {
  # Ubuntu 的 ssh.service 尚未由 socket 拉起时，sshd -t/-T 仍需要这个目录。
  if [[ "${SSHD_BIN}" == /usr/sbin/sshd && ! -d /run/sshd ]] &&
     "${SYSTEMCTL_BIN}" is-active --quiet ssh.socket; then
    install -d -m 755 -o root -g root /run/sshd
  fi
}

ssh_effective_config() {
  prepare_sshd_runtime || return 1
  "${SSHD_BIN}" -T "$@"
}

ssh_effective_auth() {
  local user="$1"
  ssh_effective_config -C "user=${user},host=localhost,addr=127.0.0.1"
}

ssh_auth_is_hardened() {
  local effective="" user="" root_policy="" root_effective=""
  user="$(ssh_admin_user)" || return 1
  effective="$(ssh_effective_auth "${user}" 2>/dev/null)" || return 1
  root_effective="${effective}"
  if [[ "${user}" != root ]]; then
    root_effective="$(ssh_effective_auth root 2>/dev/null)" || return 1
  fi
  root_policy="$(ssh_auth_value "${root_effective}" permitrootlogin)"
  if [[ "${user}" == root ]]; then
    [[ "${root_policy}" == prohibit-password || "${root_policy}" == without-password ]] || return 1
  else
    case "${root_policy}" in
      no|prohibit-password|without-password|forced-commands-only) ;;
      *) return 1 ;;
    esac
  fi
  grep -Fxq 'pubkeyauthentication yes' <<< "${effective}" &&
    grep -Fxq 'passwordauthentication no' <<< "${effective}" &&
    grep -Fxq 'kbdinteractiveauthentication no' <<< "${effective}" &&
    grep -Fxq 'authenticationmethods publickey' <<< "${effective}" &&
    grep -Fxq 'maxauthtries 3' <<< "${effective}"
}

ssh_auth_value() {
  awk -v name="$2" '$1 == name {$1=""; sub(/^ /, ""); print; exit}' <<< "$1"
}

ssh_authorized_key_files() {
  local user="$1" account="" home="" uid="" effective="" paths=""
  account="$(ssh_admin_account "${user}")" || return 1
  IFS=: read -r _ _ uid _ _ home _ <<< "${account}"
  if [[ -n "${SSH_AUTHORIZED_KEYS_PATH:-}" ]]; then
    printf '%s\n' "${SSH_AUTHORIZED_KEYS_PATH}"
    return
  fi
  effective="$(ssh_effective_auth "${user}")" || return 1
  paths="$(ssh_auth_value "${effective}" authorizedkeysfile)"
  python3 - "${home}" "${user}" "${uid}" "${paths}" <<'PYTHON'
import re
import shlex
import sys
from pathlib import Path

home, user, uid, paths = sys.argv[1:]
replacements = {"%h": home, "%u": user, "%U": uid, "%%": "%"}
for entry in shlex.split(paths):
    if entry.lower() == "none":
        continue
    path = Path(re.sub(r"%[%huU]", lambda item: replacements[item[0]], entry))
    print(Path(home) / path)
PYTHON
}

ssh_authorized_key_count() {
  local files="" path=""
  files="$(ssh_authorized_key_files "$1")" || return 1
  while IFS= read -r path; do
    if [[ -f "${path}" ]]; then
      awk 'NF && $1 !~ /^#/ { print $0 }' "${path}"
    fi
  done <<< "${files}" | awk 'END {print NR}'
}
