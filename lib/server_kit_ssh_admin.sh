# shellcheck shell=bash
# 已有安装缺少 SSH_ADMIN_USER 时沿用 root。
ssh_admin_user() {
  local config="${MANAGEMENT_CONF:-${MANAGEMENT_STATE_PATH:-${WEB_CONFIG:-${SERVER_KIT_DIR:-/etc/server-kit}/management.conf}}}"
  local user=""
  if [[ -r "${config}" ]]; then
    user="$(sed -n 's/^SSH_ADMIN_USER=//p' "${config}" | tail -n 1 | tr -d "\"'")"
  fi
  printf '%s\n' "${user:-root}"
}

ssh_admin_account() {
  local user="$1" record="" name="" uid="" gid="" home="" shell=""
  if [[ ! "${user}" =~ ^[A-Za-z_][A-Za-z0-9_.-]*\$?$ ]]; then
    echo "SSH 管理用户名无效：${user}" >&2
    return 1
  fi
  record="$("${GETENT_BIN:-getent}" passwd "${user}")" || {
    echo "找不到 SSH 管理用户：${user}" >&2
    return 1
  }
  IFS=: read -r name _ uid gid _ home shell <<< "${record}"
  if [[ "${name}" != "${user}" || ! "${uid}" =~ ^[0-9]+$ || ! "${gid}" =~ ^[0-9]+$ ||
        ! "${home}" =~ ^/[A-Za-z0-9_./-]+$ || "${home}" == "/" ||
        "${shell}" != /* || "${shell}" == */nologin || "${shell}" == */false ]]; then
    echo "SSH 管理用户 ${user} 必须有登录 shell 和有效的家目录。" >&2
    return 1
  fi
  printf '%s\n' "${record}"
}
