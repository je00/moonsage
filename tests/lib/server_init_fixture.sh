# shellcheck shell=bash
# 初始化、更新题共用的台子（第四节验收 13、14）：source server-kit 以后在子 shell 里调 init_management、
# update_management、save_web_config，要真建系统用户、装虚拟环境、拷发布目录、起服务的几步换成桩，
# 其余（参数、密码、配置读写、管理用户、渲染单元）走真代码。外部命令全用假的：
#   systemctl、runuser（记参数、环境、bootstrap_owner 收到的标准输入）、getent（读台子自己的 passwd 表）、
#   sudo（只答 sudo -l -U <用户> <命令>）、amneziawg-setup.sh（记环境变量和标准输入接的是什么，写 AWG 状态文件）。
# 「终端」是 SERVER_KIT_TTY 指的文件：打得开就算有终端，随机密码只写到这里。
# 由 tests/test_server_init_*.sh 用 source 读进来，调用方先设好 REPO_DIR；不在 tests/ 这一层，免得被当成测试单跑。

fail() {
  echo "失败：$1"
  exit 1
}

CLI="${REPO_DIR}/server-kit"
test_dir="$(mktemp -d)"
trap 'rm -rf -- "${test_dir}"' EXIT
fake_bin="${test_dir}/bin"
install -d "${fake_bin}"

# 台子的用户表：家目录都在台子里（root 也是，免得碰检查机真的 /root/.ssh）
home_root="${test_dir}/home/root"
home_alice="${test_dir}/home/alice"
home_bob="${test_dir}/home/bob"
export FAKE_PASSWD="${test_dir}/passwd"
cat > "${FAKE_PASSWD}" <<EOF
root:x:0:0:root:${home_root}:/bin/bash
alice:x:4242:4242:Alice:${home_alice}:/bin/bash
bob:x:4343:4343:Bob:${home_bob}:/bin/bash
carol:x:4444:4444:Carol:${test_dir}/home/carol:/bin/bash
dave:x:4545:4545:Dave:${test_dir}/home/dave:/usr/sbin/nologin
EOF
# sudo -l -U <用户> <命令> 返回 0 的人；carol 没有授权，dave 有授权但没有登录 shell
export FAKE_SUDO_OK="${test_dir}/sudo-ok"
printf '%s\n' alice bob dave > "${FAKE_SUDO_OK}"

cat > "${fake_bin}/getent" <<'BASH'
#!/usr/bin/env bash
[[ "${1:-}" == passwd ]] || exit 2
if [[ -z "${2:-}" ]]; then cat "${FAKE_PASSWD}"; exit 0; fi
grep -E "^${2}:" "${FAKE_PASSWD}" || exit 2
BASH
cat > "${fake_bin}/sudo" <<'BASH'
#!/usr/bin/env bash
printf '%s\n' "$*" >> "${FAKE_SUDO_LOG}"
[[ "${1:-}" == -l && "${2:-}" == -U && -n "${4:-}" ]] || exit 1
grep -Fxq -- "$3" "${FAKE_SUDO_OK}"
BASH
cat > "${fake_bin}/systemctl" <<'BASH'
#!/usr/bin/env bash
printf '%s\n' "$*" >> "${FAKE_SYSTEMCTL_LOG}"
exit 0
BASH
cat > "${fake_bin}/apt-get" <<'BASH'
#!/usr/bin/env bash
exit 0
BASH
cat > "${fake_bin}/runuser" <<'BASH'
#!/usr/bin/env bash
printf '%q ' "$@" >> "${FAKE_RUNUSER_ARGV}"
printf '\n' >> "${FAKE_RUNUSER_ARGV}"
env >> "${FAKE_RUNUSER_ENV}"
for argument in "$@"; do
  if [[ "${argument}" == bootstrap_owner ]]; then
    # 照真的 bootstrap_owner 读完标准输入（不读的话写的那头会 SIGPIPE）
    cat > "${FAKE_BOOTSTRAP_STDIN}"
    if [[ -e "${FAKE_OWNER_EXISTS}" ]]; then
      echo "超级管理员已存在，未修改密码。"
    else
      touch "${FAKE_OWNER_EXISTS}"
      echo "首个超级管理员已创建。"
    fi
  fi
done
exit 0
BASH
cat > "${fake_bin}/awg-manager.sh" <<'BASH'
#!/usr/bin/env bash
{
  printf 'args=%s\n' "$*"
  printf 'AWG_PUBLIC_IP=%s\n' "${AWG_PUBLIC_IP-<未设>}"
  printf 'AWG_PRIMARY_PORT=%s\n' "${AWG_PRIMARY_PORT-<未设>}"
  printf 'AWG_BACKUP_PORT1=%s\n' "${AWG_BACKUP_PORT1-<未设>}"
  printf 'stdin=%s\n' "$(readlink /proc/self/fd/0)"
} >> "${FAKE_AWG_LOG}"
printf 'AWG_IFACE=awg0\nAWG_SERVER_IP=10.20.0.1\n' > "${FAKE_AWG_STATE}"
BASH
chmod 755 "${fake_bin}"/*

# server-kit 读的路径和命令全部指进台子（source 时 ${X:-默认} 认这些值）
export SERVER_KIT_TESTING=1
export SYSTEMCTL_BIN="${fake_bin}/systemctl"
export RUNUSER_BIN="${fake_bin}/runuser"
export GETENT_BIN="${fake_bin}/getent"
export SUDO_BIN="${fake_bin}/sudo"
export APT_GET_BIN="${fake_bin}/apt-get"
export AWG_MANAGER="${fake_bin}/awg-manager.sh"
export AWG_STATE="${test_dir}/etc-amneziawg/manager.conf"
export FAKE_AWG_STATE="${AWG_STATE}"
export SERVER_KIT_DIR="${test_dir}/etc-server-kit"
export WEB_CONFIG="${SERVER_KIT_DIR}/management.conf"
export WEB_SECRET_DIR="${test_dir}/etc-server-kit-web"
export SECRET_PATH="${WEB_SECRET_DIR}/secret-key"
export WEB_STATE_DIR="${test_dir}/var-lib-server-kit-web"
export VENV_DIR="${test_dir}/opt/web-venv"
export RELEASES_DIR="${test_dir}/opt/releases"
export APP_DIR="${test_dir}/opt/current"
export SYSTEMD_DIR="${test_dir}/systemd"
export COMMAND_BIN_DIR="${test_dir}/usr-local-bin"
export SERVER_KIT_AGENT_SOCKET="${test_dir}/没有代理.sock"
export SERVER_KIT_TTY="${test_dir}/tty"
export FAKE_SYSTEMCTL_LOG="${test_dir}/systemctl.log"
export FAKE_RUNUSER_ARGV="${test_dir}/runuser.argv"
export FAKE_RUNUSER_ENV="${test_dir}/runuser.env"
export FAKE_BOOTSTRAP_STDIN="${test_dir}/bootstrap.stdin"
export FAKE_OWNER_EXISTS="${test_dir}/owner-exists"
export FAKE_SUDO_LOG="${test_dir}/sudo.log"
export FAKE_AWG_LOG="${test_dir}/awg.log"
export FAKE_PREFLIGHT_LOG="${test_dir}/preflight.log"
unset SUDO_USER
sk_out="${test_dir}/server-kit.out"

# 管理密码文件：root 600
password_file="${test_dir}/admin.pass"
file_password='Moon-Sage-Test-Passw0rd-2026'

# 每题从一台干净的机器开始：没有配置、没有 AWG、没有管理员、日志清空、终端是个空文件
fresh_host() {
  rm -rf -- "${SERVER_KIT_DIR}" "${AWG_STATE%/*}" "${SYSTEMD_DIR}" "${test_dir}/opt" "${test_dir}/home" \
    "${COMMAND_BIN_DIR}" "${WEB_STATE_DIR}" "${FAKE_OWNER_EXISTS}" "${FAKE_BOOTSTRAP_STDIN}"
  install -d -m 700 "${SERVER_KIT_DIR}"
  install -d "${AWG_STATE%/*}" "${SYSTEMD_DIR}" "${RELEASES_DIR}" "${COMMAND_BIN_DIR}" "${WEB_STATE_DIR}"
  install -d -m 755 "${home_root}"
  install -d -m 755 -o 4242 -g 4242 "${home_alice}"
  install -d -m 755 -o 4343 -g 4343 "${home_bob}"
  : > "${FAKE_SYSTEMCTL_LOG}"
  : > "${FAKE_RUNUSER_ARGV}"
  : > "${FAKE_RUNUSER_ENV}"
  : > "${FAKE_SUDO_LOG}"
  : > "${FAKE_AWG_LOG}"
  : > "${FAKE_PREFLIGHT_LOG}"
  : > "${SERVER_KIT_TTY}"
  printf '%s\n' "${file_password}" > "${password_file}"
  chown 0:0 "${password_file}"
  chmod 600 "${password_file}"
}

# 已经装好过一次的机器：AWG 在、管理员在、当前版本目录在，配置照传进来的几行写（root 600）
installed_host() {
  fresh_host
  printf 'AWG_IFACE=awg0\nAWG_SERVER_IP=10.20.0.1\n' > "${AWG_STATE}"
  touch "${FAKE_OWNER_EXISTS}"
  install -d "${RELEASES_DIR}/old-release"
  ln -s -- "${RELEASES_DIR}/old-release" "${APP_DIR}"
  printf '%s\n' "$@" > "${WEB_CONFIG}"
  chmod 600 "${WEB_CONFIG}"
}

old_config_lines=(
  'MANAGEMENT_ENABLED=yes'
  'MANAGEMENT_AWG_IP=10.20.0.1'
  'MANAGEMENT_PORT=9080'
  'MANAGEMENT_ADMIN_PEER=home-admin'
  'MANAGEMENT_OWNER=owner'
)

# 换成桩的几步：建系统用户、装虚拟环境、拷发布目录、写网站密钥、装全局命令、更新后的两道健康检查
stub_heavy_steps() {
  preflight() { printf '%s\n' "$*" >> "${FAKE_PREFLIGHT_LOG}"; }
  ensure_web_user() { :; }
  ensure_report_user() { :; }
  install_python_environment() { :; }
  publish_management_app() {
    local release=""
    release="$(mktemp -d "${RELEASES_DIR}/release.XXXXXX")"
    ln -sfn -- "${release}" "${APP_DIR}"
  }
  ensure_secret() { :; }
  install_release_commands() { :; }
  management_health_check() { :; }
  management_agent_check() { :; }
}

# run_sk <标准输入> <函数> [参数...]：source server-kit 后在子 shell 里调；输出（标准输出和错误）进 sk_out，退出码进 sk_rc。
# 子 shell 里照 server-kit 自己的 set -euo pipefail 跑，失败就地退出。
run_sk() {
  local input="$1"
  shift
  set +e
  (
    # shellcheck disable=SC1090
    source "${CLI}" help >/dev/null
    stub_heavy_steps
    "$@"
  ) < "${input}" > "${sk_out}" 2>&1
  sk_rc=$?
  set -e
}

# 照管道喂进来的样子（curl … | sudo bash）：标准输入是一个有内容的管道。
# 用进程替换而不是「printf | run_sk」：管道右边在子 shell 里跑，sk_rc 传不回来
run_sk_piped() {
  run_sk <(printf '不该被当成回答读走\n') "$@"
}

# management.conf 里某个键的值（只取最后一行；值经 printf %q 写，测试里的值都不带要转义的字符）
config_value() {
  sed -n "s/^$1=//p" "${WEB_CONFIG}" | tail -n 1
}

agent_unit() {
  cat "${SYSTEMD_DIR}/server-kit-agent.service"
}

expect_ok() {
  [[ "${sk_rc}" == 0 ]] || fail "$1（退出 ${sk_rc}）：$(tail -n 20 "${sk_out}")"
}

expect_refused() {
  [[ "${sk_rc}" != 0 ]] || fail "$1：应当拒绝，实际退出 0"
}

awg_not_touched() {
  [[ ! -s "${FAKE_AWG_LOG}" ]] || fail "$1：拒绝之前已经去装 AWG 了"
}
