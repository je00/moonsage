#!/usr/bin/env bash
# 非 root 的 SSH 管理用户和认证加固。
# - ssh_auth_is_hardened 只有一份（lib/server_kit_ssh_hardening.sh），两个管理器都 source 它；按管理用户求 sshd -T，
#   管理用户不是 root 时 permitrootlogin 不是 yes 就行，是 root 时照旧要 prohibit-password/without-password。
# - 加固只收紧不放宽：管理用户不是 root、有效值已经是 no 时不写 PermitRootLogin，是 yes 时写 prohibit-password。
# - 查的是管理用户的钥匙文件（sshd -T -C user=… 的 authorizedkeysfile，相对路径按家目录展开）。
# - 写完重载前核对生效值，有排在前面的文件抢先就撤回并报出关键字和文件名；prohibit-password 和 without-password 算同一个值。
# - 提示里的 root@ 换成管理用户，命令换成 moonsage-server；不是 root 跑时提示用 sudo moonsage-server。
# sudo -l -U 的校验在初始化（「安装」那块），不在这里测。替身见 tests/lib/ssh_fixture.sh。
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
REPO_DIR="$(cd "${SCRIPT_DIR}/.." && pwd)"
# shellcheck source=tests/lib/ssh_fixture.sh
source "${SCRIPT_DIR}/lib/ssh_fixture.sh"
# shellcheck disable=SC1091
source "${REPO_DIR}/debian_security_manager.sh"

test_dir="$(mktemp -d)"
trap 'rm -rf -- "${test_dir}"' EXIT
out="${test_dir}/out"

fail() {
  echo "失败：$*" >&2
  exit 1
}

schedule_ssh_auth_rollback() { :; }
cancel_ssh_auth_rollback() { :; }
sleep() { :; }

run_strict() {
  set +e
  ( set -e; "$@" ) < /dev/null > "${out}" 2>&1
  strict_rc=$?
  set -e
}
expect_ok() {
  run_strict "$@"
  [[ "${strict_rc}" == 0 ]] || fail "${case_label}：$* 退出 ${strict_rc}：$(cat "${out}")"
}
expect_fail() {
  run_strict "$@"
  [[ "${strict_rc}" != 0 ]] || fail "${case_label}：$* 本该失败却退出 0：$(cat "${out}")"
}
case_count=0
new_case() {
  case_label="$1"
  case_count=$((case_count + 1))
  ssh_fixture_init "${test_dir}/case-${case_count}"
  printf '%s\n' '{"schema_version": 2, "ssh": {"status": "active", "public_address": "203.0.113.10",' \
    '"public_port": 62222, "public_bind_addresses": ["0.0.0.0", "::"], "amneziawg_address": "10.20.0.1",' \
    '"amneziawg_port": 22}}' > "${SECURITY_CONFIG_PATH}"
}
hardened_lines=("PubkeyAuthentication yes" "PasswordAuthentication no" "KbdInteractiveAuthentication no"
  "AuthenticationMethods publickey" "MaxAuthTries 3")
assert_auth_dropin_core() {
  for line in "${hardened_lines[@]}"; do
    grep -Fxq "${line}" "${SSH_AUTH_DROPIN_PATH}" || fail "${case_label}：加固文件缺「${line}」"
  done
}

# --- 第 9 题：两个脚本用的是同一份判定 --------------------------------------------------------
hardening_lib="${REPO_DIR}/lib/server_kit_ssh_hardening.sh"
[[ -r "${hardening_lib}" ]] || fail "没有共用的加固判定文件 lib/server_kit_ssh_hardening.sh"
definition_of() {
  bash -c 'source "$1" >/dev/null 2>&1; declare -f ssh_auth_is_hardened' _ "$1"
}
lib_definition="$(definition_of "${hardening_lib}")"
[[ -n "${lib_definition}" ]] || fail "共用文件里没有 ssh_auth_is_hardened"
for manager in debian_security_manager.sh debian_firewall_manager.sh; do
  [[ "$(definition_of "${REPO_DIR}/${manager}")" == "${lib_definition}" ]] ||
    fail "${manager} 用的 ssh_auth_is_hardened 不是共用文件里那份"
  if grep -Eq '^[[:space:]]*(function[[:space:]]+)?ssh_auth_is_hardened[[:space:]]*\(\)' "${REPO_DIR}/${manager}"; then
    fail "${manager} 里还有自己的 ssh_auth_is_hardened"
  fi
done

# 判定表：管理用户 | 期望退出码 | 主配置里加的行，分号隔开（后面另带五行已加固的基线）
while IFS='|' read -r admin expected extra; do
  [[ -n "${admin}" ]] || continue
  new_case "判定 ${admin} ${extra:-<默认>}"
  [[ "${admin}" == root ]] && ssh_fixture_admin "" || ssh_fixture_admin "${admin}"
  IFS=';' read -r -a extra_lines <<< "${extra}"
  # 加的行排在基线前面，先到先得，盖过基线里的同名关键字
  ssh_fixture_main_config "${extra_lines[@]}" "${hardened_lines[@]}"
  run_strict ssh_auth_is_hardened
  [[ "${strict_rc}" == 0 && "${expected}" == 0 || "${strict_rc}" != 0 && "${expected}" == 1 ]] ||
    fail "${case_label}：判定退出 ${strict_rc}，期望 ${expected}"
done <<'TABLE'
ops|0|PermitRootLogin no
ops|0|PermitRootLogin forced-commands-only
ops|0|PermitRootLogin prohibit-password
ops|0|
ops|1|PermitRootLogin yes
ops|1|PermitRootLogin no;PasswordAuthentication yes
root|0|PermitRootLogin prohibit-password
root|0|
root|1|PermitRootLogin no
root|1|PermitRootLogin yes
root|1|PasswordAuthentication yes
root|1|MaxAuthTries 6
TABLE
new_case "按管理用户求有效值"
ssh_fixture_admin ops
run_strict ssh_auth_is_hardened
grep -Fxq -- '-T -C user=ops,host=localhost,addr=127.0.0.1' "${SSH_FIXTURE_ROOT}/sshd.log" ||
  fail "${case_label}：判定没按管理用户求 sshd -T：$(cat "${SSH_FIXTURE_ROOT}/sshd.log")"
echo "通过：两个脚本共用一份 ssh_auth_is_hardened，非 root 管理用户下 no 算已加固、yes 不算（第 9 题）。"

# --- 第 8 题：加固只收紧不放宽 ------------------------------------------------------------------
new_case "非 root、镜像是 no"
ssh_fixture_admin ops
ssh_fixture_key ops
ssh_fixture_main_config "PermitRootLogin no"
ssh_fixture_mode service
expect_ok harden_ssh_auth
assert_auth_dropin_core
if grep -Eiq '^[[:space:]]*PermitRootLogin' "${SSH_AUTH_DROPIN_PATH}"; then
  fail "${case_label}：镜像已经是 no 还写了 PermitRootLogin"
fi
[[ -r "${SSH_AUTH_TRANSACTION_PATH}" ]] || fail "${case_label}：自检在 PermitRootLogin no 的机器上没过"
grep -Fq 'ssh -p 62222 ops@203.0.113.10' "${out}" || fail "${case_label}：公网连接提示没换成管理用户：$(cat "${out}")"
grep -Fq 'ssh ops@10.20.0.1' "${out}" || fail "${case_label}：AWG 连接提示没换成管理用户"
if grep -Fq 'root@' "${out}"; then fail "${case_label}：提示里还有 root@"; fi
grep -Fq 'moonsage-server ssh confirm-ssh-auth --yes' "${out}" || fail "${case_label}：确认命令没换成 moonsage-server"
expect_ok confirm_ssh_auth --yes

new_case "非 root、镜像是 yes"
ssh_fixture_admin ops
ssh_fixture_key ops
ssh_fixture_main_config "PermitRootLogin yes"
expect_ok harden_ssh_auth
assert_auth_dropin_core
grep -Fxq 'PermitRootLogin prohibit-password' "${SSH_AUTH_DROPIN_PATH}" || fail "${case_label}：镜像是 yes 没收紧"

new_case "非 root、镜像是 no、留着我们旧的 30 文件"
ssh_fixture_admin ops
ssh_fixture_key ops
ssh_fixture_main_config "PermitRootLogin no"
printf '%s\n' 'PubkeyAuthentication yes' 'PasswordAuthentication no' 'PermitRootLogin prohibit-password' > "${SSH_AUTH_DROPIN_PATH}"
expect_ok harden_ssh_auth
if grep -Eiq '^[[:space:]]*PermitRootLogin' "${SSH_AUTH_DROPIN_PATH}"; then
  fail "${case_label}：按我们自己的旧文件算有效值，把镜像的 no 放宽了"
fi

new_case "root 管理用户照旧"
ssh_fixture_key root
expect_ok harden_ssh_auth
assert_auth_dropin_core
grep -Fxq 'PermitRootLogin prohibit-password' "${SSH_AUTH_DROPIN_PATH}" || fail "${case_label}：root 管理用户没写 prohibit-password"
grep -Fq 'root@203.0.113.10' "${out}" || fail "${case_label}：root 管理用户的提示不对：$(cat "${out}")"
echo "通过：加固只收紧不放宽，非 root 管理用户下不碰镜像的 PermitRootLogin no（第 8 题）。"

# 查的是管理用户的钥匙文件。
new_case "只有 root 有钥匙"
ssh_fixture_admin ops
ssh_fixture_key root
ssh_fixture_main_config "PermitRootLogin no"
expect_fail harden_ssh_auth
grep -Fq 'ops' "${out}" || fail "${case_label}：拒绝时没说是管理用户 ops 没钥匙：$(cat "${out}")"
[[ ! -e "${SSH_AUTH_DROPIN_PATH}" && ! -e "${SSH_AUTH_TRANSACTION_PATH}" ]] || fail "${case_label}：没钥匙还写了加固"

new_case "自定义 AuthorizedKeysFile"
ssh_fixture_admin ops
ssh_fixture_key ops .ssh/keys_custom
ssh_fixture_main_config "PermitRootLogin no" "AuthorizedKeysFile .ssh/keys_custom"
expect_ok ssh_auth_plan
grep -Fq 'ops' "${out}" || fail "${case_label}：加固计划没写管理用户：$(cat "${out}")"
if grep -Fq 'root 公钥' "${out}"; then fail "${case_label}：加固计划还在数 root 的钥匙"; fi
expect_ok harden_ssh_auth
grep -Fq -- '-C user=ops,host=localhost,addr=127.0.0.1' "${SSH_FIXTURE_ROOT}/sshd.log" ||
  fail "${case_label}：钥匙路径没按管理用户求 sshd -T"
echo "通过：钥匙检查跟着管理用户和 authorizedkeysfile 走（第 8 题）。"

# 排在前面的文件抢先：撤回、报出关键字和文件名，不动别人的文件，不重载。
new_case "10-cloud.conf 抢先"
ssh_fixture_admin ops
ssh_fixture_key ops
ssh_fixture_main_config "PermitRootLogin no"
printf 'PasswordAuthentication yes\n' > "${SSHD_CONFIG_DIR}/10-cloud.conf"
: > "${SSH_FIXTURE_ROOT}/systemctl.log"
expect_fail harden_ssh_auth
grep -Fq '10-cloud.conf' "${out}" || fail "${case_label}：没报出抢先的文件：$(cat "${out}")"
grep -Fiq 'PasswordAuthentication' "${out}" || fail "${case_label}：没报出对不上的关键字：$(cat "${out}")"
[[ ! -e "${SSH_AUTH_DROPIN_PATH}" ]] || fail "${case_label}：对不上还留着刚写的加固文件"
[[ ! -e "${SSH_AUTH_TRANSACTION_PATH}" ]] || fail "${case_label}：撤回后事务没清"
[[ "$(cat "${SSHD_CONFIG_DIR}/10-cloud.conf")" == 'PasswordAuthentication yes' ]] || fail "${case_label}：改了别人的文件"
if grep -Eq '^(reload|restart) ssh' "${SSH_FIXTURE_ROOT}/systemctl.log"; then
  fail "${case_label}：核对没过还重载了 SSH"
fi

new_case "without-password 和 prohibit-password 算同一个"
ssh_fixture_key root
printf 'PermitRootLogin without-password\n' > "${SSHD_CONFIG_DIR}/10-cloud.conf"
expect_ok harden_ssh_auth

new_case "root 匹配块覆盖登录策略"
ssh_fixture_admin ops
ssh_fixture_key ops
ssh_fixture_main_config "PermitRootLogin no"
touch "${SSH_FIXTURE_ROOT}/sshd-root-policy-yes"
expect_fail harden_ssh_auth
[[ ! -e "${SSH_AUTH_DROPIN_PATH}" && ! -e "${SSH_AUTH_TRANSACTION_PATH}" ]] ||
  fail "${case_label}：root 策略未能收紧仍留下了加固文件或事务"
if grep -Eq '^(reload|restart) ssh' "${SSH_FIXTURE_ROOT}/systemctl.log"; then
  fail "${case_label}：校验没过还重载了 SSH"
fi
echo "通过：抢先的文件被报出来并撤回，prohibit-password 和 without-password 不误报（第 8 题）。"

# --- 第 11 题：ssh.socket 在跑就算 SSH 在跑 -----------------------------------------------------
new_case "socket 激活下加固"
ssh_fixture_admin ops
ssh_fixture_key ops
ssh_fixture_main_config "PermitRootLogin no"
ssh_fixture_mode socket
: > "${SSH_FIXTURE_ROOT}/systemctl.log"
expect_ok harden_ssh_auth
grep -Fxq 'restart ssh.socket' "${SSH_FIXTURE_ROOT}/systemctl.log" || fail "${case_label}：没按 ssh.socket 生效"
if grep -Fxq 'reload ssh.service' "${SSH_FIXTURE_ROOT}/systemctl.log"; then fail "${case_label}：还在 reload ssh.service"; fi
echo "通过：ssh.service 没在跑、ssh.socket 在跑时加固的前置检查通过（第 11 题）。"

# --- 不是 root 跑：提示用 sudo moonsage-server ------------------------------------------------
copy_dir="$(mktemp -d)"
trap 'rm -rf -- "${test_dir}" "${copy_dir}"' EXIT
chmod 755 "${copy_dir}"
mkdir -p -- "${copy_dir}/lib"
cp -- "${REPO_DIR}/debian_security_manager.sh" "${REPO_DIR}/debian_firewall_manager.sh" \
  "${REPO_DIR}/debian_mosh_manager.sh" "${copy_dir}/"
cp -- "${REPO_DIR}"/lib/*.sh "${copy_dir}/lib/"
chmod -R a+rX "${copy_dir}"
for pair in "debian_security_manager.sh ssh-plan ssh" "debian_firewall_manager.sh plan firewall" \
  "debian_mosh_manager.sh status mosh"; do
  read -r script command group <<< "${pair}"
  set +e
  nobody_out="$(runuser -u nobody -- env -u SERVER_KIT_TESTING bash "${copy_dir}/${script}" "${command}" 2>&1)"
  nobody_rc=$?
  set -e
  [[ "${nobody_rc}" != 0 ]] || fail "不是 root 跑 ${script} ${command} 退出 0"
  grep -Fq "sudo moonsage-server ${group}" <<< "${nobody_out}" ||
    fail "不是 root 跑 ${script} 没提示用 sudo moonsage-server ${group}：${nobody_out}"
done
echo "通过：不是 root 跑三个脚本时提示用 sudo moonsage-server。"
