#!/usr/bin/env bash
# 第四节验收 13：非交互初始化（方案 3.3）。
# moonsage-server init（= server-kit init → init_management "$@"）认 --yes --owner --password-file --web-port
# --public-ip --awg-port --awg-backup-port --ssh-user --no-high-risk-writes --allow-secure-boot。
# 「有没有终端」看 SERVER_KIT_TTY（默认 /dev/tty）打不打得开，不看标准输入。密码文件要 root 所有、600，
# 由 server-kit 以 root 读、经标准输入交给 bootstrap_owner --password-stdin；随机密码 24 个字符，只写到终端，
# 不进标准输出、日志、配置、进程参数和环境变量。没终端又没给密码：拒绝。拒绝都发生在装 AWG 之前。
# --public-ip、--awg-port、--awg-backup-port 照 AWG_PUBLIC_IP、AWG_PRIMARY_PORT、AWG_BACKUP_PORT1 交给 amneziawg-setup.sh，
# --public-ip 同时写进 management.conf 的 PUBLIC_IPV4。

set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
REPO_DIR="$(cd "${SCRIPT_DIR}/.." && pwd)"
# shellcheck source=tests/lib/server_init_fixture.sh
source "${SCRIPT_DIR}/lib/server_init_fixture.sh"

# 密码只许出现在这几处：密码文件本身、假 bootstrap_owner 收到的标准输入、终端。别处（输出、参数记录、环境记录、
# 配置、渲染出的单元、AWG 记录）一处都不许有
password_leaks() {
  local secret="$1"
  grep -rlF -- "${secret}" "${test_dir}" |
    grep -vxF -e "${password_file}" -e "${FAKE_BOOTSTRAP_STDIN}" -e "${SERVER_KIT_TTY}" || true
}

bootstrap_call() {
  grep -F 'bootstrap_owner' "${FAKE_RUNUSER_ARGV}" || true
}

# 1. --yes 加密码文件，标准输入是管道，终端里预先放着「回答」：一个都不读，用默认值
fresh_host
printf 'evil-owner\n9999\n' > "${SERVER_KIT_TTY}"
cp -- "${SERVER_KIT_TTY}" "${test_dir}/tty.before"
run_sk_piped init_management --yes --password-file "${password_file}"
expect_ok "--yes 带密码文件初始化失败"
cmp -s "${SERVER_KIT_TTY}" "${test_dir}/tty.before" || fail "--yes 带密码文件时还读写了终端"
[[ "$(config_value MANAGEMENT_OWNER)" == admin ]] || fail "--yes 没给 --owner 时管理员不是 admin：$(config_value MANAGEMENT_OWNER)"
[[ "$(config_value MANAGEMENT_PORT)" == 9080 ]] || fail "--yes 没给 --web-port 时端口不是默认 9080：$(config_value MANAGEMENT_PORT)"
call="$(bootstrap_call)"
grep -Fq -- '--password-stdin' <<< "${call}" || fail "bootstrap_owner 没有带 --password-stdin：${call}"
grep -Fq -- '--username admin' <<< "${call}" || fail "bootstrap_owner 的用户名不对：${call}"
[[ "$(head -n 1 "${FAKE_BOOTSTRAP_STDIN}")" == "${file_password}" ]] ||
  fail "bootstrap_owner 的标准输入收到的不是密码文件里的密码"
leaks="$(password_leaks "${file_password}")"
[[ -z "${leaks}" ]] || fail "密码文件里的密码漏到了：${leaks}"
grep -Fxq "stdin=/dev/null" "${FAKE_AWG_LOG}" || fail "--yes 时 AWG 安装的标准输入没有接 /dev/null（会去问问题）：$(cat "${FAKE_AWG_LOG}")"
# 收尾提示写对外入口（方案 3.1）
for hint in 'moonsage-server recovery' 'moonsage-server approve --yes'; do
  grep -Fq -- "${hint}" "${sk_out}" || fail "初始化收尾提示缺少：${hint}"
done
grep -Eq '(^|[[:space:]])server-kit (recovery|approve)' "${sk_out}" && fail "初始化收尾提示还在叫人敲 server-kit"
grep -Fq 'debian_firewall_manager.sh apply' "${sk_out}" && fail "初始化提示还在叫人敲 debian_firewall_manager.sh"

# 2. --yes 没给密码文件、终端打得开：随机 24 个字符，只写到终端
fresh_host
run_sk_piped init_management --yes
expect_ok "--yes 有终端没给密码时初始化失败"
generated="$(head -n 1 "${FAKE_BOOTSTRAP_STDIN}")"
[[ "${#generated}" == 24 && "${generated}" =~ ^[[:graph:]]+$ ]] || fail "随机管理密码不是 24 个可见字符：长度 ${#generated}"
grep -Fq -- "${generated}" "${SERVER_KIT_TTY}" || fail "随机管理密码没有写到终端"
leaks="$(password_leaks "${generated}")"
[[ -z "${leaks}" ]] || fail "随机管理密码漏到了终端以外：${leaks}"
grep -Fq -- '--password-stdin' <<< "$(bootstrap_call)" || fail "随机密码没有经标准输入交给 bootstrap_owner"

# 3. 管理员早就有了（重跑）：bootstrap_owner 说没改密码，终端上就不该出现这次生成的那串
installed_host "${old_config_lines[@]}"
run_sk_piped init_management --yes
expect_ok "重跑初始化失败"
unused="$(head -n 1 "${FAKE_BOOTSTRAP_STDIN}" 2>/dev/null || true)"
[[ -z "${unused}" ]] || ! grep -Fq -- "${unused}" "${SERVER_KIT_TTY}" ||
  fail "管理员已存在、密码没改，终端上却打出了一个新密码"

# 4. 终端打不开、没给密码文件：拒绝，要求 --password-file
fresh_host
SERVER_KIT_TTY="${test_dir}/没有这个目录/tty" run_sk_piped init_management --yes
expect_refused "没有终端也没给密码文件"
grep -Fq -- '--password-file' "${sk_out}" || fail "没有终端时拒绝却没有说要 --password-file：$(cat "${sk_out}")"
awg_not_touched "没有终端也没给密码文件"
[[ -z "$(bootstrap_call)" ]] || fail "没有终端也没给密码文件，还是去建了管理员"

# 5. 没带 --yes、没有终端：拒绝并列出非交互参数
fresh_host
SERVER_KIT_TTY="${test_dir}/没有这个目录/tty" run_sk_piped init_management --owner admin
expect_refused "没带 --yes 又没有终端"
for option in --yes --password-file --owner --web-port --public-ip --awg-port --awg-backup-port --ssh-user --no-high-risk-writes; do
  grep -Fq -- "${option}" "${sk_out}" || fail "没有终端时的报错没有列出 ${option}"
done
awg_not_touched "没带 --yes 又没有终端"

# 6. 密码文件不合格：属主不是 root、权限不是 600、不存在
check_bad_password_file() {
  local label="$1"
  run_sk_piped init_management --yes --password-file "${password_file}"
  expect_refused "${label}"
  awg_not_touched "${label}"
  [[ -z "$(bootstrap_call)" ]] || fail "${label}，还是去建了管理员"
}
fresh_host
chown 4242:4242 "${password_file}"
check_bad_password_file "密码文件属主不是 root"
fresh_host
chmod 644 "${password_file}"
check_bad_password_file "密码文件权限 644"
fresh_host
chmod 640 "${password_file}"
check_bad_password_file "密码文件权限 640"
fresh_host
rm -f -- "${password_file}"
check_bad_password_file "密码文件不存在"

# 7. /dev/tty 打得开、标准输入是管道、没带 --yes 但值都给了：不问，照常生成密码只写到终端；
#    公网地址和两个入口交给 AWG，公网地址写进 PUBLIC_IPV4
fresh_host
run_sk_piped init_management --owner ops --web-port 9191 --public-ip 34.117.59.81 --awg-port 443 --awg-backup-port 8443
expect_ok "有终端、值都给了的初始化失败"
[[ "$(config_value MANAGEMENT_OWNER)" == ops && "$(config_value MANAGEMENT_PORT)" == 9191 ]] ||
  fail "给了的 --owner、--web-port 没有用上：$(config_value MANAGEMENT_OWNER) $(config_value MANAGEMENT_PORT)"
generated="$(head -n 1 "${FAKE_BOOTSTRAP_STDIN}")"
[[ "${#generated}" == 24 ]] || fail "标准输入是管道、有终端时没有生成随机密码"
grep -Fq -- "${generated}" "${SERVER_KIT_TTY}" || fail "标准输入是管道时随机密码没有写到终端"
leaks="$(password_leaks "${generated}")"
[[ -z "${leaks}" ]] || fail "标准输入是管道时随机密码漏到了终端以外：${leaks}"
for expected in AWG_PUBLIC_IP=34.117.59.81 AWG_PRIMARY_PORT=443 AWG_BACKUP_PORT1=8443; do
  grep -Fxq "${expected}" "${FAKE_AWG_LOG}" || fail "AWG 安装没有收到 ${expected}：$(cat "${FAKE_AWG_LOG}")"
done
[[ "$(config_value PUBLIC_IPV4)" == 34.117.59.81 ]] || fail "--public-ip 没有写进 PUBLIC_IPV4"

# 没给 --public-ip：不写 PUBLIC_IPV4（交给自动解析）
fresh_host
run_sk_piped init_management --yes --password-file "${password_file}"
expect_ok "不给 --public-ip 的初始化失败"
[[ -z "$(config_value PUBLIC_IPV4)" ]] || fail "没给 --public-ip 却写了 PUBLIC_IPV4=$(config_value PUBLIC_IPV4)"

# 8. 参数不对：不认识的参数、地址不是 IPv4、端口不在 1024–65535。都在装 AWG 之前拒绝
for bad in "--bogus" "--public-ip 300.1.1.1" "--public-ip example.com" "--web-port 80" "--web-port 不是数字" "--owner"; do
  fresh_host
  # shellcheck disable=SC2086
  run_sk_piped init_management --yes --password-file "${password_file}" ${bad}
  expect_refused "参数 ${bad}"
  awg_not_touched "参数 ${bad}"
done

# 9. --allow-secure-boot 交给预检
fresh_host
run_sk_piped init_management --yes --password-file "${password_file}" --allow-secure-boot
expect_ok "带 --allow-secure-boot 的初始化失败"
grep -Fq -- '--allow-secure-boot' "${FAKE_PREFLIGHT_LOG}" || fail "--allow-secure-boot 没有交给预检：$(cat "${FAKE_PREFLIGHT_LOG}")"

# 10. 命令行 server-kit init（moonsage-server init 转过来的就是它）把参数交给 init_management：
#     不认识的参数在动任何东西之前就被点名拒绝
fresh_host
set +e
cli_out="$(bash "${CLI}" init --bogus </dev/null 2>&1)"
cli_rc=$?
set -e
[[ "${cli_rc}" != 0 ]] || fail "server-kit init --bogus 退出 0"
grep -Fq -- '--bogus' <<< "${cli_out}" || fail "server-kit init 没有把参数交给 init_management 解析：${cli_out}"
awg_not_touched "server-kit init --bogus"

echo "通过：--yes 不读终端；密码文件要 root 600，经标准输入交给 bootstrap_owner，不进参数、输出和配置。"
echo "通过：有终端时随机密码只写到终端，没终端又没给密码就拒绝；参数不对在装 AWG 之前拒绝。"
