#!/usr/bin/env bash
# 第四节验收 14：单元渲染和 management.conf（方案 3.4、2.2「定下来的时机」「面板管公钥」）。
# HIGH_RISK_WRITES：全新初始化写 1，带 --no-high-risk-writes 写 0；已初始化的机器重跑保持原值（文件里没有这个键当 0），
# 只有带 --no-high-risk-writes 才改 0；更新时缺键写 0 并落盘。agent 单元按它渲染
# Environment=SERVER_KIT_HIGH_RISK_WRITES=@HIGH_RISK_WRITES@，所以初始化要先写配置再渲染单元。
# SSH_ADMIN_USER：--ssh-user 优先，否则 SUDO_USER（非空且不是 root），否则 root；重跑初始化没给 --ssh-user 时沿用文件里的；
# 要用户存在、有登录 shell，不是 root 时 sudo -l -U <用户> <命令目录>/moonsage-server 返回 0；更新时没这个键当 root。
# agent 单元 ReadWritePaths 是管理用户家目录（getent passwd 给的）下的 .ssh；这个目录属主是该用户、700、不能是软链。
# save_web_config 重写管理键时保留文件里别的键；文件 root 600。

set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
REPO_DIR="$(cd "${SCRIPT_DIR}/.." && pwd)"
# shellcheck source=tests/lib/server_init_fixture.sh
source "${SCRIPT_DIR}/lib/server_init_fixture.sh"

high_risk_line() {
  grep -E '^Environment=SERVER_KIT_HIGH_RISK_WRITES=' "${SYSTEMD_DIR}/server-kit-agent.service" || true
}

expect_high_risk() {
  local expected="$1" label="$2"
  [[ "$(config_value HIGH_RISK_WRITES)" == "${expected}" ]] ||
    fail "${label}：management.conf 的 HIGH_RISK_WRITES 应为 ${expected}，实际「$(config_value HIGH_RISK_WRITES)」"
  [[ "$(high_risk_line)" == "Environment=SERVER_KIT_HIGH_RISK_WRITES=${expected}" ]] ||
    fail "${label}：agent 单元应渲染成 SERVER_KIT_HIGH_RISK_WRITES=${expected}，实际「$(high_risk_line)」"
}

expect_ssh_admin() {
  local user="$1" home="$2" uid="$3" label="$4"
  [[ "$(config_value SSH_ADMIN_USER)" == "${user}" ]] ||
    fail "${label}：SSH_ADMIN_USER 应为 ${user}，实际「$(config_value SSH_ADMIN_USER)」"
  grep -Fxq "ReadWritePaths=${home}/.ssh /var/lib/server-kit-agent" "${SYSTEMD_DIR}/server-kit-agent.service" ||
    fail "${label}：agent 单元的 ReadWritePaths 没有跟着管理用户 ${user}：$(grep ReadWritePaths "${SYSTEMD_DIR}/server-kit-agent.service")"
  [[ -d "${home}/.ssh" && ! -L "${home}/.ssh" ]] || fail "${label}：没有建 ${user} 的 .ssh 目录"
  [[ "$(stat -c '%u %a' "${home}/.ssh")" == "${uid} 700" ]] ||
    fail "${label}：${user} 的 .ssh 不是属主 ${uid}、700：$(stat -c '%u %a' "${home}/.ssh")"
}

expect_config_private() {
  [[ "$(stat -c '%u %a' "${WEB_CONFIG}")" == "0 600" ]] || fail "$1：management.conf 不是 root 600"
}

# 1. 全新初始化（root 直接跑）：开高风险写入；管理用户 root；单元里没有剩下的占位符
fresh_host
run_sk_piped init_management --yes --password-file "${password_file}"
expect_ok "全新初始化失败"
expect_high_risk 1 "全新初始化"
expect_ssh_admin root "${home_root}" 0 "全新初始化（没有 SUDO_USER）"
expect_config_private "全新初始化"
[[ ! -s "${FAKE_SUDO_LOG}" ]] || fail "管理用户是 root 时不该去查 sudo 授权：$(cat "${FAKE_SUDO_LOG}")"
leftover="$(grep -lE '@[A-Z_]+@' "${SYSTEMD_DIR}"/* || true)"
[[ -z "${leftover}" ]] || fail "渲染出的单元里还有没换掉的占位符：${leftover}"

# 2. 全新初始化带 --no-high-risk-writes：第一次渲染就是 0（先写配置再渲染）
fresh_host
run_sk_piped init_management --yes --password-file "${password_file}" --no-high-risk-writes
expect_ok "带 --no-high-risk-writes 的初始化失败"
expect_high_risk 0 "全新初始化带 --no-high-risk-writes"

# 3. 已有安装（我们自己的生产）：配置里没有这个键，更新后是 0 且写进文件；没有 SSH_ADMIN_USER 当 root；原有键不丢
installed_host "${old_config_lines[@]}"
run_sk /dev/null update_management
expect_ok "已有安装更新失败"
expect_high_risk 0 "已有安装更新"
grep -Eq '^HIGH_RISK_WRITES=0$' "${WEB_CONFIG}" || fail "已有安装更新后 HIGH_RISK_WRITES=0 没有落盘"
grep -Fq "ReadWritePaths=${home_root}/.ssh /var/lib/server-kit-agent" "${SYSTEMD_DIR}/server-kit-agent.service" ||
  fail "已有安装（没有 SSH_ADMIN_USER）更新后 ReadWritePaths 不是 root 的 .ssh"
for line in "${old_config_lines[@]}"; do
  grep -Fxq -- "${line}" "${WEB_CONFIG}" || fail "已有安装更新后丢了：${line}"
done
expect_config_private "已有安装更新"

# 4. 已初始化的机器（开着高风险写入、管理用户 alice、写了公网地址、还有一个别人加的键）：
#    以 bob 的 sudo 重跑初始化、再更新，这些都还在
installed_host "${old_config_lines[@]}" HIGH_RISK_WRITES=1 PUBLIC_IPV4=203.0.113.7 SSH_ADMIN_USER=alice CUSTOM_NOTE=keep
SUDO_USER=bob run_sk_piped init_management --yes --password-file "${password_file}"
expect_ok "重跑初始化失败"
expect_high_risk 1 "重跑初始化"
expect_ssh_admin alice "${home_alice}" 4242 "重跑初始化（SUDO_USER 换成了 bob）"
[[ "$(config_value PUBLIC_IPV4)" == 203.0.113.7 ]] || fail "重跑初始化丢了 PUBLIC_IPV4"
[[ "$(config_value CUSTOM_NOTE)" == keep ]] || fail "重跑初始化丢了文件里别的键"
run_sk /dev/null update_management
expect_ok "重跑初始化后更新失败"
expect_high_risk 1 "重跑初始化后更新"
expect_ssh_admin alice "${home_alice}" 4242 "重跑初始化后更新"
[[ "$(config_value PUBLIC_IPV4)" == 203.0.113.7 ]] || fail "更新丢了 PUBLIC_IPV4"
[[ "$(config_value CUSTOM_NOTE)" == keep ]] || fail "更新丢了文件里别的键"

# 5. HIGH_RISK_WRITES=0 的机器重跑初始化仍是 0；开着的机器带 --no-high-risk-writes 重跑改成 0；
#    没有这个键的已有安装重跑初始化也是 0（不因为重跑就翻开）
installed_host "${old_config_lines[@]}" HIGH_RISK_WRITES=0
run_sk_piped init_management --yes --password-file "${password_file}"
expect_ok "关着高风险写入的机器重跑初始化失败"
expect_high_risk 0 "关着高风险写入的机器重跑初始化"
installed_host "${old_config_lines[@]}" HIGH_RISK_WRITES=1
run_sk_piped init_management --yes --password-file "${password_file}" --no-high-risk-writes
expect_ok "带 --no-high-risk-writes 重跑初始化失败"
expect_high_risk 0 "开着的机器带 --no-high-risk-writes 重跑"
installed_host "${old_config_lines[@]}"
run_sk_piped init_management --yes --password-file "${password_file}"
expect_ok "没有 HIGH_RISK_WRITES 键的机器重跑初始化失败"
expect_high_risk 0 "没有 HIGH_RISK_WRITES 键的已有安装重跑初始化"

# 6. --ssh-user：校验带上命令查 sudo 授权，ReadWritePaths 和 .ssh 跟着走
fresh_host
run_sk_piped init_management --yes --password-file "${password_file}" --ssh-user alice
expect_ok "--ssh-user alice 初始化失败"
expect_ssh_admin alice "${home_alice}" 4242 "--ssh-user alice"
grep -Fxq -- "-l -U alice ${COMMAND_BIN_DIR}/moonsage-server" "${FAKE_SUDO_LOG}" ||
  fail "校验管理用户时没有带上命令查 sudo 授权：$(cat "${FAKE_SUDO_LOG}")"

# 7. 没给 --ssh-user：SUDO_USER 非空且不是 root 就用它；是 root 当 root
fresh_host
SUDO_USER=bob run_sk_piped init_management --yes --password-file "${password_file}"
expect_ok "SUDO_USER=bob 初始化失败"
expect_ssh_admin bob "${home_bob}" 4343 "SUDO_USER=bob"
fresh_host
SUDO_USER=root run_sk_piped init_management --yes --password-file "${password_file}"
expect_ok "SUDO_USER=root 初始化失败"
expect_ssh_admin root "${home_root}" 0 "SUDO_USER=root"
fresh_host
SUDO_USER=bob run_sk_piped init_management --yes --password-file "${password_file}" --ssh-user alice
expect_ok "--ssh-user 和 SUDO_USER 都有时初始化失败"
expect_ssh_admin alice "${home_alice}" 4242 "--ssh-user 优先于 SUDO_USER"

# 8. 管理用户不合格：sudo 授权不含这条命令、没有登录 shell、不存在。在装 AWG、写配置之前拒绝
for bad_user in carol dave nosuchuser; do
  fresh_host
  run_sk_piped init_management --yes --password-file "${password_file}" --ssh-user "${bad_user}"
  expect_refused "管理用户 ${bad_user}"
  awg_not_touched "管理用户 ${bad_user}"
  [[ ! -e "${WEB_CONFIG}" ]] || fail "管理用户 ${bad_user} 不合格，还是写了 management.conf"
  grep -Fq -- "${bad_user}" "${sk_out}" || fail "拒绝管理用户 ${bad_user} 时没有点名：$(cat "${sk_out}")"
done

# 9. 管理用户的 .ssh 是软链：拒绝，不顺着软链改别处的权限
fresh_host
install -d -m 755 "${test_dir}/elsewhere"
ln -s -- "${test_dir}/elsewhere" "${home_alice}/.ssh"
run_sk_piped init_management --yes --password-file "${password_file}" --ssh-user alice
expect_refused "alice 的 .ssh 是软链"
[[ "$(stat -c '%u %a' "${test_dir}/elsewhere")" == "0 755" ]] || fail "顺着软链改了别处目录的属主或权限"

# 10. save_web_config：重写五个管理键，保留别的键，root 600
installed_host 'MANAGEMENT_ENABLED=yes' 'MANAGEMENT_AWG_IP=10.20.0.9' 'MANAGEMENT_PORT=9999' \
  'HIGH_RISK_WRITES=1' 'PUBLIC_IPV4=198.51.100.4' 'SSH_ADMIN_USER=alice' 'CUSTOM_NOTE=keep'
run_sk /dev/null save_web_config 10.20.0.1 9080 home-admin owner
expect_ok "save_web_config 失败"
for expected in MANAGEMENT_ENABLED=yes MANAGEMENT_AWG_IP=10.20.0.1 MANAGEMENT_PORT=9080 MANAGEMENT_ADMIN_PEER=home-admin \
  MANAGEMENT_OWNER=owner HIGH_RISK_WRITES=1 PUBLIC_IPV4=198.51.100.4 SSH_ADMIN_USER=alice CUSTOM_NOTE=keep; do
  [[ "$(grep -c "^${expected%%=*}=" "${WEB_CONFIG}")" == 1 ]] || fail "save_web_config 后 ${expected%%=*} 不是正好一行"
  grep -Fxq -- "${expected}" "${WEB_CONFIG}" || fail "save_web_config 后缺少或改错了：${expected}"
done
expect_config_private "save_web_config"

echo "通过：高风险写入全新开、已有安装和重跑不翻开，--no-high-risk-writes 第一次渲染就是 0。"
echo "通过：重跑初始化和更新保留 management.conf 的新键；SSH 管理用户的选法、校验、ReadWritePaths 和 .ssh 跟着走。"
