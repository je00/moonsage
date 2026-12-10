#!/usr/bin/env bash
# 云机 SSH 监听的分阶段切换。
# - 切换中照抄 sshd -T 的全部监听，再加公网口的 0.0.0.0 和 [::]，去重，不写 AddressFamily；最终是 AWG:22 加公网口两行。
# - 三种「不用 IPv6」（没有 /proc/sys/net/ipv6、disable_ipv6=1、别的文件定的 AddressFamily inet）都不写 [::]，
#   照抄来的 [::] 也去掉；有效值 inet 只来自我们自己的旧文件时不算。
# - 生效判据是「写进文件的每一行都在听」；最终核对 sshd -T 的监听要正好等于期望，多出来就停在切换中并报出文件名。
# - ssh.socket 在跑时走 daemon-reload + restart ssh.socket，否则 reload ssh.service；回滚同样。
# - 公网口默认沿用唯一的非 22 口；那个口上只有 systemd 在听时不算被占。
# - NAT：公网地址取自 public-ipv4 助手、只用于提示，不要求在本机网卡上，也不进监听。
# 替身见 tests/lib/ssh_fixture.sh。被测函数照真用法不包在 if/|| 里调（run_strict），set -e 才生效。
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

# 只替掉真机上的等待、定时回滚和端口事实刷新，别的都走真代码。
sleep() { :; }
schedule_rollback() { :; }
cancel_rollback() { :; }
refresh_ports() { :; }
# NAT 云机：网卡上只有 AWG 地址，公网地址不在本机。
address_is_local() { [[ "$1" == 10.20.0.1 ]]; }

run_strict() {
  set +e
  ( set -e; "$@" ) < /dev/null > "${out}" 2>&1
  strict_rc=$?
  set -e
}
run_strict_stdin() {
  __strict_stdin="$1"
  shift
  set +e
  ( set -e; "$@" ) <<< "${__strict_stdin}" > "${out}" 2>&1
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
}
assert_listens() {
  __expected="$(printf '%s\n' "$@" | LC_ALL=C sort)"
  __actual="$(ssh_fixture_dropin_listens)"
  [[ "${__actual}" == "${__expected}" ]] ||
    fail "${case_label}：监听文件不对。期望：${__expected//$'\n'/ }；实际：${__actual//$'\n'/ }"
  if grep -Eiq '^[[:space:]]*AddressFamily' "${SSH_DROPIN_PATH}"; then
    fail "${case_label}：监听文件还写着 AddressFamily"
  fi
}
security_field() {
  python3 -c 'import json,sys; print(json.dumps(json.load(open(sys.argv[1]))["ssh"].get(sys.argv[2])))' \
    "${SECURITY_CONFIG_PATH}" "$1"
}
transaction_field() {
  python3 -c 'import json,sys; print(json.load(open(sys.argv[1]))[sys.argv[2]])' "${SSH_TRANSACTION_PATH}" "$1"
}
assert_log() {
  grep -Fxq -- "$2" "${SSH_FIXTURE_ROOT}/$1" || fail "${case_label}：$1 里没有「$2」：$(tr '\n' ';' < "${SSH_FIXTURE_ROOT}/$1")"
}
refute_log() {
  if grep -Fxq -- "$2" "${SSH_FIXTURE_ROOT}/$1"; then
    fail "${case_label}：$1 里不该有「$2」"
  fi
}

# --- 第 6 题：切换中照抄全部现有监听 -----------------------------------------------------------
new_case "只有 22"
expect_ok write_ssh_dropin staged 203.0.113.10 62222 10.20.0.1
assert_listens '[::]:22' 0.0.0.0:22 0.0.0.0:62222 '[::]:62222'

new_case "22 加 2222"
ssh_fixture_main_config "Port 22" "Port 2222"
expect_ok write_ssh_dropin staged 203.0.113.10 62222 10.20.0.1
assert_listens '[::]:22' 0.0.0.0:22 '[::]:2222' 0.0.0.0:2222 0.0.0.0:62222 '[::]:62222'

new_case "只有 2222"
ssh_fixture_main_config "Port 2222"
expect_ok write_ssh_dropin staged 203.0.113.10 62222 10.20.0.1
assert_listens '[::]:2222' 0.0.0.0:2222 0.0.0.0:62222 '[::]:62222'

new_case "带 IPv6 的显式监听"
ssh_fixture_main_config "ListenAddress 0.0.0.0:22" "ListenAddress [2001:db8::5]:22"
expect_ok write_ssh_dropin staged 203.0.113.10 62222 10.20.0.1
assert_listens 0.0.0.0:22 '[2001:db8::5]:22' 0.0.0.0:62222 '[::]:62222'

new_case "显式地址不带端口"
ssh_fixture_main_config "Port 2200" "ListenAddress 192.0.2.10"
expect_ok write_ssh_dropin staged 203.0.113.10 62222 10.20.0.1
assert_listens 192.0.2.10:2200 0.0.0.0:62222 '[::]:62222'

new_case "沿用已有口不重复"
ssh_fixture_main_config "Port 22" "Port 2222"
expect_ok write_ssh_dropin staged 203.0.113.10 2222 10.20.0.1
assert_listens '[::]:22' 0.0.0.0:22 '[::]:2222' 0.0.0.0:2222

new_case "最终"
expect_ok write_ssh_dropin final 203.0.113.10 62222 10.20.0.1
assert_listens 10.20.0.1:22 0.0.0.0:62222 '[::]:62222'
echo "通过：切换中照抄 sshd -T 的全部监听并去重，最终只留 AWG:22 和公网口两行（第 6 题）。"

# 三种不用 IPv6：切换中和最终都不写 [::]，照抄来的 [::]:22 也去掉。
for no_ipv6 in "没有 /proc/sys/net/ipv6" "disable_ipv6 是 1" "主配置 AddressFamily inet"; do
  new_case "${no_ipv6}"
  case "${no_ipv6}" in
    没有*) rm -rf -- "${IPV6_SYSCTL_DIR}" ;;
    disable*) printf '1\n' > "${IPV6_SYSCTL_DIR}/conf/all/disable_ipv6" ;;
    *) ssh_fixture_main_config "AddressFamily inet" ;;
  esac
  expect_ok write_ssh_dropin staged 203.0.113.10 62222 10.20.0.1
  assert_listens 0.0.0.0:22 0.0.0.0:62222
  expect_ok write_ssh_dropin final 203.0.113.10 62222 10.20.0.1
  assert_listens 10.20.0.1:22 0.0.0.0:62222
done

new_case "inet 只来自我们自己的旧文件"
printf '%s\n' '# 旧版 debian_security_manager.sh 写的' 'AddressFamily inet' 'ListenAddress 10.20.0.1:22' \
  'ListenAddress 0.0.0.0:62222' > "${SSH_DROPIN_PATH}"
expect_ok write_ssh_dropin staged 203.0.113.10 62222 10.20.0.1
assert_listens 10.20.0.1:22 0.0.0.0:62222 '[::]:62222'
printf '%s\n' 'AddressFamily inet' 'ListenAddress 10.20.0.1:22' 'ListenAddress 0.0.0.0:62222' > "${SSH_DROPIN_PATH}"
expect_ok write_ssh_dropin final 203.0.113.10 62222 10.20.0.1
assert_listens 10.20.0.1:22 0.0.0.0:62222 '[::]:62222'
echo "通过：三种不用 IPv6 的情况都不写 [::]；我们自己旧文件里的 inet 不算（第 6 题）。"

# --- 第 6 题：生效判据、最终核对、security.json ------------------------------------------------
new_case "只有 2222 的机器整条切换"
ssh_fixture_main_config "Port 2222"
sed -i 's/^AWG_IFACE=.*/AWG_IFACE=awg7/' "${AWG_STATE_PATH}"
ssh_fixture_mode service
expect_ok install_ssh 203.0.113.10 62222
[[ -r "${SSH_TRANSACTION_PATH}" ]] || fail "${case_label}：没有 0.0.0.0:22 就回滚了"
assert_listens '[::]:2222' 0.0.0.0:2222 0.0.0.0:62222 '[::]:62222'
grep -Fq 'ssh -p 62222 root@203.0.113.10' "${out}" || fail "${case_label}：提示里没有连接命令：$(cat "${out}")"
grep -Fq 'moonsage-server ssh confirm-ssh --yes' "${out}" || fail "${case_label}：确认命令没换成 moonsage-server"
grep -Fq '云防火墙' "${out}" || fail "${case_label}：没提醒先在云防火墙放行新端口"
if grep -Fq "bash ${SCRIPT_PATH}" "${out}"; then fail "${case_label}：提示里还是 bash 脚本路径"; fi
expect_ok confirm_ssh --yes
assert_listens 10.20.0.1:22 0.0.0.0:62222 '[::]:62222'
[[ ! -e "${SSH_TRANSACTION_PATH}" ]] || fail "${case_label}：确认后事务没清"
assert_log firewall.log 'apply --yes'
assert_log firewall.log 'confirm --yes'
[[ "$(security_field public_bind_addresses)" == '["0.0.0.0", "::"]' ]] ||
  fail "${case_label}：security.json 的 public_bind_addresses 是 $(security_field public_bind_addresses)"
[[ "$(security_field address_family)" == '"any"' ]] || fail "${case_label}：address_family 是 $(security_field address_family)"
[[ "$(security_field public_address)" == '"203.0.113.10"' ]] || fail "${case_label}：public_address 不对"
grep -Fq 'awg-quick@awg7.service' "${SSH_ORDERING_PATH}" || fail "${case_label}：SSH 启动顺序没跟着 AWG_IFACE"
if grep -Fq 'awg-quick@awg0' "${SSH_ORDERING_PATH}"; then fail "${case_label}：SSH 启动顺序还写死 awg0"; fi
# 公网地址不在本机网卡上也能校准元数据（NAT）
write_security_config staged 203.0.113.10 62222 10.20.0.1
expect_ok reconcile_ssh_security
[[ "$(security_field status)" == '"active"' ]] || fail "${case_label}：NAT 上校准没把状态改回 active"
[[ "$(security_field public_bind_addresses)" == '["0.0.0.0", "::"]' ]] || fail "${case_label}：校准丢了 [::]"

new_case "缺失 AWG SSH 监听"
printf '%s\n' 'ListenAddress 0.0.0.0:62222' > "${SSH_DROPIN_PATH}"
ssh_fixture_mode service
write_security_config staged 203.0.113.10 62222 10.20.0.1
expect_fail reconcile_ssh_security
expect_fail repair_ssh_listeners
[[ "$(security_field status)" == '"staged"' ]] || fail "${case_label}：把缺少 AWG 监听的配置标成了 active"

new_case "其他配置写了 AWG 地址但绑定失败"
printf '%s\n' 'ListenAddress 0.0.0.0:62222' > "${SSH_DROPIN_PATH}"
ssh_fixture_main_config "ListenAddress 10.20.0.1:22"
printf '%s\n' '10.20.0.1:22' > "${SSH_FIXTURE_ROOT}/bind-fail"
ssh_fixture_mode service
write_security_config staged 203.0.113.10 62222 10.20.0.1
expect_fail reconcile_ssh_security
expect_fail repair_ssh_listeners
[[ "$(security_field status)" == '"staged"' ]] || fail "${case_label}：把绑定失败的配置标成了 active"

new_case "不用 IPv6 的整条切换"
printf '1\n' > "${IPV6_SYSCTL_DIR}/conf/all/disable_ipv6"
ssh_fixture_mode service
expect_ok install_ssh 203.0.113.10 62222
assert_listens 0.0.0.0:22 0.0.0.0:62222
expect_ok confirm_ssh --yes
assert_listens 10.20.0.1:22 0.0.0.0:62222
[[ "$(security_field public_bind_addresses)" == '["0.0.0.0"]' ]] ||
  fail "${case_label}：public_bind_addresses 是 $(security_field public_bind_addresses)"
[[ "$(security_field address_family)" == '"inet"' ]] || fail "${case_label}：address_family 是 $(security_field address_family)"

new_case "别的文件多写了 [::]:22"
ssh_fixture_mode service
expect_ok install_ssh 203.0.113.10 62222
cp -- "${SSH_DROPIN_PATH}" "${test_dir}/staged-copy"
printf 'ListenAddress [::]:22\n' > "${SSHD_CONFIG_DIR}/50-extra.conf"
expect_fail confirm_ssh --yes
grep -Fq '50-extra.conf' "${out}" || fail "${case_label}：没报出多写监听的文件：$(cat "${out}")"
cmp -s "${SSH_DROPIN_PATH}" "${test_dir}/staged-copy" || fail "${case_label}：没停在切换中的写法"
[[ -r "${SSH_TRANSACTION_PATH}" ]] || fail "${case_label}：事务被清了，没停在切换中"
grep -Fxq 'ListenAddress [::]:22' "${SSHD_CONFIG_DIR}/50-extra.conf" || fail "${case_label}：替用户改了别人的文件"
refute_log firewall.log 'apply --yes'

new_case "最终后 [::]:22 还在听"
ssh_fixture_mode service
expect_ok install_ssh 203.0.113.10 62222
printf 'LISTEN 0 128 [::]:22 [::]:* users:(("sshd",pid=7,fd=4))\n' > "${SSH_FIXTURE_ROOT}/ss-extra"
expect_fail confirm_ssh --yes
refute_log firewall.log 'apply --yes'
echo "通过：生效判据按写进文件的每一行，最终核对拦住多出来的监听，security.json 记两种绑定（第 6 题）。"

# --- 第 7 题：按 ssh.socket 或 ssh.service 生效，回滚同样 --------------------------------------
new_case "ssh.socket 在跑"
ssh_fixture_mode socket
: > "${SSH_FIXTURE_ROOT}/systemctl.log"
expect_ok install_ssh 203.0.113.10 62222
assert_log systemctl.log 'daemon-reload'
assert_log systemctl.log 'restart ssh.socket'
refute_log systemctl.log 'reload ssh.service'
grep -Fxq '0.0.0.0:62222' "${SSH_FIXTURE_ROOT}/listeners" || fail "${case_label}：新口没开起来"
: > "${SSH_FIXTURE_ROOT}/systemctl.log"
expect_ok rollback_ssh
assert_log systemctl.log 'restart ssh.socket'
refute_log systemctl.log 'reload ssh.service'
[[ ! -e "${SSH_DROPIN_PATH}" ]] || fail "${case_label}：回滚没删掉新建的监听文件"
expect_ok install_ssh 203.0.113.10 62222
expect_ok confirm_ssh --yes
assert_listens 10.20.0.1:22 0.0.0.0:62222 '[::]:62222'

new_case "经典 ssh.service"
ssh_fixture_mode service
: > "${SSH_FIXTURE_ROOT}/systemctl.log"
expect_ok install_ssh 203.0.113.10 62222
assert_log systemctl.log 'reload ssh.service'
refute_log systemctl.log 'restart ssh.socket'
: > "${SSH_FIXTURE_ROOT}/systemctl.log"
expect_ok rollback_ssh
assert_log systemctl.log 'reload ssh.service'
refute_log systemctl.log 'restart ssh.socket'
echo "通过：ssh.socket 下走 daemon-reload + restart ssh.socket，经典下走 reload ssh.service，回滚同样（第 7 题）。"

# --- 第 11 题：沿用已有非 22 口、systemd 在听不算被占 -----------------------------------------
new_case "沿用 2222（socket 激活）"
ssh_fixture_main_config "Port 22" "Port 2222"
ssh_fixture_mode socket
expect_ok ssh_plan
grep -Fq '公网：203.0.113.10:2222' "${out}" || fail "${case_label}：计划没沿用 2222：$(cat "${out}")"
run_strict_stdin '' install_ssh 203.0.113.10
[[ "${strict_rc}" == 0 ]] || fail "${case_label}：install-ssh 退出 ${strict_rc}：$(cat "${out}")"
if grep -Fq '已被其他程序占用' "${out}"; then fail "${case_label}：把 systemd 的 SSH 监听当成别的程序"; fi
[[ "$(transaction_field public_port)" == 2222 ]] || fail "${case_label}：默认口没沿用 2222"
assert_listens '[::]:22' 0.0.0.0:22 '[::]:2222' 0.0.0.0:2222

new_case "别的程序占口"
ssh_fixture_mode socket
printf '%s\n' 'LISTEN 0 511 0.0.0.0:2223 0.0.0.0:* users:(("nginx",pid=9,fd=6))' \
  'LISTEN 0 4096 0.0.0.0:2224 0.0.0.0:* users:(("systemd",pid=1,fd=60))' > "${SSH_FIXTURE_ROOT}/ss-extra"
for port in 2223 2224; do
  expect_fail install_ssh 203.0.113.10 "${port}"
  grep -Fq '已被其他程序占用' "${out}" || fail "${case_label}：${port} 被占没报出来：$(cat "${out}")"
done
[[ ! -e "${SSH_DROPIN_PATH}" ]] || fail "${case_label}：端口被占还写了监听文件"
echo "通过：默认沿用唯一的非 22 口，systemd 名下的 SSH 监听不算被占，别的程序和别的套接字照样拒（第 11 题）。"

# --- 2.1：NAT 上公网地址只用于提示 ------------------------------------------------------------
new_case "NAT 公网地址"
printf '198.51.100.7\n' > "${SSH_FIXTURE_ROOT}/public-ipv4"
ssh_fixture_mode service
expect_ok ssh_plan
grep -Fq '公网：198.51.100.7:62222' "${out}" || fail "${case_label}：计划没用助手给的公网地址：$(cat "${out}")"
grep -Fq '地址族：IPv4 和 IPv6' "${out}" || fail "${case_label}：双栈机器的地址族没写对：$(cat "${out}")"
expect_ok install_ssh "" 62222
grep -Fq 'root@198.51.100.7' "${out}" || fail "${case_label}：连接提示没用公网地址：$(cat "${out}")"
if grep -Fq '198.51.100.7' "${SSH_DROPIN_PATH}"; then fail "${case_label}：公网地址进了监听"; fi
[[ "$(transaction_field public_ip)" == 198.51.100.7 ]] || fail "${case_label}：事务里的公网地址不对"
grep -Fxq 'public-ipv4' "${SSH_FIXTURE_ROOT}/public-endpoint.log" || fail "${case_label}：没调 public-ipv4 助手"
printf '1\n' > "${IPV6_SYSCTL_DIR}/conf/all/disable_ipv6"
expect_ok ssh_plan
grep -Fq '地址族：仅 IPv4' "${out}" || fail "${case_label}：不用 IPv6 时地址族没写仅 IPv4：$(cat "${out}")"

new_case "拿不到公网地址"
rm -f -- "${SSH_FIXTURE_ROOT}/public-ipv4"
ssh_fixture_mode service
expect_fail install_ssh "" 62222
[[ ! -e "${SSH_DROPIN_PATH}" && ! -e "${SSH_TRANSACTION_PATH}" ]] || fail "${case_label}：拿不到地址还动了 SSH"
echo "通过：公网地址取自 public-ipv4 助手、不要求在本机网卡上，只进提示不进监听（2.1）。"
