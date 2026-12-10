#!/usr/bin/env bash
# 防火墙读取旧 IPv4 规则和双栈规则的兼容性。
# - restore-active、refresh-service、audit-runtime 拿旧写法（tests/lib/firewall_rules_legacy.nft，生产现在的样子）和
#   新写法（tests/lib/render_nft_golden.nft）都取得出公网网卡；换网卡时新加的 DHCPv6 那行跟着换；结构不对照样拒。
# - 恢复单元已经 active 时确认新规则（enable --now 不重跑），再单独跑一次 restore-active（等于重启后），要成功。
# - 前置的加固判定用共用那份：管理用户不是 root、PermitRootLogin no 算已加固，yes 不算。
# - 恢复单元的 Wants/After 跟着 AWG 状态里的 AWG_IFACE；NAT 机器路由源地址是私网也照样出候选规则，地址不进规则。
# 真 nft 的装载在 test_firewall_manager_nft.sh；这里的 nft、systemctl、ip 都是替身，sshd 用 tests/lib/ssh_fixture.sh。
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
REPO_DIR="$(cd "${SCRIPT_DIR}/.." && pwd)"
MANAGER="${REPO_DIR}/debian_firewall_manager.sh"
LEGACY_RULES="${SCRIPT_DIR}/lib/firewall_rules_legacy.nft"
NEW_RULES="${SCRIPT_DIR}/lib/render_nft_golden.nft"
# shellcheck source=tests/lib/ssh_fixture.sh
source "${SCRIPT_DIR}/lib/ssh_fixture.sh"

fail() {
  echo "失败：$*" >&2
  exit 1
}

test_dir="$(mktemp -d)"
trap 'rm -rf -- "${test_dir}"' EXIT
fake="${test_dir}/fake"
mkdir -p -- "${fake}"

cat > "${fake}/nft" <<'BASH'
#!/usr/bin/env bash
printf 'nft %s\n' "$*" >> "${ACTION_LOG}"
case "${1:-}" in
  list) [[ -f "${NFT_STATE}" ]] || exit 1; [[ "${2:-}" != table ]] || cat "${NFT_STATE}" ;;
  --check) grep -Fq 'table inet server_kit_filter' "${3:-/dev/null}" ;;
  --file) cp -- "${2}" "${NFT_STATE}" ;;
  delete) [[ "${2:-}" != table ]] || rm -f -- "${NFT_STATE}" ;;
  *) exit 0 ;;
esac
BASH
cat > "${fake}/systemctl" <<'BASH'
#!/usr/bin/env bash
printf 'systemctl %s\n' "$*" >> "${ACTION_LOG}"
case "${1:-}" in
  is-active)
    case "${*: -1}" in
      nftables.service) exit 1 ;;
      server-kit-firewall.service) [[ -e "${FIREWALL_UNIT_ACTIVE}" ]] ;;
      *) exit 0 ;;
    esac
    ;;
  # oneshot + RemainAfterExit：已经 active 时 enable --now 不重跑 restore-active
  enable) [[ "$*" != *--now* ]] || touch "${FIREWALL_UNIT_ACTIVE}" ;;
  *) exit 0 ;;
esac
BASH
cat > "${fake}/systemd-run" <<'BASH'
#!/usr/bin/env bash
printf 'systemd-run %s\n' "$*" >> "${ACTION_LOG}"
BASH
cat > "${fake}/ip" <<'BASH'
#!/usr/bin/env bash
interface="$(cat "${PUBLIC_INTERFACE_STATE}")"
case "$*" in
  "-4 route show default") echo "default via 10.138.0.1 dev ${interface}" ;;
  "-4 route get 1.1.1.1") echo "1.1.1.1 via 10.138.0.1 dev ${interface} src $(cat "${ROUTE_SOURCE_STATE}")" ;;
  *) exit 1 ;;
esac
BASH
cat > "${fake}/security-manager" <<'BASH'
#!/usr/bin/env bash
case "${1:-}" in
  refresh-ports) exit 0 ;;
  audit-ports) echo "端口审计通过" ;;
  *) exit 1 ;;
esac
BASH
chmod 755 "${fake}"/*

case_count=0
# new_case <名字> <规则样本或空>：一台已经开着防火墙（或还没开）的机器，公网网卡 eth0
new_case() {
  case_label="$1"
  case_count=$((case_count + 1))
  machine="${test_dir}/case-${case_count}"
  ssh_fixture_init "${machine}/ssh"
  ssh_fixture_main_config "PubkeyAuthentication yes" "PasswordAuthentication no" "KbdInteractiveAuthentication no" \
    "AuthenticationMethods publickey" "MaxAuthTries 3"
  mkdir -p -- "${machine}/server-kit" "${machine}/systemd"
  cp -- "${SCRIPT_DIR}/lib/render_nft_ports.json" "${machine}/server-kit/ports.json"
  printf 'AWG_IFACE=awg0\nAWG_SERVER_IP=10.20.0.1\nAWG_SUBNET_CIDR=10.20.0.0/24\n' > "${machine}/awg.conf"
  printf 'eth0\n' > "${machine}/public-interface"
  printf '203.0.113.10\n' > "${machine}/route-source"
  : > "${machine}/actions.log"
  if [[ -n "${2:-}" ]]; then
    cp -- "$2" "${machine}/server-kit/firewall.nft"
    cp -- "$2" "${machine}/nft-state"
    touch "${machine}/firewall-unit-active"
  fi
  common_env=(
    SERVER_KIT_TESTING=1
    SSH_FIXTURE_ROOT="${SSH_FIXTURE_ROOT}"
    SERVER_KIT_DIR="${machine}/server-kit"
    PORTS_PATH="${machine}/server-kit/ports.json"
    CANDIDATE_PATH="${machine}/server-kit/firewall-candidate.nft"
    ACTIVE_RULES_PATH="${machine}/server-kit/firewall.nft"
    TRANSACTION_PATH="${machine}/server-kit/firewall-transaction.json"
    CUSTOM_PORTS_PATH="${machine}/server-kit/custom-ports.json"
    BACKUP_DIR="${machine}/server-kit/backups"
    SERVICE_PATH="${machine}/systemd/server-kit-firewall.service"
    MANAGEMENT_STATE_PATH="${MANAGEMENT_STATE_PATH}"
    SECURITY_MANAGER="${fake}/security-manager"
    NFT_BIN="${fake}/nft"
    SYSTEMCTL_BIN="${fake}/systemctl"
    SYSTEMD_RUN_BIN="${fake}/systemd-run"
    SSHD_BIN="${SSHD_BIN}"
    IP_BIN="${fake}/ip"
    AWG_STATE_PATH="${machine}/awg.conf"
    ROLLBACK_SECONDS=60
    NFT_STATE="${machine}/nft-state"
    ACTION_LOG="${machine}/actions.log"
    FIREWALL_UNIT_ACTIVE="${machine}/firewall-unit-active"
    PUBLIC_INTERFACE_STATE="${machine}/public-interface"
    ROUTE_SOURCE_STATE="${machine}/route-source"
  )
}
# 跑防火墙管理器，输出落在 ${out}，退出码在 ${run_rc}
out="${test_dir}/out"
run_manager() {
  set +e
  env "${common_env[@]}" bash "${MANAGER}" "$@" < /dev/null > "${out}" 2>&1
  run_rc=$?
  set -e
}
expect_ok() {
  run_manager "$@"
  [[ "${run_rc}" == 0 ]] || fail "${case_label}：$* 退出 ${run_rc}：$(cat "${out}")"
}
expect_fail() {
  run_manager "$@"
  [[ "${run_rc}" != 0 ]] || fail "${case_label}：$* 本该失败却退出 0：$(cat "${out}")"
}
active_rules() { cat "${machine}/server-kit/firewall.nft"; }
dhcpv6_line() { printf '        iifname "%s" ip6 saddr fe80::/10 udp sport 547 udp dport 546 counter accept' "$1"; }

# 样本本身得是两种写法（防止有人把样本改成同一种，题就空转）
[[ "$(grep -c 'meta nfproto ipv4 iifname "eth0"' "${LEGACY_RULES}")" == 4 ]] || fail "旧写法样本不是 4 行 meta nfproto ipv4"
if grep -Fq 'meta nfproto' "${NEW_RULES}"; then fail "新写法样本里还有 meta nfproto"; fi
grep -Fxq "$(dhcpv6_line eth0)" "${NEW_RULES}" || fail "新写法样本里没有 DHCPv6 那行"

# --- 第 10 题：三处读规则文件都认新旧写法 -------------------------------------------------------
for sample in legacy new; do
  rules="${LEGACY_RULES}"
  [[ "${sample}" == legacy ]] || rules="${NEW_RULES}"
  new_case "${sample} 写法" "${rules}"
  expect_ok restore-active
  cmp -s "${machine}/server-kit/firewall.nft" "${rules}" || fail "${case_label}：网卡没变也改了持久规则"
  grep -Fq 'table inet server_kit_filter' "${machine}/nft-state" || fail "${case_label}：restore-active 没装规则"
  expect_ok refresh-service
  expect_ok audit-runtime

  printf 'ens5\n' > "${machine}/public-interface"
  expect_fail audit-runtime
  grep -Fq '持久规则=eth0，当前=ens5' "${out}" || fail "${case_label}：audit-runtime 没从规则里取出 eth0：$(cat "${out}")"
  expect_ok refresh-service
  grep -Fq 'iifname "ens5" tcp dport @public_tcp_ports' <(active_rules) ||
    fail "${case_label}：refresh-service 换网卡后公网规则没跟着换"
  if grep -Fq 'iifname "eth0"' <(active_rules); then fail "${case_label}：换网卡后还留着 eth0"; fi
  if [[ "${sample}" == new ]]; then
    grep -Fxq "$(dhcpv6_line ens5)" <(active_rules) || fail "${case_label}：DHCPv6 那行没跟着换网卡"
  fi
  expect_ok audit-runtime

  printf 'ens6\n' > "${machine}/public-interface"
  expect_ok restore-active
  grep -Fq 'iifname "ens6" udp dport @temporary_public_udp_ports' <(active_rules) ||
    fail "${case_label}：restore-active 换网卡后公网规则没跟着换"
  grep -Fq 'iifname "ens6"' "${machine}/nft-state" || fail "${case_label}：restore-active 装的不是换过网卡的规则"
  if [[ "${sample}" == new ]]; then
    grep -Fxq "$(dhcpv6_line ens6)" <(active_rules) || fail "${case_label}：restore-active 没换 DHCPv6 那行"
  fi
done

# 结构不对照样拒：少一条公网规则、DHCPv6 那行网卡和别的对不上
for broken in "少一条公网规则" "DHCPv6 网卡对不上"; do
  new_case "${broken}" "${NEW_RULES}"
  if [[ "${broken}" == 少* ]]; then
    grep -Fv 'udp dport @public_udp_ports counter accept' "${NEW_RULES}" > "${machine}/server-kit/firewall.nft"
  else
    sed 's/iifname "eth0" ip6 saddr/iifname "eth9" ip6 saddr/' "${NEW_RULES}" > "${machine}/server-kit/firewall.nft"
  fi
  cp -- "${machine}/server-kit/firewall.nft" "${machine}/before.nft"
  printf 'ens5\n' > "${machine}/public-interface"
  expect_fail restore-active
  cmp -s "${machine}/server-kit/firewall.nft" "${machine}/before.nft" || fail "${case_label}：结构不对还改了持久规则"
done
echo "通过：restore-active、refresh-service、audit-runtime 对新旧两种写法都取得出网卡，换网卡时 DHCPv6 那行跟着换（第 10 题）。"

# --- 第 10 题：恢复单元已 active 时确认新规则，再单独恢复一次；第 9 题非 root 管理用户；NAT；AWG_IFACE ----------
new_case "已开防火墙的老机器确认新规则" "${LEGACY_RULES}"
ssh_fixture_admin ops
ssh_fixture_main_config "PermitRootLogin no" "PubkeyAuthentication yes" "PasswordAuthentication no" \
  "KbdInteractiveAuthentication no" "AuthenticationMethods publickey" "MaxAuthTries 3"
printf '10.138.0.2\n' > "${machine}/route-source"
sed -i 's/^AWG_IFACE=.*/AWG_IFACE=awg7/' "${machine}/awg.conf"
expect_ok plan
if grep -Fq '10.138.0.2' "${machine}/server-kit/firewall-candidate.nft"; then fail "${case_label}：路由源地址进了规则"; fi
expect_ok apply --yes
grep -Fq 'moonsage-server firewall confirm --yes' "${out}" || fail "${case_label}：确认命令没换成 moonsage-server：$(cat "${out}")"
grep -Fq -- '-C user=ops,host=localhost,addr=127.0.0.1' "${SSH_FIXTURE_ROOT}/sshd.log" ||
  fail "${case_label}：防火墙前置没按管理用户求 sshd -T"
expect_ok confirm --yes
grep -Fxq "$(dhcpv6_line eth0)" <(active_rules) || fail "${case_label}：确认后持久规则不是新写法"
if grep -Fq 'meta nfproto ipv4' <(active_rules); then fail "${case_label}：确认后公网规则还只放行 IPv4"; fi
grep -Fq 'Wants=network-online.target awg-quick@awg7.service' "${machine}/systemd/server-kit-firewall.service" ||
  fail "${case_label}：恢复单元的 Wants 没跟着 AWG_IFACE"
grep -Fq 'After=network-online.target awg-quick@awg7.service' "${machine}/systemd/server-kit-firewall.service" ||
  fail "${case_label}：恢复单元的 After 没跟着 AWG_IFACE"
if grep -Fq 'awg-quick@awg0' "${machine}/systemd/server-kit-firewall.service"; then fail "${case_label}：恢复单元还写死 awg0"; fi
rm -f -- "${machine}/nft-state"
expect_ok restore-active
grep -Fxq "$(dhcpv6_line eth0)" "${machine}/nft-state" || fail "${case_label}：重启后的恢复没装上新规则"
expect_ok audit-runtime

new_case "非 root 管理用户、PermitRootLogin yes"
ssh_fixture_admin ops
ssh_fixture_main_config "PermitRootLogin yes" "PubkeyAuthentication yes" "PasswordAuthentication no" \
  "KbdInteractiveAuthentication no" "AuthenticationMethods publickey" "MaxAuthTries 3"
expect_fail apply --yes
grep -Fq 'SSH 尚未完成仅密钥登录加固' "${out}" || fail "${case_label}：没按加固判定拒绝：$(cat "${out}")"
[[ ! -e "${machine}/server-kit/firewall-transaction.json" ]] || fail "${case_label}：没加固也开了事务"
echo "通过：已开防火墙的机器确认新规则后重启恢复成功；前置判定认非 root 管理用户；单元跟着 AWG_IFACE；NAT 下照样出规则（第 9、10 题）。"
