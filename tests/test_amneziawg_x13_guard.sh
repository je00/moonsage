#!/usr/bin/env bash
# X13：AWG 规则兜底（awg0 进来、来源不在启用登记里的一律丢）在脚本这边的几道护栏，顺带 66 复审留下的低。
# 台子和替身见 tests/lib/awg_node_fixture.sh（render-nft 是真的，nft、awg 是替身）。
# - 登记读不出可信的名单（空的、有一行看不懂）：改访问策略、改备用端口、apply-rules 都不动，盘上规则、装上的规则
#   一字不差，也不报「恢复没做完」；节点操作照 66 退回。
# - 管理变更锁的名单：名单里的每个命令，别人拿着锁时都拒绝、不动东西（名单里删掉一个，这里就红）。
# - install 写不进 IPv4 转发的持久化文件算失败（/etc/sysctl.d 真的只读）。
# - 被强杀留下的拍底：头一次拒绝补写一条审计 node-change-orphaned，之后的拒绝不再写；退回没做完写过审计的不补。
set -euo pipefail
# shellcheck source=tests/lib/awg_node_fixture.sh
source "$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)/lib/awg_node_fixture.sh"
require_root() { :; }
check_debian() { :; }

guard_set() {   # 装上的规则里兜底那一行的地址，排好序
  grep -m1 'server-kit 没登记的来源一律丢' "${x}/loaded.rules" | sed -n 's/.*!= { \(.*\) } counter drop.*/\1/p' | tr -d ',' |
    tr ' ' '\n' | sort
}
[[ "$(guard_set)" == "$(cut -f2 "${PEER_DB}" | sort)" ]] || {
  cat "${x}/loaded.rules" >&2; echo "失败：装上的规则里兜底的地址和启用登记对不上" >&2; exit 1
}

# 登记读不出可信的名单：只装规则的操作一律不动，也不报「恢复没做完」
good_registry="$(cat "${PEER_DB}")"
for broken in "" $'x12-on\t10.20.0.999' "$(printf '%s\nbad line\n' "${good_registry}")"; do
  printf '%s' "${broken}" > "${PEER_DB}"
  before="$(state_of)"
  for op in "access-mode x12-on restricted" "peer-ports on" "set-backup-port backup1 4321" "remove-backup-port backup2" \
      "apply-rules"; do
    # shellcheck disable=SC2086
    SERVER_KIT_CHANGE_LOCK_HELD=1 run_op main ${op} >/dev/null 2>"${x}/err"
    [[ "${op_status}" != 0 ]] && grep -Eq '节点登记|没动规则' "${x}/err" &&
      ! grep -q 'permission_recovery_required' "${x}/err" || {
      cat "${x}/err" >&2; echo "失败：登记读不出（${broken:-空的}）时 ${op} 没拒绝，或者报成恢复没做完" >&2; exit 1
    }
    diff <(echo "${before}") <(state_of) >&2 || { echo "失败：登记读不出时 ${op} 动了东西" >&2; exit 1; }
    [[ -z "$(leftovers)" ]] || { leftovers >&2; echo "失败：${op} 留下了临时文件" >&2; exit 1; }
  done
  # 节点操作（生成配置那步就过不去）：照 66 退回，规则不动
  SERVER_KIT_CHANGE_LOCK_HELD=1 run_op main disable x12-on >/dev/null 2>"${x}/err"
  [[ "${op_status}" != 0 ]] || { echo "失败：登记读不出时停用报了成功" >&2; exit 1; }
  diff <(echo "${before}") <(state_of) >&2 || { echo "失败：登记读不出时停用动了东西" >&2; exit 1; }
  resync
done
printf '%s\n' "${good_registry}" > "${PEER_DB}"
resync

# 管理变更锁的名单：拿着锁时每个都拒绝。名单照 operations.md「锁」那条写在这里，不从脚本里读
mkfifo "${x}/held" "${x}/release"
(
  exec 7>"${MANAGEMENT_LOCK_PATH}"
  flock 7
  echo held > "${x}/held"
  read -r _ < "${x}/release"
) &
holder=$!
read -r _ < "${x}/held"
before="$(state_of)"
for op in import-public enroll rekey enrollment-reconcile remove delete enable disable set-backup-port remove-backup-port \
    access-mode peer-ports access-allow-batch access-allow access-deny restore-sync apply-rules; do
  run_op main "${op}" x12-on >/dev/null 2>"${x}/err" < /dev/null
  [[ "${op_status}" != 0 ]] && grep -q '已有管理变更正在执行' "${x}/err" || {
    cat "${x}/err" >&2; echo "失败：别人拿着锁时 ${op} 没拒绝（锁名单里少了它？）" >&2; exit 1
  }
done
echo release > "${x}/release"
wait "${holder}"
diff <(echo "${before}") <(state_of) >&2 || { echo "失败：拿不到锁的操作改了东西" >&2; exit 1; }

# install 写不进 IPv4 转发的持久化文件：算失败，不往下装（/etc/sysctl.d 真的只读）
rm -f -- "${SYSCTL_CONF_PATH}"
mount --bind "${x}/sysctl.d" "${x}/sysctl.d"
mount -o remount,bind,ro "${x}/sysctl.d"
if : > "${x}/sysctl.d/probe" 2>/dev/null; then echo "失败：sysctl.d 没变成只读，这道题不算数" >&2; exit 1; fi
: > "${x}/events"
(
  disable_unattended_reboot() { :; }
  install_dependencies() { :; }
  run_op install_and_run >/dev/null 2>"${x}/err"
  [[ "${op_status}" != 0 ]] && grep -q "写不进 ${SYSCTL_CONF_PATH}" "${x}/err" || {
    cat "${x}/err" >&2; echo "失败：install 写不进持久化文件时没报失败" >&2; exit 1
  }
  ! grep -q -e '^nft -f' -e '^awg syncconf' "${x}/events" || { echo "失败：install 持久化失败了还往下装" >&2; exit 1; }
)
umount "${x}/sysctl.d"

# 空登记的开关不从环境读（审查低 3）：外面 export 了同名变量，install 以外照样拒绝、规则文件不动
saved_registry="$(cat "${PEER_DB}")"
: > "${PEER_DB}"
rules_before="$(sha256sum < "${NFT_RULES_PATH}")"
if env INSTALL_RENDER_EMPTY=1 AWG_DIR="${AWG_DIR}" SERVER_KIT_DIR="${SERVER_KIT_DIR}" AWG_IFACE="${AWG_IFACE}" \
    bash -c 'source "$1"; load_state; render_nft_rules' _ "${MANAGER_PATH}" >/dev/null 2>"${x}/err"; then
  echo "失败：环境里设了 INSTALL_RENDER_EMPTY=1，空登记就放行了" >&2; exit 1
fi
grep -q "是空的" "${x}/err" && [[ "$(sha256sum < "${NFT_RULES_PATH}")" == "${rules_before}" ]] || {
  cat "${x}/err" >&2; echo "失败：环境里设了开关时空登记没按「是空的」拒绝，或者动了规则文件" >&2; exit 1
}
printf '%s\n' "${saved_registry}" > "${PEER_DB}"

# 成功的导入、停用、启用、删除以后，装上的兜底集合都等于启用登记（审查低 7）
key_g="$(new_key)"
for op in "add_external_peer x12-g" "set_peer_enabled x12-g 0" "set_peer_enabled x12-g 1" "remove_peer x12-g"; do
  if [[ "${op}" == add_external_peer* ]]; then
    run_op add_external_peer x12-g "" "${key_g}" <<< "$(awg genpsk)" >/dev/null 2>"${x}/err"
  else
    # shellcheck disable=SC2086
    run_op ${op} >/dev/null 2>"${x}/err"
  fi
  [[ "${op_status}" == 0 ]] || { cat "${x}/err" >&2; echo "失败：${op} 没做成" >&2; exit 1; }
  [[ "$(guard_set)" == "$(cut -f2 "${PEER_DB}" | sort)" ]] || {
    guard_set >&2; cat "${PEER_DB}" >&2; echo "失败：${op} 以后装上的兜底集合和启用登记对不上" >&2; exit 1
  }
done

# 被强杀留下的拍底（没走到 rollback_failed，没写过审计）：头一次拒绝补一条审计，之后的拒绝不再写
orphan="$(mktemp -d "${AWG_DIR}/.node-change.XXXXXX")"
count() { grep -c "action=$1 subject=${orphan} " "${AUDIT_PATH}" || true; }
for _ in 1 2; do
  run_op set_peer_enabled x12-on 0 >/dev/null 2>"${x}/err"
  [[ "${op_status}" != 0 ]] && grep -q '有没处理的拍底' "${x}/err" || { cat "${x}/err" >&2; echo "失败：留下的拍底没挡住" >&2; exit 1; }
  printf '%s 9999999999\n' "${wait_key}" > "${x}/handshakes"
  run_op reconcile_enrollments >/dev/null 2>"${x}/err"
  : > "${x}/handshakes"
done
[[ "$(count node-change-orphaned)" == 1 ]] || {
  cat "${AUDIT_PATH}" >&2; echo "失败：被强杀留下的拍底没补审计，或者每次拒绝都补一条" >&2; exit 1
}
rm -rf -- "${orphan}"
# 退回没做完的（rollback_failed 写过 node-change-rollback-failed）：拒绝时不再补 orphaned
echo always > "${x}/fail-syncconf"
run_op set_peer_enabled x12-off 1 >/dev/null 2>"${x}/err"
rm -f -- "${x}/fail-syncconf"
orphan="$(ls -d "${AWG_DIR}"/.node-change.*)"
run_op set_peer_enabled x12-on 0 >/dev/null 2>"${x}/err"
[[ "$(count node-change-rollback-failed)" == 1 && "$(count node-change-orphaned)" == 0 ]] || {
  cat "${AUDIT_PATH}" >&2; echo "失败：退回没做完写过审计的拍底，拒绝时又补了一条" >&2; exit 1
}
resync

echo "通过：登记读不出可信的名单时只装规则的操作不动、不报恢复没做完；兜底照启用登记写。"
echo "通过：锁名单里的命令拿不到锁都拒绝；install 写不进持久化算失败；强杀留下的拍底只补一条审计。"
