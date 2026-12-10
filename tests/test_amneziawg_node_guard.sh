#!/usr/bin/env bash
# 66 返工（独立审查打回，主线 11-19）：节点操作的几道护栏。台子和替身见 tests/lib/awg_node_fixture.sh。
# - 管理变更锁：命令行和对账同时动时互斥；manager 拿着锁时（SERVER_KIT_CHANGE_LOCK_HELD=1）不再拿。
# - /etc/sysctl.d 只读（对账服务的 ProtectSystem=strict）：转发生效值不是 1 时 sysctl -w 打开，持久化写不进只警告，对账照样
#   能确认、能删过期的。只读是真的：检查机上每道题在自己的挂载命名空间里，把那个目录 bind 成只读，写文件真失败。
#   内容一样就不写，生效值已经是 1 就什么都不碰。
# - awg0 没在跑：失败退回只拷文件，不启动它。
# - 对账一台确认失败，别的照做，这一轮返回 1。
# - 成功以后写审计失败只警告，照样清连接、报成功。
set -euo pipefail
# shellcheck source=tests/lib/awg_node_fixture.sh
source "$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)/lib/awg_node_fixture.sh"
require_root() { :; }
check_debian() { :; }

# 管理变更锁：另一个进程拿着锁（对账、面板经 manager，或者另一个命令行）时，命令行的节点改动和对账都拒绝、不动东西
mkfifo "${x}/held" "${x}/release"   # 拿锁的进程拿到锁就从 held 说一声，等 release 来了才放
(
  exec 7>"${MANAGEMENT_LOCK_PATH}"
  flock 7
  echo held > "${x}/held"
  read -r _ < "${x}/release"
) &
holder=$!
read -r _ < "${x}/held"
before="$(state_of)"
run_op main disable x12-on >/dev/null 2>"${x}/err"
[[ "${op_status}" != 0 ]] && grep -q '已有管理变更正在执行' "${x}/err" || {
  cat "${x}/err" >&2; echo "失败：别人拿着锁时命令行停用没拒绝" >&2; exit 1
}
printf '%s %s\n' "${wait_key}" "$(date +%s)" > "${x}/handshakes"
run_op main enrollment-reconcile >/dev/null 2>"${x}/err"
[[ "${op_status}" != 0 ]] && grep -q '已有管理变更正在执行' "${x}/err" || {
  cat "${x}/err" >&2; echo "失败：别人拿着锁时对账没拒绝" >&2; exit 1
}
: > "${x}/handshakes"
diff <(echo "${before}") <(state_of) >&2 || { echo "失败：拿不到锁的操作改了东西" >&2; exit 1; }
SERVER_KIT_CHANGE_LOCK_HELD=1 run_op main disable x12-on >/dev/null 2>"${x}/err"
[[ "${op_status}" == 0 ]] && grep -q '^x12-on' "${DISABLED_PEER_DB}" || {
  cat "${x}/err" >&2; echo "失败：manager 说锁在手时（SERVER_KIT_CHANGE_LOCK_HELD=1）命令行还去拿锁" >&2; exit 1
}
echo release > "${x}/release"
wait "${holder}"
run_op main enable x12-on >/dev/null 2>"${x}/err"
[[ "${op_status}" == 0 ]] || { cat "${x}/err" >&2; echo "失败：锁放了以后命令行启用还被拒" >&2; exit 1; }

# /etc/sysctl.d 只读：对账照样能确认、能删过期的；写不进只警告
mount --bind "${x}/sysctl.d" "${x}/sysctl.d"
mount -o remount,bind,ro "${x}/sysctl.d"
if : > "${x}/sysctl.d/probe" 2>/dev/null; then echo "失败：sysctl.d 没变成只读，这道题不算数" >&2; exit 1; fi
echo 0 > "${x}/ip_forward"
printf '%s %s\n' "${wait_key}" "$(date +%s)" > "${x}/handshakes"
run_op reconcile_enrollments >/dev/null 2>"${x}/err"
: > "${x}/handshakes"
[[ "${op_status}" == 0 && -z "$(pending_names)" && "$(<"${x}/ip_forward")" == 1 ]] && grep -q "写不进 ${SYSCTL_CONF_PATH}" "${x}/err" || {
  cat "${x}/err" >&2; echo "失败：sysctl.d 只读时对账没确认成，或者没打开转发、没警告" >&2; exit 1
}
run_op add_external_peer x12-ro "" "$(new_key)" <<< "$(awg genpsk)" >/dev/null
expire_item x12-ro
echo 0 > "${x}/ip_forward"
run_op reconcile_enrollments >/dev/null 2>"${x}/err"
[[ "${op_status}" == 0 && -z "$(pending_names)" ]] && ! grep -q '^x12-ro' "${PEER_DB}" "${DISABLED_PEER_DB}" &&
  grep -q "写不进 ${SYSCTL_CONF_PATH}" "${x}/err" || {
  cat "${x}/err" >&2; echo "失败：sysctl.d 只读时对账没删掉过期的" >&2; exit 1
}
umount "${x}/sysctl.d"
# 写得进时补上持久化；生效值已经是 1 就什么都不碰；内容一样就不写（只读也不警告）
echo 0 > "${x}/ip_forward"
run_op set_peer_enabled x12-on 0 >/dev/null 2>"${x}/err"
[[ "${op_status}" == 0 ]] && grep -qx 'net.ipv4.ip_forward = 1' "${SYSCTL_CONF_PATH}" && ! grep -q '写不进' "${x}/err" || {
  cat "${x}/err" >&2; echo "失败：sysctl.d 写得进时没补上持久化文件" >&2; exit 1
}
: > "${x}/events"
run_op set_peer_enabled x12-on 1 >/dev/null 2>"${x}/err"
[[ "${op_status}" == 0 ]] && ! grep -q 'sysctl -w' "${x}/events" || { echo "失败：转发已经打开还去 sysctl -w" >&2; exit 1; }
mount --bind "${x}/sysctl.d" "${x}/sysctl.d"
mount -o remount,bind,ro "${x}/sysctl.d"
echo 0 > "${x}/ip_forward"
run_op set_peer_enabled x12-on 0 >/dev/null 2>"${x}/err"
umount "${x}/sysctl.d"
[[ "${op_status}" == 0 ]] && ! grep -q '写不进' "${x}/err" || {
  cat "${x}/err" >&2; echo "失败：持久化文件内容一样还去写" >&2; exit 1
}
run_op set_peer_enabled x12-on 1 >/dev/null

# awg0 没在跑：失败退回只拷文件，不启动它
echo inactive > "${x}/awg-state"
echo always > "${x}/fail-start"
before="$(state_of)"
: > "${x}/events"
run_op set_peer_enabled x12-on 0 >/dev/null 2>"${x}/err"
rm -f -- "${x}/fail-start"
[[ "${op_status}" != 0 ]] && grep -q '已退回' "${x}/err" && [[ "$(<"${x}/awg-state")" == inactive ]] || {
  cat "${x}/err" >&2; echo "失败：awg0 没在跑时失败没退回，或者退回时启动了它" >&2; exit 1
}
diff <(echo "${before}") <(state_of) >&2 || { echo "失败：awg0 没在跑时失败以后和操作前不一致" >&2; exit 1; }
! grep -q -e '^awg ' -e '^nft -f' "${x}/events" || { cat "${x}/events" >&2; echo "失败：awg0 没在跑还重装运行态" >&2; exit 1; }
resync

# 对账一台确认失败，别的照做；这一轮返回 1，失败的那台留着等下次
p1_key="$(new_key)"; p2_key="$(new_key)"
run_op enroll_peer x12-p1 "" "${p1_key}" <<< "$(awg genpsk)" >/dev/null
run_op enroll_peer x12-p2 "" "${p2_key}" <<< "$(awg genpsk)" >/dev/null
stamp="$(date +%s)"
printf '%s %s\n%s %s\n' "${p1_key}" "${stamp}" "${p2_key}" "${stamp}" > "${x}/handshakes"
echo always > "${x}/fail-change-p1"
run_op reconcile_enrollments >/dev/null 2>"${x}/err"
rm -f -- "${x}/fail-change-p1"
: > "${x}/handshakes"
[[ "${op_status}" != 0 && "$(pending_names)" == x12-p1 ]] && grep -q '入网确认 x12-p1 失败' "${x}/err" || {
  cat "${x}/err" >&2; pending_names >&2; echo "失败：对账一台失败时别的没照做，或者没返回非 0" >&2; exit 1
}
[[ -z "$(leftovers)" ]] || { leftovers >&2; echo "失败：对账一台失败以后留下了拍底" >&2; exit 1; }

# 成功以后写审计失败：只警告，照样清连接、报成功
: > "${x}/events"
(
  record_audit() { return 1; }
  run_op set_peer_enabled x12-on 0 >/dev/null 2>"${x}/err"
  [[ "${op_status}" == 0 ]] && grep -q '写入审计失败' "${x}/err" && grep -qx 'clear-conntrack' "${x}/events" || {
    cat "${x}/err" >&2; echo "失败：写审计失败时停用报了失败，或者没清连接" >&2; exit 1
  }
)
run_op set_peer_enabled x12-on 1 >/dev/null

echo "通过：节点改动拿管理变更锁，命令行和对账互斥；manager 说锁在手时不再拿。"
echo "通过：sysctl.d 只读时对账照样确认、删过期的，持久化写不进只警告；转发已开不碰、内容一样不写。"
echo "通过：awg0 没在跑时退回只拷文件不启动；对账一台失败别的照做；写审计失败只警告。"
