#!/usr/bin/env bash
# 66：AWG 节点操作半路失败照实报，退回到操作前一致。台子和替身见 tests/lib/awg_node_fixture.sh。
#
# 每种操作（import-public、enroll、rekey、remove、disable、enable、入网对账的确认）各造五种失败：规则生成失败、写不进
# awg0.conf、nft --check 不过、syncconf 失败一次（只做了一半）、nft -f 失败一次。都要退出码非 0、说已退回；登记、凭据、访问
# 策略、入网状态（以已观察到的握手为基准）、awg0.conf、规则文件和运行态都和操作前一样；没清连接；不留拍底和临时文件。前三种没走到
# 动运行态那步，退回只拷文件、不重装（不碰 awg、nft -f）。
# syncconf、nft -f 一直失败时退回也装不上：照实说没做完、发 permission_recovery_required、写审计，拍底留着，盘上文件照样拷回；
# 运行态里不多出操作前没有的节点（syncconf 一直失败时运行态和规则都回到操作前）。
# 变异（11-19 做过）：strict 改成在 || 里调；退回不重装；install_if_changed 不判失败；退回不分有没有动过运行态；
# 加载顺序改回先 syncconf 再装规则 —— 各自有一道红。
set -euo pipefail
# shellcheck source=tests/lib/awg_node_fixture.sh
source "$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)/lib/awg_node_fixture.sh"

# 成功的路：先拿掉要走的节点，再装规则，再 syncconf 加新的，最后清连接（X10 的钩子照旧排在后面）
order_of() { grep -n -m1 -e "^$1" "${x}/events" | cut -d: -f1 || true; }   # 没有这一步时打印空的
: > "${x}/events"
run_op set_peer_enabled x12-on 0 >/dev/null
removed="$(order_of 'awg set')"; installed="$(order_of 'nft -f')"; synced="$(order_of 'awg syncconf')"; cleared="$(order_of 'clear-conntrack')"
[[ "${op_status}" == 0 && -n "${removed}" && -n "${installed}" && -n "${synced}" && -n "${cleared}" ]] &&
  (( removed < installed && installed < synced && synced < cleared )) || {
  cat "${x}/events" >&2; echo "失败：停用节点没有先拿掉它、装规则、syncconf 再清连接" >&2; exit 1
}
: > "${x}/events"
run_op set_peer_enabled x12-on 1 >/dev/null
installed="$(order_of 'nft -f')"; synced="$(order_of 'awg syncconf')"
[[ "${op_status}" == 0 && -n "${installed}" && -n "${synced}" ]] && (( installed < synced )) && ! grep -q '^awg set' "${x}/events" || {
  cat "${x}/events" >&2; echo "失败：启用节点没有先装规则再 syncconf 加它" >&2; exit 1
}

operations=(import enroll rekey remove disable enable reconcile)
op_run() {
  case "$1" in
    import) run_op add_external_peer x12-new "" "$(new_key)" <<< "$(awg genpsk)" ;;
    enroll) run_op enroll_peer x12-new "" "$(new_key)" <<< "$(awg genpsk)" ;;
    rekey) run_op rekey_peer x12-on "$(new_key)" <<< "$(awg genpsk)" ;;
    remove) run_op remove_peer x12-on ;;
    disable) run_op set_peer_enabled x12-on 0 ;;
    enable) run_op set_peer_enabled x12-off 1 ;;
    reconcile) run_op reconcile_enrollments ;;
  esac
}
for operation in "${operations[@]}"; do
  if [[ "${operation}" == reconcile ]]; then
    # 上次已收到准时握手；后续授权提交失败时要按这条证据重试。
    observed="$(printf '{"%s":%s}\n' "${wait_key}" "$(date +%s)" |
      command python3 "${SCRIPT_DIR}/lib/awg_enrollment.py" plan --state "${ENROLLMENT_STATE}")"
    [[ "${observed}" == *'"action":"commit","name":"x12-wait"'* ]] || {
      echo "失败：入网确认测试缺少准时握手" >&2; exit 1
    }
  fi
  for point in render:always conf:always check:always syncconf:once nft:once; do
    # 入网确认只把访问策略从受限改成全通，awg0.conf 内容不变、不会去写它
    [[ "${operation}:${point}" != reconcile:conf:always ]] || continue
    before="$(state_of)"
    printf '%s\n' "${point#*:}" > "${x}/fail-${point%%:*}"
    : > "${x}/events"
    op_run "${operation}" >/dev/null 2>"${x}/err"
    rm -f -- "${x}/fail-${point%%:*}"
    label="${operation}（${point%%:*} 失败）"
    [[ "${op_status}" != 0 ]] || { cat "${x}/err" >&2; echo "失败：${label} 报了成功" >&2; exit 1; }
    grep -q '已退回' "${x}/err" || { cat "${x}/err" >&2; echo "失败：${label} 没说已退回" >&2; exit 1; }
    diff <(echo "${before}") <(state_of) >&2 || { cat "${x}/err" >&2; echo "失败：${label} 以后和操作前不一致" >&2; exit 1; }
    ! grep -qx 'clear-conntrack' "${x}/events" || { echo "失败：${label} 还清了连接" >&2; exit 1; }
    [[ -z "$(leftovers)" ]] || { leftovers >&2; echo "失败：${label} 留下了拍底或临时文件" >&2; exit 1; }
    case "${point%%:*}" in
      render|conf|check)
        ! grep -q -e '^awg ' -e '^nft -f' "${x}/events" || {
          cat "${x}/events" >&2; echo "失败：${label} 没动过运行态，退回却重装了" >&2; exit 1
        } ;;
    esac
  done
  # 一直失败：退回也装不上。照实说没做完；盘上的文件拷回了；运行态里没多出操作前没有的节点。
  for point in syncconf nft; do
    before="$(state_of)"; disk_before="$(disk_state_of)"; running_before="$(cat "${x}/running")"
    audit_before="$(grep -c 'node-change-rollback-failed' "${AUDIT_PATH}" || true)"
    echo always > "${x}/fail-${point}"
    op_run "${operation}" >/dev/null 2>"${x}/err"
    rm -f -- "${x}/fail-${point}"
    label="${operation}（${point} 一直失败）"
    [[ "${op_status}" != 0 ]] || { echo "失败：${label} 报了成功" >&2; exit 1; }
    grep -q '没做完' "${x}/err" && grep -qx 'SERVER_KIT_DIAGNOSTIC:permission_recovery_required' "${x}/err" || {
      cat "${x}/err" >&2; echo "失败：${label} 没说退回没做完，或者没发 permission_recovery_required" >&2; exit 1
    }
    diff <(echo "${disk_before}") <(disk_state_of) >&2 || { echo "失败：${label} 盘上的文件没拷回" >&2; exit 1; }
    [[ -z "$(comm -13 <(echo "${running_before}") "${x}/running")" ]] || {
      diff <(echo "${running_before}") "${x}/running" >&2; echo "失败：${label} 以后 awg0 里多了操作前没有的节点" >&2; exit 1
    }
    if [[ "${point}" == syncconf ]]; then
      diff <(echo "${before}") <(state_of) >&2 || { echo "失败：${label} 运行态、装上的规则没回到操作前" >&2; exit 1; }
    fi
    cmp -s <(echo "${before}" | grep ' loaded.rules$') <(state_of | grep ' loaded.rules$') || {
      echo "失败：${label} 装上的规则不是操作前的" >&2; exit 1
    }
    [[ "$(find "${AWG_DIR}" -maxdepth 1 -name '.node-change.*' | wc -l)" == 1 ]] || { echo "失败：${label} 拍底没留着" >&2; exit 1; }
    [[ "$(grep -c 'node-change-rollback-failed' "${AUDIT_PATH}")" -gt "${audit_before:-0}" ]] || {
      echo "失败：${label} 没写审计 node-change-rollback-failed" >&2; exit 1
    }
    resync
  done
done

# 退回时拿不掉刚加进 awg0 的节点：点名它还在 awg0 里。新顺序先装规则再加节点，它按装着的新规则管（兜底的集合里有它，
# X13），不是没受限。拍底没收拾之前，节点操作和对账的节点改动都拒绝。
echo once > "${x}/fail-syncconf"
echo always > "${x}/fail-awgset"
run_op add_external_peer x12-new "" "$(new_key)" <<< "$(awg genpsk)" >/dev/null 2>"${x}/err"
rm -f -- "${x}/fail-awgset" "${x}/fail-syncconf"
[[ "${op_status}" != 0 ]] && grep -q 'x12-new（awg set awg-test peer .* remove）.*还在 awg0 里：装着的规则有它就按它的权限管' "${x}/err" &&
  ! grep -q '没受限' "${x}/err" || {
  cat "${x}/err" >&2; echo "失败：退回拿不掉刚加的节点时没点名它，或者还说它没受限" >&2; exit 1
}
# 还在 awg0 里的那台（running 里有、登记里没有的地址）在装着的规则的兜底集合里：按新规则管，不是走到全通
new_ip="$(awk '{sub("/32", "", $2); print $2}' "${x}/running" | grep -vxF -f <(cut -f2 "${PEER_DB}"))"
[[ -n "${new_ip}" ]] && grep 'server-kit 没登记的来源一律丢' "${x}/loaded.rules" | grep -q -- "${new_ip}[ ,]" || {
  cat "${x}/running" "${x}/loaded.rules" >&2; echo "失败：退回没做完时留在 awg0 里的新节点不在装着的规则里" >&2; exit 1
}
# 用新的登记窗口，单独验证节点拍底待处理时仍会记下准时握手。
command python3 "${SCRIPT_DIR}/lib/awg_enrollment.py" start --state "${ENROLLMENT_STATE}" \
  --name x12-wait --public-key "${wait_key}" >/dev/null
before="$(state_of)"
run_op set_peer_enabled x12-on 0 >/dev/null 2>"${x}/err"
[[ "${op_status}" != 0 ]] && grep -q '有没处理的拍底' "${x}/err" && grep -qx 'SERVER_KIT_DIAGNOSTIC:permission_recovery_required' "${x}/err" || {
  cat "${x}/err" >&2; echo "失败：有没处理的拍底时节点操作没拒绝" >&2; exit 1
}
printf '%s %s\n' "${wait_key}" "$(date +%s)" > "${x}/handshakes"
run_op reconcile_enrollments >"${x}/out" 2>"${x}/err"
: > "${x}/handshakes"
[[ "${op_status}" != 0 && "$(pending_names)" == x12-wait ]] && grep -q '有没处理的拍底' "${x}/err" &&
  command python3 -c 'import json, sys; json.load(open(sys.argv[1]))' "${x}/out" || {
  cat "${x}/err" >&2; echo "失败：有没处理的拍底时对账还做了节点改动，或者没打完概况" >&2; exit 1
}
diff <(echo "${before}" | grep -v ' enrollments.json$') <(state_of | grep -v ' enrollments.json$') >&2 || {
  echo "失败：拒绝的操作改了节点或防火墙" >&2; exit 1
}
resync
run_op reconcile_enrollments >"${x}/out" 2>"${x}/err"
[[ "${op_status}" == 0 && -z "$(pending_names)" ]] && grep -q '"state":"active"' "${x}/out" || {
  cat "${x}/out" "${x}/err" >&2; echo "失败：恢复后没有用已记录的握手确认节点" >&2; exit 1
}

# enroll 登记首次握手失败要撤掉刚导入的：撤成了说已撤销；撤销时 syncconf 也一直失败，照实说没撤成、让人删
echo once > "${x}/fail-start"
run_op enroll_peer x12-late "" "$(new_key)" <<< "$(awg genpsk)" >/dev/null 2>"${x}/err"
[[ "${op_status}" != 0 ]] && grep -q '节点已撤销' "${x}/err" && ! grep -q '^x12-late' "${PEER_DB}" || {
  cat "${x}/err" >&2; echo "失败：登记首次握手失败时没撤掉刚导入的节点" >&2; exit 1
}
# X16：撤掉的记进待收拾清单，同名再导入前要排空（manager 导入前会做）
grep -q '"x12-late"' "${NODE_CLEANUP_PATH}" || { echo "失败：撤掉的节点没记进待收拾清单" >&2; exit 1; }
python3 "${SCRIPT_DIR}/lib/server_kit_node_cleanup.py" finish --state "${NODE_CLEANUP_PATH}" --name x12-late
echo once > "${x}/fail-start"
echo skip > "${x}/fail-syncconf"   # 导入那次放过，撤销那次起一直失败
run_op enroll_peer x12-late "" "$(new_key)" <<< "$(awg genpsk)" >/dev/null 2>"${x}/err"
rm -f -- "${x}/fail-syncconf" "${x}/fail-start"
[[ "${op_status}" != 0 ]] && grep -q '撤销刚导入的节点 x12-late 也没成' "${x}/err" || {
  cat "${x}/err" >&2; echo "失败：撤销也失败时没照实说" >&2; exit 1
}
resync
run_op remove_peer x12-late >/dev/null 2>&1

# 入网对账里过期的那台删不掉：不记过期、留着等下次，整轮照样打完概况、返回非 0；下次删得掉就删、记过期
run_op add_external_peer x12-exp "" "$(new_key)" <<< "$(awg genpsk)" >/dev/null
expire_item x12-exp
echo once > "${x}/fail-syncconf"
run_op reconcile_enrollments >"${x}/out" 2>"${x}/err"
[[ "${op_status}" != 0 ]] && grep -q 'x12-exp 没删掉' "${x}/err" && grep -q '^x12-exp' "${PEER_DB}" &&
  grep -q '"x12-exp"' "${ENROLLMENT_STATE}" && command python3 -c 'import json, sys; json.load(open(sys.argv[1]))' "${x}/out" || {
  cat "${x}/out" "${x}/err" >&2; echo "失败：过期删除失败时对账没照实报、没留着等下次，或者没打完概况" >&2; exit 1
}
run_op reconcile_enrollments >/dev/null 2>"${x}/err"
[[ "${op_status}" == 0 ]] && ! grep -q '^x12-exp' "${PEER_DB}" && grep -q '"expired"' "${ENROLLMENT_STATE}" || {
  cat "${x}/err" >&2; echo "失败：下次对账没删掉过期的那台" >&2; exit 1
}

# 删除时清遗留访问策略失败只警告（主线 11-19 认）；同名新节点导入时在同一个事务里先 forget，清不掉就整个导入失败、
# 退回；清得掉的话新节点不继承旧节点的访问策略，别人给旧节点开的授权也不落到它头上。
leftovers_of() {   # 打印策略里还挂着 x12-on 的地方：它自己的条目、别人指向它的授权
  command python3 - "${AWG_ACCESS_PATH}" <<'PYTHON'
import json, sys
clients = json.load(open(sys.argv[1], encoding="utf-8")).get("clients", {})
if "x12-on" in clients:
    print("own")
for name, value in clients.items():
    if any(isinstance(item, dict) and item.get("target") == "x12-on" for item in value.get("allow", [])):
        print("grant:" + name)
PYTHON
}
run_op change_access_policy mode x12-on restricted >/dev/null 2>&1
run_op change_access_policy mode x12-wait restricted >/dev/null 2>&1
run_op change_access_policy allow x12-wait x12-on >/dev/null 2>&1
[[ "$(leftovers_of | sort | paste -sd, -)" == "grant:x12-wait,own" ]] || {
  leftovers_of >&2; echo "失败：66 同名题的起点（x12-on 受限、x12-wait 有到它的授权）没建好" >&2; exit 1
}
echo once > "${x}/fail-forget"
run_op remove_peer x12-on >/dev/null 2>"${x}/err"
[[ "${op_status}" == 0 ]] && grep -q '遗留访问策略清理失败' "${x}/err" && ! grep -q '^x12-on' "${PEER_DB}" &&
  [[ -n "$(leftovers_of)" ]] || {
  cat "${x}/err" >&2; echo "失败：删除时清遗留策略失败没照「删成、只警告」走" >&2; exit 1
}
python3 "${SCRIPT_DIR}/lib/server_kit_node_cleanup.py" finish --state "${NODE_CLEANUP_PATH}" --name x12-on   # X16：排空
before="$(state_of)"
echo always > "${x}/fail-forget"
run_op add_external_peer x12-on "" "$(new_key)" <<< "$(awg genpsk)" >/dev/null 2>"${x}/err"
rm -f -- "${x}/fail-forget"
[[ "${op_status}" != 0 ]] && grep -q '已退回' "${x}/err" || {
  cat "${x}/err" >&2; echo "失败：同名导入清不掉遗留策略时没整个失败、退回" >&2; exit 1
}
diff <(echo "${before}") <(state_of) >&2 || { echo "失败：同名导入失败以后和操作前不一致" >&2; exit 1; }
run_op add_external_peer x12-on "" "$(new_key)" <<< "$(awg genpsk)" >/dev/null 2>"${x}/err"
[[ "${op_status}" == 0 && -z "$(leftovers_of)" ]] || {
  cat "${x}/err" >&2; leftovers_of >&2
  echo "失败：同名新节点继承了旧节点的访问策略，或者别人给旧节点的授权还在" >&2; exit 1
}

echo "通过：节点操作（导入、入网、换钥匙、删、停用、启用、入网确认）半路失败报失败、退回到操作前一致，没动运行态的只拷文件。"
echo "通过：退回没做完照实说、发 permission_recovery_required、写审计、拍底留着，awg0 里不多出节点；拍底没收拾时节点操作和对账都拒绝。"
echo "通过：加载顺序：先拿掉要走的节点、再装规则、再加新节点，最后清连接。"
