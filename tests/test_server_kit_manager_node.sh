#!/usr/bin/env bash
# 节点改动：出口输入校验、节点互访权限、新增和导入（订阅发布失败撤销）、批准新设备、换密钥、半路失败转诊断、
# 停用启用后 relay-refresh。台子在 tests/lib/server_kit_manager.sh。

set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
REPO_DIR="$(cd "${SCRIPT_DIR}/.." && pwd)"
MANAGER="${REPO_DIR}/server-kit-manager.sh"
# shellcheck source=tests/lib/server_kit_manager.sh
source "${SCRIPT_DIR}/lib/server_kit_manager.sh"

proxy_update_error="${test_dir}/proxy-update-error.log"
if printf '%s' '{"operation":"exit_add","exit_name":"broken","exit_proxy_yaml":"password: must-not-leak"}' | \
  env "${common_env[@]}" SERVER_KIT_CONTROL=1 SERVER_KIT_NETWORK_WRITES=1 \
  bash "${MANAGER}" network proxy update --json >/dev/null 2>"${proxy_update_error}"; then
  fail "无效出口节点被错误接受"
fi
if ! grep -Fq 'SERVER_KIT_DIAGNOSTIC:proxy_input_invalid:' "${proxy_update_error}"; then
  sed -n '1,10p' "${proxy_update_error}" >&2
  fail "无效出口节点没有返回安全诊断"
fi
if grep -Fq 'must-not-leak' "${proxy_update_error}"; then
  fail "安全诊断泄露了出口节点内容"
fi

permission_output="$(env "${common_env[@]}" SERVER_KIT_NETWORK_WRITES=1 \
  bash "${MANAGER}" network permission allow office-pc apie-p15v 22 tcp --json)"
PERMISSION_OUTPUT="${permission_output}" python3 - <<'PYTHON' || fail "追加权限响应不正确"
import json
import os
assert json.loads(os.environ["PERMISSION_OUTPUT"]) == {
    "schema_version": 1, "operation": "allow",
    "client": "office-pc", "target": "apie-p15v",
}
PYTHON
env "${common_env[@]}" SERVER_KIT_NETWORK_WRITES=1 \
  bash "${MANAGER}" network permission deny office-pc apie-p15v 22 tcp --json >/dev/null
grep -Fq 'awg-access-allow:access-allow office-pc apie-p15v 22 tcp' "${action_log}" ||
  fail "追加端口权限没有完整传给 AWG 管理器"
grep -Fq 'awg-access-deny:access-deny office-pc apie-p15v 22 tcp' "${action_log}" ||
  fail "精确删除权限没有完整传给 AWG 管理器"
env "${common_env[@]}" SERVER_KIT_NETWORK_WRITES=1 \
  bash "${MANAGER}" network permission allow office-pc apie-p15v '8002-8004,22,8000-8002' tcp --json >/dev/null
env "${common_env[@]}" SERVER_KIT_NETWORK_WRITES=1 \
  bash "${MANAGER}" network permission deny office-pc apie-p15v '22,8000-8004' tcp --json >/dev/null
grep -Fq 'awg-access-allow:access-allow office-pc apie-p15v 22,8000-8004 tcp' "${action_log}" ||
  fail "端口范围没有规范化后传给 AWG 管理器"
grep -Fq 'awg-access-deny:access-deny office-pc apie-p15v 22,8000-8004 tcp' "${action_log}" ||
  fail "端口范围不能精确删除"
permission_log_lines="$(wc -l < "${action_log}")"
if env "${common_env[@]}" SERVER_KIT_NETWORK_WRITES=1 \
  bash "${MANAGER}" network permission allow office-pc apie-p15v '8004-8000' tcp --json >/dev/null 2>&1; then
  fail "倒序端口范围被错误接受"
fi
[[ "$(wc -l < "${action_log}")" == "${permission_log_lines}" ]] ||
  fail "无效端口范围触发了底层写操作"

vless_add_output="$(env "${common_env[@]}" SERVER_KIT_NETWORK_WRITES=1 \
  bash "${MANAGER}" network node vless add auto-phone --json)"
VLESS_ADD_OUTPUT="${vless_add_output}" python3 - "${test_dir}/vless.json" <<'PYTHON' || fail "新增 VLESS 节点没有联动发布订阅"
import json, os, sys
assert json.loads(os.environ["VLESS_ADD_OUTPUT"])["name"] == "auto-phone"
with open(sys.argv[1], encoding="utf-8") as source:
    assert "auto-phone" in json.load(source)["clients"]
PYTHON
if env "${common_env[@]}" SERVER_KIT_NETWORK_WRITES=1 FAIL_CLASH_REFRESH=1 \
  bash "${MANAGER}" network node vless add rollback-phone --json >/dev/null 2>&1; then
  fail "VLESS 订阅发布失败时仍保留新增任务"
fi
python3 - "${test_dir}/vless.json" <<'PYTHON' || fail "VLESS 订阅失败后没有撤销刚新增的节点"
import json, sys
with open(sys.argv[1], encoding="utf-8") as source:
    assert "rollback-phone" not in json.load(source)["clients"]
PYTHON

public_key='AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA='
preshared_key='BBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBB='
awg_add_output="$(printf '%s\n' "${preshared_key}" | env "${common_env[@]}" SERVER_KIT_NETWORK_WRITES=1 \
  bash "${MANAGER}" network node awg import auto-laptop 10.20.0.220 "${public_key}" --json)"
AWG_ADD_OUTPUT="${awg_add_output}" python3 - "${test_dir}/awg.tsv" <<'PYTHON' || fail "导入 AWG 节点没有联动发布订阅"
import json, os, sys
assert json.loads(os.environ["AWG_ADD_OUTPUT"])["name"] == "auto-laptop"
assert any(line.startswith("auto-laptop\t10.20.0.220") for line in open(sys.argv[1], encoding="utf-8"))
PYTHON
if printf '%s\n' "${preshared_key}" | env "${common_env[@]}" SERVER_KIT_NETWORK_WRITES=1 FAIL_CLASH_REFRESH=1 \
  bash "${MANAGER}" network node awg import rollback-laptop 10.20.0.221 "${public_key}" --json >/dev/null 2>&1; then
  fail "AWG 订阅发布失败时仍保留新增任务"
fi
if awk -F '\t' '$1 == "rollback-laptop" {found=1} END {exit !found}' "${test_dir}/awg.tsv"; then
  fail "AWG 订阅失败后没有撤销刚导入的节点"
fi
# X16：撤销就是删设备，照删设备收拾；这次订阅还是刷不成，名字留在待收拾清单里
python3 - "${test_dir}/node-cleanup.json" <<'PYTHON' || fail "订阅发布失败撤销的设备没记进待收拾清单"
import json, sys
names = json.load(open(sys.argv[1], encoding="utf-8"))["names"]
assert names["rollback-laptop"]["attempts"] == 1, names
PYTHON
# 66 复审低：订阅发布失败、撤销（删掉刚加的节点）的退回也没做完时，把 permission_recovery_required 转出来；
# 撤销成了的不转
if printf '%s\n' "${preshared_key}" | env "${common_env[@]}" SERVER_KIT_NETWORK_WRITES=1 FAIL_CLASH_REFRESH=1 \
  bash "${MANAGER}" network node awg import rollback-laptop2 10.20.0.221 "${public_key}" --json \
  >/dev/null 2>"${test_dir}/publish-undo.err"; then
  fail "AWG 订阅发布失败时仍报成功"
fi
! grep -q 'permission_recovery_required' "${test_dir}/publish-undo.err" ||
  fail "订阅发布失败、撤销成了，manager 却转出了 permission_recovery_required"
if printf '%s\n' "${preshared_key}" | env "${common_env[@]}" SERVER_KIT_NETWORK_WRITES=1 FAIL_CLASH_REFRESH=1 \
  FAIL_AWG_NODE_RECOVERY=remove bash "${MANAGER}" network node awg import undo-laptop 10.20.0.226 "${public_key}" --json \
  >/dev/null 2>"${test_dir}/publish-undo.err"; then
  fail "AWG 订阅发布失败、撤销也失败时仍报成功"
fi
grep -qx 'SERVER_KIT_DIAGNOSTIC:permission_recovery_required' "${test_dir}/publish-undo.err" ||
  fail "订阅发布失败、撤销的退回也没做完时，manager 没转出 permission_recovery_required"
grep -q '回滚状态无法确认' "${test_dir}/publish-undo.err" || fail "撤销没做完时提示不对"
env "${common_env[@]}" bash "${fake_awg_manager}" remove undo-laptop
refresh_count="$(grep -Fc 'refresh-clash' "${action_log}")"
[[ "${refresh_count}" -ge 4 ]] || fail "新增节点没有在同一任务中刷新订阅"
# X16：发布新节点时不沿用同名旧设备的订阅令牌
grep -Fxq 'refresh-clash rotate=auto-laptop' "${action_log}" || fail "导入新节点刷新订阅时没让它换新令牌"

# 批准新设备（docs/client/客户端设计.md 7.4）：走首次握手确认（enroll），一次性取档案令牌登记进待取清单再刷新订阅
profile_token="$(printf 'e%.0s' {1..64})"
approve_env=("${common_env[@]}" SERVER_KIT_NETWORK_WRITES=1 PROFILE_TOKENS_PATH="${test_dir}/profile-tokens.json"
  ONE_TIME_STATE_DIR="${test_dir}/once")
mkdir -p "${test_dir}/once"
refresh_before_approve="$(grep -Fc 'refresh-clash' "${action_log}")"
approve_output="$(printf '%s\n%s\n' "${preshared_key}" "${profile_token}" | env "${approve_env[@]}" \
  bash "${MANAGER}" network node awg approve new-laptop 10.20.0.223 "${public_key}" --json)"
APPROVE_OUTPUT="${approve_output}" python3 - "${test_dir}/profile-tokens.json" "${profile_token}" <<'PYTHON' || fail "批准新设备没有登记一次性令牌"
import json, os, sys
assert json.loads(os.environ["APPROVE_OUTPUT"]) == {"schema_version": 1, "kind": "awg", "operation": "approve", "name": "new-laptop"}
items = json.load(open(sys.argv[1], encoding="utf-8"))["items"]
assert items["new-laptop"]["token"] == sys.argv[2]
PYTHON
grep -Fxq 'awg-enroll:new-laptop' "${action_log}" || fail "批准新设备没有走首次握手确认"
[[ "$(grep -Fc 'refresh-clash' "${action_log}")" -gt "${refresh_before_approve}" ]] || fail "批准新设备没有刷新订阅"
# 用过的令牌、格式不对的令牌都不批；被拒时不碰 AWG
used_token="$(printf 'f%.0s' {1..64})"
touch "${test_dir}/once/$(printf '%s' "${used_token}" | sha256sum | cut -d' ' -f1)"
enroll_before="$(grep -Fc 'awg-enroll:' "${action_log}")"
for token in "${used_token}" "$(printf 'E%.0s' {1..64})" ""; do
  if printf '%s\n%s\n' "${preshared_key}" "${token}" | env "${approve_env[@]}" \
    bash "${MANAGER}" network node awg approve other-laptop 10.20.0.224 "${public_key}" --json >/dev/null 2>&1; then
    fail "批准新设备接受了用过或无效的一次性令牌"
  fi
done
[[ "$(grep -Fc 'awg-enroll:' "${action_log}")" -eq "${enroll_before}" ]] || fail "一次性令牌不对时仍登记了公钥"
if printf '%s\n%s\n' "${preshared_key}" "${profile_token}" | env "${approve_env[@]}" \
  bash "${MANAGER}" network node vless approve other-laptop "" "${public_key}" --json >/dev/null 2>&1; then
  fail "VLESS 节点接受了批准新设备"
fi
# 审查第 4 条：公钥登记失败、订阅发布失败（节点撤销）时，刚登记的一次性令牌也撤掉；66：退回也没做完时一样撤
for failure in FAIL_AWG_ENROLL FAIL_CLASH_REFRESH FAIL_AWG_NODE_RECOVERY; do
  token="$(printf '%s' "${failure}" | sha256sum | cut -d' ' -f1)"
  failure_value=1
  [[ "${failure}" != FAIL_AWG_NODE_RECOVERY ]] || failure_value=enroll
  if printf '%s\n%s\n' "${preshared_key}" "${token}" | env "${approve_env[@]}" "${failure}=${failure_value}" \
    bash "${MANAGER}" network node awg approve failed-laptop 10.20.0.225 "${public_key}" --json >/dev/null 2>&1; then
    fail "批准新设备在 ${failure} 时仍报成功"
  fi
  python3 - "${test_dir}/profile-tokens.json" <<'PYTHON' || fail "批准失败（${failure}）后待取清单里还留着它的一次性令牌"
import json, sys
items = json.load(open(sys.argv[1], encoding="utf-8"))["items"]
assert "failed-laptop" not in items, items
assert "new-laptop" in items  # 别的设备的不动
PYTHON
done
env "${common_env[@]}" bash "${fake_awg_manager}" remove new-laptop
rekey_output="$(printf '%s\n' "${preshared_key}" | env "${common_env[@]}" SERVER_KIT_NETWORK_WRITES=1 \
  bash "${MANAGER}" network node awg rekey auto-laptop "" "${public_key}" --json)"
REKEY_OUTPUT="${rekey_output}" python3 - <<'PYTHON' || fail "换密钥响应不正确"
import json, os
assert json.loads(os.environ["REKEY_OUTPUT"]) == {"schema_version": 1, "kind": "awg", "operation": "rekey", "name": "auto-laptop"}
PYTHON
grep -Fxq "awg-rekey:auto-laptop:${public_key}:44" "${action_log}" || fail "换密钥没有把新公钥和预共享密钥交给 AWG 管理脚本"
refresh_before_rekey="$(grep -Fc 'refresh-clash' "${action_log}")"
if printf '%s\n' "${preshared_key}" | env "${common_env[@]}" SERVER_KIT_NETWORK_WRITES=1 \
  bash "${MANAGER}" network node awg rekey auto-laptop 10.20.0.222 "${public_key}" --json >/dev/null 2>&1; then
  fail "换密钥接受了节点地址"
fi
if printf '%s\n' "${preshared_key}" | env "${common_env[@]}" SERVER_KIT_NETWORK_WRITES=1 \
  bash "${MANAGER}" network node vless rekey auto-laptop "" "${public_key}" --json >/dev/null 2>&1; then
  fail "VLESS 节点接受了换密钥"
fi
if printf '%s\n' "short" | env "${common_env[@]}" SERVER_KIT_NETWORK_WRITES=1 \
  bash "${MANAGER}" network node awg rekey auto-laptop "" "${public_key}" --json >/dev/null 2>&1; then
  fail "换密钥接受了无效的预共享密钥"
fi
if printf '%s\n' "${preshared_key}" | env "${common_env[@]}" SERVER_KIT_NETWORK_WRITES=1 \
  bash "${MANAGER}" network node awg rekey home-admin "" "${public_key}" --json >/dev/null 2>&1; then
  fail "管理入口节点接受了网页换密钥"
fi
if printf '%s\n' "${preshared_key}" | env "${common_env[@]}" SERVER_KIT_NETWORK_WRITES=0 \
  bash "${MANAGER}" network node awg rekey auto-laptop "" "${public_key}" --json >/dev/null 2>&1; then
  fail "未开网络写时接受了换密钥"
fi
[[ "$(grep -Fc 'awg-rekey:' "${action_log}")" -eq 1 ]] || fail "被拒绝的换密钥仍调用了 AWG 管理脚本"
[[ "$(grep -Fc 'refresh-clash' "${action_log}")" -eq "${refresh_before_rekey}" ]] || fail "换密钥不应刷新订阅"
env "${common_env[@]}" bash "${fake_vless}" client-remove auto-phone
env "${common_env[@]}" bash "${fake_vless}" apply
env "${common_env[@]}" bash "${fake_awg_manager}" remove auto-laptop

# 66：控制面只看退出码和标准输出的 JSON。AWG 管理脚本半路失败（退出码非 0）时 manager 也退出码非 0、标准输出为空，
# runner 就判「节点操作失败」；先核同样的调用不失败时出的是 JSON，免得是别的原因失败。
for operation in enable disable remove rekey; do
  node_input=""
  [[ "${operation}" != rekey ]] || node_input="${preshared_key}"
  node_arguments=(network node awg "${operation}" apie-p15v --json)
  [[ "${operation}" != rekey ]] || node_arguments=(network node awg rekey apie-p15v "" "${public_key}" --json)
  if [[ "${operation}" != remove ]]; then
    node_output="$(printf '%s\n' "${node_input}" | env "${common_env[@]}" SERVER_KIT_NETWORK_WRITES=1 \
      bash "${MANAGER}" "${node_arguments[@]}")" || fail "AWG ${operation} 不失败时 manager 也报了失败"
    NODE_OUTPUT="${node_output}" python3 -c 'import json, os; json.loads(os.environ["NODE_OUTPUT"])' ||
      fail "AWG ${operation} 成功时标准输出不是 JSON"
  fi
  node_status=0
  node_output="$(printf '%s\n' "${node_input}" | env "${common_env[@]}" SERVER_KIT_NETWORK_WRITES=1 FAIL_AWG_NODE_OP="${operation}" \
    bash "${MANAGER}" "${node_arguments[@]}" 2>/dev/null)" || node_status=$?
  [[ "${node_status}" != 0 ]] || fail "AWG ${operation} 半路失败时 manager 退出码是 0"
  [[ -z "${node_output}" ]] || fail "AWG ${operation} 半路失败时 manager 标准输出还有东西：${node_output}"
  # 退回也没做完：只把 permission_recovery_required 这一行转出来（runner 认它），底层输出照旧不转
  node_status=0
  node_output="$(printf '%s\n' "${node_input}" | env "${common_env[@]}" SERVER_KIT_NETWORK_WRITES=1 \
    FAIL_AWG_NODE_RECOVERY="${operation}" bash "${MANAGER}" "${node_arguments[@]}" 2>"${test_dir}/node-recovery.err")" ||
    node_status=$?
  [[ "${node_status}" != 0 && -z "${node_output}" ]] || fail "AWG ${operation} 退回没做完时 manager 没报失败"
  grep -qx 'SERVER_KIT_DIAGNOSTIC:permission_recovery_required' "${test_dir}/node-recovery.err" ||
    fail "AWG ${operation} 退回没做完时 manager 没转出 permission_recovery_required"
  ! grep -q '退回的话在这里' "${test_dir}/node-recovery.err" || fail "AWG ${operation} 失败时 manager 转出了底层输出"
done
grep -Fxq 'awg-enable:apie-p15v:1' "${action_log}" || fail "manager 拿着管理变更锁调 AWG 脚本时没设 SERVER_KIT_CHANGE_LOCK_HELD=1"

# X17：停用、启用后 relay-refresh；失败只警告，恢复也没做完时转出 relay_recovery_required、报失败；半路失败的不刷
is_json() { NODE_OUTPUT="$1" python3 -c 'import json, os; json.loads(os.environ["NODE_OUTPUT"])'; }
for operation in disable enable; do
  node_output="$(env "${common_env[@]}" SERVER_KIT_NETWORK_WRITES=1 \
    bash "${MANAGER}" network node awg "${operation}" apie-p15v --json)" || fail "AWG ${operation} 失败了"
  is_json "${node_output}" || fail "AWG ${operation} 输出不是 JSON：${node_output}"
  [[ "$(tail -n 2 "${action_log}" | tr '\n' '|')" == "awg-${operation}:apie-p15v:1|relay-refresh|" ]] ||
    fail "AWG ${operation} 后没紧跟着 relay-refresh：$(tail -n 2 "${action_log}" | tr '\n' '|')"
done
node_output="$(env "${common_env[@]}" SERVER_KIT_NETWORK_WRITES=1 FAIL_RELAY_REFRESH=1 \
  bash "${MANAGER}" network node awg disable apie-p15v --json 2>"${test_dir}/relay-refresh.err")" || fail "刷新失败时停用报了失败"
is_json "${node_output}" || fail "刷新失败时停用要照成，输出却不是 JSON：${node_output}"
grep -q '警告：.*relay-refresh' "${test_dir}/relay-refresh.err" || fail "刷新失败时停用没打 relay-refresh 的警告"
node_status=0
node_output="$(env "${common_env[@]}" SERVER_KIT_NETWORK_WRITES=1 FAIL_RELAY_REFRESH=recovery \
  bash "${MANAGER}" network node awg enable apie-p15v --json 2>"${test_dir}/relay-recovery.err")" || node_status=$?
[[ "${node_status}" != 0 && -z "${node_output}" ]] || fail "恢复没做完时启用要照实报失败、标准输出为空：${node_output}"
grep -qx 'SERVER_KIT_DIAGNOSTIC:relay_recovery_required:node-op-applied' "${test_dir}/relay-recovery.err" ||
  fail "恢复没做完时没转出 relay_recovery_required：$(cat "${test_dir}/relay-recovery.err")"
! grep -q 'permission_recovery_required\|保留备份：x' "${test_dir}/relay-recovery.err" ||
  fail "恢复没做完时把底层诊断、输出也转出来了：$(cat "${test_dir}/relay-recovery.err")"
relay_lines_before="$(wc -l < "${action_log}")"
if env "${common_env[@]}" SERVER_KIT_NETWORK_WRITES=1 FAIL_AWG_NODE_OP=enable \
  bash "${MANAGER}" network node awg enable apie-p15v --json >/dev/null 2>&1; then
  fail "半路失败的启用报了成功"
fi
[[ "$(wc -l < "${action_log}")" == "${relay_lines_before}" ]] || fail "半路失败的启用也跑了 relay-refresh"

# X16 删设备收拾的题在 tests/test_node_cleanup.sh。

echo "通过：总管的节点新增、批准、换密钥、停用启用照实报成败，失败时撤销干净。"
