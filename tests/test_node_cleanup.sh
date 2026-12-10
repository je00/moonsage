#!/usr/bin/env bash
# X16：删设备当场收拾它留下的——取档案令牌、首次握手记录、节点域名、在家直连、待确认网关、订阅停发和纯净模式按名字清掉，
# 再整份刷新订阅（订阅、档案、enroll 文件靠整份重生成清掉，见 test_token_rotation、test_client_profile）；收拾不成删设备
# 照旧成功、照实警告、转出 node_cleanup_pending、记审计，名字留在待收拾清单里，network node cleanup 重跑接着清；
# 入网对账（沙箱里）到点交给沙箱外的临时 unit；同名的还没收拾完不导入。AWG、订阅刷新、systemd-run 都是假件。

set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
REPO_DIR="$(cd "${SCRIPT_DIR}/.." && pwd)"
MANAGER="${REPO_DIR}/server-kit-manager.sh"

fail() {
  echo "失败：$1"
  exit 1
}

test_dir="$(mktemp -d)"
trap 'rm -rf -- "${test_dir}"' EXIT
action_log="${test_dir}/actions.log"
fake_file="${test_dir}/file-manager.sh"
fake_awg_manager="${test_dir}/awg-manager.sh"

cat > "${fake_file}" <<'BASH'
#!/usr/bin/env bash
[[ "${1:-}" == "refresh-clash" ]] || exit 1
printf 'refresh-clash%s%s\n' "${ROTATE_TOKEN_NODE:+ rotate=${ROTATE_TOKEN_NODE}}" \
  "$([[ "${2:-}" != --allow-empty ]] || echo ' empty')" >> "${ACTION_LOG}"
[[ "${FAIL_CLASH_REFRESH:-0}" == "1" ]] || exit 0
echo "底层：生成订阅失败，这行不该转出去" >&2
[[ -z "${FAIL_CLASH_REFRESH_TEXT:-}" ]] || printf '%s\n' "${FAIL_CLASH_REFRESH_TEXT}" >&2
# 只在发布新节点那次（带换令牌）说的话：分得出是发布那次转出来的，还是撤销后排空那次
[[ -z "${ROTATE_TOKEN_NODE:-}" || -z "${FAIL_CLASH_PUBLISH_TEXT:-}" ]] || printf '%s\n' "${FAIL_CLASH_PUBLISH_TEXT}" >&2
exit 1
BASH
cat > "${fake_awg_manager}" <<'BASH'
#!/usr/bin/env bash
set -euo pipefail
case "${1:-}" in
  import-public|enroll)
    IFS= read -r psk || true   # 不读的话 manager 那头的 printf 可能吃 SIGPIPE（见 tests/lib/server_kit_manager.sh）
    [[ -n "${psk}" ]] || exit 1
    printf '%s\t%s\n' "${2}" "${4}" >> "${AWG_PEERS}"
    printf 'awg-%s:%s\n' "${1}" "${2}" >> "${ACTION_LOG}"
    ;;
  remove)
    temporary="$(mktemp)"
    awk -F '\t' -v name="${2}" '$1 != name' "${AWG_PEERS}" > "${temporary}"
    mv -- "${temporary}" "${AWG_PEERS}"
    printf 'awg-remove:%s\n' "${2}" >> "${ACTION_LOG}"
    ;;
  enrollment-reconcile)
    printf 'awg-enrollment-reconcile\n' >> "${ACTION_LOG}"
    printf '{"schema_version":1,"items":[],"history":[]}\n'
    [[ "${FAIL_AWG_RECONCILE:-0}" != "1" ]]
    ;;
  cleanup-audit) printf 'awg-cleanup-audit:%s:%s:%s\n' "${2}" "${3}" "${4:-}" >> "${ACTION_LOG}" ;;
  *) exit 1 ;;
esac
BASH
cat > "${test_dir}/vless-manager.sh" <<'BASH'
#!/usr/bin/env bash
printf 'vless-%s:%s\n' "${1:-}" "${2:-}" >> "${ACTION_LOG}"
BASH
printf '#!/usr/bin/env bash\nexit 0\n' > "${test_dir}/flock"
chmod +x "${fake_file}" "${fake_awg_manager}" "${test_dir}/flock" "${test_dir}/vless-manager.sh"
printf '{}\n' > "${test_dir}/xray.json"
printf 'office-pc\t10.20.0.101\n' > "${test_dir}/awg.tsv"
: > "${test_dir}/awg-disabled.tsv"
printf '{"clients":{}}\n' > "${test_dir}/vless.json"
printf '{"downloads":[]}\n' > "${test_dir}/clash.json"
mkdir -p "${test_dir}/once"

common_env=(
  PATH="${test_dir}:${PATH}"
  SERVER_KIT_TESTING=1
  FILE_MANAGER="${fake_file}"
  AWG_MANAGER="${fake_awg_manager}"
  VLESS_MANAGER="${test_dir}/vless-manager.sh"
  XRAY_CONFIG_PATH="${test_dir}/xray.json"
  AWG_STATE="${test_dir}/awg.conf"
  AWG_PEERS="${test_dir}/awg.tsv"
  AWG_DISABLED_PEERS="${test_dir}/awg-disabled.tsv"
  AWG_ACCESS_POLICY="${test_dir}/awg-access.json"
  AWG_ACCESS_PENDING_POLICY="${test_dir}/awg-access.pending.json"
  AWG_ENROLLMENTS="${test_dir}/enrollments.json"
  NODE_DOMAINS_PATH="${test_dir}/node-domains.json"
  HOME_LAN_PATH="${test_dir}/home-lan.json"
  HOME_LAN_PENDING_PATH="${test_dir}/home-gateways.json"
  CLIENT_REPORTS_PATH="${test_dir}/reports.json"
  CLASH_INPUT_CONFIG="${test_dir}/clash-inputs.json"
  SERVER_RELAY_CONFIG="${test_dir}/server-relay.json"
  NODE_CLEANUP_PATH="${test_dir}/node-cleanup.json"
  PROFILE_TOKENS_PATH="${test_dir}/profile-tokens.json"
  ONE_TIME_STATE_DIR="${test_dir}/once"
  VLESS_POLICY="${test_dir}/vless.json"
  VLESS_PENDING_POLICY="${test_dir}/vless.pending.json"
  CLASH_CONFIG="${test_dir}/clash.json"
  CLASH_PUBLICATION_STATE="${test_dir}/publications.json"
  MANAGEMENT_STATE="${test_dir}/management.conf"
  MANAGEMENT_LOCK_PATH="${test_dir}/management-change.lock"
  ACTION_LOG="${action_log}"
)
public_key='AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA='
preshared_key='BBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBB='
: > "${action_log}"

seed_removed_device() {
  printf '%s\t%s\n' "$1" "$2" >> "${test_dir}/awg.tsv"
  python3 - "${test_dir}" "$1" <<'PYTHON'
import json, os, sys, time
directory, name = sys.argv[1:]
def load(path, empty):
    path = os.path.join(directory, path)
    return json.load(open(path, encoding="utf-8")) if os.path.exists(path) else empty
tokens = load("profile-tokens.json", {"schema_version": 1, "items": {}})
tokens["items"][name] = {"token": "c" * 64, "expires_epoch": int(time.time()) + 300}
enrollments = load("enrollments.json", {"schema_version": 1, "items": {}, "history": []})
enrollments["history"].insert(0, {"name": name, "state": "active", "completed_epoch": 1})
domains = load("node-domains.json", {"version": 1, "nodes": {}, "addresses": {}})
domains["nodes"][name] = [f"{name}.example.net"]
home = {"version": 1, "network": None, "addresses": {}, "names": {}, "dismissed": {name: 1}}
publications = load("publications.json", {"version": 1, "disabled": [], "clean_mode": []})
publications["disabled"].append(name)
publications["clean_mode"].append(name)
gateways = load("home-gateways.json", {"schema": 1, "nodes": {}})
gateways["nodes"][name] = {"address": "10.20.0.9", "received_at": 1, "network": "家里", "gateway": "192.168.0.1",
                           "gateway_mac": "00:00:5e:00:53:01"}
reports = load("reports.json", {"schema": 1, "nodes": {}})
reports["nodes"][name] = {"address": "10.20.0.9", "received_at": 1, "report": {}}
inputs = load("clash-inputs.json", {"version": 4, "airports": [], "exits": [], "default_exit_id": "",
                                    "awg_exit_selections": {}})
inputs["awg_exit_selections"][name] = []
for path, value in (("profile-tokens.json", tokens), ("enrollments.json", enrollments),
                    ("node-domains.json", domains), ("home-lan.json", home), ("publications.json", publications),
                    ("home-gateways.json", gateways), ("reports.json", reports), ("clash-inputs.json", inputs)):
    json.dump(value, open(os.path.join(directory, path), "w", encoding="utf-8"))
PYTHON
  python3 "${REPO_DIR}/lib/server_kit_relay.py" new-identity --config "${test_dir}/server-relay.json" --name "$1"
}
assert_device_cleaned() {
  python3 - "${test_dir}" "$1" <<'PYTHON' || fail "删设备 $1 以后还有东西没收拾：$2"
import json, os, sys
directory, name = sys.argv[1:]
load = lambda path: json.load(open(os.path.join(directory, path), encoding="utf-8"))
assert name not in load("profile-tokens.json")["items"]
assert name not in load("node-domains.json")["nodes"]
assert name not in load("home-lan.json")["dismissed"]
assert name not in load("publications.json")["disabled"] + load("publications.json")["clean_mode"]
assert name not in load("home-gateways.json")["nodes"]
assert name not in load("reports.json")["nodes"]
assert name not in load("clash-inputs.json")["awg_exit_selections"]
assert name not in load("server-relay.json").get("identity_salts", {})
history = {item["name"]: item["state"] for item in load("enrollments.json")["history"]}
assert history[name] == "removed", history
cleanup = os.path.join(directory, "node-cleanup.json")
assert not os.path.exists(cleanup) or name not in load("node-cleanup.json")["names"]
PYTHON
}
python3 "${REPO_DIR}/lib/server_kit_relay.py" init --config "${test_dir}/server-relay.json" --port 2083 >/dev/null
python3 "${REPO_DIR}/lib/server_kit_relay.py" enable-vless --config "${test_dir}/server-relay.json" >/dev/null
# 同名的旧设备还在待收拾清单里：导入前先排空（订阅令牌不留给新设备）；排不空就不导入，也不碰 AWG
python3 "${REPO_DIR}/lib/server_kit_node_cleanup.py" mark --state "${test_dir}/node-cleanup.json" --name again-laptop
if printf '%s\n' "${preshared_key}" | env "${common_env[@]}" SERVER_KIT_NETWORK_WRITES=1 FAIL_CLASH_REFRESH=1 \
  bash "${MANAGER}" network node awg import again-laptop 10.20.0.229 "${public_key}" --json >/dev/null 2>&1; then
  fail "同名旧设备没收拾完、也排不空时仍导入了"
fi
! grep -Fxq 'awg-import-public:again-laptop' "${action_log}" || fail "排不空时还是调了 AWG 导入"
printf '%s\n' "${preshared_key}" | env "${common_env[@]}" SERVER_KIT_NETWORK_WRITES=1 \
  bash "${MANAGER}" network node awg import again-laptop 10.20.0.229 "${public_key}" --json >/dev/null ||
  fail "同名旧设备能排空时没导入"
grep -Fxq 'awg-import-public:again-laptop' "${action_log}" || fail "排空以后没导入"
python3 - "${test_dir}/node-cleanup.json" <<'PYTHON' || fail "导入前没排空同名旧设备"
import json, os, sys
assert not os.path.exists(sys.argv[1]) or "again-laptop" not in json.load(open(sys.argv[1], encoding="utf-8"))["names"]
PYTHON
env "${common_env[@]}" bash "${fake_awg_manager}" remove again-laptop
seed_removed_device gone-laptop 10.20.0.230
refresh_before_cleanup="$(grep -Fc 'refresh-clash' "${action_log}")"
remove_output="$(env "${common_env[@]}" SERVER_KIT_NETWORK_WRITES=1 \
  bash "${MANAGER}" network node awg remove gone-laptop --json 2>"${test_dir}/remove.err")" || fail "删设备失败"
[[ "${remove_output}" == '{"schema_version": 1, "kind": "awg", "operation": "remove", "name": "gone-laptop"}' ]] ||
  fail "删设备的响应变了：${remove_output}"
[[ ! -s "${test_dir}/remove.err" ]] || fail "删设备收拾成了还有警告：$(cat "${test_dir}/remove.err")"
[[ "$(grep -Fc 'refresh-clash' "${action_log}")" -gt "${refresh_before_cleanup}" ]] || fail "删设备没有刷新订阅"
assert_device_cleaned gone-laptop "当场收拾"

# 订阅刷新失败：删设备照旧成功（不退回）、照实警告；令牌这些已清，名字留在清单里等重跑
seed_removed_device half-laptop 10.20.0.231
remove_output="$(env "${common_env[@]}" SERVER_KIT_NETWORK_WRITES=1 FAIL_CLASH_REFRESH=1 \
  bash "${MANAGER}" network node awg remove half-laptop --json 2>"${test_dir}/remove.err")" ||
  fail "订阅刷新失败时删设备被退回或报了失败"
grep -q '已删除，但它的订阅、取档案令牌等没收拾完' "${test_dir}/remove.err" || fail "收拾没做完时没照实警告"
grep -q 'network node cleanup half-laptop --json' "${test_dir}/remove.err" || fail "收拾没做完时没说怎么重跑"
! grep -q '原订阅保持不变' "${test_dir}/remove.err" || fail "收拾没做完时自己断言原订阅没变"
! grep -q '这行不该转出去' "${test_dir}/remove.err" || fail "把 refresh-clash 的底层输出转出去了"
grep -qx 'SERVER_KIT_DIAGNOSTIC:node_cleanup_pending:half-laptop' "${test_dir}/remove.err" ||
  fail "收拾没做完时没转出 node_cleanup_pending（面板靠它提示）"
[[ "$(grep -c '^awg-cleanup-audit:pending:half-laptop:refresh_failed$' "${action_log}")" == 1 ]] ||
  fail "没收拾完时没记审计 node-cleanup-pending（带原因）"
# 重试再失败不重复记审计
env "${common_env[@]}" SERVER_KIT_NETWORK_WRITES=1 FAIL_CLASH_REFRESH=1 \
  bash "${MANAGER}" network node cleanup --json >/dev/null 2>&1 && fail "订阅刷新失败时排空报了成功"
[[ "$(grep -c '^awg-cleanup-audit:pending:half-laptop:' "${action_log}")" == 1 ]] || fail "重试再失败又记了一条审计"
! awk -F '\t' '$1 == "half-laptop" {found=1} END {exit !found}' "${test_dir}/awg.tsv" || fail "收拾失败把删设备退回了"
python3 - "${test_dir}/node-cleanup.json" <<'PYTHON' || fail "收拾没做完时名字没留在待收拾清单里"
import json, sys
names = json.load(open(sys.argv[1], encoding="utf-8"))["names"]
assert names["half-laptop"]["attempts"] == 2 and names["half-laptop"]["next_epoch"] > 0, names   # 删时一次、重试一次
PYTHON

# 入网对账：清单里有到点的才交临时 unit；没到点（刚失败过）不交；对账自己的退出码照旧
set_cleanup_due() {
  python3 - "${test_dir}/node-cleanup.json" "$1" <<'PYTHON'
import json, sys
value = json.load(open(sys.argv[1], encoding="utf-8"))
value["names"]["half-laptop"]["next_epoch"] = int(sys.argv[2])
json.dump(value, open(sys.argv[1], "w", encoding="utf-8"))
PYTHON
}
set_cleanup_due 4000000000
fake_systemd_run="${test_dir}/systemd-run"
cat > "${fake_systemd_run}" <<'BASH'
#!/usr/bin/env bash
printf 'systemd-run %s\n' "$*" >> "${ACTION_LOG}"
BASH
chmod +x "${fake_systemd_run}"
env "${common_env[@]}" SYSTEMD_RUN_BIN="${fake_systemd_run}" \
  bash "${MANAGER}" network enrollment reconcile --json >/dev/null || fail "入网对账失败"
! grep -q '^systemd-run ' "${action_log}" || fail "待收拾的还没到点，入网对账就交了临时 unit"
set_cleanup_due 1
if env "${common_env[@]}" SYSTEMD_RUN_BIN="${fake_systemd_run}" FAIL_AWG_RECONCILE=1 \
  bash "${MANAGER}" network enrollment reconcile --json >/dev/null 2>&1; then
  fail "入网对账失败时交了临时 unit 就报成功"
fi
grep -Fxq "systemd-run --quiet --collect --unit=server-kit-node-cleanup --setenv=SERVER_KIT_NETWORK_WRITES=1 ${REPO_DIR}/server-kit-manager.sh network node cleanup --json" \
  "${action_log}" || fail "待收拾的到点了，入网对账没交给沙箱外的临时 unit"

# 重跑排空（就是临时 unit 跑的那条）；网络写没开时不做
if env "${common_env[@]}" bash "${MANAGER}" network node cleanup --json >/dev/null 2>&1; then
  fail "没开网络写时也收拾了"
fi
cleanup_output="$(env "${common_env[@]}" SERVER_KIT_NETWORK_WRITES=1 bash "${MANAGER}" network node cleanup --json)" ||
  fail "重跑收拾失败"
[[ "${cleanup_output}" == '{"schema_version":1,"operation":"node-cleanup","state":"completed"}' ]] ||
  fail "重跑收拾的响应不对：${cleanup_output}"
assert_device_cleaned half-laptop "重跑以后"
grep -qx 'awg-cleanup-audit:done:half-laptop:' "${action_log}" || fail "重试成了没记审计 node-cleanup-done"
! grep -q 'awg-cleanup-audit:done:gone-laptop' "${action_log}" || fail "头一次就收拾成的也记了重试成功"
# 清单没记上时按名字补一台；同名的已经又是现有节点了就不清它的东西
python3 - "${test_dir}" <<'PYTHON'
import json, os, sys
path = os.path.join(sys.argv[1], "node-domains.json")
value = json.load(open(path, encoding="utf-8"))
value["nodes"]["office-pc"] = ["desk.example.net"]
value["nodes"]["lost-laptop"] = ["lost.example.net"]
json.dump(value, open(path, "w", encoding="utf-8"))
PYTHON
env "${common_env[@]}" SERVER_KIT_NETWORK_WRITES=1 bash "${MANAGER}" network node cleanup lost-laptop --json >/dev/null ||
  fail "按名字补收拾失败"
env "${common_env[@]}" SERVER_KIT_NETWORK_WRITES=1 bash "${MANAGER}" network node cleanup office-pc --json >/dev/null ||
  fail "清单里的名字又是现有节点时收拾失败"
python3 - "${test_dir}/node-domains.json" <<'PYTHON' || fail "按名字补收拾没清掉，或者清了现有节点的域名"
import json, sys
nodes = json.load(open(sys.argv[1], encoding="utf-8"))["nodes"]
assert "lost-laptop" not in nodes and nodes["office-pc"] == ["desk.example.net"], nodes
PYTHON

# 审查第 2 条：按名字的某一份读不懂（令牌清单坏了），照样整份刷新订阅（撤订阅要紧）；这台留在清单里、原因记清
seed_removed_device bad-laptop 10.20.0.232
cp -- "${test_dir}/profile-tokens.json" "${test_dir}/profile-tokens.good"
echo 'not json' > "${test_dir}/profile-tokens.json"
refresh_before="$(grep -Fc 'refresh-clash' "${action_log}")"
env "${common_env[@]}" SERVER_KIT_NETWORK_WRITES=1 bash "${MANAGER}" network node awg remove bad-laptop --json \
  >/dev/null 2>"${test_dir}/remove.err" || fail "按名字的一份读不懂时删设备报了失败"
[[ "$(grep -Fc 'refresh-clash' "${action_log}")" -gt "${refresh_before}" ]] || fail "按名字的一份读不懂就没刷新订阅"
grep -qx 'SERVER_KIT_DIAGNOSTIC:node_cleanup_pending:bad-laptop' "${test_dir}/remove.err" || fail "没清成时没转出诊断行"
grep -qx 'awg-cleanup-audit:pending:bad-laptop:settings_failed' "${action_log}" || fail "没清成时审计没记原因"
python3 - "${test_dir}" <<'PYTHON' || fail "令牌清单坏了时别的几份没照清"
import json, os, sys
load = lambda name: json.load(open(os.path.join(sys.argv[1], name), encoding="utf-8"))
assert "bad-laptop" not in load("node-domains.json")["nodes"]
assert load("node-cleanup.json")["names"]["bad-laptop"]["reason"] == "settings_failed"
PYTHON
mv -- "${test_dir}/profile-tokens.good" "${test_dir}/profile-tokens.json"
env "${common_env[@]}" SERVER_KIT_NETWORK_WRITES=1 bash "${MANAGER}" network node cleanup --json >/dev/null ||
  fail "令牌清单修好以后重跑没排空"
assert_device_cleaned bad-laptop "令牌清单修好重跑以后"

# 审查第 4 条：refresh-clash 在挪目录的半路失败，原订阅没挪回去：转出它自己的话，说要人工处理（不说会自动重试），
# 诊断行、审计 node-cleanup-manual 带要挪回的目录；重试再失败不重复记；挪回去以后重跑成了记 done
seed_removed_device stuck-laptop 10.20.0.233
stuck_text='订阅同步失败，原订阅留在 /var/lib/secure-file-service/.clash-subscriptions.rollback.42，请挪回 /var/lib/secure-file-service/clash-subscriptions。'
env "${common_env[@]}" SERVER_KIT_NETWORK_WRITES=1 FAIL_CLASH_REFRESH=1 FAIL_CLASH_REFRESH_TEXT="${stuck_text}" \
  bash "${MANAGER}" network node awg remove stuck-laptop --json >/dev/null 2>"${test_dir}/remove.err" ||
  fail "订阅目录没挪回去时删设备报了失败"
grep -Fqx "${stuck_text}" "${test_dir}/remove.err" || fail "没转出 refresh-clash 自己说的「原订阅留在…请挪回」"
grep -qx 'SERVER_KIT_DIAGNOSTIC:node_cleanup_manual:stuck-laptop' "${test_dir}/remove.err" || fail "要人工处理时没转出 node_cleanup_manual"
grep -q '要人工处理' "${test_dir}/remove.err" || fail "要人工处理时没这么说"
! grep -q '会按间隔重试' "${test_dir}/remove.err" || fail "要人工处理时还说会自动重试"
grep -qx 'awg-cleanup-audit:manual:stuck-laptop:/var/lib/secure-file-service/.clash-subscriptions.rollback.42' "${action_log}" ||
  fail "要人工处理时审计没记要挪回的目录"
env "${common_env[@]}" SERVER_KIT_NETWORK_WRITES=1 FAIL_CLASH_REFRESH=1 FAIL_CLASH_REFRESH_TEXT='缺少现有订阅目录。' \
  bash "${MANAGER}" network node cleanup --json >/dev/null 2>"${test_dir}/cleanup.err" && fail "订阅目录还没挪回去时排空报了成功"
grep -q '要人工处理' "${test_dir}/cleanup.err" && grep -q 'clash-subscriptions 不在' "${test_dir}/cleanup.err" ||
  fail "订阅目录不在时重跑没照实说"
[[ "$(grep -c '^awg-cleanup-audit:manual:stuck-laptop:' "${action_log}")" == 1 ]] || fail "重试再失败又记了一条 manual 审计"
env "${common_env[@]}" SERVER_KIT_NETWORK_WRITES=1 bash "${MANAGER}" network node cleanup --json >/dev/null ||
  fail "订阅目录挪回去以后重跑没排空"
grep -qx 'awg-cleanup-audit:done:stuck-laptop:' "${action_log}" || fail "人工处理以后重跑成了没记 done"

# 低 5：从清单里销（finish）失败也记失败、往后拉，不让对账每 15 秒整份刷新一次
seed_removed_device fin-laptop 10.20.0.234
cat > "${test_dir}/cleanup-shim.py" <<PYTHON
import os, sys
if len(sys.argv) > 1 and sys.argv[1] == "finish":
    raise SystemExit(2)
os.execv(sys.executable, [sys.executable, "${REPO_DIR}/lib/server_kit_node_cleanup.py", *sys.argv[1:]])
PYTHON
env "${common_env[@]}" SERVER_KIT_NETWORK_WRITES=1 NODE_CLEANUP_HELPER="${test_dir}/cleanup-shim.py" \
  bash "${MANAGER}" network node awg remove fin-laptop --json >/dev/null 2>"${test_dir}/remove.err" ||
  fail "销不掉时删设备报了失败"
python3 - "${test_dir}/node-cleanup.json" <<'PYTHON' || fail "销不掉时没记失败、没往后拉"
import json, sys, time
item = json.load(open(sys.argv[1], encoding="utf-8"))["names"]["fin-laptop"]
assert item["reason"] == "finish_failed" and item["next_epoch"] > time.time(), item
PYTHON
env "${common_env[@]}" SERVER_KIT_NETWORK_WRITES=1 bash "${MANAGER}" network node cleanup --json >/dev/null ||
  fail "销不掉以后重跑没排空"

# 刷新里的 relay-refresh 退回没做完（Xray、出口 DNS）：也算要人工处理，诊断行原样转出，审计记 relay-recovery
seed_removed_device relay-laptop 10.20.0.236
env "${common_env[@]}" SERVER_KIT_NETWORK_WRITES=1 FAIL_CLASH_REFRESH=1 \
  FAIL_CLASH_REFRESH_TEXT=$'SERVER_KIT_DIAGNOSTIC:permission_recovery_required\nXray 恢复未完成；保留备份：/usr/local/etc/xray/config.json.bak.X16' \
  bash "${MANAGER}" network node awg remove relay-laptop --json >/dev/null 2>"${test_dir}/remove.err" ||
  fail "转发恢复没做完时删设备报了失败"
grep -qx 'SERVER_KIT_DIAGNOSTIC:relay_recovery_required' "${test_dir}/remove.err" || fail "没把转发恢复没做完的诊断行转出来"
! grep -q 'permission_recovery_required' "${test_dir}/remove.err" || fail "转发恢复没做完说成了 AWG 退回没做完"
grep -Fqx 'Xray 恢复未完成；保留备份：/usr/local/etc/xray/config.json.bak.X16' "${test_dir}/remove.err" ||
  fail "没转出「恢复未完成」那行（处理要用里面的路径）"
grep -qx 'SERVER_KIT_DIAGNOSTIC:node_cleanup_manual:relay-laptop' "${test_dir}/remove.err" || fail "转发恢复没做完时没算要人工处理"
grep -qx 'awg-cleanup-audit:manual:relay-laptop:relay-recovery+/usr/local/etc/xray/config.json.bak.X16' "${action_log}" ||
  fail "转发恢复没做完时审计没记 relay-recovery 和要核的备份路径（面板发起的看不到命令行输出）"
env "${common_env[@]}" SERVER_KIT_NETWORK_WRITES=1 bash "${MANAGER}" network node cleanup --json >/dev/null ||
  fail "转发恢复处理完以后重跑没排空"

# 审查第 4 条：只看这台。别的名字卡着（按名字的清理一直没成），这台清干净了就不警告；同名导入也照样进行
cat > "${test_dir}/stuck-shim.py" <<PYTHON
import os, subprocess, sys
real = [sys.executable, "${REPO_DIR}/lib/server_kit_node_cleanup.py", *sys.argv[1:]]
if len(sys.argv) > 1 and sys.argv[1] == "run":
    done = subprocess.run(real, capture_output=True, text=True)
    sys.stderr.write(done.stderr)
    sys.stdout.write(done.stdout.replace("other-laptop\tok", "other-laptop\tfailed\tfake"))
    raise SystemExit(done.returncode)
os.execv(sys.executable, real)
PYTHON
python3 "${REPO_DIR}/lib/server_kit_node_cleanup.py" mark --state "${test_dir}/node-cleanup.json" --name other-laptop
seed_removed_device mine-laptop 10.20.0.237
env "${common_env[@]}" SERVER_KIT_NETWORK_WRITES=1 NODE_CLEANUP_HELPER="${test_dir}/stuck-shim.py" \
  bash "${MANAGER}" network node awg remove mine-laptop --json >/dev/null 2>"${test_dir}/remove.err" || fail "别的名字卡着时删设备失败"
! grep -q 'mine-laptop.*没收拾完\|node_cleanup_pending:mine-laptop\|node_cleanup_manual:mine-laptop' "${test_dir}/remove.err" ||
  fail "这台清干净了，因为别的名字卡着也警告了"
assert_device_cleaned mine-laptop "别的名字卡着时"
python3 "${REPO_DIR}/lib/server_kit_node_cleanup.py" mark --state "${test_dir}/node-cleanup.json" --name mine-laptop
printf '%s\n' "${preshared_key}" | env "${common_env[@]}" SERVER_KIT_NETWORK_WRITES=1 NODE_CLEANUP_HELPER="${test_dir}/stuck-shim.py" \
  bash "${MANAGER}" network node awg import mine-laptop 10.20.0.237 "${public_key}" --json >/dev/null 2>"${test_dir}/import.err" ||
  fail "别的名字卡着时同名导入被拒了：$(cat "${test_dir}/import.err")"
python3 "${REPO_DIR}/lib/server_kit_node_cleanup.py" has --state "${test_dir}/node-cleanup.json" --name other-laptop ||
  fail "卡着的名字被销了"
env "${common_env[@]}" bash "${fake_awg_manager}" remove mine-laptop
env "${common_env[@]}" SERVER_KIT_NETWORK_WRITES=1 bash "${MANAGER}" network node cleanup --json >/dev/null ||
  fail "不卡了以后重跑没排空"

# 订阅发布失败撤销：转出 refresh-clash 自己说的原订阅变没变，不自己断言「原有节点与订阅保持不变」
printf '%s\n' "${preshared_key}" | env "${common_env[@]}" SERVER_KIT_NETWORK_WRITES=1 FAIL_CLASH_REFRESH=1 \
  FAIL_CLASH_PUBLISH_TEXT='订阅同步失败，已恢复原订阅。' \
  bash "${MANAGER}" network node awg import publish-laptop 10.20.0.238 "${public_key}" --json >/dev/null 2>"${test_dir}/import.err" &&
  fail "订阅发布失败时导入报了成功"
grep -Fqx '订阅同步失败，已恢复原订阅。' "${test_dir}/import.err" || fail "订阅发布失败时没转出 refresh-clash 自己的话"
! grep -q '原有节点与订阅保持不变' "${test_dir}/import.err" || fail "订阅发布失败时自己断言了原订阅没变"
! grep -q '这行不该转出去' "${test_dir}/import.err" || fail "订阅发布失败时转出了底层输出"
env "${common_env[@]}" SERVER_KIT_NETWORK_WRITES=1 bash "${MANAGER}" network node cleanup --json >/dev/null ||
  fail "订阅发布失败撤销以后重跑没排空"

# 审查二低 6：删到一台不剩时只有现在发着的全在待收拾清单里才发空的。peers.tsv 坏成空的、还有别的设备发着时不许
! grep -q 'refresh-clash.* empty' "${action_log}" || fail "还有设备时也发了空订阅"
: > "${test_dir}/awg.tsv"
printf '{"downloads":[{"peer_name":"keep-laptop"}]}\n' > "${test_dir}/clash.json"
seed_removed_device guard-laptop 10.20.0.239
refresh_before="$(grep -Fc 'refresh-clash' "${action_log}")"
env "${common_env[@]}" SERVER_KIT_NETWORK_WRITES=1 bash "${MANAGER}" network node awg remove guard-laptop --json \
  >/dev/null 2>"${test_dir}/remove.err" || fail "删 guard-laptop 失败"
# 审查三低 2：护栏拦下时根本不调 refresh-clash（它先跑 relay-refresh，会把 Xray 里所有转发身份撤光，生成又必定失败）
[[ "$(grep -Fc 'refresh-clash' "${action_log}")" == "${refresh_before}" ]] ||
  fail "peers.tsv 是空的、可还有不在清单里的设备发着时，还调了 refresh-clash"
grep -q 'keep-laptop' "${test_dir}/remove.err" || fail "护栏拦下时没说是哪几台挡着（审查三低 1）"
printf '{"downloads":[{"peer_name":"last-laptop"}]}\n' > "${test_dir}/clash.json"
seed_removed_device last-laptop 10.20.0.235
env "${common_env[@]}" SERVER_KIT_NETWORK_WRITES=1 bash "${MANAGER}" network node awg remove last-laptop --json \
  >/dev/null 2>"${test_dir}/remove.err" || fail "删最后一台失败"
[[ "$(grep 'refresh-clash' "${action_log}" | tail -n 1)" == "refresh-clash empty" ]] || fail "删到一台不剩时没发空的订阅"
[[ ! -s "${test_dir}/remove.err" ]] || fail "删到一台不剩时有警告：$(cat "${test_dir}/remove.err")"
assert_device_cleaned last-laptop "删到一台不剩"
printf '{"downloads":[]}\n' > "${test_dir}/clash.json"
printf 'office-pc\t10.20.0.101\n' > "${test_dir}/awg.tsv"

# 审查二低 6 的护栏，再两种：
# - 还有停用的设备（停用不刷新订阅，它的条目还发着）：删掉最后一台启用的照样发空的
: > "${test_dir}/awg.tsv"
printf 'parked-laptop\t10.20.0.242\n' > "${test_dir}/awg-disabled.tsv"
printf '{"downloads":[{"peer_name":"parked-laptop"},{"peer_name":"final-laptop"}]}\n' > "${test_dir}/clash.json"
seed_removed_device final-laptop 10.20.0.243
env "${common_env[@]}" SERVER_KIT_NETWORK_WRITES=1 bash "${MANAGER}" network node awg remove final-laptop --json \
  >/dev/null 2>"${test_dir}/remove.err" || fail "还有停用设备时删最后一台启用的失败"
[[ "$(grep 'refresh-clash' "${action_log}" | tail -n 1)" == "refresh-clash empty" ]] || fail "还有停用设备时删最后一台启用的没发空订阅"
[[ ! -s "${test_dir}/remove.err" ]] || fail "还有停用设备时删最后一台启用的有警告：$(cat "${test_dir}/remove.err")"
: > "${test_dir}/awg-disabled.tsv"
# - 护栏拦下（peers.tsv 坏成空的、还有启用的发着）、生成又因为一台都没有失败：要人工处理（empty-guard），不说会自动重试
printf '{"downloads":[{"peer_name":"keep-laptop"}]}\n' > "${test_dir}/clash.json"
seed_removed_device guarded-laptop 10.20.0.244
refresh_before="$(grep -Fc 'refresh-clash' "${action_log}")"
env "${common_env[@]}" SERVER_KIT_NETWORK_WRITES=1 \
  bash "${MANAGER}" network node awg remove guarded-laptop --json >/dev/null 2>"${test_dir}/remove.err" || fail "删 guarded-laptop"
grep -qx 'SERVER_KIT_DIAGNOSTIC:node_cleanup_manual:guarded-laptop' "${test_dir}/remove.err" &&
  grep -q 'keep-laptop' "${test_dir}/remove.err" && grep -q 'peers.tsv' "${test_dir}/remove.err" &&
  grep -qx 'awg-cleanup-audit:manual:guarded-laptop:empty-guard+keep-laptop' "${action_log}" ||
  fail "护栏拦下时没说要人工处理（empty-guard），或者没列出挡着的设备"
[[ "$(grep -Fc 'refresh-clash' "${action_log}")" == "${refresh_before}" ]] || fail "护栏拦下时还调了 refresh-clash"
# - 订阅配置读不懂：拦下，审计只记 empty-guard（不带「?」，审计的格式不收），说是哪几份读不懂
echo 'not json' > "${test_dir}/clash.json"
seed_removed_device unread-laptop 10.20.0.248
env "${common_env[@]}" SERVER_KIT_NETWORK_WRITES=1 \
  bash "${MANAGER}" network node awg remove unread-laptop --json >/dev/null 2>"${test_dir}/remove.err" || fail "删 unread-laptop"
grep -qx 'awg-cleanup-audit:manual:unread-laptop:empty-guard' "${action_log}" && grep -q '读不懂' "${test_dir}/remove.err" ||
  fail "订阅配置读不懂时护栏没照实说：$(cat "${test_dir}/remove.err")"
printf '{"downloads":[]}\n' > "${test_dir}/clash.json"
printf 'office-pc\t10.20.0.101\n' > "${test_dir}/awg.tsv"
env "${common_env[@]}" SERVER_KIT_NETWORK_WRITES=1 bash "${MANAGER}" network node cleanup --json >/dev/null ||
  fail "peers.tsv 修好以后排空没成"

# 审查二低 2 补：待收拾清单连建都建不出来时（目录不在、建不了），照样整份刷新
printf 'nowhere-laptop\t10.20.0.245\n' >> "${test_dir}/awg.tsv"
refresh_before="$(grep -Fc 'refresh-clash' "${action_log}")"
env "${common_env[@]}" SERVER_KIT_NETWORK_WRITES=1 NODE_CLEANUP_PATH="/dev/null/x16/node-cleanup.json" \
  bash "${MANAGER}" network node awg remove nowhere-laptop --json >/dev/null 2>"${test_dir}/remove.err" ||
  fail "清单建不出来时删设备报了失败"
[[ "$(grep -Fc 'refresh-clash' "${action_log}")" -gt "${refresh_before}" ]] || fail "清单建不出来时没整份刷新"
grep -qx 'SERVER_KIT_DIAGNOSTIC:node_cleanup_manual:nowhere-laptop' "${test_dir}/remove.err" || fail "清单建不出来时没算要人工处理"

# 审查二低 2：待收拾清单写不进（坏了）：照样整份刷新（撤得掉它的订阅），说要人工处理、记 manual 审计
seed_removed_device list-laptop 10.20.0.240
cp -- "${test_dir}/node-cleanup.json" "${test_dir}/node-cleanup.good" 2>/dev/null || echo '{"schema_version":1,"names":{}}' > "${test_dir}/node-cleanup.good"
echo 'not json' > "${test_dir}/node-cleanup.json"
refresh_before="$(grep -Fc 'refresh-clash' "${action_log}")"
env "${common_env[@]}" SERVER_KIT_NETWORK_WRITES=1 bash "${MANAGER}" network node awg remove list-laptop --json \
  >/dev/null 2>"${test_dir}/remove.err" || fail "清单写不进时删设备报了失败"
[[ "$(grep -Fc 'refresh-clash' "${action_log}")" -gt "${refresh_before}" ]] || fail "清单写不进时没整份刷新"
grep -qx 'SERVER_KIT_DIAGNOSTIC:node_cleanup_manual:list-laptop' "${test_dir}/remove.err" || fail "清单写不进时没算要人工处理"
grep -q '不会自动重试' "${test_dir}/remove.err" || fail "清单写不进时没说系统不会自动重试"
grep -qx 'awg-cleanup-audit:manual:list-laptop:cleanup-list-unwritable' "${action_log}" || fail "清单写不进时没记 manual 审计"
mv -- "${test_dir}/node-cleanup.good" "${test_dir}/node-cleanup.json"
env "${common_env[@]}" SERVER_KIT_NETWORK_WRITES=1 bash "${MANAGER}" network node cleanup list-laptop --json >/dev/null ||
  fail "清单修好以后补记这台没排空"
assert_device_cleaned list-laptop "清单修好补记以后"

# 审查三小 1：清单写不进、强制刷新自己又半路失败（订阅目录没挪回去）：两样都记进审计、都说
seed_removed_device both-unwritable 10.20.0.246
cp -- "${test_dir}/node-cleanup.json" "${test_dir}/node-cleanup.good" 2>/dev/null || echo '{"schema_version":1,"names":{}}' > "${test_dir}/node-cleanup.good"
echo 'not json' > "${test_dir}/node-cleanup.json"
env "${common_env[@]}" SERVER_KIT_NETWORK_WRITES=1 FAIL_CLASH_REFRESH=1 FAIL_CLASH_REFRESH_TEXT="${stuck_text}" \
  bash "${MANAGER}" network node awg remove both-unwritable --json >/dev/null 2>"${test_dir}/remove.err" ||
  fail "清单写不进、刷新又半路失败时删设备报了失败"
grep -qx 'awg-cleanup-audit:manual:both-unwritable:cleanup-list-unwritable+/var/lib/secure-file-service/.clash-subscriptions.rollback.42' \
  "${action_log}" || fail "清单写不进、刷新又半路失败时审计没带要挪回的目录"
grep -q '写不进.*另外.*\.clash-subscriptions\.rollback\.42' "${test_dir}/remove.err" ||
  fail "清单写不进、刷新又半路失败时没把要挪回的目录一起说：$(cat "${test_dir}/remove.err")"
mv -- "${test_dir}/node-cleanup.good" "${test_dir}/node-cleanup.json"
env "${common_env[@]}" SERVER_KIT_NETWORK_WRITES=1 bash "${MANAGER}" network node cleanup both-unwritable --json >/dev/null ||
  fail "清单修好以后补记 both-unwritable 没排空"

# 审查三小 1：清单满了、删的又正好是最后一台：挡着发空的不是它自己（它刚删、只是没记上），照样发空的，不记 empty-guard
: > "${test_dir}/awg.tsv"
printf '{"downloads":[{"peer_name":"full-laptop"}]}\n' > "${test_dir}/clash.json"
seed_removed_device full-laptop 10.20.0.247
python3 - "${test_dir}/node-cleanup.json" <<'PYTHON'
import json, sys
names = {f"filler-{index}": {"attempts": 0, "next_epoch": 0} for index in range(256)}
json.dump({"schema_version": 1, "names": names}, open(sys.argv[1], "w"))
PYTHON
log_before="$(wc -l < "${action_log}")"
env "${common_env[@]}" SERVER_KIT_NETWORK_WRITES=1 bash "${MANAGER}" network node awg remove full-laptop --json \
  >/dev/null 2>"${test_dir}/remove.err" || fail "清单满了时删最后一台报了失败"
[[ "$(grep 'refresh-clash' "${action_log}" | tail -n 1)" == "refresh-clash empty" ]] ||
  fail "清单满了时删最后一台没发空订阅：$(cat "${test_dir}/remove.err")"
! tail -n "+$((log_before + 1))" "${action_log}" | grep -q 'empty-guard' && ! grep -q '没发空订阅' "${test_dir}/remove.err" ||
  fail "清单满了时删最后一台记成了 empty-guard"
grep -qx 'awg-cleanup-audit:manual:full-laptop:cleanup-list-unwritable' "${action_log}" || fail "清单满了时没记 cleanup-list-unwritable"
! python3 "${REPO_DIR}/lib/server_kit_node_cleanup.py" has --state "${test_dir}/node-cleanup.json" --name filler-0 ||
  fail "清单满了时发空成了，清单里别的没销"
env "${common_env[@]}" SERVER_KIT_NETWORK_WRITES=1 bash "${MANAGER}" network node cleanup full-laptop --json >/dev/null ||
  fail "清单空出来以后补记 full-laptop 没排空"
printf '{"downloads":[]}\n' > "${test_dir}/clash.json"
printf 'office-pc\t10.20.0.101\n' > "${test_dir}/awg.tsv"

# 审查二低 1：同一次里这台按名字没清成、刷新又半路失败要人工处理：manual 优先
seed_removed_device both-laptop 10.20.0.241
cp -- "${test_dir}/profile-tokens.json" "${test_dir}/profile-tokens.good"
echo 'not json' > "${test_dir}/profile-tokens.json"
env "${common_env[@]}" SERVER_KIT_NETWORK_WRITES=1 FAIL_CLASH_REFRESH=1 FAIL_CLASH_REFRESH_TEXT="${stuck_text}" \
  bash "${MANAGER}" network node awg remove both-laptop --json >/dev/null 2>"${test_dir}/remove.err" || fail "删 both-laptop"
grep -qx 'SERVER_KIT_DIAGNOSTIC:node_cleanup_manual:both-laptop' "${test_dir}/remove.err" ||
  fail "按名字没清成又要人工处理时，manual 被压掉了"
grep -qx 'awg-cleanup-audit:manual:both-laptop:/var/lib/secure-file-service/.clash-subscriptions.rollback.42' "${action_log}" ||
  fail "manual 优先时审计没记要挪回的目录"
mv -- "${test_dir}/profile-tokens.good" "${test_dir}/profile-tokens.json"
env "${common_env[@]}" SERVER_KIT_NETWORK_WRITES=1 bash "${MANAGER}" network node cleanup --json >/dev/null || fail "both-laptop 重跑没排空"

# 审查二中：VLESS 新建客户端照 AWG 导入那样，同名的已删设备还在清单里就先排空，排不空不建、不碰 VLESS
python3 "${REPO_DIR}/lib/server_kit_node_cleanup.py" mark --state "${test_dir}/node-cleanup.json" --name vless-again
if env "${common_env[@]}" SERVER_KIT_NETWORK_WRITES=1 FAIL_CLASH_REFRESH=1 \
  bash "${MANAGER}" network node vless add vless-again --json >/dev/null 2>"${test_dir}/vless.err"; then
  fail "同名旧设备没收拾完、也排不空时仍新建了 VLESS 客户端"
fi
! grep -q '^vless-client-add:vless-again$' "${action_log}" || fail "排不空时还是调了 VLESS 新建"
grep -q '同名的旧设备还没收拾完' "${test_dir}/vless.err" || fail "排不空时拒绝的话不对：$(cat "${test_dir}/vless.err")"
# 审查三小 2：清单读不出来时说清单读不出来，不说「同名的还没收拾完」
cp -- "${test_dir}/node-cleanup.json" "${test_dir}/node-cleanup.good" 2>/dev/null ||
  echo '{"schema_version":1,"names":{}}' > "${test_dir}/node-cleanup.good"
echo 'not json' > "${test_dir}/node-cleanup.json"
if env "${common_env[@]}" SERVER_KIT_NETWORK_WRITES=1 \
  bash "${MANAGER}" network node vless add vless-unread --json >/dev/null 2>"${test_dir}/vless.err"; then
  fail "待收拾清单读不出来时仍新建了 VLESS 客户端"
fi
grep -q '待收拾清单.*读不出来' "${test_dir}/vless.err" && ! grep -q '还没收拾完' "${test_dir}/vless.err" ||
  fail "清单读不出来时拒绝的话不对：$(cat "${test_dir}/vless.err")"
! grep -q '^vless-client-add:vless-unread$' "${action_log}" || fail "清单读不出来时还是调了 VLESS 新建"
mv -- "${test_dir}/node-cleanup.good" "${test_dir}/node-cleanup.json"
env "${common_env[@]}" SERVER_KIT_NETWORK_WRITES=1 bash "${MANAGER}" network node vless add vless-again --json >/dev/null \
  2>"${test_dir}/vless.err" || fail "同名旧设备能排空时 VLESS 客户端没建：$(cat "${test_dir}/vless.err")"
grep -q '^vless-client-add:vless-again$' "${action_log}" || fail "排空以后没调 VLESS 新建"
! python3 "${REPO_DIR}/lib/server_kit_node_cleanup.py" has --state "${test_dir}/node-cleanup.json" --name vless-again ||
  fail "VLESS 新建前没排空同名旧设备"


echo "X16 删设备收拾的题通过。"
