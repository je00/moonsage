#!/usr/bin/env bash
# X19：面板删 VLESS 客户端也走 X16 的待收拾清单——删成了当场排空：按名字存的设置、转发身份的盐清掉，整份刷新订阅（里面
# relay-refresh 撤掉 xray 里它的 MID 和转发身份，订阅、令牌跟着没了），都成了才销；没收拾完照旧成功、照实提示。
# 顺带解 X16 审查低 1（删过 VLESS 再删到一台不剩时空订阅被护栏挡）。新增 VLESS 发布失败的回滚也照删设备收拾；
# 停用、启用跑一次 relay-refresh（和 AWG 一样）。VLESS 管理器、AWG 管理器、订阅刷新都是假件：假 VLESS 管理器照真的那样
# 改候选、现行策略（不记清单，记清单的是 manager 自己），假订阅刷新照现有节点重写 clash-config.json 的 downloads。

set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
REPO_DIR="$(cd "${SCRIPT_DIR}/.." && pwd)"
MANAGER="${REPO_DIR}/server-kit-manager.sh"
CLEANUP="${REPO_DIR}/lib/server_kit_node_cleanup.py"
RELAY="${REPO_DIR}/lib/server_kit_relay.py"

fail() {
  echo "失败：$1"
  exit 1
}

test_dir="$(mktemp -d)"
trap 'rm -rf -- "${test_dir}"' EXIT
action_log="${test_dir}/actions.log"

cat > "${test_dir}/file-manager.sh" <<'BASH'
#!/usr/bin/env bash
set -euo pipefail
[[ "${1:-}" == "refresh-clash" ]] || exit 1
printf 'refresh-clash%s%s\n' "${ROTATE_TOKEN_NODE:+ rotate=${ROTATE_TOKEN_NODE}}" \
  "$([[ "${2:-}" != --allow-empty ]] || echo ' empty')" >> "${ACTION_LOG}"
if [[ "${FAIL_CLASH_REFRESH:-0}" == "1" || ( -n "${ROTATE_TOKEN_NODE:-}" && "${FAIL_CLASH_PUBLISH:-0}" == "1" ) ]]; then
  [[ -z "${FAIL_CLASH_REFRESH_TEXT:-}" ]] || printf '%s\n' "${FAIL_CLASH_REFRESH_TEXT}" >&2
  exit 1
fi
# 照真的那样：订阅发给启用的 AWG 和启用的 VLESS（一台都没有时只有 --allow-empty 才发空的）
python3 - "${AWG_PEERS}" "${VLESS_POLICY}" "${CLASH_CONFIG}" "${2:-}" <<'PYTHON'
import json, os, sys
peers, policy, clash, flag = sys.argv[1:]
names = [line.split("\t", 1)[0] for line in open(peers, encoding="utf-8").read().splitlines() if line]
kinds = {name: "amneziawg" for name in names}
clients = json.load(open(policy, encoding="utf-8")).get("clients", {}) if os.path.exists(policy) else {}
kinds.update({name: "vless" for name, client in clients.items() if client.get("enabled", True)})
if not kinds and flag != "--allow-empty":
    raise SystemExit("一台都没有，不发空的")
downloads = [{"peer_name": name, "node_kind": kind} for name, kind in sorted(kinds.items())]
json.dump({"mode": "clash", "downloads": downloads}, open(clash, "w", encoding="utf-8"))
PYTHON
BASH
cat > "${test_dir}/awg-manager.sh" <<'BASH'
#!/usr/bin/env bash
set -euo pipefail
case "${1:-}" in
  remove)
    temporary="$(mktemp)"
    awk -F '\t' -v name="${2}" '$1 != name' "${AWG_PEERS}" > "${temporary}"
    mv -- "${temporary}" "${AWG_PEERS}"
    printf 'awg-remove:%s\n' "${2}" >> "${ACTION_LOG}"
    ;;
  cleanup-audit) printf 'awg-cleanup-audit:%s:%s:%s\n' "${2}" "${3}" "${4:-}" >> "${ACTION_LOG}" ;;
  *) exit 1 ;;
esac
BASH
# 假 VLESS 管理器：client-* 改候选策略，apply 把候选变成现行（真的还渲染、重启 xray、记清单）；client-add 照真的那样
# 换转发身份的盐；relay-refresh 只记一笔，可以让它失败
cat > "${test_dir}/vless-manager.sh" <<BASH
#!/usr/bin/env bash
set -euo pipefail
printf 'vless-%s:%s\n' "\${1:-}" "\${2:-}" >> "\${ACTION_LOG}"
case "\${1:-}" in
  client-add|client-remove|client-enable|client-disable|client-compat-enable|client-compat-disable)
    python3 - "\${VLESS_POLICY}" "\${VLESS_PENDING_POLICY}" "\$1" "\$2" <<'PYTHON'
import json, os, sys
active, pending, action, name = sys.argv[1:]
policy = json.load(open(pending if os.path.exists(pending) else active, encoding="utf-8"))
clients = policy["clients"]
if action == "client-add":
    clients[name] = {"uuid": "77777777-7777-4777-8777-777777777777", "email": f"server-kit-vless:{name}",
                     "enabled": True, "legacy_stash": False, "allow": []}
elif action == "client-remove":
    del clients[name]
elif action.startswith("client-compat-"):
    clients[name]["legacy_stash"] = action == "client-compat-enable"
    if os.environ.get("FAKE_COMPAT_ALSO_REMOVE"):   # 别人（不拿锁）同时从候选里删了一个
        del clients[os.environ["FAKE_COMPAT_ALSO_REMOVE"]]
else:
    clients[name]["enabled"] = action == "client-enable"
json.dump(policy, open(pending, "w", encoding="utf-8"))
PYTHON
    [[ "\$1" != client-add ]] || python3 "${RELAY}" new-identity --config "\${SERVER_RELAY_CONFIG}" --name "\$2"
    ;;
  apply)
    [[ "\${FAIL_VLESS_APPLY:-0}" != "1" ]] || exit 1
    mv -- "\${VLESS_PENDING_POLICY}" "\${VLESS_POLICY}"
    ;;
  relay-refresh)
    [[ "\${FAIL_RELAY_REFRESH:-0}" == "1" ]] || exit 0
    [[ -z "\${FAIL_RELAY_REFRESH_TEXT:-}" ]] || printf '%s\n' "\${FAIL_RELAY_REFRESH_TEXT}"
    exit 1
    ;;
esac
BASH
printf '#!/usr/bin/env bash\nexit 0\n' > "${test_dir}/flock"
chmod +x "${test_dir}/file-manager.sh" "${test_dir}/awg-manager.sh" "${test_dir}/vless-manager.sh" "${test_dir}/flock"
printf '{}\n' > "${test_dir}/xray.json"
printf 'office-pc\t10.20.0.101\n' > "${test_dir}/awg.tsv"
: > "${test_dir}/awg-disabled.tsv"
printf '{"version":1,"clients":{}}\n' > "${test_dir}/vless.json"
printf '{"mode":"clash","downloads":[]}\n' > "${test_dir}/clash.json"
mkdir -p "${test_dir}/once"
python3 "${RELAY}" init --config "${test_dir}/server-relay.json" --port 2083 >/dev/null
python3 "${RELAY}" enable-vless --config "${test_dir}/server-relay.json" >/dev/null

common_env=(
  PATH="${test_dir}:${PATH}"
  SERVER_KIT_TESTING=1
  SERVER_KIT_NETWORK_WRITES=1
  FILE_MANAGER="${test_dir}/file-manager.sh"
  AWG_MANAGER="${test_dir}/awg-manager.sh"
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
: > "${action_log}"
node() {   # network node vless <动作> <名字>
  env "${common_env[@]}" "${@:3}" bash "${MANAGER}" network node vless "$1" "$2" --json
}
listed() {
  python3 "${CLEANUP}" has --state "${test_dir}/node-cleanup.json" --name "$1"
}
salt() {   # $1 名字：它的转发身份盐（没有是空）
  python3 - "${test_dir}/server-relay.json" "$1" <<'PYTHON'
import json, sys
print(json.load(open(sys.argv[1], encoding="utf-8")).get("identity_salts", {}).get(sys.argv[2], ""))
PYTHON
}

# 一个 VLESS 客户端加上按名字存的设置（停发、纯净模式、出口选择、节点域名、在家直连、上报口记的网关和上报），有盐
seed_vless_client() {
  node add "$1" >/dev/null || fail "建 VLESS 客户端 $1 失败"
  python3 - "${test_dir}" "$1" <<'PYTHON'
import json, os, sys
directory, name = sys.argv[1:]
def load(path, empty):
    path = os.path.join(directory, path)
    return json.load(open(path, encoding="utf-8")) if os.path.exists(path) else empty
domains = load("node-domains.json", {"version": 1, "nodes": {}, "addresses": {}})
domains["nodes"][name] = [f"{name}.example.net"]
home = load("home-lan.json", {"version": 1, "network": None, "addresses": {}, "names": {}, "dismissed": {}})
home["dismissed"][name] = 1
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
for path, value in (("node-domains.json", domains), ("home-lan.json", home), ("publications.json", publications),
                    ("home-gateways.json", gateways), ("reports.json", reports), ("clash-inputs.json", inputs)):
    json.dump(value, open(os.path.join(directory, path), "w", encoding="utf-8"))
PYTHON
  [[ -n "$(salt "$1")" ]] || fail "建 $1 没有转发身份盐"
}
assert_cleaned() {   # $1 名字 $2 哪种情形
  python3 - "${test_dir}" "$1" <<'PYTHON' || fail "删 VLESS $1 以后还有东西没收拾：$2"
import json, os, sys
directory, name = sys.argv[1:]
load = lambda path: json.load(open(os.path.join(directory, path), encoding="utf-8"))
assert name not in load("node-domains.json")["nodes"]
assert name not in load("home-lan.json")["dismissed"]
assert name not in load("publications.json")["disabled"] + load("publications.json")["clean_mode"]
assert name not in load("home-gateways.json")["nodes"]
assert name not in load("reports.json")["nodes"]
assert name not in load("clash-inputs.json")["awg_exit_selections"]
assert name not in load("server-relay.json").get("identity_salts", {})
assert name not in {item["peer_name"] for item in load("clash.json")["downloads"]}
cleanup = os.path.join(directory, "node-cleanup.json")
assert not os.path.exists(cleanup) or name not in load("node-cleanup.json")["names"]
PYTHON
}

# 删成了当场收拾：设置、盐、订阅都清，清单销了，响应照旧，没有警告
seed_vless_client gone-phone
seed_vless_client kept-phone
kept_salt="$(salt kept-phone)"
remove_output="$(node remove gone-phone 2>"${test_dir}/remove.err")" || fail "删 VLESS 客户端失败：$(cat "${test_dir}/remove.err")"
[[ "${remove_output}" == '{"schema_version": 1, "kind": "vless", "operation": "remove", "name": "gone-phone"}' ]] ||
  fail "删 VLESS 的响应变了：${remove_output}"
[[ ! -s "${test_dir}/remove.err" ]] || fail "收拾成了还有警告：$(cat "${test_dir}/remove.err")"
grep -Fxq 'vless-apply:' "${action_log}" || fail "删 VLESS 没 apply"
[[ "$(sed -n '/^vless-client-remove:gone-phone$/,$p' "${action_log}" | grep -c '^refresh-clash$')" -ge 1 ]] ||
  fail "删 VLESS 以后没整份刷新订阅（relay-refresh 在它里面）"
assert_cleaned gone-phone "当场收拾"
[[ "$(salt kept-phone)" == "${kept_salt}" ]] || fail "删 gone-phone 动了 kept-phone 的盐"
python3 - "${test_dir}/publications.json" "${test_dir}/clash.json" <<'PYTHON' || fail "删 gone-phone 动了 kept-phone 的设置或订阅"
import json, sys
assert "kept-phone" in json.load(open(sys.argv[1]))["disabled"]
assert "kept-phone" in {item["peer_name"] for item in json.load(open(sys.argv[2]))["downloads"]}
PYTHON

# apply 失败：删 VLESS 报失败，不记清单、不收拾（还在现行策略里的名字收拾就是清在用设备的东西）
if node remove kept-phone FAIL_VLESS_APPLY=1 >/dev/null 2>&1; then fail "apply 失败时删 VLESS 报了成功"; fi
[[ ! -e "${test_dir}/node-cleanup.json" ]] || ! listed kept-phone || fail "apply 失败也把 kept-phone 记进了清单"
[[ "$(salt kept-phone)" == "${kept_salt}" ]] || fail "apply 失败时清了 kept-phone 的盐"

# 订阅刷新失败：删照旧成功、照实提示 node_cleanup_pending，名字留在清单里；重跑排空
seed_vless_client half-phone
old_half_salt="$(salt half-phone)"
node remove half-phone FAIL_CLASH_REFRESH=1 >/dev/null 2>"${test_dir}/remove.err" || fail "刷新失败时删 VLESS 报了失败"
grep -qx 'SERVER_KIT_DIAGNOSTIC:node_cleanup_pending:half-phone' "${test_dir}/remove.err" ||
  fail "收拾没做完时没转出 node_cleanup_pending：$(cat "${test_dir}/remove.err")"
listed half-phone || fail "收拾没做完时名字没留在清单里"
grep -qx 'awg-cleanup-audit:pending:half-phone:refresh_failed' "${action_log}" || fail "没收拾完没记审计"
# 同名的没收拾完、也排不空时不建
if node add half-phone FAIL_CLASH_REFRESH=1 >/dev/null 2>&1; then fail "同名的没收拾完时新建了"; fi
env "${common_env[@]}" bash "${MANAGER}" network node cleanup --json >/dev/null || fail "重跑排空失败"
assert_cleaned half-phone "重跑以后"
node add half-phone >/dev/null || fail "收拾完以后同名新建失败"
[[ -n "$(salt half-phone)" && "$(salt half-phone)" != "${old_half_salt}" ]] || fail "同名新建没有新盐（收拾时删了旧盐）"
node remove half-phone >/dev/null 2>&1 || fail "删 half-phone"

# 新增 VLESS 发布订阅失败、回滚：照删设备收拾，新建时换的盐也撤了
if node add publish-phone FAIL_CLASH_PUBLISH=1 >/dev/null 2>"${test_dir}/add.err"; then fail "发布失败时新增报了成功"; fi
[[ -z "$(salt publish-phone)" ]] || fail "新增发布失败回滚以后，它的转发身份盐还在"
[[ ! -e "${test_dir}/node-cleanup.json" ]] || ! listed publish-phone || fail "回滚后的收拾成了，名字还在清单里"

# 新增发布失败回滚、待收拾清单又写不进：照样整份刷新一次（撤掉的那台的 MID 跟着 relay-refresh 撤），新增照报失败
log_before="$(wc -l < "${action_log}")"
if node add nolist-phone FAIL_CLASH_PUBLISH=1 NODE_CLEANUP_PATH=/dev/null/x19/node-cleanup.json >/dev/null 2>&1; then
  fail "清单写不进、发布失败时新增报了成功"
fi
tail -n "+$((log_before + 1))" "${action_log}" | grep -Fxq 'refresh-clash' ||
  fail "清单写不进时回滚以后没整份刷新"
python3 - "${test_dir}/vless.json" <<'PYTHON' || fail "清单写不进时回滚没撤掉 nolist-phone"
import json, sys
assert "nolist-phone" not in json.load(open(sys.argv[1]))["clients"]
PYTHON

# 停用、启用跑一次 relay-refresh；失败只警告，恢复没做完转 relay_recovery_required:node-op-applied 并报失败
log_before="$(wc -l < "${action_log}")"
node disable kept-phone >/dev/null || fail "停用 VLESS 失败"
tail -n "+$((log_before + 1))" "${action_log}" | grep -Fxq 'vless-relay-refresh:' || fail "停用 VLESS 以后没跑 relay-refresh"
log_before="$(wc -l < "${action_log}")"
node enable kept-phone FAIL_RELAY_REFRESH=1 >/dev/null 2>"${test_dir}/toggle.err" || fail "relay-refresh 失败时启用报了失败"
tail -n "+$((log_before + 1))" "${action_log}" | grep -Fxq 'vless-relay-refresh:' || fail "启用 VLESS 以后没跑 relay-refresh"
grep -q 'relay-refresh 没成' "${test_dir}/toggle.err" || fail "relay-refresh 失败时没警告：$(cat "${test_dir}/toggle.err")"
if node disable kept-phone FAIL_RELAY_REFRESH=1 FAIL_RELAY_REFRESH_TEXT=SERVER_KIT_DIAGNOSTIC:permission_recovery_required \
  >/dev/null 2>"${test_dir}/toggle.err"; then fail "刷新 xray 恢复没做完时停用报了成功"; fi
grep -qx 'SERVER_KIT_DIAGNOSTIC:relay_recovery_required:node-op-applied' "${test_dir}/toggle.err" ||
  fail "刷新 xray 恢复没做完时没转 relay_recovery_required:node-op-applied：$(cat "${test_dir}/toggle.err")"
node enable kept-phone >/dev/null || fail "启用回来失败"

# X16 审查低 1：一台 AWG、一台 VLESS，删了 VLESS 再删 AWG 到一台不剩：发空订阅，不被护栏挡
printf 'last-desk\t10.20.0.102\n' > "${test_dir}/awg.tsv"
node remove kept-phone >/dev/null 2>"${test_dir}/remove.err" || fail "删 kept-phone 失败"
env "${common_env[@]}" bash "${MANAGER}" network node awg remove last-desk --json >/dev/null 2>"${test_dir}/remove.err" ||
  fail "删最后一台 AWG 失败"
[[ "$(grep 'refresh-clash' "${action_log}" | tail -n 1)" == "refresh-clash empty" ]] ||
  fail "删过 VLESS 再删到一台不剩时没发空订阅：$(cat "${test_dir}/remove.err")"
[[ ! -s "${test_dir}/remove.err" ]] || fail "删到一台不剩时有警告：$(cat "${test_dir}/remove.err")"

# 删 VLESS 那次收拾没成（还在清单里），再删到一台不剩：清单里的不挡发空
printf 'last-desk\t10.20.0.102\n' > "${test_dir}/awg.tsv"
seed_vless_client stuck-phone
node remove stuck-phone FAIL_CLASH_REFRESH=1 >/dev/null 2>&1 || fail "删 stuck-phone 失败"
listed stuck-phone || fail "stuck-phone 该留在清单里"
env "${common_env[@]}" bash "${MANAGER}" network node awg remove last-desk --json >/dev/null 2>"${test_dir}/remove.err" ||
  fail "删最后一台 AWG 失败"
[[ "$(grep 'refresh-clash' "${action_log}" | tail -n 1)" == "refresh-clash empty" ]] ||
  fail "清单里的 VLESS 挡了发空订阅：$(cat "${test_dir}/remove.err")"
! listed stuck-phone || fail "发空以后 stuck-phone 还在清单里"

# 早先删除的 VLESS 还挂在订阅里（不在清单里）、删到一台不剩：护栏照挡，说用 network node cleanup <名字> 补记
printf 'last-desk\t10.20.0.102\n' > "${test_dir}/awg.tsv"
printf '{"mode":"clash","downloads":[{"peer_name":"last-desk","node_kind":"amneziawg"},{"peer_name":"orphan-phone","node_kind":"vless"}]}\n' \
  > "${test_dir}/clash.json"
env "${common_env[@]}" bash "${MANAGER}" network node awg remove last-desk --json >/dev/null 2>"${test_dir}/remove.err" ||
  fail "删最后一台 AWG 失败"
grep -q 'orphan-phone' "${test_dir}/remove.err" && grep -q 'network node cleanup orphan-phone --json' "${test_dir}/remove.err" ||
  fail "旧的没收拾的 VLESS 挡着时没说怎么补记：$(cat "${test_dir}/remove.err")"
! grep -q '规划 86' "${test_dir}/remove.err" || fail "说法里还是「删 VLESS 不收拾，规划 86」"
env "${common_env[@]}" bash "${MANAGER}" network node cleanup orphan-phone --json >/dev/null ||
  fail "补记 orphan-phone 排空失败"
[[ "$(grep 'refresh-clash' "${action_log}" | tail -n 1)" == "refresh-clash empty" ]] || fail "补记以后没发空订阅"

# X19 审查低 2：挡着的名字长、审计放不下全部时，放不下的不出截了半的补记命令，说去哪看全；审计 address 不超 200
long1="$(printf 'orphan-a%056d' 1)"; long2="$(printf 'orphan-b%056d' 2)"; long3="$(printf 'orphan-c%056d' 3)"   # 都 64 个字符
printf 'last-desk\t10.20.0.102\n' > "${test_dir}/awg.tsv"
python3 - "${test_dir}/clash.json" "${long1}" "${long2}" "${long3}" <<'PYTHON'
import json, sys
downloads = [{"peer_name": "last-desk", "node_kind": "amneziawg"}]
downloads += [{"peer_name": name, "node_kind": "vless"} for name in sys.argv[2:]]
json.dump({"mode": "clash", "downloads": downloads}, open(sys.argv[1], "w"))
PYTHON
env "${common_env[@]}" bash "${MANAGER}" network node awg remove last-desk --json >/dev/null 2>"${test_dir}/remove.err" ||
  fail "删最后一台 AWG 失败"
commands="$(grep -o 'network node cleanup [^ ]* --json' "${test_dir}/remove.err" | awk '{print $4}' | sort -u | tr '\n' ' ')"
[[ "${commands}" == "${long1} ${long2} " ]] ||
  fail "挡着的名字放不下时补记命令不对（要只有放得下的整名字）：${commands}"
grep -Fq "${test_dir}/clash.json 的 downloads" "${test_dir}/remove.err" || fail "没列全时没说去哪看全：$(cat "${test_dir}/remove.err")"
audit_detail="$(grep '^awg-cleanup-audit:manual:last-desk:' "${action_log}" | tail -n 1)"
audit_detail="${audit_detail#awg-cleanup-audit:manual:last-desk:}"
[[ "${audit_detail}" == "empty-guard+${long1}+${long2}+..." && ${#audit_detail} -le 176 ]] ||
  fail "审计记的挡着的几台不对：${audit_detail}"
# 照说法逐个补记：前两台补的时候别的还挡着，排空照旧不成，但名字记上了；第三台补完就排空了
for name in "${long1}" "${long2}"; do
  env "${common_env[@]}" bash "${MANAGER}" network node cleanup "${name}" --json >/dev/null 2>&1 || true
  listed "${name}" || fail "补记 ${name} 没记上"
done
env "${common_env[@]}" bash "${MANAGER}" network node cleanup "${long3}" --json >/dev/null || fail "三台都补记以后排空失败"
[[ "$(grep 'refresh-clash' "${action_log}" | tail -n 1)" == "refresh-clash empty" ]] || fail "三台都补记以后没发空订阅"

# X19 审查低 3：VLESS 客户端名字可以到 64 个字符，收拾审计照记（以前 cleanup-audit 只许 63 个）；65 个照拒
long_name="$(printf 'vless-%058d' 1)"
audit_env=(AWG_DIR="${test_dir}/audit-awg" SERVER_KIT_DIR="${test_dir}/audit-sk")
env "${audit_env[@]}" bash "${REPO_DIR}/amneziawg-setup.sh" cleanup-audit pending "${long_name}" refresh_failed ||
  fail "64 个字符的名字记不进收拾审计"
grep -q "action=node-cleanup-pending subject=${long_name} address=refresh_failed" "${test_dir}/audit-sk/amneziawg-audit.log" ||
  fail "收拾审计里没有 64 个字符的那条"
if env "${audit_env[@]}" bash "${REPO_DIR}/amneziawg-setup.sh" cleanup-audit pending "${long_name}x" refresh_failed 2>/dev/null; then
  fail "65 个字符的名字也记进了收拾审计"
fi

# X19 审查低 6：兼容开关不渲染 xray、直接提交候选：照 apply 那样提交快照；快照里混进了删客户端（别人改了候选）
# 就不提交（删客户端要渲染 xray、记待收拾清单，走 apply）
node add compat-a >/dev/null || fail "建 compat-a 失败"
node add compat-b >/dev/null || fail "建 compat-b 失败"
node compat-enable compat-a >/dev/null || fail "兼容开关开不了"
[[ ! -e "${test_dir}/vless.pending.json" ]] || fail "兼容开关提交以后候选还在"
if node compat-disable compat-a FAKE_COMPAT_ALSO_REMOVE=compat-b >/dev/null 2>&1; then
  fail "候选里混进了删客户端，兼容开关照样提交了"
fi
python3 - "${test_dir}/vless.json" <<'PYTHON' || fail "候选里混进了删客户端时动了现行策略"
import json, sys
clients = json.load(open(sys.argv[1]))["clients"]
assert clients["compat-a"]["legacy_stash"] is True and "compat-b" in clients, clients
PYTHON
! listed compat-b || fail "没提交的 compat-b 记进了清单"

echo "X19 删 VLESS 收拾的题通过。"
