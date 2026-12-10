#!/usr/bin/env bash
# X16：amneziawg-setup.sh 这头的删设备、同名导入。
# - 删成的设备记进待收拾清单（订阅、令牌这些由 server-kit-manager.sh network node cleanup 排空，见 test_node_cleanup.sh）。
# - 同名的还在清单里不导入；清单读不出来也不导入。
# - 同名新设备导入前清掉旧设备按名字留下的设置，清不掉不导入；在家直连读不懂只警告（主线 11-19）。
# - 配了服务端转发时，导入给这台一份新的转发身份盐；盐写不进去不导入，不退回只按名字算（审查阻断 1）。
# 台子和替身见 tests/lib/awg_node_fixture.sh（要 bash 4，送 WSL 检查机跑）。

# shellcheck source=tests/lib/awg_node_fixture.sh
source "$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)/lib/awg_node_fixture.sh"

fail() { echo "失败：$1" >&2; exit 1; }
helper="${SCRIPT_DIR}/lib/server_kit_node_cleanup.py"
relay_helper="${SCRIPT_DIR}/lib/server_kit_relay.py"
key="$(new_key)"
psk="$(awg genpsk)"
import_same() { run_op add_external_peer x16-same "" "${key}" <<< "${psk}"; }
drain() { command python3 "${helper}" finish --state "${NODE_CLEANUP_PATH}" --name x16-same; }   # manager 导入前会做
salt_of() {
  command python3 -c 'import json, sys; print(json.load(open(sys.argv[1])).get("identity_salts", {}).get("x16-same", ""))' \
    "${SERVER_RELAY_CONFIG}"
}

# 删成的记进清单
import_same >/dev/null
[[ "${op_status}" == 0 ]] || fail "导入 x16-same"
run_op remove_peer x16-same >/dev/null
[[ "${op_status}" == 0 ]] && grep -q '"x16-same"' "${NODE_CLEANUP_PATH}" || fail "删掉的设备没记进待收拾清单"

# 同名旧设备按名字留下的设置：还在清单里不导入、清单读不出来不导入；排空以后导入时清掉
mkdir -p "$(dirname -- "${CLIENT_REPORTS_PATH}")"
printf '%s\n' '{"version":1,"nodes":{"x16-same":["old.example.net"],"x12-on":["on.example.net"]},"addresses":{}}' \
  > "${NODE_DOMAINS_PATH}"
printf '%s\n' '{"version":1,"network":null,"addresses":{},"names":{},"dismissed":{"x16-same":1}}' > "${HOME_LAN_PATH}"
printf '%s\n' '{"version":1,"disabled":["x16-same"],"clean_mode":["x16-same"]}' > "${CLASH_PUBLICATION_STATE}"
printf '%s\n' '{"version":4,"airports":[],"exits":[],"default_exit_id":"","awg_exit_selections":{"x16-same":[]}}' \
  > "${CLASH_INPUT_CONFIG}"
printf '%s\n' '{"schema":1,"nodes":{"x16-same":{"address":"10.20.0.9","received_at":1,"report":{}}}}' > "${CLIENT_REPORTS_PATH}"
import_same >/dev/null 2>"${test_dir}/import.err"
[[ "${op_status}" != 0 ]] && ! any_peer_name_exists x16-same || fail "同名旧设备还没收拾完就导入了新设备"
grep -q '同名的旧设备还没收拾完' "${test_dir}/import.err" || fail "同名旧设备没收拾完时拒绝的话不对"
cp -- "${NODE_CLEANUP_PATH}" "${test_dir}/node-cleanup.saved"
printf 'not json\n' > "${NODE_CLEANUP_PATH}"
import_same >/dev/null 2>"${test_dir}/import.err"
[[ "${op_status}" != 0 ]] && ! any_peer_name_exists x16-same || fail "待收拾清单读不出来时仍导入了"
grep -q '待收拾清单.*读不出来' "${test_dir}/import.err" && ! grep -q '还没收拾完' "${test_dir}/import.err" ||
  fail "清单读不出来时拒绝的话不对（审查三小 2）：$(cat "${test_dir}/import.err")"
mv -- "${test_dir}/node-cleanup.saved" "${NODE_CLEANUP_PATH}"
drain
import_same >/dev/null
[[ "${op_status}" == 0 ]] || fail "排空以后同名导入失败"
command python3 - "${test_dir}" "${NODE_DOMAINS_PATH}" "${HOME_LAN_PATH}" "${CLASH_PUBLICATION_STATE}" \
  "${CLASH_INPUT_CONFIG}" "${CLIENT_REPORTS_PATH}" <<'PYTHON' || fail "同名新设备接手了旧设备按名字存的设置"
import json, sys
load = lambda index: json.load(open(sys.argv[index]))
assert load(2)["nodes"] == {"x12-on": ["on.example.net"]}
assert load(3)["dismissed"] == {}
assert load(4)["disabled"] == [] and load(4)["clean_mode"] == []
assert load(5)["awg_exit_selections"] == {}
assert load(6)["nodes"] == {}
PYTHON
run_op remove_peer x16-same >/dev/null
drain

# 节点域名清不掉就不导入
printf 'not json\n' > "${NODE_DOMAINS_PATH}"
import_same >/dev/null 2>&1
[[ "${op_status}" != 0 ]] && ! any_peer_name_exists x16-same || fail "旧设备的节点域名清不掉时仍导入了同名新设备"
rm -f -- "${NODE_DOMAINS_PATH}"

# 在家直连读不懂只警告、照常导入
printf '%s\n' '{"version": 99}' > "${HOME_LAN_PATH}"
import_same >/dev/null 2>"${test_dir}/import.err"
[[ "${op_status}" == 0 ]] || fail "在家直连读不懂时拒绝了导入"
grep -q 'home_lan 没清' "${test_dir}/import.err" || fail "在家直连读不懂时没警告"
run_op remove_peer x16-same >/dev/null
drain
rm -f -- "${HOME_LAN_PATH}"

# 服务端转发身份：配了服务端转发时导入给一份新盐，同名再导入换一份；盐写不进去不导入
command python3 "${relay_helper}" init --config "${SERVER_RELAY_CONFIG}" --port 2083 >/dev/null
command python3 "${relay_helper}" enable-vless --config "${SERVER_RELAY_CONFIG}" >/dev/null
import_same >/dev/null
first_salt="$(salt_of)"
[[ "${op_status}" == 0 && -n "${first_salt}" ]] || fail "导入没给新的转发身份盐"
run_op remove_peer x16-same >/dev/null
drain
import_same >/dev/null
[[ "${op_status}" == 0 && -n "$(salt_of)" && "$(salt_of)" != "${first_salt}" ]] || fail "同名再导入没换新的转发身份盐"
run_op remove_peer x16-same >/dev/null
drain
command python3 - "${SERVER_RELAY_CONFIG}" <<'PYTHON'
import json, sys
value = json.load(open(sys.argv[1]))
value["identity_salts"] = {"other": "broken"}
json.dump(value, open(sys.argv[1], "w"))
PYTHON
import_same >/dev/null 2>&1
[[ "${op_status}" != 0 ]] && ! any_peer_name_exists x16-same || fail "转发身份盐写不进去时仍导入了"

# 和现有 VLESS 客户端同名的不导入，也不换它的转发身份盐（发布状态、出口选择、转发身份两类节点共用）
printf '%s\n' '{"version":1,"clients":{"x16-vless":{"enabled":true,"allow":[]}}}' > "${VLESS_POLICY}"
printf '%s\n' "$(command python3 -c 'import json, sys; v = json.load(open(sys.argv[1])); v["identity_salts"] = {"x16-vless": "a" * 32}; print(json.dumps(v))' "${SERVER_RELAY_CONFIG}")" > "${SERVER_RELAY_CONFIG}"
salts_before="$(cat "${SERVER_RELAY_CONFIG}")"
run_op add_external_peer x16-vless "" "$(new_key)" <<< "$(awg genpsk)" >/dev/null 2>&1
[[ "${op_status}" != 0 ]] && ! any_peer_name_exists x16-vless || fail "和 VLESS 客户端同名时导入了"
[[ "$(cat "${SERVER_RELAY_CONFIG}")" == "${salts_before}" ]] || fail "和 VLESS 客户端同名时换了它的转发身份盐"

echo "X16 同名导入的题通过。"
