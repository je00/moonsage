#!/usr/bin/env bash
# 网络设置：节点域名、纯净模式、管理入口转交（按访问策略判）、节点互访临时端口拦截。台子在 tests/lib/server_kit_manager.sh。

set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
REPO_DIR="$(cd "${SCRIPT_DIR}/.." && pwd)"
MANAGER="${REPO_DIR}/server-kit-manager.sh"
# shellcheck source=tests/lib/server_kit_manager.sh
source "${SCRIPT_DIR}/lib/server_kit_manager.sh"

domain_output="$(env "${common_env[@]}" SERVER_KIT_NETWORK_WRITES=1 \
  bash "${MANAGER}" network domains set office-pc '["nas.internal.example","git.example.com"]' --json)"
DOMAIN_OUTPUT="${domain_output}" python3 - <<'PYTHON' || fail "节点域名更新响应不正确"
import json
import os

value = json.loads(os.environ["DOMAIN_OUTPUT"])
assert value["name"] == "office-pc"
assert value["address"] == "10.20.0.101"
assert value["domains"] == ["nas.internal.example", "git.example.com"]
assert value["subscriptions_refreshed"] is True
assert value["xray_refreshed"] is True
PYTHON
grep -Fq 'refresh-clash' "${action_log}" || fail "节点域名更新后没有刷新全部订阅"
grep -Fq 'refresh-vless-domains' "${action_log}" || fail "节点域名更新后没有刷新 Xray DNS"
python3 - "${test_dir}/node-domains.json" <<'PYTHON' || fail "节点域名没有持久化"
import json
import sys
with open(sys.argv[1], encoding="utf-8") as source:
    value = json.load(source)
assert value["nodes"]["office-pc"] == ["nas.internal.example", "git.example.com"]
PYTHON

custom_domain_output="$(env "${common_env[@]}" SERVER_KIT_NETWORK_WRITES=1 \
  bash "${MANAGER}" network domains set-address 192.168.0.103 '["gitea.example.com"]' --json)"
CUSTOM_DOMAIN_OUTPUT="${custom_domain_output}" python3 - <<'PYTHON' || fail "自定义 IP 域名更新响应不正确"
import json
import os

value = json.loads(os.environ["CUSTOM_DOMAIN_OUTPUT"])
assert value["operation"] == "set-address"
assert value["address"] == "192.168.0.103"
assert value["domains"] == ["gitea.example.com"]
assert value["subscriptions_refreshed"] is True
assert value["xray_refreshed"] is True
PYTHON
python3 - "${test_dir}/node-domains.json" <<'PYTHON' || fail "自定义 IP 域名没有持久化"
import json
import sys
with open(sys.argv[1], encoding="utf-8") as source:
    value = json.load(source)
assert value["addresses"]["192.168.0.103"] == ["gitea.example.com"]
assert value["nodes"]["office-pc"] == ["nas.internal.example", "git.example.com"]
PYTHON

if env "${common_env[@]}" SERVER_KIT_NETWORK_WRITES=1 \
  bash "${MANAGER}" network domains set office-pc '["*.managed.example.com"]' --json >/dev/null 2>&1; then
  fail "覆盖 VPS 域名的通配符被错误接受"
fi
python3 - "${test_dir}/node-domains.json" <<'PYTHON' || fail "被拒绝的通配符改变了现有记录"
import json
import sys
with open(sys.argv[1], encoding="utf-8") as source:
    value = json.load(source)
assert value["nodes"]["office-pc"] == ["nas.internal.example", "git.example.com"]
PYTHON

clean_output="$(env "${common_env[@]}" SERVER_KIT_NETWORK_WRITES=1 \
  bash "${MANAGER}" network node awg clean-enable office-pc --json)"
CLEAN_OUTPUT="${clean_output}" python3 - "${test_dir}/publications.json" <<'PYTHON' || fail "纯净模式没有安全持久化"
import json
import os
import sys

assert json.loads(os.environ["CLEAN_OUTPUT"]) == {
    "schema_version": 1,
    "kind": "awg",
    "operation": "clean-enable",
    "name": "office-pc",
}
with open(sys.argv[1], encoding="utf-8") as source:
    state = json.load(source)
assert state == {
    "version": 1,
    "disabled": ["home-nas"],
    "clean_mode": ["office-pc"],
}
PYTHON
grep -Fq 'refresh-clash' "${action_log}" || fail "纯净模式切换后没有刷新订阅"
if env "${common_env[@]}" SERVER_KIT_NETWORK_WRITES=1 FAIL_CLASH_REFRESH=1 \
  bash "${MANAGER}" network node awg clean-disable office-pc --json >/dev/null 2>&1; then
  fail "订阅刷新失败时仍提交了纯净模式变更"
fi
python3 - "${test_dir}/publications.json" <<'PYTHON' || fail "订阅刷新失败后没有恢复纯净模式状态"
import json
import sys
with open(sys.argv[1], encoding="utf-8") as source:
    state = json.load(source)
assert state["disabled"] == ["home-nas"]
assert state["clean_mode"] == ["office-pc"]
PYTHON

transfer_peers="${test_dir}/transfer-peers.tsv"
transfer_credentials="${test_dir}/transfer-credentials.tsv"
transfer_access="${test_dir}/transfer-access.json"
transfer_management="${test_dir}/transfer-management.conf"
printf 'office-pc\t10.20.0.101\nhome-laptop2\t10.20.0.3\n' > "${transfer_peers}"
printf 'home-laptop2\tAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=\tBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBB=\tclient\n' > "${transfer_credentials}"
printf '{"version":1,"clients":{"home-laptop2":{"mode":"unrestricted","allow":[]}}}\n' > "${transfer_access}"
cp -- "${test_dir}/management.conf" "${transfer_management}"
cat > "${test_dir}/awg" <<'BASH'
#!/usr/bin/env bash
if [[ "$*" == "show awg0 latest-handshakes" ]]; then
  printf 'AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=\t%s\n' "$(date +%s)"
  exit 0
fi
exit 1
BASH
chmod +x "${test_dir}/awg"

transfer_output="$(env "${common_env[@]}" SERVER_KIT_NETWORK_WRITES=1 \
  AWG_PEERS="${transfer_peers}" AWG_PEER_CREDENTIALS="${transfer_credentials}" \
  AWG_ACCESS_POLICY="${transfer_access}" MANAGEMENT_STATE="${transfer_management}" \
  bash "${MANAGER}" network node awg set-management home-laptop2 --json)"
TRANSFER_OUTPUT="${transfer_output}" python3 - <<'PYTHON' || fail "管理入口转交响应不正确"
import json
import os

assert json.loads(os.environ["TRANSFER_OUTPUT"]) == {
    "schema_version": 1,
    "kind": "awg",
    "operation": "set-management",
    "name": "home-laptop2",
}
PYTHON
grep -Fxq 'MANAGEMENT_ADMIN_PEER=home-laptop2' "${transfer_management}" ||
  fail "管理入口没有原子转交到目标节点"
if env "${common_env[@]}" SERVER_KIT_NETWORK_WRITES=1 \
  AWG_PEERS="${transfer_peers}" AWG_PEER_CREDENTIALS="${transfer_credentials}" \
  AWG_ACCESS_POLICY="${transfer_access}" MANAGEMENT_STATE="${transfer_management}" \
  bash "${MANAGER}" network node awg set-management home-laptop2 --json >/dev/null 2>&1; then
  fail "已经是管理入口的节点仍可重复转交"
fi

# 判断和防火墙生成（lib/awg_access.py）一致：没有策略文件、没有条目、条目没写 mode 都是完全互通；
# 受限时只认防火墙真会生成的放行规则（清洗掉的条目不算），VPS 的 TCP 22 和管理端口可以分几条放行。
transfer_access_output="${test_dir}/transfer-access.out"
transfer_with_access() {
  local policy="$1"
  rm -f -- "${transfer_access}"
  [[ "${policy}" == "<无文件>" ]] || printf '%s\n' "${policy}" > "${transfer_access}"
  cp -- "${test_dir}/management.conf" "${transfer_management}"
  env "${common_env[@]}" SERVER_KIT_NETWORK_WRITES=1 \
    AWG_PEERS="${transfer_peers}" AWG_PEER_CREDENTIALS="${transfer_credentials}" \
    AWG_ACCESS_POLICY="${transfer_access}" MANAGEMENT_STATE="${transfer_management}" \
    bash "${MANAGER}" network node awg set-management home-laptop2 --json > "${transfer_access_output}" 2>&1
}
restricted_allow() {
  printf '{"version":1,"clients":{"home-laptop2":{"mode":"restricted","allow":[%s]}}}' "$1"
}
for policy in \
  '<无文件>' \
  '{"version":1,"clients":{}}' \
  '{"version":1,"clients":{"office-pc":{"mode":"restricted","allow":[]}}}' \
  '{"version":1,"clients":{"home-laptop2":{"allow":[]}}}' \
  "$(restricted_allow '{"target":"vps","ip":"10.20.0.1","network":"tcp","ports":[22,9080]}')" \
  "$(restricted_allow '{"target":"vps","ip":"10.20.0.1","network":"tcp","ports":[22]},{"target":"vps","ip":"10.20.0.1","network":"tcp","ports":[9080]}')" \
  "$(restricted_allow '{"target":"vps","ip":"10.20.0.1","network":"all","ports":[]}')" \
  "$(restricted_allow '{"target":"all","ip":"10.20.0.0/24","network":"tcp","ports":[22,9080]}')" \
  "$(restricted_allow '{"target":"all","ip":"10.20.0.0/24","network":"tcp","ports":[22]},{"target":"vps","ip":"10.20.0.1","network":"tcp","ports":[9080]}')"; do
  transfer_with_access "${policy}" || fail "应允许的访问策略被拒绝转交管理入口：${policy}"
  grep -Fxq 'MANAGEMENT_ADMIN_PEER=home-laptop2' "${transfer_management}" ||
    fail "访问策略允许时管理入口没有转交：${policy}"
done
for policy in \
  "$(restricted_allow '')" \
  "$(restricted_allow '{"target":"vps","ip":"10.20.0.1","network":"tcp","ports":[22]}')" \
  "$(restricted_allow '{"target":"vps","network":"tcp","ports":[22,9080]}')" \
  "$(restricted_allow '{"target":"vps","ip":"10.20.0.1","network":"tcp","ports":[22.0,9080.0]}')" \
  "$(restricted_allow '{"target":"vps","ip":"10.20.0.1","network":"TCP","ports":[22,9080]}')" \
  "$(restricted_allow '{"target":"vps","ip":"10.20.0.1","network":"udp","ports":[22,9080]}')" \
  "$(restricted_allow '{"target":"all","ip":"10.20.0.3/32","network":"all","ports":[]}')" \
  "$(restricted_allow '{"target":"office-pc","ip":"10.20.0.101","network":"all","ports":[]}')" \
  '{"version":1,"clients":{"home-laptop2":{"mode":"Restricted","allow":[]}}}' \
  '{"version":1,"clients":{"home-laptop2":{"mode":null,"allow":[]}}}' \
  '{"version":2,"clients":{}}' \
  '{"version":1,"clients":{"home-laptop2":"unrestricted"}}' \
  '{"version":1,"clients":[]}' \
  '[]' \
  'not json'; do
  if transfer_with_access "${policy}"; then
    fail "不该允许的访问策略仍能转交管理入口：${policy}"
  fi
  grep -Fq '目标节点没有保留 VPS SSH 与管理网站访问权限。' "${transfer_access_output}" ||
    fail "访问策略不允许时的拒绝原因不对：${policy}"
  cmp -s -- "${test_dir}/management.conf" "${transfer_management}" ||
    fail "转交被拒绝后管理入口配置被改动：${policy}"
done
# 有待应用的策略时不转交（一提交就会生效，可能把新入口限制住）。
printf '{"version":1,"clients":{"home-laptop2":{"mode":"restricted","allow":[]}}}\n' > "${test_dir}/awg-access.pending.json"
if transfer_with_access '{"version":1,"clients":{}}'; then
  fail "存在待应用的访问策略时仍能转交管理入口"
fi
grep -Fq '存在尚未处理的 AWG 待应用策略' "${transfer_access_output}" || fail "待应用策略时的拒绝原因不对"
cmp -s -- "${test_dir}/management.conf" "${transfer_management}" || fail "待应用策略时管理入口配置被改动"
rm -f -- "${test_dir}/awg-access.pending.json"
printf '{"version":1,"clients":{"home-laptop2":{"mode":"unrestricted","allow":[]}}}\n' > "${transfer_access}"

# 节点互访临时端口拦截：status 加上网络写开关；set 要网络写、没有待应用策略、只认 on/off，失败不吐底层输出。
peer_ports_status="$(env "${common_env[@]}" SERVER_KIT_NETWORK_WRITES=1 bash "${MANAGER}" network peer-ports status --json)"
PEER_PORTS_STATUS="${peer_ports_status}" python3 - <<'PYTHON' || fail "节点互访临时端口状态不正确"
import json, os
value = json.loads(os.environ["PEER_PORTS_STATUS"])
assert value["enabled"] is False and value["network_writes"] is True and value["range"] == [49152, 65535], value
PYTHON
if env "${common_env[@]}" bash "${MANAGER}" network peer-ports set on --json >/dev/null 2>&1; then
  fail "没开网络写时仍能改节点互访临时端口开关"
fi
for bad in "maybe" "ON"; do
  if env "${common_env[@]}" SERVER_KIT_NETWORK_WRITES=1 bash "${MANAGER}" network peer-ports set "${bad}" --json >/dev/null 2>&1; then
    fail "节点互访临时端口开关接受了非法值：${bad}"
  fi
done
printf '{}\n' > "${test_dir}/awg-access.pending.json"
if env "${common_env[@]}" SERVER_KIT_NETWORK_WRITES=1 bash "${MANAGER}" network peer-ports set on --json >/dev/null 2>&1; then
  fail "有待应用策略时仍能改节点互访临时端口开关"
fi
rm -f -- "${test_dir}/awg-access.pending.json"
if grep -q 'awg-peer-ports:' "${action_log}"; then
  fail "被拒绝的开关请求仍然调用了 AWG 管理脚本"
fi
peer_ports_set="$(env "${common_env[@]}" SERVER_KIT_NETWORK_WRITES=1 bash "${MANAGER}" network peer-ports set on --json)"
PEER_PORTS_SET="${peer_ports_set}" python3 - <<'PYTHON' || fail "开启节点互访临时端口拦截后返回的状态不正确"
import json, os
value = json.loads(os.environ["PEER_PORTS_SET"])
assert value["enabled"] is True and value["active"] is True, value
PYTHON
grep -q 'awg-peer-ports:on' "${action_log}" || fail "开启没有调用 AWG 管理脚本"
peer_ports_failure="$(env "${common_env[@]}" SERVER_KIT_NETWORK_WRITES=1 FAIL_PEER_PORTS=1 \
  bash "${MANAGER}" network peer-ports set off --json 2>&1 || true)"
grep -Fq '节点互访临时端口拦截没有改成' <<< "${peer_ports_failure}" || fail "开关失败时提示不正确"
if grep -Fq '底层' <<< "${peer_ports_failure}"; then fail "开关失败时吐出了底层输出"; fi
peer_ports_recovery="$(env "${common_env[@]}" SERVER_KIT_NETWORK_WRITES=1 FAIL_PEER_PORTS=recovery \
  bash "${MANAGER}" network peer-ports set off --json 2>&1 || true)"
grep -Fxq 'SERVER_KIT_DIAGNOSTIC:permission_recovery_required' <<< "${peer_ports_recovery}" ||
  fail "恢复失败的诊断没有转发"
grep -Fq '需要人工核验' <<< "${peer_ports_recovery}" || fail "恢复失败时提示不正确"
if grep -Fq '底层' <<< "${peer_ports_recovery}"; then fail "恢复失败时吐出了底层输出"; fi
peer_ports_unreadable="$(env "${common_env[@]}" SERVER_KIT_NETWORK_WRITES=1 FAIL_PEER_PORTS_STATUS=1 \
  bash "${MANAGER}" network peer-ports set on --json 2>&1 || true)"
grep -Fxq 'SERVER_KIT_DIAGNOSTIC:peer_ports_status_unreadable' <<< "${peer_ports_unreadable}" ||
  fail "开关改了但读不到状态时没有发诊断"
if env "${common_env[@]}" bash "${MANAGER}" network peer-ports bogus --json >/dev/null 2>&1; then
  fail "network peer-ports 接受了未登记的动作"
fi

echo "通过：总管的节点域名、纯净模式、管理入口转交和临时端口拦截按规矩改，被拒时不动现状。"
