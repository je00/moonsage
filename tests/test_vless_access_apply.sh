#!/usr/bin/env bash

set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
REPO_DIR="$(cd "${SCRIPT_DIR}/.." && pwd)"
# shellcheck disable=SC1090
source "${REPO_DIR}/debian_vless_manager.sh"

test_dir="$(mktemp -d)"
trap 'rm -rf -- "${test_dir}"' EXIT

if [[ "${MSYSTEM:-}" != "" ]]; then
  install() {
    local directory_mode=0
    local operands=()
    while (($#)); do
      case "$1" in
        -d) directory_mode=1; shift ;;
        -m|-o|-g) shift 2 ;;
        --) shift ;;
        *) operands+=("$1"); shift ;;
      esac
    done
    if (( directory_mode )); then
      mkdir -p -- "${operands[@]}"
    else
      cp -- "${operands[-2]}" "${operands[-1]}"
    fi
  }
fi

CONFIG_DIR="${test_dir}/xray"
CONFIG_PATH="${CONFIG_DIR}/config.json"
SERVER_KIT_DIR="${test_dir}/server-kit"
VLESS_ACCESS_PATH="${SERVER_KIT_DIR}/vless-access.json"
VLESS_ACCESS_PENDING_PATH="${SERVER_KIT_DIR}/vless-access.pending.json"
NODE_DOMAINS_PATH="${SERVER_KIT_DIR}/node-domains.json"
VLESS_ACCESS_AUDIT_PATH="${test_dir}/log/vless-access.log"
VLESS_ACCESS_HELPER="${REPO_DIR}/lib/vless_access.py"
AWG_PEER_DB="${test_dir}/amneziawg/peers.tsv"
AWG_STATE_FILE="${test_dir}/amneziawg/manager.conf"
PUBLIC_SSH_VERIFIED_PATH="${SERVER_KIT_DIR}/run/verified"
VLESS_SKIP_SSH_GATE=1
XRAY_BIN="${test_dir}/xray-bin"

mkdir -p "${CONFIG_DIR}" "${SERVER_KIT_DIR}" "$(dirname "${AWG_PEER_DB}")"
printf 'apie-p15v\t10.20.0.201\n' > "${AWG_PEER_DB}"
printf 'AWG_SERVER_IP=10.20.0.1\n' > "${AWG_STATE_FILE}"
cat > "${NODE_DOMAINS_PATH}" <<'JSON'
{
  "version": 1,
  "nodes": {"apie-p15v": ["*.internal.example", "git.example.com"]}
}
JSON
cat > "${CONFIG_PATH}" <<'JSON'
{
  "inbounds": [
    {
      "tag": "vless-public",
      "protocol": "vless",
      "settings": {
        "clients": [
          {
            "id": "11111111-1111-4111-8111-111111111111",
            "email": "generic",
            "flow": "xtls-rprx-vision"
          }
        ]
      }
    }
  ],
  "outbounds": [
    {"tag": "direct", "protocol": "freedom"},
    {"tag": "block", "protocol": "blackhole"}
  ],
  "routing": {"rules": []}
}
JSON
cat > "${XRAY_BIN}" <<'EOF'
#!/usr/bin/env bash
python3 -m json.tool "${@: -1}" >/dev/null
EOF
chmod 700 "${XRAY_BIN}"

FAIL_RESTART=0
TEST_SERVICE_USER="$(id -un)"
if [[ "${MSYSTEM:-}" != "" ]]; then
  id() {
    [[ "${1:-}" == "-gn" ]] && { echo root; return 0; }
    return 0
  }
fi
systemctl() {
  case "${1:-}" in
    show) echo "${TEST_SERVICE_USER}" ;;
    restart)
      if [[ "${FAIL_RESTART}" == "1" ]]; then
        FAIL_RESTART=0
        return 1
      fi
      ;;
    is-active) return 0 ;;
    *) return 0 ;;
  esac
}

vless_access_helper client-add home-iphone --uuid 22222222-2222-4222-8222-222222222222 >/dev/null
vless_access_helper allow home-iphone vps 22 tcp >/dev/null
vless_access_helper allow home-iphone apie-p15v 22 tcp >/dev/null
apply_vless_access >/dev/null

[[ -r "${VLESS_ACCESS_PATH}" && ! -e "${VLESS_ACCESS_PENDING_PATH}" ]] || {
  echo "失败：成功应用后没有提交活动策略。"
  exit 1
}
python3 - "${CONFIG_PATH}" <<'PYTHON'
import json
import sys

with open(sys.argv[1], encoding="utf-8") as source:
    config = json.load(source)
clients = config["inbounds"][0]["settings"]["clients"]
assert [item["email"] for item in clients] == ["generic", "server-kit-vless:home-iphone"]
outbound = next(item for item in config["outbounds"] if item.get("tag") == "server-kit-vless-home-iphone")
assert outbound["settings"] == {"domainStrategy": "UseIP"}
assert config["dns"]["hosts"] == {
    "domain:internal.example": "10.20.0.201",
    "git.example.com": "10.20.0.201",
}
assert config["dns"]["servers"] == ["localhost"]
rules = config["routing"]["rules"]
# X17：最前挡回环和 VPS 自己的地址，放行在中间，兜底挡 AWG 网段加 geoip:private、回环几段、VPS 自己的地址
assert rules[0]["ip"][:4] == ["0.0.0.0/8", "127.0.0.0/8", "::/128", "::1/128"]
assert rules[0]["outboundTag"] == "block"
assert rules[1]["ip"] == ["10.20.0.201/32"]
assert rules[1]["network"] == "tcp"
assert rules[2]["ip"] == ["10.20.0.1/32"]
assert rules[3]["ip"][:2] == ["10.20.0.0/24", "geoip:private"]
assert rules[3]["outboundTag"] == "block"
assert rules[4]["ip"] == ["0.0.0.0/0", "::/0"]
PYTHON

vless_access_helper allow home-iphone apie-p15v 443 tcp >/dev/null
apply_vless_access >/dev/null
require_root() { return 0; }
check_debian() { return 0; }
main deny home-iphone apie-p15v 22 tcp >/dev/null
python3 - "${VLESS_ACCESS_PENDING_PATH}" <<'PYTHON'
import json
import sys

with open(sys.argv[1], encoding="utf-8") as source:
    policy = json.load(source)
rules = [
    item for item in policy["clients"]["home-iphone"]["allow"]
    if item.get("target") == "apie-p15v"
]
assert rules == [{
    "target": "apie-p15v", "ip": "10.20.0.201",
    "ports": [443], "network": "tcp",
}]
PYTHON
apply_vless_access >/dev/null
vless_access_helper deny home-iphone apie-p15v >/dev/null
apply_vless_access >/dev/null

cat > "${NODE_DOMAINS_PATH}" <<'JSON'
{
  "version": 1,
  "nodes": {"apie-p15v": ["code.example.com"]}
}
JSON
refresh_vless_domains >/dev/null
python3 - "${CONFIG_PATH}" <<'PYTHON'
import json
import sys

with open(sys.argv[1], encoding="utf-8") as source:
    config = json.load(source)
assert config["dns"]["hosts"] == {"code.example.com": "10.20.0.201"}
PYTHON

vless_access_helper allow home-iphone all >/dev/null
apply_vless_access >/dev/null
python3 - "${CONFIG_PATH}" <<'PYTHON'
import json
import sys

with open(sys.argv[1], encoding="utf-8") as source:
    config = json.load(source)
rules = config["routing"]["rules"]
full_access = next(rule for rule in rules if rule.get("ip") == ["10.20.0.0/24"] and rule.get("outboundTag") != "block")
assert "network" not in full_access
assert "port" not in full_access
PYTHON

vless_access_helper allow home-iphone all 22 tcp >/dev/null
apply_vless_access >/dev/null
python3 - "${CONFIG_PATH}" <<'PYTHON'
import json
import sys

with open(sys.argv[1], encoding="utf-8") as source:
    config = json.load(source)
rules = config["routing"]["rules"]
allows = [
    rule for rule in rules
    if rule.get("ip") == ["10.20.0.0/24"] and rule.get("outboundTag") != "block"
]
assert len(allows) == 2
limited = next(rule for rule in allows if rule.get("network") == "tcp")
assert limited["network"] == "tcp"
assert limited["port"] == "22"
PYTHON

vless_access_helper deny home-iphone all '' all >/dev/null
apply_vless_access >/dev/null
python3 - "${CONFIG_PATH}" <<'PYTHON'
import json
import sys

with open(sys.argv[1], encoding="utf-8") as source:
    config = json.load(source)
allows = [
    rule for rule in config["routing"]["rules"]
    if rule.get("ip") == ["10.20.0.0/24"] and rule.get("outboundTag") != "block"
]
assert len(allows) == 1
assert allows[0]["network"] == "tcp"
assert allows[0]["port"] == "22"
PYTHON

before_hash="$(sha256sum "${CONFIG_PATH}" | awk '{print $1}')"
vless_access_helper client-add failing-client --uuid 33333333-3333-4333-8333-333333333333 >/dev/null
FAIL_RESTART=1
if apply_vless_access >/dev/null 2>&1; then
  echo "失败：模拟重启失败时 apply 仍返回成功。"
  exit 1
fi
after_hash="$(sha256sum "${CONFIG_PATH}" | awk '{print $1}')"
[[ "${before_hash}" == "${after_hash}" ]] || {
  echo "失败：Xray 重启失败后没有恢复旧配置。"
  exit 1
}
[[ -r "${VLESS_ACCESS_PENDING_PATH}" ]] || {
  echo "失败：应用失败后错误提交了待应用策略。"
  exit 1
}

# X16：新建 VLESS 客户端给它一份新的服务端转发身份盐（同名删掉过的设备留着的订阅里那个 UUID 不再有效）；
# 盐写不进去（配置坏了）就新建失败，不退回只按名字算；没配服务端转发时照常新建
SERVER_RELAY_CONFIG="${SERVER_KIT_DIR}/server-relay.json"
# 新建客户端时清的那几份、待收拾清单、管理变更锁都指到测试目录（检查机上不碰真文件）
HOME_LAN_PATH="${SERVER_KIT_DIR}/home-lan.json"
HOME_GATEWAYS_PATH="${test_dir}/report/home-gateways.json"
CLIENT_REPORTS_PATH="${test_dir}/report/reports.json"
CLASH_PUBLICATION_STATE="${SERVER_KIT_DIR}/clash-publications.json"
CLASH_INPUT_CONFIG="${SERVER_KIT_DIR}/clash-inputs.json"
NODE_CLEANUP_PATH="${test_dir}/amneziawg/node-cleanup.json"
MANAGEMENT_LOCK_PATH="${test_dir}/management-change.lock"
rm -f -- "${VLESS_ACCESS_PENDING_PATH}"
( main client-add relay-free >/dev/null ) || { echo "失败：没配服务端转发时新建客户端失败了。"; exit 1; }
[[ ! -e "${SERVER_RELAY_CONFIG}" ]] || { echo "失败：没配服务端转发时写出了转发配置。"; exit 1; }
rm -f -- "${VLESS_ACCESS_PENDING_PATH}"
python3 "${SERVER_RELAY_HELPER}" init --config "${SERVER_RELAY_CONFIG}" --port 2083 >/dev/null
python3 "${SERVER_RELAY_HELPER}" enable-vless --config "${SERVER_RELAY_CONFIG}" >/dev/null
( main client-add relay-phone >/dev/null ) || { echo "失败：新建 VLESS 客户端失败。"; exit 1; }
python3 - "${SERVER_RELAY_CONFIG}" <<'PYTHON' || { echo "失败：新建 VLESS 客户端没有新的转发身份盐。"; exit 1; }
import json, sys
assert set(json.load(open(sys.argv[1]))["identity_salts"]) == {"relay-phone"}
PYTHON
rm -f -- "${VLESS_ACCESS_PENDING_PATH}"
# 撞上现有名字（VLESS 客户端、AWG 节点）在换盐之前就拒：在用设备的转发 UUID 不能被换掉
( main client-add relay-dup >/dev/null ) || { echo "失败：新建 relay-dup 失败。"; exit 1; }
salts_before="$(cat "${SERVER_RELAY_CONFIG}")"
for existing in relay-dup apie-p15v; do
  if ( main client-add "${existing}" >/dev/null 2>&1 ); then
    echo "失败：和现有的 ${existing} 同名时新建了客户端。"
    exit 1
  fi
  [[ "$(cat "${SERVER_RELAY_CONFIG}")" == "${salts_before}" ]] || { echo "失败：和现有的 ${existing} 同名时换了它的转发身份盐。"; exit 1; }
done
rm -f -- "${VLESS_ACCESS_PENDING_PATH}"
python3 - "${SERVER_RELAY_CONFIG}" <<'PYTHON'
import json, sys
value = json.load(open(sys.argv[1]))
value["identity_salts"]["relay-phone"] = "broken"
json.dump(value, open(sys.argv[1], "w"))
PYTHON
if ( main client-add relay-tablet >/dev/null 2>&1 ); then
  echo "失败：转发身份盐写不进去时仍新建了客户端。"
  exit 1
fi
[[ ! -e "${VLESS_ACCESS_PENDING_PATH}" ]] || { echo "失败：转发身份盐写不进去时候选策略里留下了这个客户端。"; exit 1; }
python3 - "${SERVER_RELAY_CONFIG}" <<'PYTHON'
import json, sys
value = json.load(open(sys.argv[1]))
value["identity_salts"] = {}
json.dump(value, open(sys.argv[1], "w"))
PYTHON

# 审查二中：VLESS 新建客户端不接手同名已删 AWG 设备的东西
# - 同名的还在待收拾清单里（清单读不出来也算）不建
python3 "${REPO_DIR}/lib/server_kit_node_cleanup.py" mark --state "${NODE_CLEANUP_PATH}" --name old-phone
if ( main client-add old-phone >/dev/null 2>"${test_dir}/add.err" ); then echo "失败：同名旧设备还没收拾完就新建了 VLESS 客户端。"; exit 1; fi
grep -q '同名的旧设备还没收拾完' "${test_dir}/add.err" || { echo "失败：同名旧设备没收拾完时拒绝的话不对。"; exit 1; }
[[ ! -e "${VLESS_ACCESS_PENDING_PATH}" ]] || { echo "失败：没建也留下了候选策略。"; exit 1; }
# 审查三小 2：清单读不出来时说清单读不出来，不说「同名的还没收拾完」
echo 'not json' > "${NODE_CLEANUP_PATH}"
if ( main client-add old-phone >/dev/null 2>"${test_dir}/add.err" ); then echo "失败：待收拾清单读不出来时新建了 VLESS 客户端。"; exit 1; fi
grep -q '待收拾清单.*读不出来' "${test_dir}/add.err" && ! grep -q '还没收拾完' "${test_dir}/add.err" ||
  { echo "失败：清单读不出来时拒绝的话不对：$(cat "${test_dir}/add.err")"; exit 1; }
[[ ! -e "${VLESS_ACCESS_PENDING_PATH}" ]] || { echo "失败：清单读不出来没建也留下了候选策略。"; exit 1; }
rm -f -- "${NODE_CLEANUP_PATH}"
# - 新建时清掉它按名字留下的设置：停发、纯净模式、出口选择、节点域名、上报
mkdir -p "${test_dir}/report"
printf '%s\n' '{"version":1,"disabled":["old-phone"],"clean_mode":["old-phone"]}' > "${CLASH_PUBLICATION_STATE}"
printf '%s\n' '{"version":4,"airports":[],"exits":[],"default_exit_id":"","awg_exit_selections":{"old-phone":[]}}' > "${CLASH_INPUT_CONFIG}"
printf '%s\n' '{"schema":1,"nodes":{"old-phone":{"address":"10.20.0.9","received_at":1,"report":{}}}}' > "${CLIENT_REPORTS_PATH}"
nodes_before="$(cat "${NODE_DOMAINS_PATH}")"
python3 - "${NODE_DOMAINS_PATH}" <<'PYTHON'
import json, sys
value = json.load(open(sys.argv[1]))
value["nodes"]["old-phone"] = ["old.example.net"]
json.dump(value, open(sys.argv[1], "w"))
PYTHON
( main client-add old-phone >/dev/null ) || { echo "失败：同名旧设备收拾完以后新建 VLESS 客户端失败。"; exit 1; }
python3 - "${CLASH_PUBLICATION_STATE}" "${CLASH_INPUT_CONFIG}" "${CLIENT_REPORTS_PATH}" "${NODE_DOMAINS_PATH}" <<'PYTHON' ||
import json, sys
load = lambda index: json.load(open(sys.argv[index]))
assert load(1)["disabled"] == [] and load(1)["clean_mode"] == []
assert load(2)["awg_exit_selections"] == {}
assert load(3)["nodes"] == {}
assert "old-phone" not in load(4)["nodes"]
PYTHON
  { echo "失败：新建 VLESS 客户端接手了同名旧设备按名字留下的设置。"; exit 1; }
rm -f -- "${VLESS_ACCESS_PENDING_PATH}"
printf '%s\n' "${nodes_before}" > "${NODE_DOMAINS_PATH}"
# - 清不掉就不建，候选策略里也撤了
cp -- "${NODE_DOMAINS_PATH}" "${test_dir}/node-domains.saved"
echo 'not json' > "${NODE_DOMAINS_PATH}"
if ( main client-add old-phone >/dev/null 2>&1 ); then echo "失败：旧设置清不掉时仍新建了 VLESS 客户端。"; exit 1; fi
[[ ! -e "${VLESS_ACCESS_PENDING_PATH}" ]] || { echo "失败：旧设置清不掉时候选策略里留下了这个客户端。"; exit 1; }
# 审查三小 4：原来就有候选（命令行接着改）时只撤候选里这一个；撤不掉照实说，不说「也撤了」
cp -- "${test_dir}/node-domains.saved" "${NODE_DOMAINS_PATH}"
( main client-add pending-phone >/dev/null ) || { echo "失败：建一份候选失败。"; exit 1; }
echo 'not json' > "${NODE_DOMAINS_PATH}"
if ( main client-add old-phone >/dev/null 2>"${test_dir}/undo.err" ); then echo "失败：旧设置清不掉时仍新建了 VLESS 客户端。"; exit 1; fi
grep -q '候选策略里也撤了' "${test_dir}/undo.err" || { echo "失败：撤成了没说：$(cat "${test_dir}/undo.err")"; exit 1; }
python3 - "${VLESS_ACCESS_PENDING_PATH}" <<'PYTHON' || { echo "失败：原来就有候选时撤错了。"; exit 1; }
import json, sys
clients = json.load(open(sys.argv[1]))["clients"]
assert "pending-phone" in clients and "old-phone" not in clients, clients
PYTHON
if (
  eval "original_$(declare -f vless_access_helper)"
  vless_access_helper() { [[ "$1" != client-remove ]] || return 1; original_vless_access_helper "$@"; }
  main client-add old-phone >/dev/null 2>"${test_dir}/undo.err"
); then echo "失败：旧设置清不掉时仍新建了 VLESS 客户端。"; exit 1; fi
grep -q '没撤掉 old-phone' "${test_dir}/undo.err" && ! grep -q '也撤了' "${test_dir}/undo.err" ||
  { echo "失败：候选里撤不掉时没照实说：$(cat "${test_dir}/undo.err")"; exit 1; }
rm -f -- "${VLESS_ACCESS_PENDING_PATH}"
mv -- "${test_dir}/node-domains.saved" "${NODE_DOMAINS_PATH}"

# 审查二低 4：新建客户端、改转发配置拿管理变更锁（写 server-relay.json 的盐）；别人拿着锁时拒绝、不动
# 后台那个拿到锁才往 held 写，release 收到一行才放（照 test_amneziawg_node_guard.sh，不靠 sleep 等）
mkfifo "${test_dir}/held" "${test_dir}/release"
(
  exec 7>"${MANAGEMENT_LOCK_PATH}"
  flock 7
  echo held > "${test_dir}/held"
  read -r _ < "${test_dir}/release"
) >/dev/null 2>&1 &
lock_holder=$!
trap 'kill "${lock_holder}" 2>/dev/null || true; rm -rf -- "${test_dir}"' EXIT   # 中途失败退出时别留个等 release 的
read -r _ < "${test_dir}/held"
salts_before="$(cat "${SERVER_RELAY_CONFIG}")"
for command in "client-add locked-phone" "relay-vless-enable" "relay-shadowsocks-disable" "relay-dns" "relay-enable"; do
  # shellcheck disable=SC2086
  if ( main ${command} >/dev/null 2>"${test_dir}/locked.err" ); then echo "失败：别人拿着锁时 ${command} 照做了。"; exit 1; fi
  grep -q '已有管理变更正在执行' "${test_dir}/locked.err" || { echo "失败：${command} 拒绝的话不对：$(cat "${test_dir}/locked.err")"; exit 1; }
done
[[ "$(cat "${SERVER_RELAY_CONFIG}")" == "${salts_before}" && ! -e "${VLESS_ACCESS_PENDING_PATH}" ]] ||
  { echo "失败：别人拿着锁时动了转发配置或候选策略。"; exit 1; }
# manager 自己拿着锁调（SERVER_KIT_CHANGE_LOCK_HELD=1）时不再抢锁：锁还被占着也照做
( SERVER_KIT_CHANGE_LOCK_HELD=1 main client-add held-phone >/dev/null ) ||
  { echo "失败：manager 拿着锁（SERVER_KIT_CHANGE_LOCK_HELD=1）调时也去抢锁了。"; exit 1; }
echo release > "${test_dir}/release"
wait "${lock_holder}"
trap 'rm -rf -- "${test_dir}"' EXIT
rm -f -- "${VLESS_ACCESS_PENDING_PATH}"

echo "通过：VLESS 权限应用会校验、提交活动策略并保留通用用户。"
echo "通过：VLESS 的全部节点目标覆盖完整 AWG 网段且不限制协议和端口。"
echo "通过：VLESS 的全部节点目标也可独立限制协议和端口。"
echo "通过：VLESS 同目标权限按条追加并可精确删除。"
echo "通过：VLESS 删除命令会透传协议和端口，省略范围时仍兼容删除目标。"
echo "通过：VLESS 服务端会同步全局强制解析记录，并清理旧映射。"
echo "通过：Xray 重启失败时恢复旧配置，待应用策略不会丢失。"
