#!/usr/bin/env bash
# X20：debian_vless_manager.sh dial-guard 的转发、拿锁，和 activate_xray_candidate 打不上 mark 时的警告。
# 方案页 docs/x20-xray-dial-guard-方案.md（主线 11-19 定）。manager 只转给 lib/xray_dial_guard.py：开、确认、关的行为在
# tests/test_xray_dial_guard_switch.py，这里只钉 manager 传的参数和它自己做的事。nft、systemctl、systemd-run 都是替身；
# Python 帮手是真的。

set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
MANAGER_PATH="${SCRIPT_DIR}/../debian_vless_manager.sh"
# shellcheck disable=SC1090
source "${MANAGER_PATH}"

fail() {
  echo "失败：$1"
  exit 1
}

temp_dir="$(mktemp -d)"
trap 'rm -rf -- "${temp_dir}"' EXIT

CONFIG_DIR="${temp_dir}/xray"
CONFIG_PATH="${CONFIG_DIR}/config.json"
SERVER_KIT_DIR="${temp_dir}/server-kit"
DIAL_GUARD_STATE_PATH="${SERVER_KIT_DIR}/xray-dial-guard.json"
DIAL_GUARD_DROPIN_PATH="${temp_dir}/systemd/xray.service.d/50-server-kit-dial-guard.conf"
DIAL_GUARD_AUDIT_PATH="${temp_dir}/log/management-actions.jsonl"
DIAL_GUARD_APP_DIR="${temp_dir}/app"   # 当 /opt/server-kit/current；drop-in 指向这里
mkdir -p "${DIAL_GUARD_APP_DIR}/lib"
: > "${DIAL_GUARD_APP_DIR}/lib/xray_dial_guard.py"
DIAL_GUARD_ROLLBACK_SECONDS=600
mkdir -p "${CONFIG_DIR}" "${SERVER_KIT_DIR}"

# nft 替身：-f 读整批，照真 nft 的样子记住表（最后一个定义）或删掉；list table 打印记住的
FAKE_TABLE="${temp_dir}/nft-table"
DIAL_GUARD_NFT_BIN="${temp_dir}/nft"
cat > "${DIAL_GUARD_NFT_BIN}" <<'EOF'
#!/usr/bin/env bash
printf '%s\n' "$*" >> "${FAKE_LOG}"
if [[ "$1" == "-f" ]]; then
  batch="$(cat)"
  if [[ "${batch}" == *"{"* ]]; then printf '%s\n' "${batch#*delete table inet server_kit_xray_guard$'\n'}" > "${FAKE_TABLE}"
  else rm -f -- "${FAKE_TABLE}"; fi
  exit 0
fi
[[ "$1" == list && -e "${FAKE_TABLE}" ]] && { cat "${FAKE_TABLE}"; exit 0; }
exit 1
EOF
DIAL_GUARD_SYSTEMCTL_BIN="${temp_dir}/systemctl-bin"
cat > "${DIAL_GUARD_SYSTEMCTL_BIN}" <<'EOF'
#!/usr/bin/env bash
printf 'systemctl %s\n' "$*" >> "${FAKE_LOG}"
[[ "$1" == show ]] || exit 0
printf 'User=%s\nAmbientCapabilities=%s\nCapabilityBoundingSet=cap_net_admin cap_net_bind_service\n' "${FAKE_USER}" "${FAKE_CAPS}"
printf 'LoadState=loaded\nNeedDaemonReload=no\n'
if [[ -e "${FAKE_DROPIN}" ]]; then
  argv="$(sed -n 's/^ExecStartPre=-+//p' "${FAKE_DROPIN}")"
  printf 'ExecStartPre={ path=%s ; argv[]=%s ; ignore_errors=yes }\n' "${argv%% *}" "${argv}"
fi
EOF
SYSTEMD_RUN_BIN="${temp_dir}/systemd-run"
cat > "${SYSTEMD_RUN_BIN}" <<'EOF'
#!/usr/bin/env bash
printf 'systemd-run %s\n' "$*" >> "${FAKE_LOG}"
EOF
chmod 700 "${DIAL_GUARD_NFT_BIN}" "${DIAL_GUARD_SYSTEMCTL_BIN}" "${SYSTEMD_RUN_BIN}"
FAKE_LOG="${temp_dir}/calls.log"
FAKE_USER=nobody
FAKE_CAPS="cap_net_admin cap_net_bind_service"
FAKE_DROPIN="${DIAL_GUARD_DROPIN_PATH}"
export FAKE_LOG FAKE_TABLE FAKE_USER FAKE_CAPS FAKE_DROPIN
systemctl() { "${DIAL_GUARD_SYSTEMCTL_BIN}" "$@"; }

write_config() {   # 1：direct 带 mark；0：不带
  python3 - "${CONFIG_PATH}" "$1" <<'PYTHON'
import json, sys
path, marked = sys.argv[1], sys.argv[2] == "1"
direct = {"tag": "direct", "protocol": "freedom"}
if marked:
    direct["streamSettings"] = {"sockopt": {"mark": 0x5a200001}}
json.dump({"inbounds": [], "outbounds": [direct, {"tag": "block", "protocol": "blackhole"}],
           "routing": {"rules": []}}, open(path, "w"))
PYTHON
}

reset_calls() { : > "${FAKE_LOG}"; }
enabled() { python3 -c 'import json,sys; sys.exit(0 if json.load(open(sys.argv[1])).get("enabled") is True else 1)' "${DIAL_GUARD_STATE_PATH}" 2>/dev/null; }

# 1. 经 manager 转发：drop-in 那行、定时器指 current、单元名都传对；开不重启 xray。开、确认、关本身的行为（先挂退回、
#    出错退回、竞态、信号）在 tests/test_xray_dial_guard_switch.py，这里不重复（第二轮审查：shell 只钉转发、拿锁、activate）。
write_config 1
reset_calls
dial_guard enable > "${temp_dir}/out" 2>&1 || { cat "${temp_dir}/out"; fail "开启失败"; }
enabled || fail "开启以后开关没开"
grep -qx "ExecStartPre=-+/usr/bin/python3 ${DIAL_GUARD_APP_DIR}/lib/xray_dial_guard.py load --config ${CONFIG_PATH} --state ${DIAL_GUARD_STATE_PATH} --audit ${DIAL_GUARD_AUDIT_PATH} --service xray" \
  "${DIAL_GUARD_DROPIN_PATH}" || { cat "${DIAL_GUARD_DROPIN_PATH}"; fail "drop-in 的 ExecStartPre 不对"; }
grep -q "^systemd-run .*--unit=server-kit-xray-dial-guard-rollback .*--on-active=600s .* /bin/bash ${DIAL_GUARD_APP_DIR}/debian_vless_manager.sh dial-guard disable --automatic$" "${FAKE_LOG}" ||
  { cat "${FAKE_LOG}"; fail "开启没挂 600 秒的自动退回"; }
grep -q '^systemctl restart' "${FAKE_LOG}" && fail "开启不该重启 xray"
dial_guard status > "${temp_dir}/out" 2>&1 || { cat "${temp_dir}/out"; fail "开启以后 status 不对"; }
dial_guard disable --automatic >/dev/null 2>&1 || fail "经 manager 关失败"
enabled && fail "关以后开关还开着"
[[ -e "${DIAL_GUARD_DROPIN_PATH}" || -e "${FAKE_TABLE}" ]] && fail "关以后 drop-in 或表还在"

# 2. 开要拿管理变更锁：别的变更在跑时不开
MANAGEMENT_LOCK_PATH="${temp_dir}/management-change.lock"
require_root() { :; }
check_debian() { :; }
exec 8>"${MANAGEMENT_LOCK_PATH}"
flock 8
( main dial-guard enable ) > "${temp_dir}/out" 2>&1 && fail "别的变更拿着锁时也开了"
grep -q '已有管理变更' "${temp_dir}/out" || { cat "${temp_dir}/out"; fail "没说为什么不开"; }
enabled && fail "没开成却留了开关"
flock -u 8
exec 8>&-

# 7. activate_xray_candidate：配置带 mark、单元没有 CAP_NET_ADMIN，照装、出警告
XRAY_BIN="${temp_dir}/fake-xray"
printf '#!/usr/bin/env bash\nexit 0\n' > "${XRAY_BIN}"
chmod 700 "${XRAY_BIN}"
id() { [[ "${1:-}" == "-gn" ]] && printf 'root\n'; return 0; }
install() { local args=("$@"); command cp "${args[${#args[@]} - 2]}" "${args[${#args[@]} - 1]}"; }
write_config 0
candidate="${temp_dir}/candidate.json"
cp "${CONFIG_PATH}" "${temp_dir}/before.json"
python3 - "${candidate}" <<'PYTHON'
import json, sys
json.dump({"inbounds": [], "outbounds": [{"tag": "direct", "protocol": "freedom",
           "streamSettings": {"sockopt": {"mark": 0x5a200001}}}], "routing": {"rules": []}}, open(sys.argv[1], "w"))
PYTHON
FAKE_CAPS="cap_net_bind_service"
activate_xray_candidate "${candidate}" "${temp_dir}/backup.json" 0 > "${temp_dir}/out" 2>&1 ||
  { cat "${temp_dir}/out"; fail "没有 CAP_NET_ADMIN 时不该拒装配置"; }
grep -q 'CAP_NET_ADMIN' "${temp_dir}/out" || fail "没有 CAP_NET_ADMIN 时没警告"
cmp -s "${candidate}" "${CONFIG_PATH}" || fail "配置没装上"
FAKE_CAPS="cap_net_admin cap_net_bind_service"
activate_xray_candidate "${candidate}" "${temp_dir}/backup.json" 0 > "${temp_dir}/out" 2>&1 || fail "装配置失败"
grep -q 'CAP_NET_ADMIN' "${temp_dir}/out" && fail "有 CAP_NET_ADMIN 时不该警告"

echo "X20 dial-guard 命令测试通过"
