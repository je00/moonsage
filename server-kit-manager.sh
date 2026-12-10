#!/usr/bin/env bash

set -euo pipefail

# 管理输出和 JSON 固定使用 UTF-8，避免 Windows Git Bash 继承本地代码页后破坏中文字段。
export PYTHONUTF8=1
export PYTHONIOENCODING=utf-8

SCRIPT_PATH="${BASH_SOURCE[0]}"
while [[ -L "${SCRIPT_PATH}" ]]; do
  SCRIPT_LINK_DIR="$(cd -P -- "$(dirname -- "${SCRIPT_PATH}")" && pwd)"
  SCRIPT_PATH="$(readlink -- "${SCRIPT_PATH}")"
  [[ "${SCRIPT_PATH}" == /* ]] || SCRIPT_PATH="${SCRIPT_LINK_DIR}/${SCRIPT_PATH}"
done
SCRIPT_DIR="$(cd -P -- "$(dirname -- "${SCRIPT_PATH}")" && pwd)"

SYSTEMCTL_BIN="${SYSTEMCTL_BIN:-/usr/bin/systemctl}"
JOURNALCTL_BIN="${JOURNALCTL_BIN:-/usr/bin/journalctl}"
COLUMN_BIN="${COLUMN_BIN:-/usr/bin/column}"
APT_GET_BIN="${APT_GET_BIN:-/usr/bin/apt-get}"
QRENCODE_BIN="${QRENCODE_BIN:-/usr/bin/qrencode}"
SECURITY_MANAGER="${SECURITY_MANAGER:-${SCRIPT_DIR}/debian_security_manager.sh}"
FIREWALL_MANAGER="${FIREWALL_MANAGER:-${SCRIPT_DIR}/debian_firewall_manager.sh}"
MOSH_MANAGER="${MOSH_MANAGER:-${SCRIPT_DIR}/debian_mosh_manager.sh}"
AWG_MANAGER="${AWG_MANAGER:-${SCRIPT_DIR}/amneziawg-setup.sh}"
VLESS_MANAGER="${VLESS_MANAGER:-${SCRIPT_DIR}/debian_vless_manager.sh}"
VLESS_ACCESS_HELPER="${VLESS_ACCESS_HELPER:-${SCRIPT_DIR}/lib/vless_access.py}"
FILE_MANAGER="${FILE_MANAGER:-${SCRIPT_DIR}/debian_file_manager.sh}"
BACKUP_HELPER="${BACKUP_HELPER:-${SCRIPT_DIR}/lib/server_kit_backup.py}"
NODE_DOMAIN_HELPER="${NODE_DOMAIN_HELPER:-${SCRIPT_DIR}/lib/server_kit_node_domains.py}"
HOME_LAN_HELPER="${HOME_LAN_HELPER:-${SCRIPT_DIR}/lib/server_kit_home_lan.py}"
SUBSCRIPTION_RULES_HELPER="${SUBSCRIPTION_RULES_HELPER:-${SCRIPT_DIR}/lib/server_kit_subscription_rules.py}"
SUBSCRIPTION_RULES_PATH="${SUBSCRIPTION_RULES_PATH:-/etc/server-kit/subscription-rules.json}"
PUBLIC_ENDPOINT_HELPER="${PUBLIC_ENDPOINT_HELPER:-${SCRIPT_DIR}/lib/server_kit_public_endpoint.py}"
PUBLICATION_STATE_HELPER="${PUBLICATION_STATE_HELPER:-${SCRIPT_DIR}/lib/server_kit_publication_state.py}"
PUBLIC_ENDPOINT_TRANSACTION_HELPER="${PUBLIC_ENDPOINT_TRANSACTION_HELPER:-${SCRIPT_DIR}/lib/server_kit_public_endpoint_transaction.py}"
DUCKDNS_HELPER="${DUCKDNS_HELPER:-${SCRIPT_DIR}/lib/server_kit_duckdns.py}"
WSTUNNEL_HELPER="${WSTUNNEL_HELPER:-${SCRIPT_DIR}/lib/server_kit_wstunnel.py}"
# 批准新设备（docs/client/客户端设计.md 7.4）：一次性取档案令牌的待取清单，和订阅服务记「已取」的目录。
PROFILE_TOKENS_HELPER="${PROFILE_TOKENS_HELPER:-${SCRIPT_DIR}/lib/server_kit_profile_tokens.py}"
PROFILE_TOKENS_PATH="${PROFILE_TOKENS_PATH:-/etc/server-kit/client-profile-tokens.json}"
ONE_TIME_STATE_DIR="${ONE_TIME_STATE_DIR:-/var/lib/secure-clash-once}"
FRONTDOOR_HELPER="${FRONTDOOR_HELPER:-${SCRIPT_DIR}/lib/server_kit_frontdoor.py}"
PUBLIC_ENDPOINT_PATH="${PUBLIC_ENDPOINT_PATH:-/etc/server-kit/public-endpoint.json}"
PUBLIC_ENDPOINT_TRANSACTION_DIR="${PUBLIC_ENDPOINT_TRANSACTION_DIR:-/var/lib/server-kit/public-endpoint-transaction}"
PUBLIC_ENDPOINT_OUTCOME_PATH="${PUBLIC_ENDPOINT_OUTCOME_PATH:-/var/lib/server-kit/public-endpoint-last-outcome.json}"
PUBLIC_ENDPOINT_ROLLBACK_SECONDS="${PUBLIC_ENDPOINT_ROLLBACK_SECONDS:-300}"
PUBLIC_ENDPOINT_ROLLBACK_UNIT="${PUBLIC_ENDPOINT_ROLLBACK_UNIT:-server-kit-public-endpoint-rollback}"
DUCKDNS_CONFIG_PATH="${DUCKDNS_CONFIG_PATH:-/etc/server-kit/duckdns.json}"
DUCKDNS_STATE_PATH="${DUCKDNS_STATE_PATH:-/var/lib/server-kit/duckdns-state.json}"
# 订阅里按 IP 写死了 VPS 公网 IP 直连（lib/clash_bundle.py 的 vps_public_ipv4）；动态 DNS 发现 IP 变了就记下这个文件，
# 由 network duckdns refresh-subscriptions 重新生成订阅，成功后删掉。
CLASH_IP_REFRESH_PENDING="${CLASH_IP_REFRESH_PENDING:-/var/lib/server-kit/clash-refresh-after-ip-change}"
DUCKDNS_TIMER_UNIT="${DUCKDNS_TIMER_UNIT:-server-kit-duckdns.timer}"
SYSTEMD_RUN_BIN="${SYSTEMD_RUN_BIN:-/usr/bin/systemd-run}"
BACKUP_DIR="${BACKUP_DIR:-/var/lib/server-kit-backups}"
WEB_GROUP="${WEB_GROUP:-server-kit-web}"
BACKUP_ROLLBACK_SECONDS="${BACKUP_ROLLBACK_SECONDS:-300}"
PORTS_PATH="${PORTS_PATH:-/etc/server-kit/ports.json}"
PORT_FACTS_HELPER="${PORT_FACTS_HELPER:-${SCRIPT_DIR}/lib/server_kit_port_facts.py}"
MANAGED_PORTS_HELPER="${MANAGED_PORTS_HELPER:-${SCRIPT_DIR}/lib/server_kit_managed_ports.py}"
FIREWALL_ACTIVE_RULES="${FIREWALL_ACTIVE_RULES:-/etc/server-kit/firewall.nft}"
FIREWALL_CANDIDATE_RULES="${FIREWALL_CANDIDATE_RULES:-/etc/server-kit/firewall-candidate.nft}"
FIREWALL_TRANSACTION="${FIREWALL_TRANSACTION:-/etc/server-kit/firewall-transaction.json}"
SSH_AUTH_TRANSACTION="${SSH_AUTH_TRANSACTION:-/etc/server-kit/ssh-auth-transaction.json}"
SSH_TRANSACTION="${SSH_TRANSACTION:-/etc/server-kit/ssh-transaction.json}"
SECURITY_CONFIG="${SECURITY_CONFIG:-/etc/server-kit/security.json}"
SECURITY_CONTEXT_DIR="${SECURITY_CONTEXT_DIR:-/etc/server-kit/security-transaction-contexts}"
BACKUP_CONTEXT_PATH="${BACKUP_CONTEXT_PATH:-${SECURITY_CONTEXT_DIR}/backup_restore.json}"
AWG_STATE="${AWG_STATE:-/etc/amneziawg/manager.conf}"
AWG_PEERS="${AWG_PEERS:-/etc/amneziawg/peers.tsv}"
AWG_DISABLED_PEERS="${AWG_DISABLED_PEERS:-/etc/amneziawg/peers.disabled.tsv}"
AWG_PEER_CREDENTIALS="${AWG_PEER_CREDENTIALS:-/etc/amneziawg/peer-credentials.tsv}"
AWG_ENROLLMENTS="${AWG_ENROLLMENTS:-/etc/amneziawg/enrollments.json}"
VLESS_PENDING_POLICY="${VLESS_PENDING_POLICY:-/etc/server-kit/vless-access.pending.json}"
VLESS_POLICY="${VLESS_POLICY:-/etc/server-kit/vless-access.json}"
AWG_ACCESS_PENDING_POLICY="${AWG_ACCESS_PENDING_POLICY:-/etc/server-kit/awg-access.pending.json}"
AWG_ACCESS_POLICY="${AWG_ACCESS_POLICY:-/etc/server-kit/awg-access.json}"
XRAY_CONFIG_PATH="${XRAY_CONFIG_PATH:-/usr/local/etc/xray/config.json}"
CLASH_CONFIG="${CLASH_CONFIG:-/etc/secure-file-service/clash-config.json}"
CLASH_INPUT_CONFIG="${CLASH_INPUT_CONFIG:-/etc/server-kit/clash-inputs.json}"
CLASH_PUBLICATION_STATE="${CLASH_PUBLICATION_STATE:-/etc/server-kit/clash-publications.json}"
NODE_DOMAINS_PATH="${NODE_DOMAINS_PATH:-/etc/server-kit/node-domains.json}"
# 在家直连（docs/client/客户端设计.md 6.7）：面板登记的家里网络；待确认的网关 MAC 是线路上报口写的，这里只读。
HOME_LAN_PATH="${HOME_LAN_PATH:-/etc/server-kit/home-lan.json}"
HOME_LAN_PENDING_PATH="${HOME_LAN_PENDING_PATH:-/var/lib/server-kit-client-report/home-gateways.json}"
CLIENT_REPORTS_PATH="${CLIENT_REPORTS_PATH:-/var/lib/server-kit-client-report/reports.json}"
SERVER_RELAY_CONFIG="${SERVER_RELAY_CONFIG:-$(dirname -- "${CLASH_INPUT_CONFIG}")/server-relay.json}"
# 删掉的设备待收拾的清单（X16）：amneziawg-setup.sh 删成一台就记上，network node cleanup 排空。
NODE_CLEANUP_HELPER="${NODE_CLEANUP_HELPER:-${SCRIPT_DIR}/lib/server_kit_node_cleanup.py}"
NODE_CLEANUP_PATH="${NODE_CLEANUP_PATH:-/etc/amneziawg/node-cleanup.json}"
FILE_DATA_DIR="${FILE_DATA_DIR:-/var/lib/secure-file-service}"
PUBLICATION_CERT_PATH="${PUBLICATION_CERT_PATH:-/etc/secure-file-service/server.crt}"
PUBLICATION_KEY_PATH="${PUBLICATION_KEY_PATH:-/etc/secure-file-service/server.key}"
PUBLICATION_CERT_FACT_PATH="${PUBLICATION_CERT_FACT_PATH:-/etc/secure-file-service/certificate-ip}"
MOSH_STATE="${MOSH_STATE:-/etc/server-kit/mosh.conf}"
MANAGEMENT_STATE="${MANAGEMENT_STATE:-/etc/server-kit/management.conf}"
MANAGEMENT_LOCK_PATH="${MANAGEMENT_LOCK_PATH:-/run/server-kit/management-change.lock}"
SSH_AUTH_CONFIG="${SSH_AUTH_CONFIG:-/etc/ssh/sshd_config.d/30-server-kit-auth.conf}"
OS_RELEASE_PATH="${OS_RELEASE_PATH:-/etc/os-release}"
MANAGEMENT_AUDIT="${MANAGEMENT_AUDIT:-/var/log/server-kit/management-actions.jsonl}"

SERVICE_IDS=(amneziawg management vless clash mosh cert-renew firewall ssh)
START_ORDER=(amneziawg management vless clash cert-renew mosh)
STOP_ORDER=(mosh cert-renew clash vless management amneziawg)

declare -A PORT_SUMMARY=()
declare -A SYSTEMD_LOAD_STATE=()
declare -A SYSTEMD_ACTIVE_STATE=()
declare -A SYSTEMD_UNIT_FILE_STATE=()
SYSTEMD_STATE_CACHE_READY=0

fail() {
  echo "错误：$*" >&2
  return 1
}

safe_diagnostic() {
  local code="$1"
  local detail="${2:-}"
  [[ "${code}" =~ ^[a-z][a-z0-9_]{2,63}$ ]] || return 1
  if [[ -n "${detail}" ]]; then
    printf 'SERVER_KIT_DIAGNOSTIC:%s:%s\n' "${code}" "${detail}" >&2
  else
    printf 'SERVER_KIT_DIAGNOSTIC:%s\n' "${code}" >&2
  fi
}

validate_port_value() {
  local value="$1"
  [[ "${value}" =~ ^[0-9]{1,5}$ ]] && (( 10#${value} >= 1 && 10#${value} <= 65535 ))
}

# 拿到锁以后设 SERVER_KIT_CHANGE_LOCK_HELD=1：amneziawg-setup.sh 的命令行改动自己也拿这把锁（66），看到它就知道锁在
# 调它的人手里，不再拿（同一个文件新开一次去 flock 会和这里冲突）。
acquire_change_lock() {   # $1 等锁的秒数（不给就不等）
  local lock_dir=""
  local -a wait=(-n)
  [[ -z "${1:-}" ]] || wait=(-w "$1")
  lock_dir="$(dirname -- "${MANAGEMENT_LOCK_PATH}")"
  install -d -m 755 -- "${lock_dir}"
  exec 9>"${MANAGEMENT_LOCK_PATH}"
  if ! flock "${wait[@]}" 9; then
    fail "已有管理变更正在执行，请等待完成后重试。"
    return 1
  fi
  export SERVER_KIT_CHANGE_LOCK_HELD=1
}

# AWG 节点操作失败：退回没做完、或者有没处理的拍底时，amneziawg-setup.sh 会打 permission_recovery_required（66）。
# 照改权限那样只转这一行出去（runner 认它，面板显示要人工恢复），底层输出照旧不转。$1 底层输出文件（读完删掉），
# $2 一般失败时的话。最后才 fail：set -e 下它一返回 1 就退出，要先收拾的放在调它之前。
awg_node_failure() {
  local recovery=0
  local conflict=0
  grep -Fqx 'SERVER_KIT_DIAGNOSTIC:permission_recovery_required' "$1" && recovery=1
  forward_name_case_conflict "$1" && conflict=1
  rm -f -- "$1"
  if [[ "${recovery}" == 1 ]]; then
    printf '%s\n' 'SERVER_KIT_DIAGNOSTIC:permission_recovery_required' >&2
    fail "AmneziaWG 节点操作失败，退回操作前的样子也没做完（或者上一次的还没收拾），需要人工核验；见服务端审计 node-change-rollback-failed、node-change-orphaned。"
    return 1
  fi
  [[ "${conflict}" == 0 ]] || { fail "名字和已有的设备只差大小写（xray 不分大小写认身份），换个名字。"; return 1; }
  fail "$2"
}

# 新名字和已有的只差大小写（X17 审查二低 5）：new-identity 打的这一行转出去，面板说「换个名字」；别的底层输出照旧不转。
# $1 输出文件；转了返回 0
forward_name_case_conflict() {
  grep -Fqx 'SERVER_KIT_DIAGNOSTIC:name_case_conflict' "$1" 2>/dev/null || return 1
  safe_diagnostic "name_case_conflict"
}

# 备份恢复、回滚改到 AWG 的登记、规则或访问策略以后（X10，主线 11-19）：恢复也可能收权限，照恢复后的登记和策略
# 重配 AWG（awg syncconf、装规则）再清连接（amneziawg-setup.sh restore-sync）。在 restore-apply、restore-rollback 拿着的管理变更锁里跑，和改权限不会
# 同时写规则；输出全走 stderr，标准输出只留 JSON；失败只警告，不改恢复的结果（失败记在 conntrack-clear.json）。
backup_touches_awg() {   # 参数：备份模块的公共参数；查不出来也当改到了（重装、清一遍照当前策略，多做无害）
  local answer=""
  local touches=""
  answer="$(python3 "${BACKUP_HELPER}" restore-touches-awg "$@" 2>/dev/null)" || return 0
  touches="$(python3 -c 'import json, sys
print(json.loads(sys.argv[1]).get("result", {}).get("touches_awg"))' "${answer}" 2>/dev/null)" || true
  [[ "${touches}" != "False" ]]
}

# X17：恢复、回滚可能把 X17 以前的 xray 配置放回来（通用客户端没 email、没有挡法、嗅探开着）。照现在的代码重写：
# 先受限 VLESS 的规则，再 MID 和转发身份的挡法（relay-refresh 最后跑，它的挡法紧跟统计口）。各重启一次 xray。
# 失败只警告、不挡恢复；输出进标准错误（标准输出只留 JSON）。
refresh_xray_guards_after_restore() {
  [[ -r "${XRAY_CONFIG_PATH}" ]] || return 0
  local failed=0
  bash "${VLESS_MANAGER}" refresh-domains >&2 || failed=1
  bash "${VLESS_MANAGER}" relay-refresh >&2 || failed=1
  [[ "${failed}" == 0 ]] || echo "警告：恢复后没能照现在的代码重写 Xray 的挡法；确认恢复以后手动跑" \
    "moonsage-server xray refresh-domains 和 relay-refresh。" >&2
}

sync_awg_after_restore() {
  bash "${AWG_MANAGER}" restore-sync >&2 || \
    echo "警告：恢复后照恢复的登记和策略重配 AWG、清连接没做完；确认恢复以后再运行 moonsage-server awg restart，再 moonsage-server awg clear-connections；重启之前不要改访问权限、apply-rules、改备用端口。" >&2
}

run_backup_json() {
  local operation="$1"
  local backup_id="${2:-}"
  local automatic="${3:-0}"
  local web_gid="-1"
  local passphrase=""
  local session_id=""
  local actor=""
  local request_json=""
  local result_json=""
  local awg_touched=0
  local -a request_values=()
  local -a common_args=()
  [[ -r "${BACKUP_HELPER}" ]] || { fail "缺少加密备份模块。"; return 1; }
  if command -v getent >/dev/null 2>&1; then
    web_gid="$(getent group "${WEB_GROUP}" 2>/dev/null | awk -F: '{print $3}' || true)"
  fi
  [[ "${web_gid}" =~ ^[0-9]+$ ]] || web_gid="-1"
  [[ "${BACKUP_ROLLBACK_SECONDS}" =~ ^[0-9]+$ ]] && \
    (( BACKUP_ROLLBACK_SECONDS >= 60 && BACKUP_ROLLBACK_SECONDS <= 3600 )) || {
      fail "恢复回滚窗口必须为 60–3600 秒。"
      return 1
    }
  common_args=(--backup-dir "${BACKUP_DIR}" --web-gid "${web_gid}" \
    --rollback-seconds "${BACKUP_ROLLBACK_SECONDS}")
  if [[ "${SERVER_KIT_HIGH_RISK_WRITES:-0}" == "1" ]]; then
    common_args+=(--writes-enabled)
  fi
  if [[ "${SERVER_KIT_CONTROL:-0}" == "1" ]]; then
    request_json="$(cat)"
    mapfile -t request_values < <(python3 -c '
import json, sys
value = json.load(sys.stdin)
for key in ("passphrase", "session_id", "actor"):
    item = value.get(key, "")
    if not isinstance(item, str) or "\x00" in item or "\n" in item or "\r" in item:
        raise SystemExit(2)
    print(item)
' <<<"${request_json}")
    [[ "${#request_values[@]}" -eq 3 ]] || { fail "备份任务输入无效。"; return 1; }
    passphrase="${request_values[0]%$'\r'}"
    session_id="${request_values[1]%$'\r'}"
    actor="${request_values[2]%$'\r'}"
  fi
  if [[ "${operation}" == "restore-apply" || "${operation}" == "restore-confirm" || "${operation}" == "restore-rollback" ]]; then
    if [[ "${SERVER_KIT_CONTROL:-0}" == "1" ]]; then
      [[ "${session_id}" =~ ^[0-9a-f]{64}$ ]] || { fail "独立连接标识无效。"; return 1; }
    fi
  fi
  if [[ "${operation}" == "restore-confirm" && "${SERVER_KIT_CONTROL:-0}" == "1" ]]; then
    [[ -r "${BACKUP_CONTEXT_PATH}" ]] || { fail "配置恢复缺少发起会话记录，请使用 root 恢复入口。"; return 1; }
    if python3 - "${BACKUP_CONTEXT_PATH}" "${session_id}" <<'PYTHON'
import hashlib
import json
import sys
with open(sys.argv[1], encoding="utf-8") as source:
    origin = json.load(source).get("session_hash", "")
raise SystemExit(0 if origin == hashlib.sha256(sys.argv[2].encode("ascii")).hexdigest() else 1)
PYTHON
    then
      fail "原发起会话不能确认配置恢复，请从另一条独立登录连接操作。"
      return 1
    fi
  fi
  case "${operation}" in
    list|create)
      [[ -z "${backup_id}" ]] || { fail "${operation} 不接受备份标识。"; return 1; }
      if [[ "${operation}" == "create" && "${SERVER_KIT_CONTROL:-0}" == "1" ]]; then
        printf '%s\n' "${passphrase}" | python3 "${BACKUP_HELPER}" "${operation}" "${common_args[@]}"
      else
        python3 "${BACKUP_HELPER}" "${operation}" "${common_args[@]}"
      fi
      ;;
    verify|delete|preview-restore|restore-apply)
      [[ "${backup_id}" =~ ^backup-[0-9]{8}T[0-9]{6}Z-[0-9a-f]{8}$ ]] || {
        fail "备份标识格式不正确。"
        return 1
      }
      if [[ "${operation}" != "delete" && "${SERVER_KIT_CONTROL:-0}" == "1" ]]; then
        result_json="$(printf '%s\n' "${passphrase}" | python3 "${BACKUP_HELPER}" "${operation}" "${backup_id}" "${common_args[@]}")"
      else
        result_json="$(python3 "${BACKUP_HELPER}" "${operation}" "${backup_id}" "${common_args[@]}")"
      fi
      if [[ "${operation}" == "restore-apply" ]] && backup_touches_awg "${common_args[@]}"; then
        sync_awg_after_restore
      fi
      [[ "${operation}" != "restore-apply" ]] || refresh_xray_guards_after_restore
      if [[ "${operation}" == "restore-apply" ]]; then
        if [[ "${SERVER_KIT_TESTING:-0}" == "1" ]]; then
          mkdir -p -- "$(dirname -- "${BACKUP_CONTEXT_PATH}")"
        else
          install -d -m 700 -o root -g root "$(dirname -- "${BACKUP_CONTEXT_PATH}")"
        fi
        python3 - "${BACKUP_CONTEXT_PATH}" "${session_id}" "${actor}" <<'PYTHON'
import hashlib, json, os, sys, tempfile
from datetime import datetime, timezone
path, session_id, actor = sys.argv[1:]
value = {"session_hash": hashlib.sha256(session_id.encode("ascii")).hexdigest(), "actor": actor, "created_at": datetime.now(timezone.utc).isoformat()}
descriptor, temporary = tempfile.mkstemp(prefix=".backup-context-", dir=os.path.dirname(path))
with os.fdopen(descriptor, "w", encoding="utf-8", newline="\n") as output:
    json.dump(value, output, separators=(",", ":")); output.write("\n"); output.flush(); os.fsync(output.fileno())
os.chmod(temporary, 0o600)
os.replace(temporary, path)
PYTHON
      fi
      if [[ "${operation}" == "restore-apply" ]]; then
        BACKUP_RESULT="${result_json}" python3 - "${BACKUP_CONTEXT_PATH}" "${session_id}" <<'PYTHON'
import hashlib, json, os, sys
value = json.loads(os.environ["BACKUP_RESULT"])
result = value.get("result", {})
with open(sys.argv[1], encoding="utf-8") as source:
    origin = json.load(source).get("session_hash", "")
result["independent_session"] = origin != hashlib.sha256(sys.argv[2].encode("ascii")).hexdigest()
if hasattr(sys.stdout, "reconfigure"): sys.stdout.reconfigure(encoding="utf-8")
json.dump(value, sys.stdout, ensure_ascii=False, separators=(",", ":")); print()
PYTHON
      else
        printf '%s\n' "${result_json}"
      fi
      ;;
    restore-status|restore-confirm)
      [[ -z "${backup_id}" ]] || { fail "${operation} 不接受备份标识。"; return 1; }
      result_json="$(python3 "${BACKUP_HELPER}" "${operation}" "${common_args[@]}")"
      [[ "${operation}" != "restore-confirm" ]] || rm -f -- "${BACKUP_CONTEXT_PATH}"
      BACKUP_RESULT="${result_json}" python3 - "${BACKUP_CONTEXT_PATH}" "${session_id}" <<'PYTHON'
import hashlib, json, os, sys
value = json.loads(os.environ["BACKUP_RESULT"])
result = value.get("result", {})
independent = True
if result.get("state") == "pending" and os.path.isfile(sys.argv[1]):
    with open(sys.argv[1], encoding="utf-8") as source:
        origin = json.load(source).get("session_hash", "")
    independent = not sys.argv[2] or origin != hashlib.sha256(sys.argv[2].encode("ascii")).hexdigest()
elif result.get("state") == "idle":
    try: os.unlink(sys.argv[1])
    except FileNotFoundError: pass
result["independent_session"] = independent
if hasattr(sys.stdout, "reconfigure"): sys.stdout.reconfigure(encoding="utf-8")
json.dump(value, sys.stdout, ensure_ascii=False, separators=(",", ":")); print()
PYTHON
      ;;
    restore-rollback)
      [[ -z "${backup_id}" ]] || { fail "restore-rollback 不接受备份标识。"; return 1; }
      # 回滚之前查：回滚以后事务没了；宽 → 窄的回滚也是收窄
      if backup_touches_awg "${common_args[@]}"; then awg_touched=1; fi
      if [[ "${automatic}" == "1" ]]; then
        result_json="$(python3 "${BACKUP_HELPER}" "${operation}" "${common_args[@]}" --automatic)"
      else
        result_json="$(python3 "${BACKUP_HELPER}" "${operation}" "${common_args[@]}")"
      fi
      [[ "${awg_touched}" != "1" ]] || sync_awg_after_restore
      refresh_xray_guards_after_restore
      rm -f -- "${BACKUP_CONTEXT_PATH}"
      BACKUP_RESULT="${result_json}" python3 - <<'PYTHON'
import json, os, sys
value = json.loads(os.environ["BACKUP_RESULT"])
value.get("result", {})["independent_session"] = True
if hasattr(sys.stdout, "reconfigure"): sys.stdout.reconfigure(encoding="utf-8")
json.dump(value, sys.stdout, ensure_ascii=False, separators=(",", ":")); print()
PYTHON
      ;;
    *) fail "备份动作未登记。"; return 1 ;;
  esac
}

terminal_width() {
  local width="${COLUMNS:-}"
  if [[ "${width}" =~ ^[0-9]+$ ]] && ((10#${width} > 0)); then
    echo "$((10#${width}))"
  elif [[ -t 1 ]] && command -v tput >/dev/null 2>&1; then
    tput cols 2>/dev/null || echo 120
  else
    echo 120
  fi
}

use_compact_layout() {
  (( $(terminal_width) < 96 ))
}

render_tab_table() {
  local column_bin="${COLUMN_BIN}"
  if [[ ! -x "${column_bin}" ]]; then
    column_bin="$(command -v column 2>/dev/null || true)"
  fi
  if [[ -z "${column_bin}" ]]; then
    if [[ "${SERVER_KIT_TESTING:-0}" == "1" ]]; then
      fail "测试环境缺少 column 命令。"
      return 1
    fi
    echo "检测到缺少 column，正在安装 bsdextrautils..." >&2
    DEBIAN_FRONTEND=noninteractive "${APT_GET_BIN}" update >&2
    DEBIAN_FRONTEND=noninteractive "${APT_GET_BIN}" install -y bsdextrautils >&2
    column_bin="$(command -v column 2>/dev/null || true)"
    [[ -n "${column_bin}" ]] || { fail "bsdextrautils 安装后仍未找到 column。"; return 1; }
  fi
  "${column_bin}" -t -s $'\t'
}

require_platform() {
  if [[ "${SERVER_KIT_TESTING:-0}" == "1" ]]; then
    return 0
  fi
  if [[ "${EUID}" -ne 0 ]]; then
    echo "请使用 root 运行此脚本。" >&2
    exit 1
  fi
  if [[ ! -r "${OS_RELEASE_PATH}" ]]; then
    echo "无法识别当前系统。" >&2
    exit 1
  fi
  # shellcheck disable=SC1090
  source "${OS_RELEASE_PATH}"
  if [[ "${ID:-}" != "debian" ]] && [[ "${ID_LIKE:-}" != *"debian"* ]]; then
    echo "此脚本仅支持 Debian 或 Debian 系发行版。" >&2
    exit 1
  fi
}

read_assignment() {
  local path="$1"
  local key="$2"
  local value=""

  [[ -r "${path}" ]] || return 0
  value="$(sed -n "s/^${key}=//p" "${path}" | tail -n 1)"
  value="${value%\"}"
  value="${value#\"}"
  value="${value%\'}"
  value="${value#\'}"
  printf '%s\n' "${value}"
}

normalize_id() {
  case "${1,,}" in
    awg|amnezia|amneziawg) echo "amneziawg" ;;
    management|manager|web|panel) echo "management" ;;
    xray|vless) echo "vless" ;;
    clash|subscription|subscriptions) echo "clash" ;;
    mosh|mobile-shell) echo "mosh" ;;
    cert|certificate|cert-renew) echo "cert-renew" ;;
    firewall|nftables|nft) echo "firewall" ;;
    ssh) echo "ssh" ;;
    all) echo "all" ;;
    *) return 1 ;;
  esac
}

service_label() {
  case "$1" in
    amneziawg) echo "AmneziaWG" ;;
    management) echo "管理网站" ;;
    vless) echo "Xray / VLESS" ;;
    clash) echo "Clash 订阅" ;;
    mosh) echo "Mosh 终端" ;;
    cert-renew) echo "证书续期" ;;
    firewall) echo "主机防火墙" ;;
    ssh) echo "系统 SSH" ;;
  esac
}

service_unit() {
  local iface=""
  case "$1" in
    amneziawg)
      iface="$(read_assignment "${AWG_STATE}" AWG_IFACE)"
      echo "awg-quick@${iface:-awg0}.service"
      ;;
    vless) echo "xray.service" ;;
    management) echo "server-kit-web.service" ;;
    clash) echo "secure-clash-service.service" ;;
    cert-renew) echo "secure-file-cert-renew.timer" ;;
    firewall) echo "server-kit-firewall.service" ;;
    ssh)
      if [[ "${SYSTEMD_STATE_CACHE_READY}" == 1 ]]; then
        if [[ "${SYSTEMD_ACTIVE_STATE[ssh.socket]:-}" == active ]]; then echo "ssh.socket"; else echo "ssh.service"; fi
      elif "${SYSTEMCTL_BIN}" is-active --quiet ssh.socket; then
        echo "ssh.socket"
      else
        echo "ssh.service"
      fi
      ;;
    mosh) echo "server-kit-mosh" ;;
  esac
}

load_service_unit_states() {
  local id=""
  local unit=""
  local output=""
  local line=""
  local key=""
  local value=""
  local block_id=""
  local block_load=""
  local block_active=""
  local block_enabled=""
  local -a units=()
  declare -A seen=()

  for id in "$@"; do
    [[ "${id}" == "mosh" ]] && continue
    if [[ "${id}" == ssh ]]; then
      units+=(ssh.socket)
      unit=ssh.service
    else
      unit="$(service_unit "${id}")"
    fi
    [[ -n "${unit}" && -z "${seen[${unit}]+x}" ]] || continue
    seen["${unit}"]=1
    units+=("${unit}")
  done
  SYSTEMD_LOAD_STATE=()
  SYSTEMD_ACTIVE_STATE=()
  SYSTEMD_UNIT_FILE_STATE=()
  if ((${#units[@]})); then
    output="$("${SYSTEMCTL_BIN}" show --all \
      --property=Id --property=LoadState --property=ActiveState \
      --property=UnitFileState "${units[@]}" 2>/dev/null || true)"
    while IFS= read -r line || [[ -n "${line}" ]]; do
      if [[ -z "${line}" ]]; then
        if [[ -n "${block_id}" ]]; then
          SYSTEMD_LOAD_STATE["${block_id}"]="${block_load:-not-found}"
          SYSTEMD_ACTIVE_STATE["${block_id}"]="${block_active:-inactive}"
          SYSTEMD_UNIT_FILE_STATE["${block_id}"]="${block_enabled:-disabled}"
        fi
        block_id=""
        block_load=""
        block_active=""
        block_enabled=""
        continue
      fi
      key="${line%%=*}"
      value="${line#*=}"
      case "${key}" in
        Id) block_id="${value}" ;;
        LoadState) block_load="${value}" ;;
        ActiveState) block_active="${value}" ;;
        UnitFileState) block_enabled="${value}" ;;
      esac
    done <<< "${output}"$'\n'
  fi
  SYSTEMD_STATE_CACHE_READY=1
}

unit_exists() {
  if [[ "${SYSTEMD_STATE_CACHE_READY}" == "1" ]]; then
    [[ -n "${SYSTEMD_LOAD_STATE[$1]+x}" && "${SYSTEMD_LOAD_STATE[$1]}" != "not-found" ]]
    return
  fi
  "${SYSTEMCTL_BIN}" cat "$1" >/dev/null 2>&1
}

service_is_configured() {
  case "$1" in
    amneziawg) [[ -r "${AWG_STATE}" ]] ;;
    management) [[ -r "${MANAGEMENT_STATE}" ]] ;;
    mosh) [[ -r "${MOSH_STATE}" ]] ;;
    *) return 0 ;;
  esac
}

service_state() {
  local id="$1"
  local unit=""

  if [[ "${id}" == "mosh" ]]; then
    if [[ ! -r "${MOSH_STATE}" ]]; then
      echo "未安装"
    elif [[ "$(read_assignment "${MOSH_STATE}" MOSH_ENABLED)" == "yes" ]]; then
      echo "运行中"
    else
      echo "已停止"
    fi
    return 0
  fi
  if ! service_is_configured "${id}"; then
    echo "未安装"
    return 0
  fi
  unit="$(service_unit "${id}")"
  if ! unit_exists "${unit}"; then
    echo "未安装"
  elif [[ "${SYSTEMD_STATE_CACHE_READY}" == "1" && "${SYSTEMD_ACTIVE_STATE[${unit}]:-inactive}" == "active" ]] || \
       { [[ "${SYSTEMD_STATE_CACHE_READY}" != "1" ]] && "${SYSTEMCTL_BIN}" is-active --quiet "${unit}"; }; then
    echo "运行中"
  elif [[ "${SYSTEMD_STATE_CACHE_READY}" == "1" && "${SYSTEMD_ACTIVE_STATE[${unit}]:-inactive}" == "failed" ]] || \
       { [[ "${SYSTEMD_STATE_CACHE_READY}" != "1" ]] && "${SYSTEMCTL_BIN}" is-failed --quiet "${unit}"; }; then
    echo "失败"
  else
    echo "已停止"
  fi
}

service_enabled() {
  local id="$1"
  local unit=""

  if [[ "${id}" == "mosh" ]]; then
    if [[ ! -r "${MOSH_STATE}" ]]; then
      echo "-"
    elif [[ "$(read_assignment "${MOSH_STATE}" MOSH_ENABLED)" == "yes" ]]; then
      echo "按需"
    else
      echo "未启用"
    fi
    return 0
  fi
  if [[ "${id}" == "ssh" ]]; then
    echo "受保护"
    return 0
  fi
  if ! service_is_configured "${id}"; then
    echo "-"
    return 0
  fi
  unit="$(service_unit "${id}")"
  if ! service_is_configured "${id}" || ! unit_exists "${unit}"; then
    echo "-"
  elif [[ "${SYSTEMD_STATE_CACHE_READY}" == "1" && "${SYSTEMD_UNIT_FILE_STATE[${unit}]:-disabled}" == enabled* ]] || \
       { [[ "${SYSTEMD_STATE_CACHE_READY}" != "1" ]] && "${SYSTEMCTL_BIN}" is-enabled --quiet "${unit}"; }; then
    echo "自启"
  else
    echo "未自启"
  fi
}

count_lines() {
  if [[ -s "$1" ]]; then
    awk 'NF { count++ } END { print count + 0 }' "$1"
  else
    echo 0
  fi
}

json_count() {
  local path="$1"
  local kind="$2"
  [[ -r "${path}" ]] || { echo 0; return 0; }
  python3 - "${path}" "${kind}" <<'PYTHON'
import json
import sys

path, kind = sys.argv[1:]
try:
    with open(path, encoding="utf-8") as source:
        data = json.load(source)
except (OSError, ValueError):
    print(0)
    raise SystemExit

if kind == "vless":
    clients = data.get("clients", {})
    print(sum(
        1 for item in clients.values()
        if isinstance(item, dict) and item.get("enabled", True)
    ) if isinstance(clients, dict) else 0)
elif kind == "downloads":
    downloads = data.get("downloads", [])
    print(len(downloads) if isinstance(downloads, list) else 0)
elif kind == "repositories":
    repositories = data.get("repositories")
    if isinstance(repositories, list):
        print(len(repositories))
    elif data.get("repository"):
        print(1)
    else:
        print(0)
else:
    print(0)
PYTHON
}

service_detail() {
  case "$1" in
    amneziawg) printf '%s 个普通节点' "$(count_lines "${AWG_PEERS}")" ;;
    management) printf '内网 TCP %s' "$(read_assignment "${MANAGEMENT_STATE}" MANAGEMENT_PORT)" ;;
    vless) printf '%s 个受限客户端' "$(json_count "${VLESS_POLICY}" vless)" ;;
    clash) printf '%s 个订阅链接' "$(json_count "${CLASH_CONFIG}" downloads)" ;;
    mosh)
      local port_start=""
      local port_end=""
      port_start="$(read_assignment "${MOSH_STATE}" MOSH_PORT_START)"
      [[ -n "${port_start}" ]] || port_start="$(read_assignment "${MOSH_STATE}" MOSH_PORT)"
      port_end="$(read_assignment "${MOSH_STATE}" MOSH_PORT_END)"
      [[ -n "${port_end}" ]] || port_end="${port_start}"
      if [[ -n "${port_start}" && "${port_start}" != "${port_end}" ]]; then
        printf 'UDP %s-%s（按需分配）' "${port_start}" "${port_end}"
      elif [[ -n "${port_start}" ]]; then
        printf 'UDP %s（按需分配）' "${port_start}"
      else
        printf '未配置端口'
      fi
      ;;
    ssh) echo "公钥可管理，监听受保护" ;;
    cert-renew) echo "证书自动续期" ;;
    firewall) echo "只读保护项" ;;
    *) echo "" ;;
  esac
}

refresh_port_summary() {
  local unit=""
  local summary=""

  if [[ -x "${SECURITY_MANAGER}" ]]; then
    bash "${SECURITY_MANAGER}" refresh-ports --quiet >/dev/null 2>&1 || true
  fi
  [[ -r "${PORTS_PATH}" ]] || return 0
  while IFS=$'\t' read -r unit summary; do
    [[ -n "${unit}" ]] && PORT_SUMMARY["${unit}"]="${summary}"
  done < <(python3 "${PORT_FACTS_HELPER}" project service-summary --ports "${PORTS_PATH}" 2>/dev/null || true)
}

state_icon() {
  case "$1" in
    运行中) echo "✓" ;;
    已停止) echo "○" ;;
    失败) echo "✗" ;;
    未安装) echo "-" ;;
  esac
}

show_port_lines() {
  local summary="$1"
  local part=""
  local protocol_port=""
  local remainder=""
  local scope=""
  local listen_state=""
  local -a parts=()

  [[ -n "${summary}" ]] || return 0
  IFS='|' read -r -a parts <<< "${summary}"
  for part in "${parts[@]}"; do
    protocol_port="${part%% · *}"
    remainder="${part#* · }"
    scope="${remainder%% · *}"
    listen_state="${remainder##* · }"
    printf '  %s\n' "${protocol_port}"
    printf '  %s · %s\n' "${scope}" "${listen_state}"
  done
}

firewall_policy_rows() {
  local rules_path="${1:-}"
  [[ -r "${PORTS_PATH}" ]] || return 0
  python3 "${PORT_FACTS_HELPER}" project firewall-rows \
    --ports "${PORTS_PATH}" --rules "${rules_path}"
}

show_firewall_policy() {
  local firewall_state="$1"
  local effective="未生效"
  local rules_path=""
  local name=""
  local scope=""
  local protocol=""
  local action=""

  case "${firewall_state}" in
    运行中)
      if [[ -r "${FIREWALL_TRANSACTION}" && -r "${FIREWALL_CANDIDATE_RULES}" ]]; then
        effective="等待确认"
        rules_path="${FIREWALL_CANDIDATE_RULES}"
      elif [[ -r "${FIREWALL_ACTIVE_RULES}" ]]; then
        effective="已生效"
        rules_path="${FIREWALL_ACTIVE_RULES}"
      else
        effective="运行中"
      fi
      ;;
    失败) effective="异常" ;;
    未安装) effective="未安装" ;;
  esac

  echo "防火墙策略"
  if [[ ! -r "${PORTS_PATH}" ]]; then
    echo "  无法读取端口清单：${PORTS_PATH}"
    echo
    return 0
  fi

  if use_compact_layout; then
    printf '  方案：nftables 独立表\n'
    printf '  规则表：inet/server_kit_filter\n'
    printf '  状态：%s\n' "${effective}"
    echo "  查看原始规则："
    printf '    nft list table inet \\\n'
    printf '      server_kit_filter\n'
    while IFS=$'\t' read -r name scope protocol action; do
      case "${name}" in
        默认入站) printf '  默认入站：%s\n' "${action}" ;;
        已有连接) printf '  已有连接：%s\n' "${action}" ;;
        公网入口) printf '  公网 %s：%s\n' "${protocol}" "${action}" ;;
        内网入口) printf '  AWG %s：%s\n' "${protocol}" "${action}" ;;
        诊断报文) printf '  ICMP：%s\n' "${action}" ;;
        未登记入口) printf '  未登记入口：%s\n' "${action}" ;;
      esac
    done < <(firewall_policy_rows "${rules_path}")
  else
    {
      printf '项目\t内容\n'
      printf '方案\tnftables 独立 inet 规则表\n'
      printf '规则表\tinet server_kit_filter\n'
      printf '状态\t%s\n' "${effective}"
      printf '原始命令\tnft list table inet server_kit_filter\n'
    } | render_tab_table
    echo
    {
      printf '策略\t范围\t协议\t端口或动作\n'
      while IFS=$'\t' read -r name scope protocol action; do
        printf '%s\t%s\t%s\t%s\n' \
          "${name}" "${scope}" "${protocol}" "${action}"
      done < <(firewall_policy_rows "${rules_path}")
    } | render_tab_table
  fi
  echo
}

show_status() {
  local requested="${1:-all}"
  local id=""
  local unit=""
  local state=""
  local enabled=""
  local detail=""
  local port=""
  local protocol_port=""
  local protocol=""
  local port_value=""
  local remainder=""
  local scope=""
  local listen_state=""
  local failed=0
  local running_count=0
  local stopped_count=0
  local failed_count=0
  local missing_count=0
  local -a ids=()
  local -a missing_ids=()
  local -a port_parts=()
  declare -A states=()
  declare -A enabled_states=()
  declare -A details=()
  declare -A units=()
  declare -A ports=()

  if [[ "${requested}" == "all" ]]; then
    ids=("${SERVICE_IDS[@]}")
  else
    ids=("${requested}")
  fi
  load_service_unit_states "${ids[@]}"
  refresh_port_summary
  for id in "${ids[@]}"; do
    state="$(service_state "${id}")"
    enabled="$(service_enabled "${id}")"
    detail="$(service_detail "${id}")"
    unit="$(service_unit "${id}")"
    port=""
    [[ -n "${unit}" ]] && port="${PORT_SUMMARY[${unit}]:-}"
    states["${id}"]="${state}"
    enabled_states["${id}"]="${enabled}"
    details["${id}"]="${detail}"
    units["${id}"]="${unit}"
    ports["${id}"]="${port}"
    case "${state}" in
      运行中) ((running_count += 1)) ;;
      已停止) ((stopped_count += 1)) ;;
      失败) ((failed_count += 1)); failed=1 ;;
      未安装) ((missing_count += 1)); missing_ids+=("${id}") ;;
    esac
  done

  echo "server-kit 服务概览"
  echo "正常 ${running_count} · 停止 ${stopped_count} · 异常 ${failed_count}"
  [[ "${missing_count}" -gt 0 ]] && echo "未安装 ${missing_count}"
  echo

  if use_compact_layout; then
    for id in "${ids[@]}"; do
      state="${states[${id}]}"
      [[ "${state}" == "未安装" && "${requested}" == "all" ]] && continue
      printf '%s %s [%s]\n' "$(state_icon "${state}")" "$(service_label "${id}")" "${id}"
      printf '  %s · %s\n' "${state}" "${enabled_states[${id}]}"
      [[ -n "${details[${id}]}" ]] && printf '  %s\n' "${details[${id}]}"
      show_port_lines "${ports[${id}]}"
      echo
    done

    if [[ "${requested}" == "all" && "${missing_count}" -gt 0 ]]; then
      echo "未安装"
      for id in "${missing_ids[@]}"; do
        printf '  - %s [%s]\n' "$(service_label "${id}")" "${id}"
      done
      echo
    fi
  else
    {
      printf '状态\t服务\t标识\t运行状态\t启动方式\t详情\n'
      for id in "${ids[@]}"; do
        detail="${details[${id}]:--}"
        printf '%s\t%s\t%s\t%s\t%s\t%s\n' \
          "$(state_icon "${states[${id}]}")" "$(service_label "${id}")" "${id}" \
          "${states[${id}]}" "${enabled_states[${id}]}" "${detail}"
      done
    } | render_tab_table
    echo
    echo "监听端口"
    {
      printf '服务\t协议\t端口\t范围\t状态\n'
      for id in "${ids[@]}"; do
        [[ -n "${ports[${id}]}" ]] || continue
        IFS='|' read -r -a port_parts <<< "${ports[${id}]}"
        for port in "${port_parts[@]}"; do
          protocol_port="${port%% · *}"
          remainder="${port#* · }"
          protocol="${protocol_port%% *}"
          port_value="${protocol_port#* }"
          scope="${remainder%% · *}"
          listen_state="${remainder##* · }"
          printf '%s\t%s\t%s\t%s\t%s\n' \
            "$(service_label "${id}")" "${protocol}" "${port_value}" "${scope}" "${listen_state}"
        done
      done
    } | render_tab_table
    echo
  fi

  if [[ "${requested}" == "all" || "${requested}" == "firewall" ]]; then
    show_firewall_policy "${states[firewall]}"
  fi

  if use_compact_layout; then
    echo "端口清单"
    printf '  %s\n' "${PORTS_PATH}"
    echo
    echo "提示"
    echo "  SSH 和防火墙是只读保护项。"
    echo "  总管不会启停系统 SSH 或防火墙。"
  else
    {
      printf '项目\t内容\n'
      printf '端口清单\t%s\n' "${PORTS_PATH}"
      printf '保护项\tSSH、主机防火墙\n'
      printf '操作边界\t总管不会启停系统 SSH 或防火墙\n'
    } | render_tab_table
  fi
  return "${failed}"
}

show_snapshot_json() {
  local id=""
  local state=""
  local enabled=""
  local detail=""
  local unit=""
  local port=""
  local renderer="${SCRIPT_DIR}/lib/server_kit_snapshot.py"

  [[ -r "${renderer}" ]] || { fail "缺少快照渲染器：${renderer}"; return 1; }
  load_service_unit_states "${SERVICE_IDS[@]}"
  refresh_port_summary
  for id in "${SERVICE_IDS[@]}"; do
    state="$(service_state "${id}")"
    enabled="$(service_enabled "${id}")"
    detail="$(service_detail "${id}")"
    unit="$(service_unit "${id}")"
    port=""
    [[ -n "${unit}" ]] && port="${PORT_SUMMARY[${unit}]:-}"
    printf '%s\t%s\t%s\t%s\t%s\t%s\t%s\n' \
      "${id}" "$(service_label "${id}")" "${state}" "${enabled}" \
      "${detail}" "${unit}" "${port}"
  done | SYSTEMCTL_BIN="${SYSTEMCTL_BIN}" PORTS_PATH="${PORTS_PATH}" python3 "${renderer}"
}

show_inventory_json() {
  local id="$1"
  local sessions=0
  local cert_state=""
  local cert_next=""
  local cert_last=""
  local cert_result=""
  local cert_expiry=""
  local renderer="${SCRIPT_DIR}/lib/server_kit_inventory.py"
  [[ -r "${renderer}" ]] || { fail "缺少服务清单渲染器：${renderer}"; return 1; }
  if [[ "${id}" == "mosh" ]]; then
    sessions="$(pgrep -xc mosh-server 2>/dev/null || true)"
    sessions="${sessions:-0}"
  fi
  if [[ "${id}" == "cert-renew" ]]; then
    cert_state="$("${SYSTEMCTL_BIN}" show secure-file-cert-renew.timer --property=ActiveState --value 2>/dev/null || true)"
    cert_next="$("${SYSTEMCTL_BIN}" show secure-file-cert-renew.timer --property=NextElapseUSecRealtime --value 2>/dev/null || true)"
    cert_last="$("${SYSTEMCTL_BIN}" show secure-file-cert-renew.timer --property=LastTriggerUSec --value 2>/dev/null || true)"
    cert_result="$("${SYSTEMCTL_BIN}" show secure-file-cert-renew.service --property=Result --value 2>/dev/null || true)"
    cert_expiry="$(openssl x509 -in "$(dirname -- "${CLASH_CONFIG}")/server.crt" -noout -enddate 2>/dev/null || true)"
  fi
  SERVER_KIT_CERT_TIMER_STATE="${cert_state}" \
  SERVER_KIT_CERT_NEXT_RUN="${cert_next}" \
  SERVER_KIT_CERT_LAST_RUN="${cert_last}" \
  SERVER_KIT_CERT_RESULT="${cert_result}" SERVER_KIT_CERT_EXPIRY="${cert_expiry#notAfter=}" \
  python3 "${renderer}" "${id}" \
    "${VLESS_POLICY}" "${CLASH_CONFIG}" \
    "${MOSH_STATE}" "${AWG_STATE}" \
    "${AWG_PEERS}" "${MANAGEMENT_STATE}" \
    "${PORTS_PATH}" "${FIREWALL_ACTIVE_RULES}" \
    "${FIREWALL_CANDIDATE_RULES}" "${FIREWALL_TRANSACTION}" \
    "${SSH_AUTH_CONFIG}" "${sessions}"
}

show_secret_resources_json() {
  local service_id="$1"
  local resource="$2"
  local item_id="$3"
  local renderer="${SCRIPT_DIR}/lib/server_kit_secret_resources.py"
  [[ -r "${renderer}" ]] || { fail "缺少敏感资源渲染器。"; return 1; }
  if [[ "${service_id}" == "clash" ]]; then
    if [[ "${resource}" == "offline-profile" ]]; then
      python3 "${renderer}" "${CLASH_CONFIG}" "${QRENCODE_BIN}" "${resource}" "${item_id}" \
        "${FILE_DATA_DIR}/clash-subscriptions" "${AWG_PEERS}"
      return
    fi
    if [[ "${resource}" == "airport-link" || "${resource}" == "exit-config" ]]; then
      [[ -r "${SCRIPT_DIR}/lib/server_kit_proxy_resources.py" ]] || { fail "缺少代理资源模块。"; return 1; }
      python3 "${SCRIPT_DIR}/lib/server_kit_proxy_resources.py" reveal "${CLASH_INPUT_CONFIG}" "${resource}" "${item_id}"
      return
    fi
    [[ "${resource}" == "subscription-link" || "${resource}" == "subscription-qr" ]] || { fail "敏感资源未登记。"; return 1; }
  else
    fail "敏感资源未登记。"
    return 1
  fi
  if [[ "${resource}" == *"qr" && ! -x "${QRENCODE_BIN}" && "${SERVER_KIT_TESTING:-0}" != "1" ]]; then
    fail "缺少二维码程序。"
    return 1
  fi
  python3 "${renderer}" "${CLASH_CONFIG}" "${QRENCODE_BIN}" "${resource}" "${item_id}"
}

show_network_overview_json() {
  local renderer="${SCRIPT_DIR}/lib/server_kit_network.py"
  [[ -r "${renderer}" ]] || { fail "缺少节点视图模块。"; return 1; }
  python3 "${renderer}" "${AWG_PEERS}" "${AWG_DISABLED_PEERS}" \
    "${AWG_PEER_CREDENTIALS}" "${AWG_ENROLLMENTS}" "${AWG_ACCESS_POLICY}" "${AWG_ACCESS_PENDING_POLICY}" \
    "${VLESS_POLICY}" "${VLESS_PENDING_POLICY}" "${CLASH_CONFIG}" \
    "${CLASH_PUBLICATION_STATE}" "${NODE_DOMAINS_PATH}" "${CLASH_INPUT_CONFIG}" \
    "${MANAGEMENT_STATE}" "${SERVER_KIT_NETWORK_WRITES:-0}" "${AWG_STATE}" "${XRAY_CONFIG_PATH}"
}

manage_duckdns_json() {
  local operation="$1"
  local fqdn=""
  local result=""
  local timer_state="unknown"
  local next_run=""
  [[ -r "${DUCKDNS_HELPER}" ]] || { fail "缺少动态 DNS 自动更新模块。"; return 1; }
  case "${operation}" in
    status)
      if [[ "${SERVER_KIT_TESTING:-0}" != "1" ]]; then
        timer_state="$("${SYSTEMCTL_BIN}" is-enabled "${DUCKDNS_TIMER_UNIT}" 2>/dev/null || true)"
        next_run="$("${SYSTEMCTL_BIN}" show "${DUCKDNS_TIMER_UNIT}" --property=NextElapseUSecRealtime --value 2>/dev/null || true)"
      fi
      SERVER_KIT_DUCKDNS_TIMER_STATE="${timer_state}" \
      SERVER_KIT_DUCKDNS_NEXT_RUN="${next_run}" \
      SERVER_KIT_SUBSCRIPTION_REFRESH_PENDING="${CLASH_IP_REFRESH_PENDING}" \
        python3 "${DUCKDNS_HELPER}" status --config "${DUCKDNS_CONFIG_PATH}" --state "${DUCKDNS_STATE_PATH}"
      ;;
    configure)
      [[ "${SERVER_KIT_CONTROL:-0}" == "1" && "${SERVER_KIT_NETWORK_WRITES:-0}" == "1" ]] || {
        fail "动态 DNS 凭据只能通过已启用的管理网页配置。"; return 1;
      }
      # DNSPod 和 Cloudflare 的目标完整域名随加密请求传入，不要求先配置稳定公网入口；
      # DuckDNS 仍由 helper 校验这里读到的现有 duckdns.org 入口。
      fqdn="$(python3 "${PUBLIC_ENDPOINT_HELPER}" get --config "${PUBLIC_ENDPOINT_PATH}" 2>/dev/null || true)"
      result="$(python3 "${DUCKDNS_HELPER}" configure --config "${DUCKDNS_CONFIG_PATH}" \
        --state "${DUCKDNS_STATE_PATH}" --fqdn "${fqdn}" \
        --node-domains-config "${NODE_DOMAINS_PATH}")" || return 1
      if [[ "${SERVER_KIT_TESTING:-0}" != "1" ]] && ! "${SYSTEMCTL_BIN}" enable --now "${DUCKDNS_TIMER_UNIT}" >/dev/null; then
        python3 "${DUCKDNS_HELPER}" disable --config "${DUCKDNS_CONFIG_PATH}" --state "${DUCKDNS_STATE_PATH}" >/dev/null || true
        fail "动态 DNS 凭据已验证，但定时器启用失败，配置已保持停用。"
        return 1
      fi
      printf '%s\n' "${result}"
      ;;
    update)
      local previous_ipv4="" current_ipv4=""
      previous_ipv4="$(python3 -c 'import json,sys
try: print(json.load(open(sys.argv[1])).get("last_ipv4", ""))
except Exception: print("")' "${DUCKDNS_STATE_PATH}" 2>/dev/null || true)"
      result="$(python3 "${DUCKDNS_HELPER}" update --config "${DUCKDNS_CONFIG_PATH}" --state "${DUCKDNS_STATE_PATH}")" || return 1
      printf '%s\n' "${result}"
      current_ipv4="$(RESULT="${result}" python3 -c 'import json,os; print(json.loads(os.environ["RESULT"]).get("last_ipv4") or "")' 2>/dev/null || true)"
      if [[ -n "${previous_ipv4}" && -n "${current_ipv4}" && "${previous_ipv4}" != "${current_ipv4}" ]]; then
        python3 "${DUCKDNS_HELPER}" refresh-mark --pending "${CLASH_IP_REFRESH_PENDING}" || true
      fi
      # IP 没变也核对一次线上订阅：稳定入口回滚、恢复备份会把旧订阅放回来，停用期间换了 IP 再启用时也没有“上一次”可比
      if [[ -n "${current_ipv4}" && -r "${CLASH_CONFIG}" ]]; then
        python3 "${DUCKDNS_HELPER}" refresh-check --pending "${CLASH_IP_REFRESH_PENDING}" \
          --subscriptions "${FILE_DATA_DIR}/clash-subscriptions" --ipv4 "${current_ipv4}" || true
      fi
      # 这个定时任务跑在沙箱里（ProtectSystem=strict），写不了订阅目录；交给一个临时 unit 在沙箱外刷新。
      # 没到重试时间（失败后按次数拉长间隔）不交；同名临时 unit 还在跑时 systemd-run 直接失败，不叠加。
      if [[ "${SERVER_KIT_TESTING:-0}" != "1" ]] && \
          python3 "${DUCKDNS_HELPER}" refresh-due --pending "${CLASH_IP_REFRESH_PENDING}"; then
        "${SYSTEMD_RUN_BIN}" --quiet --collect --unit=server-kit-ip-change-refresh \
          "${SCRIPT_DIR}/$(basename -- "${SCRIPT_PATH}")" network duckdns refresh-subscriptions --json >/dev/null 2>&1 || true
      fi
      ;;
    refresh-subscriptions)
      [[ -e "${CLASH_IP_REFRESH_PENDING}" ]] || { printf '{"schema_version":2,"operation":"refresh-subscriptions","refreshed":false}\n'; return 0; }
      [[ -r "${CLASH_CONFIG}" ]] || { python3 "${DUCKDNS_HELPER}" refresh-clear --pending "${CLASH_IP_REFRESH_PENDING}"; printf '{"schema_version":2,"operation":"refresh-subscriptions","refreshed":false}\n'; return 0; }
      if ! bash "${FILE_MANAGER}" refresh-clash >/dev/null; then
        python3 "${DUCKDNS_HELPER}" refresh-failed --pending "${CLASH_IP_REFRESH_PENDING}" || true
        fail "订阅没能按当前公网 IP 重新生成，稍后按退避间隔再试。"
        return 1
      fi
      local live_ipv4=""
      live_ipv4="$(python3 -c 'import json,sys
try: print(json.load(open(sys.argv[1])).get("last_ipv4") or "")
except Exception: print("")' "${DUCKDNS_STATE_PATH}" 2>/dev/null || true)"
      if ! python3 "${DUCKDNS_HELPER}" refresh-verify --pending "${CLASH_IP_REFRESH_PENDING}" \
          --subscriptions "${FILE_DATA_DIR}/clash-subscriptions" --ipv4 "${live_ipv4}"; then
        fail "订阅已重新生成，但里面还不是当前公网 IP，稍后按退避间隔再试。"
        return 1
      fi
      # X17：refresh-clash 里的 relay-refresh 已把 MID 和转发身份的挡法换成新地址；受限 VLESS 的规则另外重渲染一次。
      if [[ -r "${XRAY_CONFIG_PATH}" ]] && ! bash "${VLESS_MANAGER}" refresh-domains >&2; then
        echo "警告：受限 VLESS 客户端的挡法没能换成新地址；稍后手动跑 moonsage-server xray refresh-domains。" >&2
      fi
      printf '{"schema_version":2,"operation":"refresh-subscriptions","refreshed":true}\n'
      ;;
    disable|delete)
      [[ "${SERVER_KIT_CONTROL:-0}" == "1" && "${SERVER_KIT_NETWORK_WRITES:-0}" == "1" ]] || {
        fail "动态 DNS 凭据只能通过已启用的管理网页变更。"; return 1;
      }
      result="$(python3 "${DUCKDNS_HELPER}" "${operation}" --config "${DUCKDNS_CONFIG_PATH}" --state "${DUCKDNS_STATE_PATH}")" || return 1
      if [[ "${SERVER_KIT_TESTING:-0}" != "1" ]]; then
        "${SYSTEMCTL_BIN}" disable --now "${DUCKDNS_TIMER_UNIT}" >/dev/null || {
          fail "动态 DNS 定时器停用失败。"; return 1;
        }
      fi
      printf '%s\n' "${result}"
      ;;
    *) fail "动态 DNS 动作未登记。"; return 1 ;;
  esac
}

manage_public_endpoint_json() {
  local operation="$1"
  local fqdn=""
  local session_id=""
  local actor=""
  local transaction_id=""
  local request_json=""
  local metadata="${PUBLIC_ENDPOINT_TRANSACTION_DIR}/metadata.json"
  local fact_backup="${PUBLIC_ENDPOINT_TRANSACTION_DIR}/public-endpoint.backup"
  local clash_config_backup="${PUBLIC_ENDPOINT_TRANSACTION_DIR}/clash-config.backup"
  local clash_payload_backup="${PUBLIC_ENDPOINT_TRANSACTION_DIR}/clash-subscriptions.backup"
  local certificate_backup="${PUBLIC_ENDPOINT_TRANSACTION_DIR}/certificate.backup"
  local key_backup="${PUBLIC_ENDPOINT_TRANSACTION_DIR}/key.backup"
  local certificate_fact_backup="${PUBLIC_ENDPOINT_TRANSACTION_DIR}/certificate-fact.backup"
  local backup_manifest="${PUBLIC_ENDPOINT_TRANSACTION_DIR}/backup-manifest.json"
  local clash_payload_dir="${FILE_DATA_DIR}/clash-subscriptions"
  local clash_backed_up="false"
  local certificate_existed="false"
  local key_existed="false"
  local certificate_fact_existed="false"
  local refreshed="false"
  local result=""
  [[ -r "${PUBLIC_ENDPOINT_HELPER}" ]] || { fail "缺少稳定公网入口模块。"; return 1; }
  [[ -r "${PUBLIC_ENDPOINT_TRANSACTION_HELPER}" ]] || { fail "缺少稳定公网入口事务模块。"; return 1; }
  [[ "${PUBLIC_ENDPOINT_ROLLBACK_SECONDS}" =~ ^[0-9]+$ ]] && \
    (( PUBLIC_ENDPOINT_ROLLBACK_SECONDS >= 60 && PUBLIC_ENDPOINT_ROLLBACK_SECONDS <= 3600 )) || {
      fail "稳定公网入口回滚窗口必须为 60–3600 秒。"; return 1;
    }
  public_endpoint_write_outcome() {
    local outcome="$1"
    local outcome_transaction_id=""
    outcome_transaction_id="$(python3 - "${metadata}" <<'PYTHON'
import json, re, sys
with open(sys.argv[1], encoding="utf-8") as source: value = json.load(source)
transaction_id = value.get("transaction_id", "")
if not isinstance(transaction_id, str) or re.fullmatch(r"[0-9a-f]{64}", transaction_id) is None:
    raise SystemExit("稳定公网入口事务标识无效")
print(transaction_id)
PYTHON
)" || return 1
    install -d -m 700 -- "$(dirname -- "${PUBLIC_ENDPOINT_OUTCOME_PATH}")"
    python3 - "${PUBLIC_ENDPOINT_OUTCOME_PATH}" "${outcome}" "${outcome_transaction_id}" <<'PYTHON'
import json, os, sys, tempfile
path, outcome, transaction_id = sys.argv[1:]
fd, temporary = tempfile.mkstemp(prefix=".public-endpoint-outcome-", dir=os.path.dirname(path))
with os.fdopen(fd, "w", encoding="utf-8") as output:
    json.dump({"last_outcome": outcome, "transaction_id": transaction_id}, output, separators=(",", ":")); output.write("\n"); output.flush(); os.fsync(output.fileno())
os.chmod(temporary, 0o600); os.replace(temporary, path)
directory = os.open(os.path.dirname(path), os.O_DIRECTORY)
try: os.fsync(directory)
finally: os.close(directory)
PYTHON
  }
  public_endpoint_commit_confirmation() {
    python3 - "${metadata}" <<'PYTHON'
import json, os, sys, tempfile
path = sys.argv[1]
with open(path, encoding="utf-8") as source: value = json.load(source)
value["phase"] = "confirmed"
fd, temporary = tempfile.mkstemp(prefix=".metadata-", dir=os.path.dirname(path))
with os.fdopen(fd, "w", encoding="utf-8") as output:
    json.dump(value, output, separators=(",", ":")); output.write("\n"); output.flush(); os.fsync(output.fileno())
os.chmod(temporary, 0o600); os.replace(temporary, path)
directory = os.open(os.path.dirname(path), os.O_DIRECTORY)
try: os.fsync(directory)
finally: os.close(directory)
PYTHON
  }
  public_endpoint_sync_transaction_parent() {
    python3 "${PUBLIC_ENDPOINT_TRANSACTION_HELPER}" sync-parent \
      --path "${PUBLIC_ENDPOINT_TRANSACTION_DIR}"
  }
  public_endpoint_remove_transaction() {
    rm -rf -- "${PUBLIC_ENDPOINT_TRANSACTION_DIR}" || return 1
    public_endpoint_sync_transaction_parent
  }
  public_endpoint_restore_artifact() {
    local metadata_field="$1"
    local backup="$2"
    local target="$3"
    if python3 - "${metadata}" "${metadata_field}" <<'PYTHON'
import json, sys
with open(sys.argv[1], encoding="utf-8") as source: value = json.load(source)
raise SystemExit(0 if value.get(sys.argv[2]) is True else 1)
PYTHON
    then
      local temporary=""
      install -d -m 750 -- "$(dirname -- "${target}")"
      temporary="$(mktemp "$(dirname -- "${target}")/.publication.rollback.XXXXXX")"
      rm -f -- "${temporary}"
      cp -a -- "${backup}" "${temporary}" || { rm -f -- "${temporary}"; return 1; }
      mv -f -- "${temporary}" "${target}"
    else
      rm -f -- "${target}"
    fi
  }
  public_endpoint_restore() {
    local automatic="${1:-0}"
    local staged_payload=""
    local displaced_payload=""
    local replaced_payload=""
    [[ -r "${metadata}" ]] || return 0
    if python3 - "${metadata}" <<'PYTHON'
import json, sys
with open(sys.argv[1], encoding="utf-8") as source: value = json.load(source)
raise SystemExit(0 if value.get("phase") == "confirmed" else 1)
PYTHON
    then
      public_endpoint_write_outcome confirmed
      public_endpoint_remove_transaction
      return 0
    fi
    if ! python3 "${PUBLIC_ENDPOINT_TRANSACTION_HELPER}" verify \
        --metadata "${metadata}" --manifest "${backup_manifest}" \
        --fact-backup "${fact_backup}" --clash-config-backup "${clash_config_backup}" \
        --clash-payload-backup "${clash_payload_backup}" \
        --certificate-backup "${certificate_backup}" --key-backup "${key_backup}" \
        --certificate-fact-backup "${certificate_fact_backup}"
    then
      fail "稳定公网入口回滚备份不完整或摘要不匹配；事务及现有内容已保留，补全备份后重试。"
      return 1
    fi
    if python3 - "${metadata}" <<'PYTHON'
import json, sys
with open(sys.argv[1], encoding="utf-8") as source:
    value = json.load(source)
raise SystemExit(0 if value.get("fact_existed") is True else 1)
PYTHON
    then
      local temporary_fact=""
      temporary_fact="$(mktemp "$(dirname -- "${PUBLIC_ENDPOINT_PATH}")/.public-endpoint.rollback.XXXXXX")"
      cp -a -- "${fact_backup}" "${temporary_fact}"
      mv -f -- "${temporary_fact}" "${PUBLIC_ENDPOINT_PATH}"
    else
      rm -f -- "${PUBLIC_ENDPOINT_PATH}"
    fi
    public_endpoint_restore_artifact certificate_existed "${certificate_backup}" "${PUBLICATION_CERT_PATH}" || return 1
    public_endpoint_restore_artifact key_existed "${key_backup}" "${PUBLICATION_KEY_PATH}" || return 1
    public_endpoint_restore_artifact certificate_fact_existed "${certificate_fact_backup}" "${PUBLICATION_CERT_FACT_PATH}" || return 1
    if [[ -r "${clash_config_backup}" && -d "${clash_payload_backup}" ]]; then
      staged_payload="$(mktemp -d "$(dirname -- "${clash_payload_dir}")/.clash-subscriptions.restore.XXXXXX")"
      rm -rf -- "${staged_payload}"
      cp -a -- "${clash_payload_backup}" "${staged_payload}"
      displaced_payload="${PUBLIC_ENDPOINT_TRANSACTION_DIR}/clash-subscriptions.displaced"
      replaced_payload="${PUBLIC_ENDPOINT_TRANSACTION_DIR}/clash-subscriptions.replaced"
      if [[ ! -e "${displaced_payload}" ]]; then
        [[ -d "${clash_payload_dir}" ]] || {
          rm -rf -- "${staged_payload}"
          fail "Clash 在线发布目录缺失且尚未保存置换副本；事务已保留。"; return 1;
        }
        mv -- "${clash_payload_dir}" "${displaced_payload}"
        if [[ "${SERVER_KIT_TESTING:-0}" == "1" && \
              "${SERVER_KIT_TEST_FAILPOINT:-}" == "public_endpoint_restore_after_displace" ]]; then
          rm -rf -- "${staged_payload}"
          return 97
        fi
      fi
      if [[ -e "${clash_payload_dir}" ]]; then
        rm -rf -- "${replaced_payload}"
        mv -- "${clash_payload_dir}" "${replaced_payload}"
      fi
      mv -- "${staged_payload}" "${clash_payload_dir}"
      # 照 cp -a 存的备份的属主、权限换回去；同目录临时文件、fsync、rename（98）
      replace_file_atomically "${clash_config_backup}" "${CLASH_CONFIG}" || {
        fail "Clash 订阅配置未能换回；事务已保留，可重试回滚。"; return 1;
      }
      "${SYSTEMCTL_BIN}" restart secure-clash-service >/dev/null 2>&1 || {
        fail "稳定公网入口事实已恢复，但 Clash 服务重启失败；事务已保留，可重试回滚。"; return 1;
      }
    fi
    local restored_endpoint_valid="true"
    if [[ -e "${PUBLIC_ENDPOINT_PATH}" ]] && ! python3 "${PUBLIC_ENDPOINT_HELPER}" get \
        --config "${PUBLIC_ENDPOINT_PATH}" >/dev/null 2>&1; then
      restored_endpoint_valid="false"
    fi
    if [[ "${restored_endpoint_valid}" == "true" && -r "${CLASH_CONFIG}" ]]; then
      PUBLIC_ENDPOINT_CONFIG="${PUBLIC_ENDPOINT_PATH}" \
      CLASH_CONFIG_PATH="${CLASH_CONFIG}" \
      CERT_PATH="${PUBLICATION_CERT_PATH}" KEY_PATH="${PUBLICATION_KEY_PATH}" \
      CERT_IP_PATH="${PUBLICATION_CERT_FACT_PATH}" \
        bash "${FILE_MANAGER}" reconcile-public-ip --yes >/dev/null 2>&1 || {
          fail "发布地址已恢复，但证书续期配置未能恢复；事务已保留，可重试回滚。"; return 1;
        }
    fi
    python3 "${PUBLIC_ENDPOINT_TRANSACTION_HELPER}" sync-restored \
      --endpoint "${PUBLIC_ENDPOINT_PATH}" --clash-config "${CLASH_CONFIG}" \
      --clash-payload "${clash_payload_dir}" \
      --certificate "${PUBLICATION_CERT_PATH}" --key "${PUBLICATION_KEY_PATH}" \
      --certificate-fact "${PUBLICATION_CERT_FACT_PATH}" || {
        fail "稳定公网入口恢复内容无法完成持久化落盘；事务及备份已保留。"; return 1;
      }
    python3 "${PUBLIC_ENDPOINT_TRANSACTION_HELPER}" verify-restored \
      --metadata "${metadata}" --manifest "${backup_manifest}" \
      --endpoint "${PUBLIC_ENDPOINT_PATH}" --clash-config "${CLASH_CONFIG}" \
      --clash-payload "${clash_payload_dir}" \
      --certificate "${PUBLICATION_CERT_PATH}" --key "${PUBLICATION_KEY_PATH}" \
      --certificate-fact "${PUBLICATION_CERT_FACT_PATH}" || {
        fail "稳定公网入口恢复后的在线内容与备份摘要不一致；事务及备份已保留。"; return 1;
      }
    public_endpoint_write_outcome "$([[ "${automatic}" == "1" ]] && echo automatic_rollback || echo rolled_back)"
    public_endpoint_remove_transaction
  }
  public_endpoint_render_transaction() {
    python3 - "${PUBLIC_ENDPOINT_PATH}" "${metadata}" "${PUBLIC_ENDPOINT_OUTCOME_PATH}" \
      "${session_id}" "${operation}" "${PUBLIC_ENDPOINT_ROLLBACK_SECONDS}" "${refreshed}" <<'PYTHON'
import hashlib, json, os, re, sys, time
fact_path, metadata_path, outcome_path, session_id, operation, rollback, refreshed = sys.argv[1:]
fqdn = ""
try:
    with open(fact_path, encoding="utf-8") as source: fact = json.load(source)
    if isinstance(fact, dict) and isinstance(fact.get("fqdn"), str): fqdn = fact["fqdn"]
except (FileNotFoundError, OSError, json.JSONDecodeError): pass
state, expires_at, remaining, independent = "idle", "", 0, True
last_outcome, transaction_id = "", ""
if os.path.isfile(metadata_path):
    with open(metadata_path, encoding="utf-8") as source: metadata = json.load(source)
    transaction_id = metadata.get("transaction_id", "")
    if metadata.get("phase") == "confirmed":
        last_outcome = "confirmed"
    else:
        expires = int(metadata["expires_epoch"])
        state, expires_at, remaining = "pending", metadata["expires_at"], max(0, expires - int(time.time()))
        independent = hashlib.sha256(session_id.encode("ascii")).hexdigest() != metadata["session_hash"]
elif os.path.isfile(outcome_path):
    with open(outcome_path, encoding="utf-8") as source: outcome = json.load(source)
    last_outcome, transaction_id = outcome.get("last_outcome", ""), outcome.get("transaction_id", "")
if transaction_id and (not isinstance(transaction_id, str) or re.fullmatch(r"[0-9a-f]{64}", transaction_id) is None):
    raise SystemExit("稳定公网入口事务标识无效")
print(json.dumps({"schema_version":1,"operation":operation,"transaction_id":transaction_id,"fqdn":fqdn,"subscriptions_refreshed":refreshed == "true","state":state,"expires_at":expires_at,"remaining_seconds":remaining,"rollback_seconds":int(rollback),"independent_session":independent,"last_outcome":last_outcome}, separators=(",", ":")))
PYTHON
  }
  case "${operation}" in
    status) python3 "${PUBLIC_ENDPOINT_HELPER}" status --config "${PUBLIC_ENDPOINT_PATH}" ;;
    transaction-status|apply|confirm|rollback|automatic-rollback)
      if [[ "${operation}" != "automatic-rollback" ]]; then
        [[ "${SERVER_KIT_CONTROL:-0}" == "1" && "${SERVER_KIT_NETWORK_WRITES:-0}" == "1" ]] || { fail "稳定公网入口只能通过已启用的控制面变更任务修改。"; return 1; }
      fi
      if [[ "${operation}" != "automatic-rollback" ]]; then
        request_json="$(cat)"
        mapfile -t request_values < <(python3 -c 'import json,sys; v=json.load(sys.stdin); [print(v.get(k,"")) for k in ("fqdn","session_id","actor","transaction_id")]' <<<"${request_json}")
        [[ "${#request_values[@]}" -eq 4 ]] || { fail "稳定公网入口任务输入无效。"; return 1; }
        fqdn="${request_values[0]}"; session_id="${request_values[1]}"; actor="${request_values[2]}"; transaction_id="${request_values[3]}"
        [[ "${session_id}" =~ ^[0-9a-f]{64}$ && -n "${actor}" ]] || { fail "稳定公网入口任务会话无效。"; return 1; }
      fi
      if [[ "${operation}" == "transaction-status" ]]; then
        if [[ -r "${metadata}" ]] && ! python3 - "${metadata}" <<'PYTHON'
import json, sys, time
with open(sys.argv[1], encoding="utf-8") as source: value = json.load(source)
raise SystemExit(0 if value.get("phase") == "pending" and int(value["expires_epoch"]) > int(time.time()) else 1)
PYTHON
        then
          public_endpoint_restore 1 || return 1
          "${SYSTEMCTL_BIN}" stop "${PUBLIC_ENDPOINT_ROLLBACK_UNIT}.timer" >/dev/null 2>&1 || true
        fi
        operation="status"; public_endpoint_render_transaction; return
      fi
      if [[ "${operation}" == "confirm" ]]; then
        [[ -r "${metadata}" ]] || { fail "当前没有待确认的稳定公网入口事务。"; return 1; }
        python3 - "${metadata}" "${transaction_id}" <<'PYTHON' || { fail "稳定公网入口事务标识不匹配。"; return 1; }
import json, secrets, sys
with open(sys.argv[1], encoding="utf-8") as source: expected=json.load(source).get("transaction_id", "")
raise SystemExit(0 if secrets.compare_digest(expected, sys.argv[2]) else 1)
PYTHON
        if ! python3 - "${metadata}" <<'PYTHON'
import json, sys, time
with open(sys.argv[1], encoding="utf-8") as source: value = json.load(source)
raise SystemExit(0 if value.get("phase") == "pending" and int(value["expires_epoch"]) > int(time.time()) else 1)
PYTHON
        then
          public_endpoint_restore 1 || return 1
          "${SYSTEMCTL_BIN}" stop "${PUBLIC_ENDPOINT_ROLLBACK_UNIT}.timer" >/dev/null 2>&1 || true
          fail "稳定公网入口回滚窗口已过期，变更已自动回滚。"
          return 1
        fi
        if python3 - "${metadata}" "${session_id}" <<'PYTHON'
import hashlib,json,sys
with open(sys.argv[1], encoding="utf-8") as source: origin=json.load(source)["session_hash"]
raise SystemExit(0 if origin == hashlib.sha256(sys.argv[2].encode("ascii")).hexdigest() else 1)
PYTHON
        then fail "原发起会话不能确认稳定公网入口，请从另一条独立登录连接操作。"; return 1; fi
        public_endpoint_commit_confirmation
        if [[ "${SERVER_KIT_TESTING:-0}" == "1" && \
              "${SERVER_KIT_TEST_FAILPOINT:-}" == "public_endpoint_confirm_after_commit" ]]; then
          return 97
        fi
        public_endpoint_write_outcome confirmed
        public_endpoint_remove_transaction
        "${SYSTEMCTL_BIN}" stop "${PUBLIC_ENDPOINT_ROLLBACK_UNIT}.timer" >/dev/null 2>&1 || true
        public_endpoint_render_transaction; return
      fi
      if [[ "${operation}" == "rollback" || "${operation}" == "automatic-rollback" ]]; then
        if [[ "${operation}" == "rollback" && ! -r "${metadata}" ]]; then
          fail "当前没有待确认的稳定公网入口事务。"
          return 1
        fi
        if [[ "${operation}" == "rollback" ]]; then
          python3 - "${metadata}" "${transaction_id}" <<'PYTHON' || { fail "稳定公网入口事务标识不匹配。"; return 1; }
import json, secrets, sys
with open(sys.argv[1], encoding="utf-8") as source: expected=json.load(source).get("transaction_id", "")
raise SystemExit(0 if secrets.compare_digest(expected, sys.argv[2]) else 1)
PYTHON
        fi
        public_endpoint_restore "$([[ "${operation}" == "automatic-rollback" ]] && echo 1 || echo 0)"
        [[ "${operation}" == "automatic-rollback" ]] || "${SYSTEMCTL_BIN}" stop "${PUBLIC_ENDPOINT_ROLLBACK_UNIT}.timer" >/dev/null 2>&1 || true
        operation="rollback"; public_endpoint_render_transaction; return
      fi
      [[ ! -e "${metadata}" ]] || { fail "已有待确认的稳定公网入口事务。"; return 1; }
      if [[ -n "${fqdn}" ]] && ! python3 "${NODE_DOMAIN_HELPER}" validate-host \
          --config "${NODE_DOMAINS_PATH}" --active "${AWG_PEERS}" \
          --disabled "${AWG_DISABLED_PEERS}" --reserved-host "${fqdn}" \
          >/dev/null; then
        fail "稳定公网入口会被现有订阅通配符覆盖，拒绝变更。"
        return 1
      fi
      [[ ! -d "${PUBLIC_ENDPOINT_TRANSACTION_DIR}" ]] || public_endpoint_remove_transaction
      install -d -m 700 -- "${PUBLIC_ENDPOINT_TRANSACTION_DIR}"
      public_endpoint_sync_transaction_parent || {
        rm -rf -- "${PUBLIC_ENDPOINT_TRANSACTION_DIR}"
        fail "稳定公网入口事务目录无法完成持久化。"
        return 1
      }
      rm -f -- "${PUBLIC_ENDPOINT_OUTCOME_PATH}"
      result="$(mktemp)"
      trap 'rm -f -- "${result:-}"' RETURN
      if [[ -e "${PUBLIC_ENDPOINT_PATH}" ]]; then
        cp -a -- "${PUBLIC_ENDPOINT_PATH}" "${fact_backup}"
        fact_existed=true
      else
        fact_existed=false
      fi
      if [[ -r "${CLASH_CONFIG}" ]]; then
        if [[ ! -d "${clash_payload_dir}" ]]; then
          public_endpoint_remove_transaction
          fail "检测到 Clash 配置但发布目录缺失，稳定公网入口未变更。"
          return 1
        fi
        if ! cp -a -- "${CLASH_CONFIG}" "${clash_config_backup}" || \
            ! cp -a -- "${clash_payload_dir}" "${clash_payload_backup}"; then
          public_endpoint_remove_transaction
          fail "Clash 发布层备份失败，稳定公网入口未变更。"
          return 1
        fi
        clash_backed_up=true
      fi
      if [[ -e "${PUBLICATION_CERT_PATH}" ]]; then
        cp -a -- "${PUBLICATION_CERT_PATH}" "${certificate_backup}" || {
          public_endpoint_remove_transaction
          fail "HTTPS 发布证书备份失败，稳定公网入口未变更。"
          return 1
        }
        certificate_existed=true
      fi
      if [[ -e "${PUBLICATION_KEY_PATH}" ]]; then
        cp -a -- "${PUBLICATION_KEY_PATH}" "${key_backup}" || {
          public_endpoint_remove_transaction
          fail "HTTPS 发布密钥备份失败，稳定公网入口未变更。"
          return 1
        }
        key_existed=true
      fi
      if [[ -e "${PUBLICATION_CERT_FACT_PATH}" ]]; then
        cp -a -- "${PUBLICATION_CERT_FACT_PATH}" "${certificate_fact_backup}" || {
          public_endpoint_remove_transaction
          fail "HTTPS 证书事实备份失败，稳定公网入口未变更。"
          return 1
        }
        certificate_fact_existed=true
      fi
      manifest_arguments=(
        create --manifest "${backup_manifest}" --fact-backup "${fact_backup}"
        --clash-config-backup "${clash_config_backup}"
        --clash-payload-backup "${clash_payload_backup}"
        --certificate-backup "${certificate_backup}" --key-backup "${key_backup}"
        --certificate-fact-backup "${certificate_fact_backup}"
      )
      [[ "${fact_existed}" == "true" ]] && manifest_arguments+=(--fact-existed)
      [[ "${clash_backed_up}" == "true" ]] && manifest_arguments+=(--clash-backed-up)
      [[ "${certificate_existed}" == "true" ]] && manifest_arguments+=(--certificate-existed)
      [[ "${key_existed}" == "true" ]] && manifest_arguments+=(--key-existed)
      [[ "${certificate_fact_existed}" == "true" ]] && manifest_arguments+=(--certificate-fact-existed)
      backup_manifest_sha256="$(python3 "${PUBLIC_ENDPOINT_TRANSACTION_HELPER}" "${manifest_arguments[@]}")" || {
        public_endpoint_remove_transaction
        "${SYSTEMCTL_BIN}" stop "${PUBLIC_ENDPOINT_ROLLBACK_UNIT}.timer" >/dev/null 2>&1 || true
        fail "稳定公网入口回滚备份无法完成完整性清单和持久化。"
        return 1
      }
      python3 - "${metadata}" "${fact_existed}" "${clash_backed_up}" \
        "${certificate_existed}" "${key_existed}" \
        "${certificate_fact_existed}" "${backup_manifest_sha256}" "${session_id}" \
        "${PUBLIC_ENDPOINT_ROLLBACK_SECONDS}" <<'PYTHON'
import hashlib,json,os,secrets,sys,tempfile,time
from datetime import datetime,timezone
path, existed, clash_backed_up, certificate_existed, key_existed, certificate_fact_existed, manifest_sha256, session, seconds=sys.argv[1:]; expires=int(time.time())+int(seconds)
value={"phase":"pending","transaction_id":secrets.token_hex(32),"fact_existed":existed=="true","clash_backed_up":clash_backed_up=="true","certificate_existed":certificate_existed=="true","key_existed":key_existed=="true","certificate_fact_existed":certificate_fact_existed=="true","backup_manifest_sha256":manifest_sha256,"session_hash":hashlib.sha256(session.encode()).hexdigest(),"expires_epoch":expires,"expires_at":datetime.fromtimestamp(expires,timezone.utc).isoformat()}
fd,tmp=tempfile.mkstemp(prefix=".metadata-",dir=os.path.dirname(path))
with os.fdopen(fd,"w") as out: json.dump(value,out,separators=(",", ":")); out.write("\n"); out.flush(); os.fsync(out.fileno())
os.chmod(tmp,0o600); os.replace(tmp,path)
directory=os.open(os.path.dirname(path),os.O_DIRECTORY)
try: os.fsync(directory)
finally: os.close(directory)
PYTHON
      if ! "${SYSTEMD_RUN_BIN}" --quiet --unit="${PUBLIC_ENDPOINT_ROLLBACK_UNIT}" \
          --on-active="${PUBLIC_ENDPOINT_ROLLBACK_SECONDS}s" --timer-property=AccuracySec=1s \
          --property=Restart=on-failure --property=RestartSec=10s \
          "${SCRIPT_DIR}/$(basename -- "${SCRIPT_PATH}")" network public-endpoint automatic-rollback --json; then
        public_endpoint_remove_transaction
        fail "稳定公网入口自动回滚计时器创建失败，入口事实和发布订阅未变更。"
        return 1
      fi
      if [[ -n "${fqdn}" ]]; then
        # 原来的名字还解析到同一地址就留作别名：证书带上它，没换地址的客户端照常能用（换名过渡期）。
        if ! python3 "${PUBLIC_ENDPOINT_HELPER}" set --config "${PUBLIC_ENDPOINT_PATH}" --fqdn "${fqdn}" \
            --keep-previous >"${result}"; then
          public_endpoint_restore 0
          "${SYSTEMCTL_BIN}" stop "${PUBLIC_ENDPOINT_ROLLBACK_UNIT}.timer" >/dev/null 2>&1 || true
          fail "稳定公网入口事实写入失败，原事实和发布内容保持不变。"
          return 1
        fi
      else
        if ! python3 "${PUBLIC_ENDPOINT_HELPER}" clear --config "${PUBLIC_ENDPOINT_PATH}" >"${result}"; then
          public_endpoint_restore 0
          "${SYSTEMCTL_BIN}" stop "${PUBLIC_ENDPOINT_ROLLBACK_UNIT}.timer" >/dev/null 2>&1 || true
          fail "稳定公网入口事实清除失败，原事实和发布内容保持不变。"
          return 1
        fi
      fi
      if [[ -r "${CLASH_CONFIG}" ]]; then
        if ! PUBLIC_ENDPOINT_CONFIG="${PUBLIC_ENDPOINT_PATH}" \
            SERVER_KIT_CONFIG_DIR="$(dirname -- "${PUBLIC_ENDPOINT_PATH}")" \
            CLASH_CONFIG_PATH="${CLASH_CONFIG}" \
            CERT_PATH="${PUBLICATION_CERT_PATH}" KEY_PATH="${PUBLICATION_KEY_PATH}" \
            CERT_IP_PATH="${PUBLICATION_CERT_FACT_PATH}" \
            bash "${FILE_MANAGER}" reconcile-public-ip --yes >/dev/null 2>&1; then
          public_endpoint_restore 0
          "${SYSTEMCTL_BIN}" stop "${PUBLIC_ENDPOINT_ROLLBACK_UNIT}.timer" >/dev/null 2>&1 || true
          fail "稳定公网入口联动迁移失败，入口事实、HTTPS 证书和发布链接已恢复。"
          return 1
        fi
        refreshed="true"
      fi
      operation="apply"
      public_endpoint_render_transaction
      rm -f -- "${result}"
      result=""
      trap - RETURN
      ;;
    *) fail "稳定公网入口动作未登记。"; return 1 ;;
  esac
}

change_node_domains_json() {
  local name="$1"
  local domains_json="$2"
  local target_type="${3:-node}"
  local result=""
  local backup=""
  local existed="0"
  local refreshed="false"
  local xray_refreshed="false"
  [[ "${SERVER_KIT_NETWORK_WRITES:-0}" == "1" ]] || { fail "节点写操作未启用。"; return 1; }
  if [[ "${target_type}" == "node" ]]; then
    [[ "${name}" =~ ^[A-Za-z0-9][A-Za-z0-9_.-]{0,63}$ ]] || { fail "节点名称格式不正确。"; return 1; }
  elif [[ "${target_type}" != "address" ]]; then
    fail "强制解析目标类型不正确。"
    return 1
  fi
  [[ -r "${NODE_DOMAIN_HELPER}" ]] || { fail "缺少节点域名管理模块。"; return 1; }
  backup="$(mktemp)"
  result="$(mktemp)"
  trap 'rm -f -- "${backup:-}" "${result:-}"' RETURN
  if [[ -e "${NODE_DOMAINS_PATH}" ]]; then
    cp -a -- "${NODE_DOMAINS_PATH}" "${backup}"
    existed="1"
  fi
  if [[ "${target_type}" == "node" ]]; then
    if ! python3 "${NODE_DOMAIN_HELPER}" set --config "${NODE_DOMAINS_PATH}" \
        --active "${AWG_PEERS}" --disabled "${AWG_DISABLED_PEERS}" \
        --public-endpoint-config "${PUBLIC_ENDPOINT_PATH}" \
        --dynamic-dns-config "${DUCKDNS_CONFIG_PATH}" \
        --name "${name}" --domains-json "${domains_json}" >"${result}"; then
      fail "节点域名配置无效。"
      return 1
    fi
  else
    if ! python3 "${NODE_DOMAIN_HELPER}" set-address --config "${NODE_DOMAINS_PATH}" \
        --active "${AWG_PEERS}" --disabled "${AWG_DISABLED_PEERS}" \
        --public-endpoint-config "${PUBLIC_ENDPOINT_PATH}" \
        --dynamic-dns-config "${DUCKDNS_CONFIG_PATH}" \
        --address "${name}" --domains-json "${domains_json}" >"${result}"; then
      fail "自定义强制解析配置无效。"
      return 1
    fi
  fi
  if [[ -r "${XRAY_CONFIG_PATH}" ]]; then
    if ! bash "${VLESS_MANAGER}" refresh-domains >/dev/null 2>&1; then
      if [[ "${existed}" == "1" ]]; then
        install -m 600 -o root -g root -- "${backup}" "${NODE_DOMAINS_PATH}"
      else
        rm -f -- "${NODE_DOMAINS_PATH}"
      fi
      fail "Xray 内网域名刷新失败，节点域名配置已恢复。"
      return 1
    fi
    xray_refreshed="true"
  fi
  if [[ -r "${CLASH_CONFIG}" ]]; then
    if ! bash "${FILE_MANAGER}" refresh-clash >/dev/null 2>&1; then
      if [[ "${existed}" == "1" ]]; then
        install -m 600 -o root -g root -- "${backup}" "${NODE_DOMAINS_PATH}"
      else
        rm -f -- "${NODE_DOMAINS_PATH}"
      fi
      if [[ "${xray_refreshed}" == "true" ]]; then
        bash "${VLESS_MANAGER}" refresh-domains >/dev/null 2>&1 || {
          fail "订阅刷新失败；节点配置已恢复，但 Xray DNS 自动回滚失败。"
          return 1
        }
      fi
      fail "订阅刷新失败，节点域名配置已恢复。"
      return 1
    fi
    refreshed="true"
  fi
  python3 - "${result}" "${refreshed}" "${xray_refreshed}" <<'PYTHON'
import json
import sys
with open(sys.argv[1], encoding="utf-8") as source:
    result = json.load(source)
result["subscriptions_refreshed"] = sys.argv[2] == "true"
result["xray_refreshed"] = sys.argv[3] == "true"
json.dump(result, sys.stdout, ensure_ascii=False, separators=(",", ":"))
print()
PYTHON
  rm -f -- "${backup}" "${result}"
  backup=""
  result=""
  trap - RETURN
}

run_home_lan_helper() {
  [[ -r "${HOME_LAN_HELPER}" ]] || { fail "缺少在家直连模块。"; return 1; }
  python3 "${HOME_LAN_HELPER}" "$1" --config "${HOME_LAN_PATH}" --pending "${HOME_LAN_PENDING_PATH}" \
    --active "${AWG_PEERS}" --disabled "${AWG_DISABLED_PEERS}" --node-domains "${NODE_DOMAINS_PATH}" \
    --awg-state "${AWG_STATE}"
}

# 整份换在家直连登记（标准输入 {"revision", "config"}）。档案的 home 段变了才刷新订阅和档案，刷新失败把登记恢复原样。
# 给管理代理的原因一律是 HOME_LAN_ERROR:<代码>:<一句话>（stderr）。
change_home_lan_json() {
  local backup=""
  local result=""
  local existed="0"
  local changed=""
  local refreshed="false"
  [[ "${SERVER_KIT_NETWORK_WRITES:-0}" == "1" ]] || { fail "在家直连写操作未启用。"; return 1; }
  backup="$(mktemp)"
  result="$(mktemp)"
  trap 'rm -f -- "${backup:-}" "${result:-}"' RETURN
  if [[ -e "${HOME_LAN_PATH}" ]]; then
    cp -a -- "${HOME_LAN_PATH}" "${backup}"
    existed="1"
  fi
  run_home_lan_helper set >"${result}" || return 1
  changed="$(python3 -c 'import json, sys; print(str(json.load(open(sys.argv[1]))["profile_changed"]).lower())' "${result}")" || {
    fail "在家直连保存结果看不懂。"
    return 1
  }
  if [[ "${changed}" == "true" && -r "${CLASH_CONFIG}" ]]; then
    if ! bash "${FILE_MANAGER}" refresh-clash >/dev/null 2>&1; then
      if [[ "${existed}" == "1" ]]; then
        install -m 600 -o root -g root -- "${backup}" "${HOME_LAN_PATH}"
      else
        rm -f -- "${HOME_LAN_PATH}"
      fi
      printf '%s\n' 'HOME_LAN_ERROR:subscriptions_failed:订阅和档案刷新失败，在家直连登记已恢复原样。' >&2
      return 1
    fi
    refreshed="true"
  fi
  python3 - "${result}" "${refreshed}" <<'PYTHON'
import json
import sys
with open(sys.argv[1], encoding="utf-8") as source:
    result = json.load(source)
result["subscriptions_refreshed"] = sys.argv[2] == "true"
json.dump(result, sys.stdout, ensure_ascii=False, separators=(",", ":"))
print()
PYTHON
}

show_proxy_resources_json() {
  local helper="${SCRIPT_DIR}/lib/server_kit_proxy_resources.py"
  [[ -r "${helper}" ]] || { fail "缺少机场资源模块。"; return 1; }
  python3 "${helper}" overview "${CLASH_INPUT_CONFIG}"
}

test_proxy_resources_json() {
  local helper="${SCRIPT_DIR}/lib/server_kit_proxy_resources.py"
  [[ -r "${helper}" ]] || { fail "缺少机场资源模块。"; return 1; }
  python3 "${helper}" test "${CLASH_INPUT_CONFIG}"
}

update_proxy_resources_json() {
  local helper="${SCRIPT_DIR}/lib/server_kit_proxy_resources.py"
  local backup=""
  local status_output=""
  local had_existing="0"
  local refresh_output=""
  local relay_refreshed="0"
  local recovery_failed="0"
  local preserve_backup="0"
  [[ "${SERVER_KIT_NETWORK_WRITES:-0}" == "1" ]] || { safe_diagnostic "proxy_write_disabled"; fail "机场资源写操作未启用。"; return 1; }
  [[ -r "${helper}" ]] || { safe_diagnostic "proxy_module_missing"; fail "缺少机场资源模块。"; return 1; }
  [[ -r "${CLASH_CONFIG}" ]] || { safe_diagnostic "proxy_service_missing"; fail "Clash 订阅服务尚未安装。"; return 1; }
  backup="$(mktemp)"
  status_output="$(mktemp)"
  refresh_output="$(mktemp)"
  trap 'if [[ "${preserve_backup:-0}" != "1" ]]; then rm -f -- "${backup:-}"; fi; rm -f -- "${status_output:-}" "${refresh_output:-}"' RETURN
  if [[ -r "${CLASH_INPUT_CONFIG}" ]]; then
    if ! cp -a -- "${CLASH_INPUT_CONFIG}" "${backup}" || ! chmod 600 "${backup}"; then
      safe_diagnostic "proxy_storage_failed"
      fail "代理资源备份失败，未修改配置。"
      return 1
    fi
    had_existing="1"
  fi
  if ! python3 "${helper}" update "${CLASH_INPUT_CONFIG}" >"${status_output}"; then
    fail "机场资源内容无效，未刷新订阅。"
    return 1
  fi
  if [[ -r "$(dirname -- "${CLASH_INPUT_CONFIG}")/server-relay.json" ]]; then
    if ! bash "${VLESS_MANAGER}" relay-refresh >"${refresh_output}" 2>&1; then
      if [[ "${had_existing}" == "1" ]]; then
        if ! cp -a -- "${backup}" "${CLASH_INPUT_CONFIG}"; then
          recovery_failed="1"
        elif ! bash "${VLESS_MANAGER}" relay-refresh >/dev/null 2>&1; then
          recovery_failed="1"
        fi
      else
        rm -f -- "${CLASH_INPUT_CONFIG}" || recovery_failed="1"
        if grep -Fqx 'SERVER_KIT_DIAGNOSTIC:permission_recovery_required' "${refresh_output}"; then
          recovery_failed="1"
        fi
      fi
      if [[ "${recovery_failed}" == "1" ]]; then
        preserve_backup="1"
        safe_diagnostic "permission_recovery_required"
        fail "服务端中转出口刷新失败，自动恢复未完成；请勿重复提交，原配置备份已保留。"
        return 1
      fi
      safe_diagnostic "proxy_relay_refresh_failed"
      fail "服务端中转出口刷新失败，已恢复原机场资源配置。"
      return 1
    fi
    relay_refreshed="1"
  fi
  if ! bash "${FILE_MANAGER}" refresh-clash >"${refresh_output}" 2>&1; then
    if [[ "${had_existing}" == "1" ]]; then
      cp -a -- "${backup}" "${CLASH_INPUT_CONFIG}" || recovery_failed="1"
    else
      rm -f -- "${CLASH_INPUT_CONFIG}" || recovery_failed="1"
    fi
    if [[ "${relay_refreshed}" == "1" && "${recovery_failed}" == "0" ]]; then
      bash "${VLESS_MANAGER}" relay-refresh >/dev/null 2>&1 || recovery_failed="1"
    fi
    if grep -Fqx 'SERVER_KIT_DIAGNOSTIC:permission_recovery_required' "${refresh_output}"; then
      recovery_failed="1"
    fi
    if [[ "${recovery_failed}" == "1" ]]; then
      preserve_backup="1"
      safe_diagnostic "permission_recovery_required"
      fail "机场资源刷新失败，自动恢复未完成；请勿重复提交，原配置备份已保留。"
      return 1
    fi
    safe_diagnostic "proxy_subscription_refresh_failed"
    fail "机场资源刷新失败，已恢复原代理资源配置；请重新读取订阅服务状态。"
    return 1
  fi
  cat "${status_output}"
}

deploy_service_json() {
  local service_id="$1"
  local port="${2:-}"
  local option="${3:-}"
  local output=""
  local helper="${SCRIPT_DIR}/lib/server_kit_proxy_resources.py"
  [[ "${SERVER_KIT_NETWORK_WRITES:-0}" == "1" ]] || { fail "部署写操作未启用。"; return 1; }
  output="$(mktemp)"
  trap 'rm -f -- "${output:-}"' RETURN
  case "${service_id}" in
    vless)
      validate_port_value "${port}" || { fail "VLESS 端口无效。"; return 1; }
      [[ "${option}" =~ ^[A-Za-z0-9.-]{3,253}$ && "${option}" == *.* ]] || { fail "REALITY 伪装域名无效。"; return 1; }
      [[ ! -r "${XRAY_CONFIG_PATH}" ]] || { fail "VLESS 已安装，部署向导不会覆盖现有配置。"; return 1; }
      if ! VLESS_INSTALL_NONINTERACTIVE=1 VLESS_INSTALL_PORT="${port}" VLESS_INSTALL_SERVER_NAME="${option}" \
        bash "${VLESS_MANAGER}" install >"${output}" 2>&1; then
        fail "VLESS 安装失败；底层输出已隐藏，请查看服务日志。"
        return 1
      fi
      ;;
    clash)
      validate_port_value "${port}" || { fail "Clash 订阅端口无效。"; return 1; }
      [[ -r "${XRAY_CONFIG_PATH}" ]] || { fail "请先安装 VLESS。"; return 1; }
      if [[ -r "${CLASH_CONFIG}" ]] && ! python3 - "${CLASH_CONFIG}" <<'PYTHON'
import json
import sys
with open(sys.argv[1], encoding="utf-8") as source:
    raise SystemExit(0 if json.load(source).get("subscriptions") is False else 1)
PYTHON
      then
        fail "Clash 订阅已安装，请使用代理资源页更新。"
        return 1
      fi
      python3 "${helper}" update "${CLASH_INPUT_CONFIG}" >"${output}" || { fail "机场或出口节点内容无效。"; return 1; }
      if ! CLASH_INSTALL_NONINTERACTIVE=1 CLASH_INSTALL_PORT="${port}" \
        bash "${FILE_MANAGER}" install-clash >>"${output}" 2>&1; then
        fail "Clash 订阅安装失败；已保存的上游配置可供重试。"
        return 1
      fi
      ;;
    mosh)
      if ! bash "${MOSH_MANAGER}" install >"${output}" 2>&1; then
        fail "Mosh 安装失败；底层输出已隐藏。"
        return 1
      fi
      ;;
    *) fail "部署服务未登记。"; return 1 ;;
  esac
  rm -f -- "${output}"
  output=""
  trap - RETURN
  python3 - "${service_id}" <<'PYTHON'
import json
import sys
json.dump({"schema_version": 1, "service_id": sys.argv[1], "state": "completed"}, sys.stdout, ensure_ascii=False)
print()
PYTHON
}

management_admin_peer() {
  python3 - "${MANAGEMENT_STATE}" <<'PYTHON'
import pathlib
import sys

try:
    lines = pathlib.Path(sys.argv[1]).read_text(encoding="utf-8").splitlines()
except OSError:
    lines = []
for line in lines:
    if line.startswith("MANAGEMENT_ADMIN_PEER="):
        value = line.split("=", 1)[1].strip().strip("'\"")
        print(value)
        break
PYTHON
}

set_management_admin_peer() {
  local name="$1"
  local public_key=""
  local custody=""
  local iface=""
  local handshake="0"
  local now=""
  local management_port=""
  local awg_server_ip=""
  awk -F '\t' -v wanted="${name}" '$1 == wanted {found=1} END {exit !found}' "${AWG_PEERS}" 2>/dev/null || {
    fail "只有已启用的普通 AWG 节点可以接管管理入口。"
    return 1
  }
  IFS=$'\t' read -r public_key _ custody < <(
    awk -F '\t' -v wanted="${name}" '$1 == wanted {print $2 "\t" $3 "\t" $4; exit}' "${AWG_PEER_CREDENTIALS}" 2>/dev/null
  )
  [[ -n "${public_key}" && "${custody}" == "client" ]] || {
    fail "新管理入口的节点凭据不符合安全要求。"
    return 1
  }
  iface="$(read_assignment "${AWG_STATE}" AWG_IFACE 2>/dev/null || true)"
  [[ -n "${iface}" ]] || iface="awg0"
  if command -v awg >/dev/null 2>&1; then
    handshake="$(awg show "${iface}" latest-handshakes 2>/dev/null | awk -F '\t' -v key="${public_key}" '$1 == key {print $2; exit}')"
  fi
  now="$(date +%s)"
  [[ "${handshake}" =~ ^[0-9]+$ && $((now - handshake)) -ge 0 && $((now - handshake)) -le 300 ]] || {
    fail "目标节点最近 5 分钟没有 AWG 握手，不能接管管理入口。"
    return 1
  }
  management_port="$(read_assignment "${MANAGEMENT_STATE}" MANAGEMENT_PORT 2>/dev/null || true)"
  [[ "${management_port}" =~ ^[0-9]+$ ]] || management_port="9080"
  awg_server_ip="$(read_assignment "${AWG_STATE}" AWG_SERVER_IP 2>/dev/null || true)"
  [[ -n "${awg_server_ip}" ]] || awg_server_ip="10.20.0.1"
  # 待应用的策略一提交就会生效，和其他访问策略写操作一样先处理掉再转。
  [[ ! -e "${AWG_ACCESS_PENDING_POLICY}" ]] || {
    fail "存在尚未处理的 AWG 待应用策略，请先应用或放弃后再转交管理入口。"
    return 1
  }
  python3 - "${SCRIPT_DIR}/lib" "${AWG_ACCESS_POLICY}" "${name}" "${management_port}" "${awg_server_ip}" <<'PYTHON' || {
import ipaddress
import sys
from pathlib import Path

# 用防火墙生成（awg_rules.render_nft）同一套读取、缺省和清洗，判断目标节点到 VPS 的 TCP 22 和管理端口会不会被放行。
sys.path.insert(0, sys.argv[1])
import awg_policy

name, server_ip = sys.argv[3], ipaddress.ip_address(sys.argv[5])
try:
    policy = awg_policy.normalize_policy(awg_policy.load_json(Path(sys.argv[2]), awg_policy.empty_policy()))
except awg_policy.PolicyError:
    raise SystemExit(1)
client = policy["clients"].get(name, {})
if client.get("mode", "unrestricted") == "unrestricted":
    raise SystemExit(0)
open_ports = set()
for permission in awg_policy.clean_permissions(client.get("allow", [])):
    if permission["target"] == "vps":
        reaches_vps = True
    elif permission["target"] == "all":
        reaches_vps = server_ip in ipaddress.ip_network(permission["ip"], strict=False)
    else:
        reaches_vps = False
    if not reaches_vps:
        continue
    if permission["network"] == "all":
        raise SystemExit(0)
    if permission["network"] == "tcp":
        open_ports.update(permission["ports"])
raise SystemExit(0 if {22, int(sys.argv[4])} <= open_ports else 1)
PYTHON
    fail "目标节点没有保留 VPS SSH 与管理网站访问权限。"
    return 1
  }
  python3 - "${MANAGEMENT_STATE}" "${name}" <<'PYTHON'
import os
import pathlib
import tempfile
import sys

path = pathlib.Path(sys.argv[1])
name = sys.argv[2]
stat = path.stat()
lines = path.read_text(encoding="utf-8").splitlines()
replacement = f"MANAGEMENT_ADMIN_PEER={name}"
for index, line in enumerate(lines):
    if line.startswith("MANAGEMENT_ADMIN_PEER="):
        lines[index] = replacement
        break
else:
    lines.append(replacement)
descriptor, temporary_name = tempfile.mkstemp(prefix=f".{path.name}.", dir=path.parent)
try:
    with os.fdopen(descriptor, "w", encoding="utf-8") as target:
        target.write("\n".join(lines) + "\n")
        target.flush()
        os.fsync(target.fileno())
    os.chmod(temporary_name, stat.st_mode & 0o7777)
    os.chown(temporary_name, stat.st_uid, stat.st_gid)
    os.replace(temporary_name, path)
    directory = os.open(path.parent, os.O_RDONLY)
    try:
        os.fsync(directory)
    finally:
        os.close(directory)
finally:
    if os.path.exists(temporary_name):
        os.unlink(temporary_name)
PYTHON
}

rollback_new_network_node() {
  local kind="$1"
  local name="$2"
  local output="$3"
  if [[ "${kind}" == "awg" ]]; then
    bash "${AWG_MANAGER}" remove "${name}" >>"${output}" 2>&1
  else
    bash "${VLESS_MANAGER}" client-remove "${name}" >>"${output}" 2>&1 &&
      VLESS_SKIP_SSH_GATE=1 bash "${VLESS_MANAGER}" apply >>"${output}" 2>&1
  fi
}

# 批准半路失败时撤掉刚登记的一次性令牌（只删令牌对得上的那条），免得清单里留着「名字 → 令牌」：
# 之后同名节点再出现时，这个令牌会被当成它的一次性档案发出去。
forget_profile_token() {
  local name="$1"
  local token="$2"
  printf '%s\n' "${token}" | python3 "${PROFILE_TOKENS_HELPER}" remove --state "${PROFILE_TOKENS_PATH}" \
    --markers "${ONE_TIME_STATE_DIR}" --node "${name}" >/dev/null 2>&1 || true
}

publish_new_network_node() {
  local kind="$1"
  local name="$2"
  local output="$3"
  [[ -r "${CLASH_CONFIG}" ]] || return 0
  # 新节点一律分新的订阅令牌（X16）：同名的旧设备删掉后订阅还没收拾的话，clash-config.json 里还挂着它的令牌，
  # 照常沿用就让拿着旧链接的人取到新设备的订阅。ROTATE_TOKEN_NODE 是 refresh-clash 换令牌的那个开关。
  if ROTATE_TOKEN_NODE="${name}" bash "${FILE_MANAGER}" refresh-clash >>"${output}" 2>&1; then
    return 0
  fi
  if rollback_new_network_node "${kind}" "${name}" "${output}"; then
    # refresh-clash 本身以备份目录和原子替换保护旧发布内容。节点撤销后再做
    # 一次尽力对账，避免底层实现发生变化时留下半成品。撤销是删设备：照删设备收拾（X16、X19），
    # 这次收拾不成就留在待收拾清单里，入网对账按间隔再排空。
    # 发布那次 refresh-clash 自己说的原订阅变没变、诊断行照转（别的底层输出不转），不自己断言。
    # VLESS 的撤销（删掉刚建的客户端）也照删设备收拾（X19）：新建时换的转发身份盐跟着撤掉。
    forward_refresh_lines "${output}"
    # 清单写不进时照删设备那样强制整份刷新（X19 审查）：撤掉的那台的 MID 当场跟着 relay-refresh 撤
    if python3 "${NODE_CLEANUP_HELPER}" mark --state "${NODE_CLEANUP_PATH}" --name "${name}" >>"${output}" 2>&1; then
      cleanup_removed_nodes || true
    else
      cleanup_removed_nodes --force-refresh "${name}" || true
    fi
    fail "新增节点的订阅发布失败；刚新增的节点已撤销。订阅变没变见上面 refresh-clash 的话（没有就是没动）。"
  else
    # 撤销（删掉刚加的节点）的退回也没做完：照节点操作失败那样把恢复提示转出去（66 复审低），fail 之前先发
    if grep -Fqx 'SERVER_KIT_DIAGNOSTIC:permission_recovery_required' "${output}"; then
      printf '%s\n' 'SERVER_KIT_DIAGNOSTIC:permission_recovery_required' >&2
    fi
    fail "新增节点的订阅发布失败，且新增节点回滚状态无法确认；请重新读取节点状态。"
  fi
  return 1
}

change_network_node_json() {
  local kind="$1"
  local operation="$2"
  local name="$3"
  local address="${4:-}"
  local public_key="${5:-}"
  local preshared_key=""
  local profile_token=""
  local publication_mode="" token_registered=0
  local -a enrollment_options=()
  local output=""
  local cleanup_detail=""
  [[ "${SERVER_KIT_NETWORK_WRITES:-0}" == "1" ]] || { fail "节点写操作未启用。"; return 1; }
  [[ "${kind}" == "awg" || "${kind}" == "vless" ]] || { fail "节点类型无效。"; return 1; }
  [[ "${operation}" == "add" || "${operation}" == "import" || "${operation}" == "enroll" || "${operation}" == "approve" || "${operation}" == "rekey" || "${operation}" == "enable" || "${operation}" == "disable" || "${operation}" == "remove" || "${operation}" == "set-management" || "${operation}" == "compat-enable" || "${operation}" == "compat-disable" || "${operation}" == "clean-enable" || "${operation}" == "clean-disable" ]] || { fail "节点动作无效。"; return 1; }
  [[ "${kind}" != "awg" || "${operation}" != "add" ]] || {
    fail "AWG 节点必须使用管理网页或公钥导入。"
    return 1
  }
  [[ ( "${operation}" != "import" && "${operation}" != "enroll" && "${operation}" != "approve" && "${operation}" != "rekey" ) || "${kind}" == "awg" ]] || { fail "只有 AWG 节点支持公钥导入和换密钥。"; return 1; }
  [[ "${operation}" != "set-management" || "${kind}" == "awg" ]] || { fail "只有普通 AWG 节点可以设为管理入口。"; return 1; }
  [[ "${operation}" != "compat-enable" && "${operation}" != "compat-disable" || "${kind}" == "vless" ]] || { fail "只有 VLESS 节点支持旧版 Stash 兼容。"; return 1; }
  [[ "${name}" =~ ^[A-Za-z0-9][A-Za-z0-9_.-]{0,63}$ ]] || { fail "节点名称格式不正确。"; return 1; }
  [[ -z "${address}" || "${kind}" == "awg" && ( "${operation}" == "add" || "${operation}" == "import" || "${operation}" == "enroll" || "${operation}" == "approve" ) ]] || { fail "只有新增 AWG 节点可以指定地址。"; return 1; }
  if [[ "${operation}" == "import" || "${operation}" == "enroll" || "${operation}" == "approve" || "${operation}" == "rekey" ]]; then
    [[ "${public_key}" =~ ^[A-Za-z0-9+/]{43}=$ ]] || { fail "AWG 客户端公钥格式不正确。"; return 1; }
    IFS= read -r preshared_key || true
    [[ "${preshared_key}" =~ ^[A-Za-z0-9+/]{43}=$ ]] || { fail "AWG 预共享密钥格式不正确。"; return 1; }
    if [[ "${operation}" == "approve" ]]; then
      # 一次性取档案令牌跟在预共享密钥后面，同样只走标准输入。
      IFS= read -r profile_token || true
      [[ "${profile_token}" =~ ^[0-9a-f]{64}$ ]] || { fail "一次性取档案令牌格式不正确。"; return 1; }
      [[ -r "${CLASH_CONFIG}" ]] || { fail "请先运行 moonsage-server files install-profile 配置档案发布。"; return 1; }
      publication_mode="$(python3 - "${CLASH_CONFIG}" <<'PYTHON'
import json
import sys
with open(sys.argv[1], encoding="utf-8") as source:
    mode = json.load(source).get("publication_mode", "online")
if mode not in {"online", "domain", "public-ip", "offline"}:
    raise SystemExit("文件服务发布方式无效")
print(mode)
PYTHON
)" || return 1
      if [[ "${publication_mode}" == "offline" ]]; then enrollment_options=(--offline); fi
    fi
  elif [[ -n "${public_key}" ]]; then
    fail "当前节点操作不接受客户端公钥。"
    return 1
  fi
  if [[ "${kind}" == "awg" && ( "${operation}" == "disable" || "${operation}" == "remove" ) && "${name}" == "$(management_admin_peer)" ]]; then
    fail "该节点是当前管理入口，不能禁用或删除；请先把管理入口转交给其他合规节点。"
    return 1
  fi
  if [[ "${operation}" == "rekey" ]]; then
    [[ "${name}" != "$(management_admin_peer)" ]] || {
      fail "该节点是当前管理入口，不能在这里换密钥；请先把管理入口转交给其他节点，或在 VPS 命令行操作。"
      return 1
    }
    output="$(mktemp)"
    printf '%s\n' "${preshared_key}" | bash "${AWG_MANAGER}" rekey "${name}" "${public_key}" >"${output}" 2>&1 || {
      awg_node_failure "${output}" "AmneziaWG 换密钥没有完成；底层输出已隐藏。请重新读取节点状态，核对公钥指纹。"
      return 1
    }
    rm -f -- "${output}"
    if [[ -r "${CLASH_CONFIG}" ]] && ! bash "${FILE_MANAGER}" refresh-clash >/dev/null; then
      fail "密钥已换；档案刷新失败，请重新同步档案并核对新公钥。"
      return 1
    fi
    python3 - "${kind}" "${operation}" "${name}" <<'PYTHON'
import json
import sys
json.dump({"schema_version": 1, "kind": sys.argv[1], "operation": sys.argv[2], "name": sys.argv[3]}, sys.stdout, ensure_ascii=False)
print()
PYTHON
    return 0
  fi
  if [[ "${operation}" == "set-management" ]]; then
    [[ "${name}" != "$(management_admin_peer)" ]] || { fail "该节点已经是管理入口。"; return 1; }
    set_management_admin_peer "${name}" || return 1
    python3 - "${kind}" "${operation}" "${name}" <<'PYTHON'
import json
import sys
json.dump({"schema_version": 1, "kind": sys.argv[1], "operation": sys.argv[2], "name": sys.argv[3]}, sys.stdout, ensure_ascii=False)
print()
PYTHON
    return 0
  fi
  if [[ "${operation}" == "clean-enable" || "${operation}" == "clean-disable" ]]; then
    local clean_change_failed="0"
    local publication_backup=""
    local had_publication_state="0"
    if [[ "${kind}" == "awg" ]]; then
      awk -F '\t' -v name="${name}" '$1 == name {found=1} END {exit !found}' \
        "${AWG_PEERS}" "${AWG_DISABLED_PEERS}" 2>/dev/null || {
        fail "普通节点不存在。"
        return 1
      }
    else
      python3 - "${VLESS_POLICY}" "${name}" <<'PYTHON' || {
import json
import sys
try:
    clients = json.load(open(sys.argv[1], encoding="utf-8")).get("clients", {})
except (OSError, ValueError, AttributeError):
    clients = {}
raise SystemExit(0 if sys.argv[2] in clients else 1)
PYTHON
        fail "VLESS 节点不存在。"
        return 1
      }
    fi
    publication_backup="$(mktemp)"
    output="$(mktemp)"
    if [[ -r "${CLASH_PUBLICATION_STATE}" ]]; then
      cp -a -- "${CLASH_PUBLICATION_STATE}" "${publication_backup}"
      had_publication_state="1"
    fi
    if ! python3 "${PUBLICATION_STATE_HELPER}" --config "${CLASH_PUBLICATION_STATE}" \
         set-clean-mode "${name}" "$([[ "${operation}" == "clean-enable" ]] && echo enabled || echo disabled)" \
         >"${output}" 2>&1; then
      clean_change_failed="1"
    elif [[ -r "${CLASH_CONFIG}" ]] && \
         ! bash "${FILE_MANAGER}" refresh-clash >>"${output}" 2>&1; then
      clean_change_failed="1"
    fi
    if [[ "${clean_change_failed}" == "1" ]]; then
      if [[ "${had_publication_state}" == "1" ]]; then
        cp -a -- "${publication_backup}" "${CLASH_PUBLICATION_STATE}"
      else
        rm -f -- "${CLASH_PUBLICATION_STATE}"
      fi
      [[ ! -r "${CLASH_CONFIG}" ]] || bash "${FILE_MANAGER}" refresh-clash >/dev/null 2>&1 || true
      rm -f -- "${publication_backup}" "${output}"
      fail "纯净模式切换失败，原发布状态和订阅已恢复。"
      return 1
    fi
    rm -f -- "${publication_backup}" "${output}"
    python3 - "${kind}" "${operation}" "${name}" <<'PYTHON'
import json
import sys
json.dump({"schema_version": 1, "kind": sys.argv[1], "operation": sys.argv[2], "name": sys.argv[3]}, sys.stdout, ensure_ascii=False)
print()
PYTHON
    return 0
  fi
  if [[ "${operation}" == "add" && "${kind}" == "vless" ]] && \
     awk -F '\t' -v name="${name}" '$1 == name {found=1} END {exit !found}' "${AWG_PEERS}" "${AWG_DISABLED_PEERS}" 2>/dev/null; then
    fail "节点名称已被 AmneziaWG 使用；两类节点必须使用不同名称。"
    return 1
  fi
  if [[ "${operation}" == "add" && "${kind}" == "awg" ]] && \
     python3 - "${VLESS_POLICY}" "${name}" <<'PYTHON'
import json
import sys
try:
    with open(sys.argv[1], encoding="utf-8") as source:
        clients = json.load(source).get("clients", {})
except (OSError, ValueError, AttributeError):
    clients = {}
raise SystemExit(0 if sys.argv[2] in clients else 1)
PYTHON
  then
    fail "节点名称已被 VLESS 使用；两类节点必须使用不同名称。"
    return 1
  fi
  if [[ -n "${address}" ]]; then
    python3 - "${address}" <<'PYTHON' >/dev/null || { fail "节点地址格式不正确。"; return 1; }
import ipaddress
import sys
ipaddress.ip_address(sys.argv[1])
PYTHON
  fi
  output="$(mktemp)"
  # 同名的旧设备还没收拾完（X16）：先排空，排不空不导入。不然它的订阅令牌还挂在订阅配置里，旧链接会取到新设备的
  # 订阅（amneziawg-setup.sh 见名字还在清单里也会拒绝）。
  # 排空没全成也不要紧，只看这个名字收拾完没有（别的名字卡住不挡它）；refresh-clash 的话照转。
  # VLESS 新建客户端也一样（审查二中）：同名的已删 AWG 设备没收拾完时，它按名字留下的设置会被新客户端接手。
  if [[ ( "${kind}" == "awg" && ( "${operation}" == "import" || "${operation}" == "enroll" || "${operation}" == "approve" ) ) ||
        ( "${kind}" == "vless" && "${operation}" == "add" ) ]] &&
     [[ -e "${NODE_CLEANUP_PATH}" ]] && node_cleanup_listed "${name}"; then
    cleanup_removed_nodes || true
    if node_cleanup_listed "${name}"; then
      rm -f -- "${output}"
      if ! python3 "${NODE_CLEANUP_HELPER}" list --state "${NODE_CLEANUP_PATH}" >/dev/null 2>&1; then   # 审查三小 2
        fail "待收拾清单 ${NODE_CLEANUP_PATH} 读不出来，没新建：修好它再新建（挪走的话，里面那几台要用 network node cleanup <名字> --json 补记）。"
      elif [[ "$(node_cleanup_reason "${name}")" == manual ]]; then
        fail "同名的旧设备还没收拾完，要人工处理（$(node_cleanup_manual_advice "${NODE_CLEANUP_DETAIL}")），没新建；处理完跑 network node cleanup --json 再新建。"
      else
        fail "同名的旧设备还没收拾完，没新建；稍后重试，或先跑 network node cleanup --json 看哪里没成。"
      fi
      return 1
    fi
  fi
  if [[ "${operation}" == "approve" && "${publication_mode}" != "offline" ]]; then
    # 先登记一次性令牌（核令牌没用过、没挂在别的设备上），再登记公钥；下面刷新订阅时档案就挂上去了。
    printf '%s\n' "${profile_token}" | python3 "${PROFILE_TOKENS_HELPER}" add --state "${PROFILE_TOKENS_PATH}" \
      --markers "${ONE_TIME_STATE_DIR}" --node "${name}" >"${output}" 2>&1 || {
        rm -f -- "${output}"
        fail "一次性取档案令牌登记失败（用过了、挂在别的设备上，或待取的新设备太多）。"
        return 1
      }
    token_registered=1
  fi
  if [[ "${kind}" == "awg" ]]; then
    if [[ "${operation}" == "import" || "${operation}" == "enroll" || "${operation}" == "approve" ]]; then
      printf '%s\n' "${preshared_key}" | bash "${AWG_MANAGER}" "$([[ "${operation}" == "import" ]] && echo import-public || echo enroll)" "${name}" "${public_key}" "${address}" "${enrollment_options[@]}" >"${output}" 2>&1 || {
        (( ! token_registered )) || forget_profile_token "${name}" "${profile_token}"
        awg_node_failure "${output}" "AmneziaWG 公钥导入失败；底层输出已隐藏，请查看服务端审计。"
        return 1
      }
    elif [[ -n "${address}" ]]; then
      bash "${AWG_MANAGER}" "${operation}" "${name}" "${address}" >"${output}" 2>&1 || {
        awg_node_failure "${output}" "AmneziaWG 节点操作失败；底层输出已隐藏，请查看服务端审计。"
        return 1
      }
    elif ! bash "${AWG_MANAGER}" "${operation}" "${name}" >"${output}" 2>&1; then
      awg_node_failure "${output}" "AmneziaWG 节点操作失败；底层输出已隐藏，请查看服务端审计。"
      return 1
    fi
  else
    [[ ! -e "${VLESS_PENDING_POLICY}" ]] || { rm -f -- "${output}"; fail "存在尚未处理的 VLESS 待应用策略，请先在命令行应用或撤销。"; return 1; }
    [[ -r "${XRAY_CONFIG_PATH}" ]] || { rm -f -- "${output}"; fail "VLESS 服务未完整安装，不能管理客户端。"; return 1; }
    if [[ "${operation}" == "compat-enable" || "${operation}" == "compat-disable" ]]; then
      local policy_backup=""
      policy_backup="$(mktemp)"
      cp -a -- "${VLESS_POLICY}" "${policy_backup}" || {
        rm -f -- "${policy_backup}" "${output}"
        fail "VLESS 兼容配置备份失败，未执行变更。"
        return 1
      }
      # 兼容开关不渲染 xray、直接提交：照 apply 那样提交候选的快照，快照里除了兼容开关还删、停用、启用了谁就不提交
      # （那些要渲染 xray、记待收拾清单，走 apply）。写候选的命令不拿锁，这之间被改的留在候选里（X19 审查低 6）
      local compat_snapshot="" compat_changes=""
      if ! bash "${VLESS_MANAGER}" "client-${operation}" "${name}" >"${output}" 2>&1 || \
         ! compat_snapshot="$(mktemp "${VLESS_PENDING_POLICY}.compat.XXXXXX")" || \
         ! cp -- "${VLESS_PENDING_POLICY}" "${compat_snapshot}" || \
         ! compat_changes="$(python3 "${VLESS_ACCESS_HELPER}" --active "${VLESS_POLICY}" --pending "${compat_snapshot}" \
           --peer-db "${AWG_PEERS}" --awg-state "${AWG_STATE}" changes 2>>"${output}")" || \
         [[ -n "${compat_changes}" ]] || \
         ! python3 "${VLESS_ACCESS_HELPER}" \
           --active "${VLESS_POLICY}" --pending "${VLESS_PENDING_POLICY}" \
           --peer-db "${AWG_PEERS}" --awg-state "${AWG_STATE}" commit --snapshot "${compat_snapshot}" >>"${output}" 2>&1; then
        install -m 600 -o root -g root -- "${policy_backup}" "${VLESS_POLICY}"
        rm -f -- "${VLESS_PENDING_POLICY}" "${policy_backup}" "${output}" "${compat_snapshot}"
        fail "VLESS 兼容配置写入失败，原策略已恢复。"
        return 1
      fi
      rm -f -- "${compat_snapshot}"
      if [[ -r "${CLASH_CONFIG}" ]] && ! bash "${FILE_MANAGER}" refresh-clash >>"${output}" 2>&1; then
        install -m 600 -o root -g root -- "${policy_backup}" "${VLESS_POLICY}"
        rm -f -- "${VLESS_PENDING_POLICY}"
        bash "${FILE_MANAGER}" refresh-clash >/dev/null 2>&1 || true
        rm -f -- "${policy_backup}" "${output}"
        fail "兼容订阅刷新失败，VLESS 策略和原发布内容已恢复。"
        return 1
      fi
      rm -f -- "${policy_backup}"
    elif ! bash "${VLESS_MANAGER}" "client-${operation}" "${name}" >"${output}" 2>&1 || \
         ! VLESS_SKIP_SSH_GATE=1 bash "${VLESS_MANAGER}" apply >>"${output}" 2>&1; then
        rm -f -- "${VLESS_PENDING_POLICY}"
        forward_name_case_conflict "${output}" || true
        rm -f -- "${output}"
        fail "VLESS 节点操作失败；候选策略已清理，底层输出已隐藏。"
        return 1
    fi
  fi
  # X17：停用、启用以后刷一次 xray（只 relay-refresh，不动订阅和令牌；VLESS 也一样，X19）：停用当场撤它的 MID 和转发身份，启用加回
  # （盐没动，还是同一个 UUID，设备手里的订阅照用）。代价是 xray 重启一次，经 VPS 的代理连接断一下（加、删设备也是）。
  # 刷新失败不退回停用、启用，照实警告，等下一次刷新。只有一样例外（审查一中 1）：relay-refresh 换了配置、xray 起不来，
  # 拷回备份也没起来（它打 permission_recovery_required）——这时 xray 可能停着、经 VPS 的代理全断，转成
  # relay_recovery_required（和 X16 删设备收拾一个说法，runner 提示核 xray 备份、别重复提交）并照实报失败。
  if [[ -r "${XRAY_CONFIG_PATH}" && ( "${operation}" == "enable" || "${operation}" == "disable" ) ]]; then
    local relay_output=""
    relay_output="$(mktemp)" || relay_output=""
    if ! bash "${VLESS_MANAGER}" relay-refresh >"${relay_output:-/dev/null}" 2>&1; then
      if [[ -n "${relay_output}" ]] &&
         grep -Fqx 'SERVER_KIT_DIAGNOSTIC:permission_recovery_required' "${relay_output}"; then
        rm -f -- "${relay_output}" "${output}"
        safe_diagnostic "relay_recovery_required" "node-op-applied"   # 带上「节点操作已做成」，runner 照实说（审查二低 4）
        fail "节点已$([[ "${operation}" == enable ]] && echo 启用 || echo 停用)，但随后刷新 xray 失败、恢复旧配置也没做完：" \
          "经 VPS 的代理可能断着。请勿重复提交，用现有管理连接核 xray（备份是 /usr/local/etc/xray/config.json.bak.* 里最新的那份）。"
        return 1
      fi
      echo "警告：节点已$([[ "${operation}" == enable ]] && echo 启用 || echo 停用)，但 relay-refresh 没成：它的 MID 和转发身份" \
        "要等下一次刷新才$([[ "${operation}" == enable ]] && echo 加回 || echo 撤掉)；可以手动跑 moonsage-server xray relay-refresh。" >&2
    fi
    rm -f -- "${relay_output}"
  fi
  if [[ "${operation}" == "add" || "${kind}" == "awg" && ( "${operation}" == "import" || "${operation}" == "enroll" || "${operation}" == "approve" ) ]]; then
    if ! publish_new_network_node "${kind}" "${name}" "${output}"; then
      rm -f -- "${VLESS_PENDING_POLICY}" "${output}"
      (( ! token_registered )) || forget_profile_token "${name}" "${profile_token}"
      return 1
    fi
  fi
  rm -f -- "${output}"
  # 删成了就当场收拾它留下的（X16；VLESS 客户端也一样，X19，apply 提交以后才到这里）：订阅文件、档案、enroll 文件、
  # 取档案令牌、首次握手记录、节点域名、在家直连、转发身份的盐，整份刷新撤掉 xray 里它的 MID 和转发身份。
  # 收拾不成照实说，删设备不退回：名字留在待收拾清单里，入网对账按间隔再排空，也可以手动重跑。
  if [[ "${operation}" == "remove" ]]; then
    # 排空没全成时只看这台收拾完没有（别的名字卡住不说它）
    if ! python3 "${NODE_CLEANUP_HELPER}" mark --state "${NODE_CLEANUP_PATH}" --name "${name}"; then
      # 清单写不进（坏了、满了，或者连建都建不出来）：照样整份刷新（撤得掉它的订阅），但这台的令牌这些没人再收拾，
      # 要人工处理；强制刷新自己也要人工处理的（订阅目录没挪回去这些）一起记上、一起说（审查三小 1）
      cleanup_removed_nodes --force-refresh "${name}" || true
      cleanup_detail="cleanup-list-unwritable"
      [[ "${NODE_CLEANUP_OUTCOME}" != manual || -z "${NODE_CLEANUP_DETAIL}" ]] ||
        cleanup_detail="cleanup-list-unwritable+${NODE_CLEANUP_DETAIL}"
      cleanup_detail="${cleanup_detail:0:200}"
      bash "${AWG_MANAGER}" cleanup-audit manual "${name}" "${cleanup_detail}" >/dev/null 2>&1 ||
        echo "警告：${name} 没收拾完，写审计也失败了。" >&2
      node_cleanup_warning "${name}" "${cleanup_detail}"
    elif ! cleanup_removed_nodes && node_cleanup_listed "${name}"; then
      node_cleanup_warning "${name}"
    fi
  fi
  python3 - "${kind}" "${operation}" "${name}" "${publication_mode}" <<'PYTHON'
import json
import sys
result = {"schema_version": 1, "kind": sys.argv[1], "operation": sys.argv[2], "name": sys.argv[3]}
if sys.argv[4] == "offline":
    result["offline_profile"] = True
json.dump(result, sys.stdout, ensure_ascii=False)
print()
PYTHON
}

show_enrollment_context_json() {
  bash "${AWG_MANAGER}" enrollment-context
}

manage_enrollments_json() {
  local operation="$1"
  case "${operation}" in
    overview) bash "${AWG_MANAGER}" enrollment-status ;;
    reconcile)
      local status=0
      bash "${AWG_MANAGER}" enrollment-reconcile || status=$?
      launch_node_cleanup
      return "${status}"
      ;;
    *) fail "首次握手动作未登记。"; return 1 ;;
  esac
}

# 删设备收拾（X16）的那一块在 lib/server_kit_node_cleanup.sh（排空待收拾清单、要人工处理的说法、交临时 unit）
# shellcheck source=lib/server_kit_node_cleanup.sh
source "${SCRIPT_DIR}/lib/server_kit_node_cleanup.sh"
# 换 clash-config.json 一律原子（98）
# shellcheck source=lib/atomic_file_replace.sh
source "${SCRIPT_DIR}/lib/atomic_file_replace.sh"

show_peer_ports_json() {
  local output=""
  output="$(bash "${AWG_MANAGER}" peer-ports-status 2>/dev/null)" || { fail "无法读取节点互访临时端口拦截状态。"; return 1; }
  python3 - "${output}" "${SERVER_KIT_NETWORK_WRITES:-0}" <<'PYTHON'
import json
import sys

value = json.loads(sys.argv[1])
if not isinstance(value, dict) or value.get("schema_version") != 1:
    raise SystemExit("节点互访临时端口拦截状态格式无效。")
value["network_writes"] = sys.argv[2] == "1"
json.dump(value, sys.stdout, ensure_ascii=False)
print()
PYTHON
}

set_peer_ports_json() {
  local state="$1"
  local output=""
  [[ "${SERVER_KIT_NETWORK_WRITES:-0}" == "1" ]] || { fail "节点写操作未启用。"; return 1; }
  [[ "${state}" == "on" || "${state}" == "off" ]] || { fail "开关只能是 on 或 off。"; return 1; }
  [[ ! -e "${AWG_ACCESS_PENDING_POLICY}" ]] || { fail "存在尚未处理的 AWG 待应用策略。"; return 1; }
  output="$(mktemp)"
  bash "${AWG_MANAGER}" peer-ports "${state}" >"${output}" 2>&1 || {
    if grep -Fqx 'SERVER_KIT_DIAGNOSTIC:permission_recovery_required' "${output}"; then
      # 加载失败后连恢复也没完成：防火墙可能是半改状态，不能说“保持原样”
      rm -f -- "${output}"
      printf '%s\n' 'SERVER_KIT_DIAGNOSTIC:permission_recovery_required' >&2
      fail "节点互访临时端口拦截没有改成，而且恢复原策略没有完成，需要人工核验。"
      return 1
    fi
    rm -f -- "${output}"
    fail "节点互访临时端口拦截没有改成；访问策略和防火墙保持原样。"
    return 1
  }
  rm -f -- "${output}"
  show_peer_ports_json || {
    printf '%s\n' 'SERVER_KIT_DIAGNOSTIC:peer_ports_status_unreadable' >&2
    fail "开关已经改了，但读不到改后的状态；请重新读取实际状态。"
    return 1
  }
}

change_network_permission_json() {
  local operation="$1"
  local client="$2"
  local target="$3"
  local ports="${4:-}"
  local network="${5:-}"
  local output=""
  local kind=""
  local -a permission_command=()
  [[ "${SERVER_KIT_NETWORK_WRITES:-0}" == "1" ]] || { fail "节点写操作未启用。"; return 1; }
  [[ "${operation}" == "allow" || "${operation}" == "deny" ]] || { fail "权限动作无效。"; return 1; }
  [[ "${client}" =~ ^[A-Za-z0-9][A-Za-z0-9_.-]{0,63}$ ]] || {
    fail "客户端节点名称格式不正确。"
    return 1
  }
  if awk -F '\t' -v name="${client}" '$1 == name {found=1} END {exit !found}' "${AWG_PEERS}" 2>/dev/null; then
    kind="awg"
  else
    kind="vless"
  fi
  if [[ ! "${target}" =~ ^[A-Za-z0-9][A-Za-z0-9_.-]{0,63}$ ]]; then
    fail "目标节点名称格式不正确。"
    return 1
  fi
  if [[ "${operation}" == "allow" ]]; then
    if [[ -n "${ports}" || -n "${network}" ]]; then
      [[ "${network}" == "tcp" || "${network}" == "udp" ]] || { fail "权限协议只能是 TCP 或 UDP。"; return 1; }
    fi
  elif [[ -n "${ports}" || -n "${network}" ]]; then
    if [[ "${network}" == "all" ]]; then
      [[ -z "${ports}" ]] || { fail "全部协议权限不接受端口列表。"; return 1; }
    else
      [[ "${network}" == "tcp" || "${network}" == "udp" ]] || { fail "权限协议只能是全部、TCP 或 UDP。"; return 1; }
    fi
  fi
  if [[ "${network}" == "tcp" || "${network}" == "udp" ]]; then
    ports="$(python3 "${SCRIPT_DIR}/lib/server_kit_port_ranges.py" "${ports}")" || return 1
  fi
  output="$(mktemp)"
  if [[ "${kind}" == "awg" ]]; then
    [[ ! -e "${AWG_ACCESS_PENDING_POLICY}" ]] || { rm -f -- "${output}"; fail "存在尚未处理的 AWG 待应用策略。"; return 1; }
    if [[ "${operation}" == "allow" ]]; then
      permission_command=(bash "${AWG_MANAGER}" access-allow "${client}" "${target}")
      [[ -z "${network}" ]] || permission_command+=("${ports}" "${network}")
      "${permission_command[@]}" >"${output}" 2>&1 || {
        rm -f -- "${output}"; fail "AWG 访问授权失败；原策略保持不变。"; return 1;
      }
    else
      permission_command=(bash "${AWG_MANAGER}" access-deny "${client}" "${target}")
      [[ -z "${network}" ]] || permission_command+=("${ports}" "${network}")
      "${permission_command[@]}" >"${output}" 2>&1 || {
        rm -f -- "${output}"; fail "AWG 访问授权撤销失败；原策略保持不变。"; return 1;
      }
    fi
  else
    [[ ! -e "${VLESS_PENDING_POLICY}" ]] || { rm -f -- "${output}"; fail "存在尚未处理的 VLESS 待应用策略，请先在命令行应用或撤销。"; return 1; }
    [[ -r "${XRAY_CONFIG_PATH}" ]] || { rm -f -- "${output}"; fail "VLESS 服务未完整安装，不能管理访问权限。"; return 1; }
    permission_command=(bash "${VLESS_MANAGER}" "${operation}" "${client}" "${target}")
    [[ -z "${network}" ]] || permission_command+=("${ports}" "${network}")
    if ! "${permission_command[@]}" >"${output}" 2>&1 || \
       ! VLESS_SKIP_SSH_GATE=1 bash "${VLESS_MANAGER}" apply >>"${output}" 2>&1; then
      rm -f -- "${VLESS_PENDING_POLICY}" "${output}"
      fail "VLESS 权限操作失败；候选策略已清理，底层输出已隐藏。"
      return 1
    fi
  fi
  rm -f -- "${output}"
  python3 - "${operation}" "${client}" "${target}" <<'PYTHON'
import json
import sys
value = {"schema_version": 1, "operation": sys.argv[1], "client": sys.argv[2], "target": sys.argv[3]}
json.dump(value, sys.stdout, ensure_ascii=False)
print()
PYTHON
}

add_network_permissions_json() {
  local client="$1"
  local output=""
  [[ "${SERVER_KIT_NETWORK_WRITES:-0}" == "1" ]] || { fail "节点写操作未启用。"; return 1; }
  [[ "${client}" =~ ^[A-Za-z0-9][A-Za-z0-9_.-]{0,63}$ ]] || { fail "客户端节点名称格式不正确。"; return 1; }
  output="$(mktemp)" || return 1
  # The caller holds the existing management-change lock. Both helpers validate
  # all rows before writing one candidate, then apply once without restarting AWG.
  if awk -F '\t' -v name="${client}" '$1 == name {found=1} END {exit !found}' "${AWG_PEERS}" 2>/dev/null; then
    [[ ! -e "${AWG_ACCESS_PENDING_POLICY}" ]] || { rm -f -- "${output}"; fail "存在尚未处理的 AWG 待应用策略。"; return 1; }
    if ! bash "${AWG_MANAGER}" access-allow-batch "${client}" >"${output}" 2>&1; then
      if grep -Fqx 'SERVER_KIT_DIAGNOSTIC:permission_recovery_required' "${output}"; then
        printf '%s\n' 'SERVER_KIT_DIAGNOSTIC:permission_recovery_required' >&2
      fi
      rm -f -- "${output}"
      fail "AWG 批量权限操作失败；请重新读取实际状态。"
      return 1
    fi
  else
    [[ ! -e "${VLESS_PENDING_POLICY}" ]] || { rm -f -- "${output}"; fail "存在尚未处理的 VLESS 待应用策略。"; return 1; }
    [[ -r "${XRAY_CONFIG_PATH}" ]] || { rm -f -- "${output}"; fail "VLESS 服务未完整安装。"; return 1; }
    if ! bash "${VLESS_MANAGER}" allow-batch "${client}" >"${output}" 2>&1; then
      rm -f -- "${output}"
      fail "VLESS 批量权限校验失败；没有应用变更。"
      return 1
    fi
    if ! VLESS_SKIP_SSH_GATE=1 bash "${VLESS_MANAGER}" apply >>"${output}" 2>&1; then
      if grep -Fqx 'SERVER_KIT_DIAGNOSTIC:permission_recovery_required' "${output}"; then
        printf '%s\n' 'SERVER_KIT_DIAGNOSTIC:permission_recovery_required' >&2
      fi
      rm -f -- "${VLESS_PENDING_POLICY}" "${output}"
      fail "VLESS 批量权限应用失败；请重新读取实际状态。"
      return 1
    fi
  fi
  rm -f -- "${output}"
  python3 - "${client}" <<'PYTHON'
import json
import sys
json.dump({"schema_version": 1, "operation": "batch", "client": sys.argv[1]}, sys.stdout)
print()
PYTHON
}

show_subscription_rules_json() {
  python3 "${SUBSCRIPTION_RULES_HELPER}" overview --config "${SUBSCRIPTION_RULES_PATH}"
}

set_subscription_rules_json() {
  [[ "${SERVER_KIT_NETWORK_WRITES:-0}" == "1" ]] || { fail "订阅规则写操作未启用。"; return 1; }
  [[ -r "${CLASH_CONFIG}" ]] || { fail "Clash 订阅服务尚未安装。"; return 1; }
  # stdin is deliberately used: private domains/resolvers must not enter argv,
  # audit text or shell tracing. The caller owns management-change.lock.
  python3 -c '
import hashlib
import json
import os
from pathlib import Path
import re
import shutil
import signal
import subprocess
import sys
import tempfile
import time

sys.path.insert(0, sys.argv[1])
from lib.server_kit_subscription_rules import atomic_write, load, normalize_config

path, manager = Path(sys.argv[2]), sys.argv[3]
try:
    raw = sys.stdin.buffer.read(300001)
    if len(raw) > 300000:
        raise ValueError("size")
    incoming = json.loads(raw)
    if not isinstance(incoming, dict):
        raise ValueError("shape")
    expected = incoming.pop("expected_revision", None)
    if expected is not None and (not isinstance(expected, str) or re.fullmatch(r"[0-9a-f]{64}", expected) is None):
        raise ValueError("revision")
    desired = normalize_config(incoming)
    current = load(path)
    digest = hashlib.sha256(json.dumps(current, ensure_ascii=False, sort_keys=True, separators=(",", ":")).encode("utf-8")).hexdigest()
    if expected is not None and expected != digest:
        print("SERVER_KIT_DIAGNOSTIC:subscription_rules_changed", file=sys.stderr)
        raise SystemExit(1)
    if path.is_symlink():
        raise ValueError("symlink")
except (ValueError, OSError):
    print("订阅规则校验失败，原规则和服务未更改。", file=sys.stderr)
    raise SystemExit(1)

path.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
work = Path(tempfile.mkdtemp(prefix=".subscription-rules-", dir=path.parent))
keep_recovery = False

class RefreshInterrupted(Exception):
    pass

stop_requested = False

def interrupted(signum, frame):
    global stop_requested
    stop_requested = True
    # Raising inside Popen, after the fork but before the handle is bound,
    # would orphan the new refresh group; the request waits for the handle.
    if child is not None:
        raise RefreshInterrupted()

def group_alive(identifier):
    try:
        os.killpg(identifier, 0)
        return True
    except (ProcessLookupError, PermissionError):
        # EPERM: no member is left that a signal can reach; macOS answers
        # this way while only unreaped zombies remain.
        return False

def terminate_group(child):
    for sig in (signal.SIGTERM, signal.SIGINT):
        signal.signal(sig, signal.SIG_IGN)
    try:
        os.killpg(child.pid, signal.SIGTERM)
    except (ProcessLookupError, PermissionError):
        pass
    deadline = time.monotonic() + 45
    while time.monotonic() < deadline:
        child.poll()
        if not group_alive(child.pid):
            return True
        time.sleep(0.05)
    try:
        os.killpg(child.pid, signal.SIGKILL)
    except (ProcessLookupError, PermissionError):
        pass
    child.wait(timeout=5)
    return False

try:
    candidate = work / "candidate.json"
    atomic_write(candidate, desired)
    # Canonical state stays untouched throughout generation and validation.
    # The publisher commits rules + HTTP config + payload in one rollback scope.
    env = {**os.environ, "SUBSCRIPTION_RULES_PATH": str(candidate), "RULES_CONTROLLER_PID": str(os.getpid())}
    try:
        os.fstat(9)
        inherited_locks = (9,)
    except OSError:
        inherited_locks = ()
    child = None
    aborted = False
    try:
        refresh_timeout = max(0.1, min(120.0, float(os.environ.get("SERVER_KIT_RULES_REFRESH_TIMEOUT", "120"))))
    except ValueError:
        raise SystemExit("规则刷新时限无效。")
    for sig in (signal.SIGTERM, signal.SIGINT):
        signal.signal(sig, interrupted)
    try:
        with (work / "refresh.log").open("wb") as output:
            child = subprocess.Popen(["bash", manager, "refresh-clash-rules", str(candidate), str(path), digest],
                                     env=env, stdout=output, stderr=output, start_new_session=True, pass_fds=inherited_locks)
            if stop_requested:
                raise RefreshInterrupted()
            child.wait(timeout=refresh_timeout)
        if child.returncode or group_alive(child.pid):
            aborted = True
            if group_alive(child.pid):
                keep_recovery = not terminate_group(child)
    except (subprocess.TimeoutExpired, RefreshInterrupted):
        aborted = True
        if child is not None:
            keep_recovery = not terminate_group(child)
    except OSError:
        aborted = True
        if child is not None:
            keep_recovery = not terminate_group(child)
    for sig in (signal.SIGTERM, signal.SIGINT):
        signal.signal(sig, signal.SIG_IGN)
    if aborted:
        diagnostic = (work / "refresh.log").read_bytes() if (work / "refresh.log").exists() else b""
        if keep_recovery or b"SERVER_KIT_DIAGNOSTIC:subscription_rules_recovery_required" in diagnostic:
            print("SERVER_KIT_DIAGNOSTIC:subscription_rules_recovery_required", file=sys.stderr)
            print("发布恢复未确认，已保留私密恢复记录；请检查后再提交。", file=sys.stderr)
        elif b"SERVER_KIT_DIAGNOSTIC:subscription_rules_changed" in diagnostic:
            print("SERVER_KIT_DIAGNOSTIC:subscription_rules_changed", file=sys.stderr)
        else:
            print("订阅规则发布未完成，请重新读取状态；底层私有输出已隐藏。", file=sys.stderr)
        raise SystemExit(1)
    if load(path) != desired:
        print("订阅规则提交结果不一致，请重新读取实际状态。", file=sys.stderr)
        raise SystemExit(1)
finally:
    if not keep_recovery:
        shutil.rmtree(work)
print(json.dumps({"schema_version": 1, "operation": "set", **desired}, ensure_ascii=False))
' "${SCRIPT_DIR}" "${SUBSCRIPTION_RULES_PATH}" "${FILE_MANAGER}"
}

sync_network_subscriptions_json() {
  local output=""
  [[ "${SERVER_KIT_NETWORK_WRITES:-0}" == "1" ]] || { fail "订阅写操作未启用。"; return 1; }
  output="$(mktemp)"
  if ! bash "${FILE_MANAGER}" refresh-clash >"${output}" 2>&1; then
    rm -f -- "${output}"
    fail "订阅同步失败；底层输出已隐藏，原订阅保持不变。"
    return 1
  fi
  rm -f -- "${output}"
  printf '%s\n' '{"schema_version":1,"operation":"sync","state":"completed"}'
}

rotate_network_subscription_json() {
  local name="$1"
  local output=""
  [[ "${SERVER_KIT_NETWORK_WRITES:-0}" == "1" ]] || { fail "订阅写操作未启用。"; return 1; }
  [[ "${name}" =~ ^[A-Za-z0-9][A-Za-z0-9_.-]{0,63}$ ]] || { fail "节点名称格式不正确。"; return 1; }
  output="$(mktemp)"
  if ! bash "${FILE_MANAGER}" rotate-clash-node "${name}" >"${output}" 2>&1; then
    rm -f -- "${output}"
    fail "订阅令牌轮换失败；底层输出已隐藏，原链接已恢复。"
    return 1
  fi
  rm -f -- "${output}"
  python3 - "${name}" <<'PYTHON'
import json
import sys
json.dump({"schema_version": 1, "operation": "rotate", "name": sys.argv[1]}, sys.stdout, ensure_ascii=False)
print()
PYTHON
}

set_network_subscription_state_json() {
  local name="$1"
  local state="$2"
  local backup=""
  local had_existing="0"
  local output=""
  [[ "${SERVER_KIT_NETWORK_WRITES:-0}" == "1" ]] || { fail "订阅写操作未启用。"; return 1; }
  [[ "${name}" =~ ^[A-Za-z0-9][A-Za-z0-9_.-]{0,63}$ ]] || { fail "节点名称格式不正确。"; return 1; }
  [[ "${state}" == "enabled" || "${state}" == "disabled" ]] || { fail "发布状态无效。"; return 1; }
  backup="$(mktemp)"
  output="$(mktemp)"
  trap 'rm -f -- "${backup:-}" "${output:-}"' RETURN
  if [[ -r "${CLASH_PUBLICATION_STATE}" ]]; then
    cp -a -- "${CLASH_PUBLICATION_STATE}" "${backup}"
    had_existing="1"
  fi
  python3 "${PUBLICATION_STATE_HELPER}" --config "${CLASH_PUBLICATION_STATE}" \
    set-publication "${name}" "${state}"
  if ! bash "${FILE_MANAGER}" refresh-clash >"${output}" 2>&1; then
    if [[ "${had_existing}" == "1" ]]; then
      cp -a -- "${backup}" "${CLASH_PUBLICATION_STATE}"
    else
      rm -f -- "${CLASH_PUBLICATION_STATE}"
    fi
    fail "订阅发布状态切换失败；原发布状态和订阅已恢复。"
    return 1
  fi
  python3 - "${name}" "${state}" <<'PYTHON'
import json
import sys
json.dump({"schema_version": 1, "operation": "set-state", "name": sys.argv[1], "state": sys.argv[2]}, sys.stdout, ensure_ascii=False)
print()
PYTHON
}

show_transaction_json() {
  local transaction_type="$1"
  local action="$2"
  local renderer="${SCRIPT_DIR}/lib/server_kit_transactions.py"
  local writes_enabled="${SERVER_KIT_HIGH_RISK_WRITES:-0}"
  local session_id=""
  local actor=""
  local public_ip=""
  local public_port=""
  local context_path=""
  local rendered=""
  local request_json=""
  local -a request_values=()
  [[ -r "${renderer}" ]] || { fail "缺少安全事务渲染器。"; return 1; }
  [[ "${transaction_type}" == "ssh_auth" || "${transaction_type}" == "ssh_listener" || "${transaction_type}" == "firewall" ]] || {
    fail "安全事务未登记。"
    return 1
  }
  if [[ "${SERVER_KIT_CONTROL:-0}" == "1" ]]; then
    request_json="$(cat)"
    mapfile -t request_values < <(python3 -c '
import json, sys
value = json.load(sys.stdin)
for key in ("session_id", "actor", "public_ip", "public_port"):
    item = value.get(key, "")
    if not isinstance(item, str) or "\x00" in item or "\n" in item or "\r" in item:
        raise SystemExit(2)
    print(item)
' <<<"${request_json}") || { fail "安全事务输入无效。"; return 1; }
    [[ "${#request_values[@]}" -eq 4 ]] || { fail "安全事务输入无效。"; return 1; }
    session_id="${request_values[0]:-}"
    actor="${request_values[1]:-}"
    public_ip="${request_values[2]:-}"
    public_port="${request_values[3]:-}"
    session_id="${session_id%$'\r'}"
    actor="${actor%$'\r'}"
    public_ip="${public_ip%$'\r'}"
    public_port="${public_port%$'\r'}"
  fi
  context_path="${SECURITY_CONTEXT_DIR}/${transaction_type}.json"
  if [[ "${action}" == "apply" || "${action}" == "confirm" || "${action}" == "rollback" ]]; then
    [[ "${session_id}" =~ ^[0-9a-f]{64}$ ]] || { fail "独立连接标识无效。"; return 1; }
  fi
  case "${action}" in
    status)
      if [[ "${transaction_type}" == ssh_listener && -z "${public_port}" ]]; then
        public_port="$(bash "${SECURITY_MANAGER}" ssh-default-port 2>/dev/null || true)"
      fi
      ;;
    preview)
      if [[ "${transaction_type}" == "ssh_auth" ]]; then
        bash "${SECURITY_MANAGER}" ssh-auth-plan >/dev/null
      elif [[ "${transaction_type}" == "ssh_listener" ]]; then
        bash "${SECURITY_MANAGER}" ssh-plan "${public_ip}" "${public_port}" >/dev/null
      else
        bash "${FIREWALL_MANAGER}" plan >/dev/null 2>&1 || true
      fi
      ;;
    apply|confirm)
      [[ "${writes_enabled}" == "1" ]] || { fail "高风险网页写操作尚未启用。"; return 1; }
      if [[ "${action}" == "confirm" && ! -r "${context_path}" ]]; then
        fail "安全事务缺少发起会话记录；请使用 root 恢复入口确认或回滚。"
        return 1
      fi
      if [[ "${action}" == "confirm" ]]; then
        if python3 - "${context_path}" "${session_id}" <<'PYTHON'
import hashlib
import json
import sys
with open(sys.argv[1], encoding="utf-8") as source:
    origin = json.load(source).get("session_hash", "")
current = hashlib.sha256(sys.argv[2].encode("ascii")).hexdigest()
raise SystemExit(0 if origin == current else 1)
PYTHON
        then
          fail "原发起会话不能确认安全事务，请从另一条独立登录连接操作。"
          return 1
        fi
      fi
      if [[ "${transaction_type}" == "ssh_auth" ]]; then
        if [[ "${action}" == "apply" ]]; then
          bash "${SECURITY_MANAGER}" harden-ssh-auth >/dev/null
        else
          bash "${SECURITY_MANAGER}" confirm-ssh-auth --yes >/dev/null
        fi
      elif [[ "${transaction_type}" == "ssh_listener" ]]; then
        if [[ "${action}" == "apply" ]]; then
          bash "${SECURITY_MANAGER}" install-ssh "${public_ip}" "${public_port}" >/dev/null
        else
          bash "${SECURITY_MANAGER}" confirm-ssh --yes >/dev/null
        fi
      else
        bash "${FIREWALL_MANAGER}" "${action}" --yes >/dev/null
      fi
      if [[ "${action}" == "apply" ]]; then
        if [[ "${SERVER_KIT_TESTING:-0}" == "1" ]]; then
          mkdir -p -- "${SECURITY_CONTEXT_DIR}"
        else
          install -d -m 700 -o root -g root "${SECURITY_CONTEXT_DIR}"
        fi
        python3 - "${context_path}" "${transaction_type}" "${session_id}" "${actor}" <<'PYTHON'
import hashlib
import json
import os
import sys
import tempfile
from datetime import datetime, timezone

path, transaction_type, session_id, actor = sys.argv[1:]
value = {
    "transaction_type": transaction_type,
    "session_hash": hashlib.sha256(session_id.encode("ascii")).hexdigest(),
    "actor": actor,
    "created_at": datetime.now(timezone.utc).isoformat(),
}

descriptor, temporary = tempfile.mkstemp(prefix=".context-", dir=os.path.dirname(path))
try:
    with os.fdopen(descriptor, "w", encoding="utf-8", newline="\n") as output:
        json.dump(value, output, ensure_ascii=False, separators=(",", ":"))
        output.write("\n")
        output.flush()
        os.fsync(output.fileno())
    os.chmod(temporary, 0o600)
    os.replace(temporary, path)
finally:
    if os.path.exists(temporary):
        os.unlink(temporary)
PYTHON
      else
        rm -f -- "${context_path}"
      fi
      ;;
    rollback)
      if [[ "${transaction_type}" == "ssh_auth" ]]; then
        bash "${SECURITY_MANAGER}" rollback-ssh-auth >/dev/null
      elif [[ "${transaction_type}" == "ssh_listener" ]]; then
        bash "${SECURITY_MANAGER}" rollback-ssh >/dev/null
      else
        bash "${FIREWALL_MANAGER}" rollback >/dev/null
      fi
      rm -f -- "${context_path}"
      ;;
    *) fail "安全事务动作未登记。"; return 1 ;;
  esac
  rendered="$(python3 "${renderer}" "${transaction_type}" \
    "${SSH_AUTH_CONFIG}" "${SSH_AUTH_TRANSACTION}" \
    "${FIREWALL_ACTIVE_RULES}" "${FIREWALL_CANDIDATE_RULES}" \
    "${FIREWALL_TRANSACTION}" "${PORTS_PATH}" \
    "${SECURITY_CONFIG}" "${SSH_TRANSACTION}" \
    "${public_ip}" "${public_port}" "${writes_enabled}")"
  RENDERED_TRANSACTION="${rendered}" python3 - "${context_path}" "${session_id}" <<'PYTHON'
import hashlib
import json
import os
import sys

value = json.loads(os.environ["RENDERED_TRANSACTION"])
context_path, session_id = sys.argv[1:]
if hasattr(sys.stdout, "reconfigure"):
    sys.stdout.reconfigure(encoding="utf-8")
independent = True
if value.get("state") == "pending" and os.path.isfile(context_path):
    try:
        with open(context_path, encoding="utf-8") as source:
            origin = json.load(source).get("session_hash", "")
        independent = not session_id or origin != hashlib.sha256(session_id.encode("ascii")).hexdigest()
    except (OSError, ValueError):
        independent = False
elif value.get("state") == "idle":
    try:
        os.unlink(context_path)
    except FileNotFoundError:
        pass
value["independent_session"] = independent
json.dump(value, sys.stdout, ensure_ascii=False, separators=(",", ":"))
sys.stdout.write("\n")
PYTHON
}

run_wstunnel_helper() {
  [[ -r "${WSTUNNEL_HELPER}" ]] || { fail "缺少 wstunnel 组件。"; return 1; }
  SERVER_KIT_MANAGER="${SCRIPT_PATH}" SYSTEMCTL_BIN="${SYSTEMCTL_BIN}" \
    SYSTEMD_RUN_BIN="${SYSTEMD_RUN_BIN}" PORTS_PATH="${PORTS_PATH}" \
    AWG_STATE_PATH="${AWG_STATE}" python3 "${WSTUNNEL_HELPER}" "$@"
}

manage_wstunnel_json() {
  local operation="$1"
  case "${operation}" in
    status)
      run_wstunnel_helper status </dev/null
      ;;
    enable|disable|configure|channels)
      [[ "${SERVER_KIT_NETWORK_WRITES:-0}" == "1" ]] || { fail "wstunnel 写操作未启用。"; return 1; }
      run_wstunnel_helper change "${operation}"
      ;;
    firewall-restore)
      run_wstunnel_helper firewall-restore </dev/null
      ;;
    *) fail "wstunnel 动作未登记。"; return 1 ;;
  esac
}

run_frontdoor_helper() {
  [[ -r "${FRONTDOOR_HELPER}" ]] || { fail "缺少公网前门组件。"; return 1; }
  SYSTEMCTL_BIN="${SYSTEMCTL_BIN}" python3 "${FRONTDOOR_HELPER}" "$@"
}

# 公网前门（ADR 0009）：读操作直接走；写操作要 SERVER_KIT_NETWORK_WRITES=1，从标准输入收 JSON 请求。
manage_frontdoor_json() {
  local operation="$1"
  case "${operation}" in
    status)
      run_frontdoor_helper status </dev/null
      ;;
    configure|apply|disable)
      [[ "${SERVER_KIT_NETWORK_WRITES:-0}" == "1" ]] || { fail "公网前门写操作未启用。"; return 1; }
      run_frontdoor_helper change "${operation}"
      ;;
    *) fail "公网前门动作未登记。"; return 1 ;;
  esac
}

show_wstunnel_firewall_transaction_json() {
  local action="$1"
  if [[ "${action}" == "automatic-rollback" ]]; then
    if IFS= read -r -t 0.05 _automatic_rollback_input; then
      fail "wstunnel 防火墙自动回滚不接受标准输入。"
      return 1
    fi
    run_wstunnel_helper firewall automatic-rollback </dev/null
    return
  fi
  if [[ "${action}" == "apply" || "${action}" == "confirm" ]]; then
    [[ "${SERVER_KIT_HIGH_RISK_WRITES:-0}" == "1" ]] || { fail "高风险网页写操作尚未启用。"; return 1; }
  fi
  run_wstunnel_helper firewall "${action}"
}

manage_firewall_port_json() {
  local operation="$1"
  local port="${2:-}"
  local scope="${3:-}"
  local protocol="${4:-}"
  local duration="${5:-}"
  local verification=''
  local listing=''
  case "${operation}" in
    list) ;;
    open)
      CUSTOM_PORT_OWNER="" bash "${FIREWALL_MANAGER}" open-port "${port}" "${scope}" "${protocol}" "${duration}" --yes >/dev/null
      ;;
    close)
      CUSTOM_PORT_OWNER="" bash "${FIREWALL_MANAGER}" close-port "${port}" "${scope}" "${protocol}" --yes >/dev/null
      ;;
    *) fail "自定义防火墙端口动作未登记。"; return 1 ;;
  esac
  if [[ "${operation}" == "list" ]]; then
    bash "${FIREWALL_MANAGER}" list-ports --json
    return
  fi
  verification="$(bash "${FIREWALL_MANAGER}" verify-port "${operation}" "${port}" \
    "${scope}" "${protocol}" "${duration:-permanent}" --json)" || return 1
  listing="$(bash "${FIREWALL_MANAGER}" list-ports --json)" || return 1
  FIREWALL_LISTING="${listing}" FIREWALL_VERIFICATION="${verification}" python3 - <<'PYTHON'
import json
import os

listing = json.loads(os.environ["FIREWALL_LISTING"])
verification = json.loads(os.environ["FIREWALL_VERIFICATION"])
listing["verification"] = {
    "facts": verification.get("facts") is True,
    "nftables": verification.get("nftables") is True,
}
print(json.dumps(listing, ensure_ascii=False, separators=(",", ":")))
PYTHON
}

managed_ports_overview_json() {
  bash "${SECURITY_MANAGER}" refresh-ports --quiet >/dev/null
  python3 "${MANAGED_PORTS_HELPER}" \
    --awg-state "${AWG_STATE}" \
    --clash-config "${CLASH_CONFIG}" --ports "${PORTS_PATH}" overview
}

managed_port_plan_json() {
  local target_id="$1"
  local port="$2"
  bash "${SECURITY_MANAGER}" refresh-ports --quiet >/dev/null
  python3 "${MANAGED_PORTS_HELPER}" \
    --awg-state "${AWG_STATE}" \
    --clash-config "${CLASH_CONFIG}" --ports "${PORTS_PATH}" plan "${target_id}" "${port}"
}

managed_port_revision() {
  python3 -c 'import json,sys; print(json.load(sys.stdin).get("revision", ""))'
}

restore_managed_port_config() {
  local target_id="$1"
  local backup_path="$2"
  local old_port="$3"
  local was_active="$4"
  case "${target_id}" in
    clash)
      install -m 640 -o root -g "$(stat -c '%G' "${CLASH_CONFIG}" 2>/dev/null || echo root)" \
        "${backup_path}" "${CLASH_CONFIG}"
      if [[ "${was_active}" == "1" ]]; then
        "${SYSTEMCTL_BIN}" restart secure-clash-service.service >/dev/null 2>&1 || true
      else
        "${SYSTEMCTL_BIN}" stop secure-clash-service.service >/dev/null 2>&1 || true
      fi
      ;;
    awg-backup1) bash "${AWG_MANAGER}" set-backup-port backup1 "${old_port}" >/dev/null 2>&1 || true ;;
    awg-backup2) bash "${AWG_MANAGER}" set-backup-port backup2 "${old_port}" >/dev/null 2>&1 || true ;;
  esac
}

change_managed_port_json() {
  local target_id="$1"
  local requested_port="$2"
  local expected_revision="$3"
  local plan_json=""
  local current_revision=""
  local old_port=""
  local backup_source=""
  local backup_path=""
  local result_json=""
  local was_active="0"

  [[ "${SERVER_KIT_NETWORK_WRITES:-0}" == "1" ]] || { fail "端口写操作未启用。"; return 1; }
  validate_port_value "${requested_port}" || { fail "端口必须是 1–65535 的整数。"; return 1; }
  [[ "${expected_revision}" =~ ^[0-9a-f]{64}$ ]] || { fail "端口事实版本无效，请重新预览。"; return 1; }
  plan_json="$(managed_port_plan_json "${target_id}" "${requested_port}")" || return 1
  current_revision="$(printf '%s' "${plan_json}" | managed_port_revision)"
  [[ "${current_revision}" == "${expected_revision}" ]] || {
    fail "端口状态在预览后发生变化，请刷新页面后重新确认。"
    return 1
  }
  old_port="$(PLAN_JSON="${plan_json}" python3 -c 'import json,os; print(json.loads(os.environ["PLAN_JSON"])["old_port"])')"
  case "${target_id}" in
    clash)
      backup_source="${CLASH_CONFIG}"
      if "${SYSTEMCTL_BIN}" is-active --quiet secure-clash-service.service; then was_active="1"; fi
      ;;
    awg-backup1|awg-backup2) backup_source="${AWG_STATE}" ;;
    *) fail "未知的端口维护目标。"; return 1 ;;
  esac
  backup_path="$(mktemp /tmp/server-kit-managed-port.XXXXXX)"
  cp -- "${backup_source}" "${backup_path}"
  trap 'rm -f -- "${backup_path:-}"' RETURN

  case "${target_id}" in
    clash) bash "${FILE_MANAGER}" set-port clash "${requested_port}" >/dev/null ;;
    awg-backup1) bash "${AWG_MANAGER}" set-backup-port backup1 "${requested_port}" >/dev/null ;;
    awg-backup2) bash "${AWG_MANAGER}" set-backup-port backup2 "${requested_port}" >/dev/null ;;
  esac
  if [[ "${target_id}" == awg-* ]] && [[ -r "${CLASH_CONFIG}" ]]; then
    if ! bash "${FILE_MANAGER}" refresh-clash >/dev/null; then
      restore_managed_port_config "${target_id}" "${backup_path}" "${old_port}" "${was_active}"
      bash "${FILE_MANAGER}" refresh-clash >/dev/null 2>&1 || true
      fail "备用入口已恢复：Clash 订阅同步失败。"
      return 1
    fi
  fi
  if ! bash "${SECURITY_MANAGER}" refresh-ports --quiet >/dev/null ||
     ! bash "${FIREWALL_MANAGER}" apply --yes >/dev/null; then
    restore_managed_port_config "${target_id}" "${backup_path}" "${old_port}" "${was_active}"
    [[ ! -r "${CLASH_CONFIG}" ]] || bash "${FILE_MANAGER}" refresh-clash >/dev/null 2>&1 || true
    fail "端口已恢复：防火墙候选规则未能安全应用。"
    return 1
  fi
  if ! result_json="$(managed_ports_overview_json)" || \
     ! RESULT_JSON="${result_json}" TARGET_ID="${target_id}" REQUESTED_PORT="${requested_port}" \
       python3 -c '
import json, os
value = json.loads(os.environ["RESULT_JSON"])
target = next((item for item in value.get("items", []) if item.get("id") == os.environ["TARGET_ID"]), None)
if not target or target.get("port") != int(os.environ["REQUESTED_PORT"]): raise SystemExit(1)
if target.get("active") and not target.get("listening"): raise SystemExit(1)
'; then
    bash "${FIREWALL_MANAGER}" rollback >/dev/null 2>&1 || true
    restore_managed_port_config "${target_id}" "${backup_path}" "${old_port}" "${was_active}"
    [[ ! -r "${CLASH_CONFIG}" ]] || bash "${FILE_MANAGER}" refresh-clash >/dev/null 2>&1 || true
    fail "端口已恢复：新端口监听验证失败。"
    return 1
  fi
  if ! bash "${FIREWALL_MANAGER}" confirm --yes >/dev/null; then
    bash "${FIREWALL_MANAGER}" rollback >/dev/null 2>&1 || true
    restore_managed_port_config "${target_id}" "${backup_path}" "${old_port}" "${was_active}"
    [[ ! -r "${CLASH_CONFIG}" ]] || bash "${FILE_MANAGER}" refresh-clash >/dev/null 2>&1 || true
    fail "端口已恢复：防火墙规则未能确认。"
    return 1
  fi
  rm -f -- "${backup_path}"
  backup_path=""
  trap - RETURN
  PLAN_JSON="${plan_json}" OVERVIEW_JSON="${result_json}" python3 - <<'PYTHON'
import json
import os

print(json.dumps({
    "changed": True,
    "plan": json.loads(os.environ["PLAN_JSON"]),
    "overview": json.loads(os.environ["OVERVIEW_JSON"]),
}, ensure_ascii=False, separators=(",", ":")))
PYTHON
}

manage_ssh_key_json() {
  local operation="$1"
  local item_id="${2:-}"
  case "${operation}" in
    list)
      bash "${SECURITY_MANAGER}" list-root-keys --json
      ;;
    preview)
      bash "${SECURITY_MANAGER}" preview-root-key --json
      ;;
    add)
      [[ "${item_id}" =~ ^[A-Za-z0-9_-]{20,80}$ ]] || { fail "SSH 公钥暂存标识无效。"; return 1; }
      bash "${SECURITY_MANAGER}" add-root-key "${item_id}" --yes --json
      ;;
    delete)
      [[ "${item_id}" =~ ^key-[0-9a-f]{64}$ ]] || { fail "SSH 公钥标识无效。"; return 1; }
      bash "${SECURITY_MANAGER}" delete-root-key "${item_id}" --yes --json
      ;;
    rename)
      [[ "${item_id}" =~ ^key-[0-9a-f]{64}$ ]] || { fail "SSH 公钥标识无效。"; return 1; }
      bash "${SECURITY_MANAGER}" rename-root-key "${item_id}" --yes --json
      ;;
    *) fail "SSH 公钥动作未登记。"; return 1 ;;
  esac
}

current_ssh_server_address() {
  local _client_ip=""
  local _client_port=""
  local server_ip=""
  local _server_port=""
  read -r _client_ip _client_port server_ip _server_port <<< "${SSH_CONNECTION:-}"
  printf '%s\n' "${server_ip}"
}

protect_current_tunnel() {
  local id="$1"
  local force="$2"
  local current_address=""
  local tunnel_address=""

  [[ "${force}" == "1" ]] && return 0
  case "${id}" in
    amneziawg) tunnel_address="$(read_assignment "${AWG_STATE}" AWG_SERVER_IP)" ;;
    *) return 0 ;;
  esac
  current_address="$(current_ssh_server_address)"
  if [[ -n "${tunnel_address}" && "${current_address}" == "${tunnel_address}" ]]; then
    fail "当前 SSH 正通过 ${tunnel_address} 连接，拒绝中断 $(service_label "${id}")；确认有其他入口后加 --force。"
  fi
}

perform_action() {
  local action="$1"
  local id="$2"
  local force="$3"
  local unit=""

  if [[ "${id}" == "ssh" ]]; then
    fail "SSH 是保护项；请使用 moonsage-server ssh 管理监听。"
    return
  fi
  if [[ "${id}" == "firewall" ]]; then
    fail "防火墙是保护项；请使用 moonsage-server firewall 管理。"
    return
  fi
  if [[ "${action}" == "stop" || "${action}" == "restart" ]]; then
    protect_current_tunnel "${id}" "${force}" || return 1
  fi
  if [[ "${id}" == "mosh" ]]; then
    if ! service_is_configured "${id}"; then
      echo "跳过未安装服务：mosh"
      return 0
    fi
    case "${action}" in
      start) bash "${MOSH_MANAGER}" install ;;
      stop) bash "${MOSH_MANAGER}" stop ;;
      restart) bash "${MOSH_MANAGER}" restart ;;
    esac
    return $?
  fi
  unit="$(service_unit "${id}")"
  if ! unit_exists "${unit}"; then
    echo "跳过未安装服务：${id}（${unit}）"
    return
  fi
  "${SYSTEMCTL_BIN}" "${action}" "${unit}"
  case "${action}" in
    start) echo "✓ 已启动 $(service_label "${id}") [${id}]" ;;
    stop) echo "✓ 已停止 $(service_label "${id}") [${id}]" ;;
    restart) echo "✓ 已重启 $(service_label "${id}") [${id}]" ;;
  esac
  echo "  ${unit}"
}

confirm_batch() {
  local action="$1"
  local yes="$2"
  local answer=""

  [[ "${yes}" == "1" ]] && return 0
  if [[ ! -t 0 ]]; then
    fail "批量 ${action} 可能影响网络，请加 --yes；中断当前隧道还需 --force。"
    return
  fi
  read -r -p "将批量 ${action} 除 SSH 外的已安装服务，是否继续？[y/N]: " answer
  case "${answer,,}" in
    y|yes) ;;
    *) echo "已取消。"; return 1 ;;
  esac
}

run_action() {
  local action="$1"
  local requested="$2"
  shift 2
  local yes=0
  local force=0
  local option=""
  local id=""
  local failed=0
  local -a order=()

  for option in "$@"; do
    case "${option}" in
      --yes) yes=1 ;;
      --force) force=1 ;;
      *) fail "未知选项：${option}"; return 1 ;;
    esac
  done
  if [[ "${requested}" != "all" ]]; then
    perform_action "${action}" "${requested}" "${force}"
    return
  fi
  if [[ "${action}" != "start" ]]; then
    confirm_batch "${action}" "${yes}" || return 1
    # 必须在任何服务发生变化前完成入口检查，避免批量操作只执行一半。
    protect_current_tunnel amneziawg "${force}" || return 1
  fi
  if [[ "${action}" == "stop" ]]; then
    order=("${STOP_ORDER[@]}")
  else
    order=("${START_ORDER[@]}")
  fi
  for id in "${order[@]}"; do
    if ! perform_action "${action}" "${id}" "${force}"; then
      failed=1
    fi
  done
  return "${failed}"
}

autostart_state() {
  local id="$1"
  local unit=""

  if [[ "${id}" == "mosh" ]]; then
    service_is_configured "${id}" && echo "随 SSH 按需" || echo "未安装"
    return 0
  fi
  unit="$(service_unit "${id}")"
  if ! service_is_configured "${id}" || ! unit_exists "${unit}"; then
    echo "未安装"
  elif "${SYSTEMCTL_BIN}" is-enabled --quiet "${unit}"; then
    if [[ "${id}" == "ssh" || "${id}" == "firewall" ]]; then
      echo "自启（保护项）"
    else
      echo "自启"
    fi
  elif [[ "${id}" == "ssh" || "${id}" == "firewall" ]]; then
    echo "未自启（保护项）"
  else
    echo "未自启"
  fi
}

print_autostart_group() {
  local title="$1"
  local id=""
  shift
  (($#)) || return 0
  echo "${title}"
  for id in "$@"; do
    printf '  - %s [%s]\n' "$(service_label "${id}")" "${id}"
  done
  echo
}

show_autostart() {
  local requested="${1:-all}"
  local id=""
  local state=""
  local -a ids=()
  local -a enabled_ids=()
  local -a protected_ids=()
  local -a on_demand_ids=()
  local -a disabled_ids=()
  local -a missing_ids=()

  if [[ "${requested}" == "all" ]]; then
    ids=("${SERVICE_IDS[@]}")
  else
    ids=("${requested}")
  fi
  for id in "${ids[@]}"; do
    state="$(autostart_state "${id}")"
    case "${state}" in
      自启) enabled_ids+=("${id}") ;;
      自启（保护项）) protected_ids+=("${id}") ;;
      随\ SSH\ 按需) on_demand_ids+=("${id}") ;;
      未自启|未自启（保护项）) disabled_ids+=("${id}") ;;
      未安装) missing_ids+=("${id}") ;;
    esac
  done

  if ! use_compact_layout; then
    echo "server-kit 开机自启"
    echo
    {
      printf '服务\t标识\t自启方式\t当前状态\n'
      for id in "${ids[@]}"; do
        printf '%s\t%s\t%s\t%s\n' \
          "$(service_label "${id}")" "${id}" "$(autostart_state "${id}")" "$(service_state "${id}")"
      done
    } | render_tab_table
    echo
    {
      printf '项目\t说明\n'
      printf '按需服务\tMosh 随 SSH 启动，没有独立常驻服务\n'
      printf '保护项\tSSH 和防火墙只能查看，不能由总管禁用\n'
    } | render_tab_table
    return 0
  fi

  echo "server-kit 开机自启"
  echo
  print_autostart_group "开机启动" "${enabled_ids[@]}"
  print_autostart_group "开机启动（保护）" "${protected_ids[@]}"
  print_autostart_group "随 SSH 按需启动" "${on_demand_ids[@]}"
  print_autostart_group "未启用自启" "${disabled_ids[@]}"
  print_autostart_group "未安装" "${missing_ids[@]}"
  if ((${#ids[@]} == 0)); then
    echo "  无"
  fi
  echo "说明：Mosh 随 SSH 按需启动，没有独立常驻服务。"
  echo "SSH 和防火墙是保护项，只能查看，不能由总管禁用。"
}

confirm_autostart_disable() {
  local yes="$1"
  local answer=""

  [[ "${yes}" == "1" ]] && return 0
  if [[ ! -t 0 ]]; then
    fail "禁用开机自启需要加 --yes；隧道服务还需要 --force。"
    return 1
  fi
  read -r -p "只修改开机自启，不停止当前服务，是否继续？[y/N]: " answer
  case "${answer,,}" in
    y|yes) ;;
    *) echo "已取消。"; return 1 ;;
  esac
}

perform_autostart_action() {
  local action="$1"
  local id="$2"
  local force="$3"
  local unit=""

  if [[ "${id}" == "ssh" || "${id}" == "firewall" ]]; then
    fail "$(service_label "${id}") 是自启保护项，不能由总管修改。"
    return 1
  fi
  if [[ "${id}" == "mosh" ]]; then
    if service_is_configured "${id}"; then
      echo "跳过 Mosh：随系统 SSH 按需启动。"
    else
      echo "跳过未安装服务：mosh"
    fi
    return 0
  fi
  if [[ "${action}" == "disable" && "${id}" == "amneziawg" && "${force}" != "1" ]]; then
    fail "禁用 $(service_label "${id}") 自启可能导致重启后失去内网入口；确认公网入口可用后加 --force。"
    return 1
  fi
  unit="$(service_unit "${id}")"
  if ! service_is_configured "${id}" || ! unit_exists "${unit}"; then
    echo "跳过未安装服务：${id}"
    return 0
  fi
  "${SYSTEMCTL_BIN}" "${action}" "${unit}" >/dev/null
  if [[ "${action}" == "enable" ]]; then
    echo "✓ 已启用 $(service_label "${id}") 开机自启"
  else
    echo "✓ 已禁用 $(service_label "${id}") 开机自启"
  fi
  echo "  当前运行状态不变 · ${unit}"
}

run_autostart_action() {
  local action="$1"
  local requested="$2"
  shift 2
  local yes=0
  local force=0
  local option=""
  local id=""
  local failed=0
  local -a ids=()

  for option in "$@"; do
    case "${option}" in
      --yes) yes=1 ;;
      --force) force=1 ;;
      *) fail "未知选项：${option}"; return 1 ;;
    esac
  done
  [[ "${action}" != "disable" ]] || confirm_autostart_disable "${yes}" || return 1
  if [[ "${requested}" == "all" ]]; then
    ids=("${SERVICE_IDS[@]}")
    # 批量操作必须先完成所有危险项预检，避免只修改一半。
    if [[ "${action}" == "disable" && "${force}" != "1" ]]; then
      if service_is_configured amneziawg; then
        fail "批量禁用包含 $(service_label amneziawg)；确认重启后的备用入口后加 --force。"
        return 1
      fi
    fi
  else
    ids=("${requested}")
  fi
  for id in "${ids[@]}"; do
    if [[ "${requested}" == "all" && ( "${id}" == "ssh" || "${id}" == "firewall" ) ]]; then
      echo "跳过保护项：${id}"
      continue
    fi
    if ! perform_autostart_action "${action}" "${id}" "${force}"; then
      failed=1
    fi
  done
  return "${failed}"
}

show_logs() {
  local id="$1"
  local lines="${2:-80}"
  local unit=""

  [[ "${lines}" =~ ^[0-9]+$ ]] && (( 10#${lines} >= 1 && 10#${lines} <= 1000 )) || {
    fail "日志行数必须是 1–1000。"
    return
  }
  [[ "${id}" != "mosh" ]] || { fail "Mosh 是按需进程，请使用 moonsage-server mosh status 查看活动会话。"; return; }
  unit="$(service_unit "${id}")"
  unit_exists "${unit}" || { fail "服务未安装：${id}"; return; }
  "${JOURNALCTL_BIN}" -u "${unit}" -n "$((10#${lines}))" --no-pager
}

show_ports() {
  bash "${SECURITY_MANAGER}" refresh-ports --quiet
  [[ -r "${PORTS_PATH}" ]] || { fail "端口清单不存在：${PORTS_PATH}"; return 1; }

  echo "server-kit 端口清单"
  echo
  if use_compact_layout; then
    python3 "${PORT_FACTS_HELPER}" project show-compact --ports "${PORTS_PATH}"
  else
    python3 "${PORT_FACTS_HELPER}" project listener-rows --ports "${PORTS_PATH}" | render_tab_table
    echo
    echo "未托管监听"
    python3 "${PORT_FACTS_HELPER}" project unmanaged-rows --ports "${PORTS_PATH}" | render_tab_table
  fi
  echo
  printf '清单文件：%s\n' "${PORTS_PATH}"
}

run_audit() {
  local failed=0
  show_status all || failed=1
  echo
  bash "${SECURITY_MANAGER}" audit-ports || failed=1
  bash "${FIREWALL_MANAGER}" audit-runtime || failed=1
  bash "${FILE_MANAGER}" audit-public-ip || failed=1
  return "${failed}"
}

usage() {
  if ! use_compact_layout; then
    echo "MoonSage 服务总管"
    echo
    {
      printf '类别\t命令\t说明\n'
      printf '查看\tmoonsage-server manager\t查看全部服务\n'
      printf '查看\tmoonsage-server manager status [服务]\t查看指定服务\n'
      printf '查看\tmoonsage-server manager autostart [服务]\t查看开机自启\n'
      printf '查看\tmoonsage-server manager ports\t查看端口清单\n'
      printf '查看\tmoonsage-server manager audit\t执行综合审计\n'
      printf '防火墙\tmoonsage-server manager firewall-port list --json\t查看自定义端口\n'
      printf '防火墙\tmoonsage-server manager firewall-port open 端口 范围 协议 时长 --json\t开放端口\n'
      printf '防火墙\tmoonsage-server manager firewall-port close 端口 范围 协议 --json\t关闭端口\n'
      printf '端口\tmoonsage-server manager managed-port list --json\t查看可维护服务端口\n'
      printf '端口\tmoonsage-server manager managed-port plan 目标 端口 --json\t预览服务端口变更\n'
      printf 'SSH\tmoonsage-server manager ssh-key list --json\t查看公钥客户端\n'
      printf 'SSH\tmoonsage-server manager ssh-key preview --json\t从标准输入预览新公钥\n'
      printf 'SSH\tmoonsage-server manager ssh-key add|rename|delete 标识 --json\t添加、改名或删除公钥\n'
      printf '节点\tmoonsage-server manager network domains set 节点 JSON --json\t设置节点地址强制解析并刷新订阅\n'
      printf '节点\tmoonsage-server manager network domains set-address IP JSON --json\t设置任意 IP 强制解析并刷新订阅\n'
      printf '订阅\tmoonsage-server manager network subscription-rules status --json\t查看指定直连与 DNS 规则\n'
      printf '订阅\tmoonsage-server manager network subscription-rules set --json\t从标准输入 JSON 保存私有规则\n'
      printf 'wstunnel\tmoonsage-server manager network wstunnel status|enable|disable|configure|channels --json\tAWG UDP over TCP 隧道\n'
      printf 'frontdoor\tmoonsage-server manager network frontdoor status|configure|apply|disable --json\t公网前门（Reality 背后的本机网站，按路径分流）\n'
      printf '节点\tmoonsage-server manager network peer-ports status|set on|off --json\tAWG 设备之间不放行临时端口 49152-65535（拦截次数、最近被拦的连接）\n'
      printf '节点\tmoonsage-server manager network home-lan status|set --json\t在家直连：家里网络、节点的家里地址、在家时改解析的名字（set 从标准输入收整份）\n'
      printf 'wstunnel\tmoonsage-server manager transaction wstunnel_firewall status|preview|apply|confirm|rollback --json\twstunnel 公网放行事务\n'
      printf '自动化\tmoonsage-server manager snapshot\t输出只读 JSON 快照\n'
      printf '管理\tmoonsage-server manager start 服务|all\t启动服务\n'
      printf '管理\tmoonsage-server manager stop 服务|all\t停止服务\n'
      printf '管理\tmoonsage-server manager restart 服务|all\t重启服务\n'
      printf '日志\tmoonsage-server manager logs 服务 [行数]\t查看服务日志\n'
      printf '自启\tmoonsage-server manager enable-autostart 服务|all\t启用开机自启\n'
      printf '自启\tmoonsage-server manager disable-autostart 服务|all --yes\t禁用开机自启\n'
    } | render_tab_table
    echo
    {
      printf '项目\t内容\n'
      printf '服务名\tamneziawg、management、vless、clash、mosh、cert-renew、firewall、ssh\n'
      printf '批量确认\tstop/restart all 使用 --yes\n'
      printf '隧道保护\t中断当前隧道或禁用其自启需要 --force\n'
      printf '保护项\t总管不会启停系统 SSH 或防火墙\n'
    } | render_tab_table
    return 0
  fi
  cat <<EOF
MoonSage 服务总管

SSH 和防火墙是只读保护项。
批量操作不会启停 SSH 或防火墙。

查看：
  moonsage-server manager
  moonsage-server manager status [服务]
  moonsage-server manager autostart [服务]
  moonsage-server manager ports
  moonsage-server manager audit
  moonsage-server manager snapshot
  moonsage-server manager inventory 服务

管理：
  moonsage-server manager start 服务|all
  moonsage-server manager stop 服务|all
  moonsage-server manager restart 服务|all
  moonsage-server manager logs 服务 [行数]

自定义端口：
  moonsage-server manager firewall-port list --json
  moonsage-server manager firewall-port open 5201 public tcp 3600 --json
  moonsage-server manager firewall-port open 5201 amneziawg both permanent --json
  moonsage-server manager firewall-port close 5201 public tcp --json
  范围：public 或 amneziawg；协议：tcp、udp 或 both；时长：60–604800 秒或 permanent

服务端口维护：
  moonsage-server manager managed-port list --json
  moonsage-server manager managed-port plan clash 52542 --json
  moonsage-server manager managed-port change clash 52542 <预览版本> --json

SSH 公钥：
  moonsage-server manager ssh-key list --json
  moonsage-server manager ssh-key preview --json
  moonsage-server manager ssh-key add 暂存标识 --json
  moonsage-server manager ssh-key rename 公钥标识 --json
  moonsage-server manager ssh-key delete 公钥标识 --json

自启：
  moonsage-server manager enable-autostart 服务|all
  moonsage-server manager disable-autostart 服务|all --yes
  禁用 AWG 自启还需要 --force

服务名：
  amneziawg  management  vless  clash
  mosh  cert-renew  firewall  ssh

批量确认：
  moonsage-server manager stop all --yes
  moonsage-server manager restart all --yes

强制中断当前隧道：
  moonsage-server manager stop amneziawg --force
EOF
}

main() {
  local command="${1:-status}"
  local requested=""
  local id=""

  require_platform
  case "${command}" in
    status|list)
      requested="${2:-all}"
      id="$(normalize_id "${requested}")" || { fail "未知服务：${requested}"; exit 1; }
      show_status "${id}"
      ;;
    start|stop|restart)
      requested="${2:-}"
      [[ -n "${requested}" ]] || { fail "请指定服务名或 all。"; exit 1; }
      id="$(normalize_id "${requested}")" || { fail "未知服务：${requested}"; exit 1; }
      acquire_change_lock
      run_action "${command}" "${id}" "${@:3}"
      ;;
    autostart)
      requested="${2:-all}"
      id="$(normalize_id "${requested}")" || { fail "未知服务：${requested}"; exit 1; }
      show_autostart "${id}"
      ;;
    enable-autostart|disable-autostart)
      requested="${2:-}"
      [[ -n "${requested}" ]] || { fail "请指定服务名或 all。"; exit 1; }
      id="$(normalize_id "${requested}")" || { fail "未知服务：${requested}"; exit 1; }
      acquire_change_lock
      if [[ "${command}" == "enable-autostart" ]]; then
        run_autostart_action enable "${id}" "${@:3}"
      else
        run_autostart_action disable "${id}" "${@:3}"
      fi
      ;;
    logs)
      requested="${2:-}"
      [[ -n "${requested}" ]] || { fail "请指定服务名。"; exit 1; }
      id="$(normalize_id "${requested}")" || { fail "未知服务：${requested}"; exit 1; }
      [[ "${id}" != "all" ]] || { fail "logs 不支持 all。"; exit 1; }
      show_logs "${id}" "${3:-80}"
      ;;
    ports) show_ports ;;
    audit) run_audit ;;
    snapshot)
      [[ $# -le 2 && "${2:---json}" == "--json" ]] || {
        fail "snapshot 只支持可选参数 --json。"
        exit 1
      }
      show_snapshot_json
      ;;
    inventory)
      requested="${2:-}"
      [[ -n "${requested}" ]] || { fail "请指定服务名。"; exit 1; }
      id="$(normalize_id "${requested}")" || { fail "未知服务：${requested}"; exit 1; }
      [[ "${id}" != "all" ]] || { fail "inventory 不支持 all。"; exit 1; }
      [[ $# -le 3 && "${3:---json}" == "--json" ]] || {
        fail "inventory 只支持可选参数 --json。"
        exit 1
      }
      show_inventory_json "${id}"
      ;;
    firewall-port)
      case "${2:-}" in
        list)
          [[ $# -eq 3 && "${3:-}" == "--json" ]] || { fail "firewall-port list 参数不正确。"; exit 1; }
          manage_firewall_port_json list
          ;;
        open)
          [[ $# -eq 7 && "${7:-}" == "--json" ]] || { fail "firewall-port open 参数不正确。"; exit 1; }
          acquire_change_lock
          manage_firewall_port_json open "${3}" "${4}" "${5}" "${6}"
          ;;
        close)
          [[ $# -eq 6 && "${6:-}" == "--json" ]] || { fail "firewall-port close 参数不正确。"; exit 1; }
          acquire_change_lock
          manage_firewall_port_json close "${3}" "${4}" "${5}"
          ;;
        *) fail "firewall-port 动作未登记。"; exit 1 ;;
      esac
      ;;
    managed-port)
      case "${2:-}" in
        list)
          [[ $# -eq 3 && "${3:-}" == "--json" ]] || { fail "managed-port list 参数不正确。"; exit 1; }
          managed_ports_overview_json
          ;;
        plan)
          [[ $# -eq 5 && "${5:-}" == "--json" ]] || { fail "managed-port plan 参数不正确。"; exit 1; }
          managed_port_plan_json "${3}" "${4}"
          ;;
        change)
          [[ $# -eq 6 && "${6:-}" == "--json" ]] || { fail "managed-port change 参数不正确。"; exit 1; }
          acquire_change_lock
          change_managed_port_json "${3}" "${4}" "${5}"
          ;;
        *) fail "managed-port 动作未登记。"; exit 1 ;;
      esac
      ;;
    ssh-key)
      case "${2:-}" in
        list|preview)
          [[ $# -eq 3 && "${3:-}" == "--json" ]] || { fail "ssh-key ${2:-} 参数不正确。"; exit 1; }
          [[ "${2:-}" == "preview" ]] && acquire_change_lock
          manage_ssh_key_json "${2}"
          ;;
        add|rename|delete)
          [[ $# -eq 4 && "${4:-}" == "--json" ]] || { fail "ssh-key ${2:-} 参数不正确。"; exit 1; }
          acquire_change_lock
          manage_ssh_key_json "${2}" "${3}"
          ;;
        *) fail "ssh-key 动作未登记。"; exit 1 ;;
      esac
      ;;
    network)
      case "${2:-}" in
        public-endpoint)
          case "${3:-}" in
            status)
              [[ $# -eq 4 && "${4:-}" == "--json" ]] || { fail "稳定公网入口状态参数不正确。"; exit 1; }
              manage_public_endpoint_json status
              ;;
            transaction-status|apply|confirm|rollback)
              [[ $# -eq 4 && "${4:-}" == "--json" ]] || { fail "稳定公网入口事务参数不正确。"; exit 1; }
              acquire_change_lock
              manage_public_endpoint_json "${3}"
              ;;
            automatic-rollback)
              [[ $# -eq 4 && "${4:-}" == "--json" ]] || { fail "稳定公网入口自动回滚参数不正确。"; exit 1; }
              if IFS= read -r -t 0.05 _automatic_rollback_input; then
                fail "稳定公网入口自动回滚不接受标准输入。"
                exit 1
              fi
              acquire_change_lock
              manage_public_endpoint_json automatic-rollback
              ;;
            *) fail "稳定公网入口动作未登记。"; exit 1 ;;
          esac
          ;;
        duckdns)
          case "${3:-}" in
            status|update)
              [[ $# -eq 4 && "${4:-}" == "--json" ]] || { fail "动态 DNS ${3:-} 参数不正确。"; exit 1; }
              [[ "${3:-}" == "update" ]] && acquire_change_lock
              manage_duckdns_json "${3}"
              ;;
            refresh-subscriptions)
              [[ $# -eq 4 && "${4:-}" == "--json" ]] || { fail "动态 DNS ${3:-} 参数不正确。"; exit 1; }
              # 交它出来的 update 刚退出、锁可能还没放：最多等两分钟
              install -d -m 755 -- "$(dirname -- "${MANAGEMENT_LOCK_PATH}")"
              exec 9>"${MANAGEMENT_LOCK_PATH}"
              flock -w 120 9 || { fail "已有管理变更正在执行，下一分钟再试。"; exit 1; }
              export SERVER_KIT_CHANGE_LOCK_HELD=1
              manage_duckdns_json "${3}"
              ;;
            configure|disable|delete)
              [[ $# -eq 4 && "${4:-}" == "--json" ]] || { fail "动态 DNS ${3:-} 参数不正确。"; exit 1; }
              acquire_change_lock
              manage_duckdns_json "${3}"
              ;;
            *) fail "动态 DNS 动作未登记。"; exit 1 ;;
          esac
          ;;
        wstunnel)
          case "${3:-}" in
            status)
              [[ $# -eq 4 && "${4:-}" == "--json" ]] || { fail "wstunnel 状态参数不正确。"; exit 1; }
              manage_wstunnel_json status
              ;;
            enable|disable|configure|channels|firewall-restore)
              [[ $# -eq 4 && "${4:-}" == "--json" ]] || { fail "wstunnel ${3:-} 参数不正确。"; exit 1; }
              acquire_change_lock
              manage_wstunnel_json "${3}"
              ;;
            *) fail "wstunnel 动作未登记。"; exit 1 ;;
          esac
          ;;
        frontdoor)
          case "${3:-}" in
            status)
              [[ $# -eq 4 && "${4:-}" == "--json" ]] || { fail "公网前门状态参数不正确。"; exit 1; }
              manage_frontdoor_json status
              ;;
            configure|apply|disable)
              [[ $# -eq 4 && "${4:-}" == "--json" ]] || { fail "公网前门 ${3:-} 参数不正确。"; exit 1; }
              acquire_change_lock
              manage_frontdoor_json "${3}"
              ;;
            *) fail "公网前门动作未登记。"; exit 1 ;;
          esac
          ;;
        overview)
          [[ $# -eq 3 && "${3:-}" == "--json" ]] || { fail "network overview 参数不正确。"; exit 1; }
          show_network_overview_json
          ;;
        home-lan)
          case "${3:-}" in
            status)
              [[ $# -eq 4 && "${4:-}" == "--json" ]] || { fail "在家直连状态参数不正确。"; exit 1; }
              run_home_lan_helper status </dev/null
              ;;
            set)
              [[ $# -eq 4 && "${4:-}" == "--json" ]] || { fail "在家直连 set 参数不正确。"; exit 1; }
              acquire_change_lock
              change_home_lan_json
              ;;
            *) fail "在家直连动作未登记。"; exit 1 ;;
          esac
          ;;
        peer-ports)
          if [[ $# -eq 4 && "${3:-}" == "status" && "${4:-}" == "--json" ]]; then
            show_peer_ports_json
          elif [[ $# -eq 5 && "${3:-}" == "set" && "${5:-}" == "--json" ]]; then
            acquire_change_lock
            set_peer_ports_json "${4}"
          else
            fail "network peer-ports 参数不正确。"
            exit 1
          fi
          ;;
        node)
          if [[ "${3:-}" == "cleanup" ]]; then
            [[ ( $# -eq 4 && "${4}" == "--json" ) || ( $# -eq 5 && "${5}" == "--json" ) ]] || {
              fail "network node cleanup 参数不正确。"
              exit 1
            }
            acquire_change_lock 60   # 入网对账交出来的临时 unit 要等对账放锁
            if [[ $# -eq 5 ]]; then
              cleanup_removed_nodes_json "${4}"
            else
              cleanup_removed_nodes_json
            fi
          else
            acquire_change_lock
            if [[ "${4:-}" == "import" || "${4:-}" == "enroll" || "${4:-}" == "approve" || "${4:-}" == "rekey" ]]; then
              [[ $# -eq 8 && "${8:-}" == "--json" ]] || { fail "network node ${4:-} 参数不正确。"; exit 1; }
              change_network_node_json "${3}" "${4}" "${5}" "${6}" "${7}"
            elif [[ $# -ge 6 && $# -le 7 && "${6:-}" == "--json" || $# -eq 7 && "${7:-}" == "--json" ]]; then
              if [[ "${6:-}" == "--json" ]]; then
              change_network_node_json "${3}" "${4}" "${5}" ""
              else
                change_network_node_json "${3}" "${4}" "${5}" "${6}"
              fi
            else
              fail "network node 参数不正确。"
              exit 1
            fi
          fi
          ;;
        domains)
          [[ $# -eq 6 && "${3:-}" =~ ^(set|set-address)$ && "${6:-}" == "--json" ]] || { fail "network domains 参数不正确。"; exit 1; }
          acquire_change_lock
          if [[ "${3}" == "set" ]]; then
            change_node_domains_json "${4}" "${5}" node
          else
            change_node_domains_json "${4}" "${5}" address
          fi
          ;;
        enrollment)
          case "${3:-}" in
            context)
              [[ $# -eq 4 && "${4:-}" == "--json" ]] || { fail "network enrollment context 参数不正确。"; exit 1; }
              show_enrollment_context_json
              ;;
            overview|reconcile)
              [[ $# -eq 4 && "${4:-}" == "--json" ]] || { fail "network enrollment ${3:-} 参数不正确。"; exit 1; }
              [[ "${3:-}" == "reconcile" ]] && acquire_change_lock
              manage_enrollments_json "${3}"
              ;;
            *) fail "network enrollment 动作未登记。"; exit 1 ;;
          esac
          ;;
        permission)
          acquire_change_lock
          if [[ $# -eq 5 && "${3:-}" == "batch" && "${5:-}" == "--json" ]]; then
            add_network_permissions_json "${4}"
          elif [[ $# -eq 6 && "${3:-}" == "allow" && "${6:-}" == "--json" ]]; then
            change_network_permission_json allow "${4}" "${5}"
          elif [[ $# -eq 8 && "${3:-}" == "allow" && "${8:-}" == "--json" ]]; then
            change_network_permission_json allow "${4}" "${5}" "${6}" "${7}"
          elif [[ $# -eq 6 && "${3:-}" == "deny" && "${6:-}" == "--json" ]]; then
            change_network_permission_json deny "${4}" "${5}"
          elif [[ $# -eq 8 && "${3:-}" == "deny" && "${8:-}" == "--json" ]]; then
            change_network_permission_json deny "${4}" "${5}" "${6}" "${7}"
          else
            fail "network permission 参数不正确。"
            exit 1
          fi
          ;;
        subscriptions)
          acquire_change_lock
          if [[ $# -eq 4 && "${3:-}" == "sync" && "${4:-}" == "--json" ]]; then
            sync_network_subscriptions_json
          elif [[ $# -eq 5 && "${3:-}" == "rotate" && "${5:-}" == "--json" ]]; then
            rotate_network_subscription_json "${4}"
          elif [[ $# -eq 6 && "${3:-}" == "set-state" && "${6:-}" == "--json" ]]; then
            set_network_subscription_state_json "${4}" "${5}"
          else
            fail "network subscriptions 参数不正确。"
            exit 1
          fi
          ;;
        subscription-rules)
          [[ $# -eq 4 && "${4:-}" == "--json" ]] || { fail "network subscription-rules 参数不正确。"; exit 1; }
          case "${3:-}" in
            status) show_subscription_rules_json ;;
            set) acquire_change_lock; set_subscription_rules_json ;;
            *) fail "订阅规则动作未登记。"; exit 1 ;;
          esac
          ;;
        proxy)
          if [[ $# -eq 4 && "${3:-}" == "overview" && "${4:-}" == "--json" ]]; then
            show_proxy_resources_json
          elif [[ $# -eq 4 && "${3:-}" == "update" && "${4:-}" == "--json" ]]; then
            acquire_change_lock
            update_proxy_resources_json
          elif [[ $# -eq 4 && "${3:-}" == "test" && "${4:-}" == "--json" ]]; then
            test_proxy_resources_json
          else
            fail "network proxy 参数不正确。"
            exit 1
          fi
          ;;
        *) fail "network 动作未登记。"; exit 1 ;;
      esac
      ;;
    deploy)
      acquire_change_lock
      case "${2:-}" in
        vless)
          [[ $# -eq 5 && "${5:-}" == "--json" ]] || { fail "deploy vless 参数不正确。"; exit 1; }
          deploy_service_json vless "${3}" "${4}"
          ;;
        clash)
          [[ $# -eq 4 && "${4:-}" == "--json" ]] || { fail "deploy clash 参数不正确。"; exit 1; }
          deploy_service_json clash "${3}"
          ;;
        mosh)
          [[ $# -eq 3 && "${3:-}" == "--json" ]] || { fail "deploy mosh 参数不正确。"; exit 1; }
          deploy_service_json mosh
          ;;
        *) fail "部署服务未登记。"; exit 1 ;;
      esac
      ;;
    reveal)
      [[ $# -eq 5 && "${2:-}" == "clash" && "${3:-}" =~ ^(subscription-link|subscription-qr|airport-link|exit-config|offline-profile)$ && "${5:-}" == "--json" ]] || {
        fail "reveal 参数不受支持。"
        exit 1
      }
      show_secret_resources_json "${2}" "${3}" "${4}"
      ;;
    transaction)
      [[ $# -eq 4 && ( "${2:-}" == "ssh_auth" || "${2:-}" == "ssh_listener" || "${2:-}" == "firewall" || "${2:-}" == "wstunnel_firewall" ) && \
        ( "${3:-}" == "status" || "${3:-}" == "preview" || "${3:-}" == "apply" || "${3:-}" == "confirm" || "${3:-}" == "rollback" || ( "${2:-}" == "wstunnel_firewall" && "${3:-}" == "automatic-rollback" ) ) && \
        "${4:-}" == "--json" ]] || {
        fail "transaction 参数不正确。"
        exit 1
      }
      if [[ "${2}" == "wstunnel_firewall" || "${3:-}" != "status" ]]; then acquire_change_lock; fi
      if [[ "${2}" == "wstunnel_firewall" ]]; then
        show_wstunnel_firewall_transaction_json "${3}"
      else
        show_transaction_json "${2}" "${3}"
      fi
      ;;
    backup)
      case "${2:-}" in
        list|create)
          [[ $# -le 3 && "${3:---json}" == "--json" ]] || { fail "备份参数不正确。"; exit 1; }
          if [[ "${2:-}" == "create" ]]; then acquire_change_lock; fi
          run_backup_json "${2}"
          ;;
        verify|delete|preview-restore|restore-apply)
          [[ $# -eq 4 && "${4:-}" == "--json" ]] || { fail "备份参数不正确。"; exit 1; }
          if [[ "${2:-}" == "restore-apply" || "${2:-}" == "delete" ]]; then acquire_change_lock; fi
          run_backup_json "${2}" "${3}"
          ;;
        restore-status|restore-confirm)
          [[ $# -eq 3 && "${3:-}" == "--json" ]] || { fail "恢复事务参数不正确。"; exit 1; }
          if [[ "${2:-}" == "restore-confirm" ]]; then acquire_change_lock; fi
          run_backup_json "${2}"
          ;;
        restore-rollback)
          acquire_change_lock
          if [[ $# -eq 3 && "${3:-}" == "--json" ]]; then
            run_backup_json "${2}"
          elif [[ $# -eq 4 && "${3:-}" == "--automatic" && "${4:-}" == "--json" ]]; then
            run_backup_json "${2}" "" 1
          else
            fail "恢复回滚参数不正确。"
            exit 1
          fi
          ;;
        *) fail "备份动作未登记。"; exit 1 ;;
      esac
      ;;
    help|-h|--help) usage ;;
    *) usage; exit 1 ;;
  esac
}

if [[ "${BASH_SOURCE[0]}" == "$0" ]]; then
  main "$@"
fi
