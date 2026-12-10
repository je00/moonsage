#!/usr/bin/env bash
# X17 第一段（审查低 3、低 4，主线 11-19）：xray 里的挡法要跟着两件事重写。
# - 恢复备份、回滚恢复：备份里可能是 X17 以前的 xray 配置（通用客户端没 email、没有挡法）。恢复、回滚以后先
#   refresh-domains（受限 VLESS 的规则）再 relay-refresh（MID 和转发身份的挡法）；没有 xray 配置不动；失败只警告，恢复照常成功。
# - 公网 IP 变了的订阅刷新（network duckdns refresh-subscriptions）：refresh-clash 里的 relay-refresh 已经把 MID 和转发
#   身份的挡法换成新地址，受限 VLESS 的要再 refresh-domains；失败只警告，订阅刷新照常算成。
# 标准输出只留 JSON。备份模块、vless、file manager、duckdns 模块都是假件。
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
REPO_DIR="$(cd "${SCRIPT_DIR}/.." && pwd)"
MANAGER="${REPO_DIR}/server-kit-manager.sh"
test_dir="$(mktemp -d)"
trap 'rm -rf -- "${test_dir}"' EXIT

fail() { echo "失败：$1" >&2; exit 1; }

mkdir -p "${test_dir}/bin"
printf '#!/usr/bin/env bash\nexit 0\n' >"${test_dir}/bin/flock"
chmod +x "${test_dir}/bin/flock"

fake_backup="${test_dir}/backup.py"
cat >"${fake_backup}" <<'PYTHON'
#!/usr/bin/env python3
import json
import os
import sys

operation = sys.argv[1]
state_path = os.environ["FAKE_RESTORE_STATE"]
with open(os.environ["FAKE_CALLS"], "a", encoding="utf-8") as log:
    log.write(f"backup {operation}\n")
if operation == "restore-touches-awg":
    print(json.dumps({"schema_version": 1, "ok": True, "result": {"touches_awg": False}}))
    raise SystemExit(0)
if operation == "restore-apply":
    sys.stdin.buffer.readline(1025)
    open(state_path, "w", encoding="utf-8").write("pending")
    state = "pending"
elif operation == "restore-rollback":
    try: os.unlink(state_path)
    except FileNotFoundError: pass
    state = "idle"
else:
    raise SystemExit(2)
result = {"schema_version": 1, "state": state, "backup_id": "", "expires_at": "", "remaining_seconds": 0,
          "rollback_seconds": 300, "changed_count": 0, "categories": [], "verifications": [],
          "writes_enabled": True, "last_outcome": ""}
json.dump({"schema_version": 1, "ok": True, "result": result}, sys.stdout, separators=(",", ":"))
print()
PYTHON

# 假的 debian_vless_manager.sh、debian_file_manager.sh：记下调用，往标准输出打一行（不许混进 manager 的 JSON）
for name in vless file; do
  cat >"${test_dir}/${name}.sh" <<BASH
#!/usr/bin/env bash
printf '${name} %s\n' "\$*" >>"\${FAKE_CALLS}"
echo "${name} 的输出"
[[ "\${FAKE_FAIL:-}" != "${name} \$1" ]]
BASH
done

fake_duckdns="${test_dir}/duckdns.py"
cat >"${fake_duckdns}" <<'PYTHON'
#!/usr/bin/env python3
import os
import sys
with open(os.environ["FAKE_CALLS"], "a", encoding="utf-8") as log:
    log.write(f"duckdns {sys.argv[1]}\n")
PYTHON

session="$(printf 'c%.0s' {1..64})"
request() {
  printf '{"passphrase":"测试恢复口令-长度超过十六个字符","session_id":"%s","actor":"owner"}\n' "${session}"
}

environment=(
  PATH="${test_dir}/bin:${PATH}" SERVER_KIT_TESTING=1 SERVER_KIT_HIGH_RISK_WRITES=1
  BACKUP_HELPER="${fake_backup}" BACKUP_DIR="${test_dir}/backups" AWG_MANAGER=/bin/false
  VLESS_MANAGER="${test_dir}/vless.sh" FILE_MANAGER="${test_dir}/file.sh" DUCKDNS_HELPER="${fake_duckdns}"
  BACKUP_CONTEXT_PATH="${test_dir}/contexts/backup_restore.json" SECURITY_CONTEXT_DIR="${test_dir}/contexts"
  MANAGEMENT_LOCK_PATH="${test_dir}/management-change.lock" FAKE_RESTORE_STATE="${test_dir}/restore.state"
  FAKE_CALLS="${test_dir}/calls" XRAY_CONFIG_PATH="${test_dir}/xray.json"
  CLASH_CONFIG="${test_dir}/clash-config.json" CLASH_IP_REFRESH_PENDING="${test_dir}/ip-refresh.pending"
  DUCKDNS_STATE_PATH="${test_dir}/duckdns-state.json" FILE_DATA_DIR="${test_dir}/data"
)

# $1 情况名；$2 动作（apply、rollback、ip-refresh）；$3 有没有 xray 配置（yes/no）；$4 哪个假件失败（空就是都成）；$5 期望的调用
check() {
  local name="$1" step="$2" xray="$3" failing="$4" expected="$5"
  local output="" status=0
  rm -f -- "${test_dir}/calls" "${test_dir}/restore.state" "${test_dir}/stderr" "${test_dir}/xray.json"
  [[ "${xray}" != yes ]] || echo '{}' >"${test_dir}/xray.json"
  case "${step}" in
    apply) output="$(request | env "${environment[@]}" FAKE_FAIL="${failing}" SERVER_KIT_CONTROL=1 bash "${MANAGER}" \
                       backup restore-apply backup-20260808T120000Z-abcdef12 --json 2>"${test_dir}/stderr")" || status=$? ;;
    rollback)
      echo pending >"${test_dir}/restore.state"
      output="$(request | env "${environment[@]}" FAKE_FAIL="${failing}" SERVER_KIT_CONTROL=1 bash "${MANAGER}" \
                  backup restore-rollback --json 2>"${test_dir}/stderr")" || status=$? ;;
    ip-refresh)
      echo '{}' >"${test_dir}/clash-config.json"; : >"${test_dir}/ip-refresh.pending"
      echo '{"last_ipv4":"203.0.113.7"}' >"${test_dir}/duckdns-state.json"
      output="$(env "${environment[@]}" FAKE_FAIL="${failing}" bash "${MANAGER}" network duckdns refresh-subscriptions \
                  --json </dev/null 2>"${test_dir}/stderr")" || status=$? ;;
  esac
  [[ "${status}" == 0 ]] || fail "${name}：manager 退出码 ${status}：$(cat "${test_dir}/stderr")"
  OUTPUT="${output}" python3 -c 'import json, os; json.loads(os.environ["OUTPUT"])' \
    || fail "${name}：标准输出不是一份 JSON：${output}"
  local got=""
  got="$(grep -v '^backup restore-apply$\|^backup restore-rollback$\|^backup restore-touches-awg$' "${test_dir}/calls" || true)"
  [[ "${got}" == "${expected}" ]] || fail "${name}：调用不对，要 [${expected}]，实际 [${got}]"
  LAST_OUTPUT="${output}"
  echo "  ${name}：通过"
}

both=$'vless refresh-domains\nvless relay-refresh'
check "恢复以后先 refresh-domains 再 relay-refresh" apply yes "" "${both}"
check "回滚以后一样" rollback yes "" "${both}"
check "没有 xray 配置：不动" apply no "" ""
check "refresh-domains 失败：照样 relay-refresh，恢复照常成功" apply yes "vless refresh-domains" "${both}"
grep -q '警告：恢复后没能照现在的代码重写 Xray 的挡法' "${test_dir}/stderr" || fail "刷新失败时没打警告"

ip_calls=$'file refresh-clash\nduckdns refresh-verify\nvless refresh-domains'
check "IP 变了：订阅刷新以后 refresh-domains" ip-refresh yes "" "${ip_calls}"
grep -q '"refreshed":true' <<<"${LAST_OUTPUT}" || fail "IP 变化的订阅刷新没报 refreshed：${LAST_OUTPUT}"
check "IP 变了、没有 xray 配置：不动 VLESS" ip-refresh no "" $'file refresh-clash\nduckdns refresh-verify'
check "IP 变了、refresh-domains 失败：订阅刷新照常算成" ip-refresh yes "vless refresh-domains" "${ip_calls}"
grep -q '警告：受限 VLESS 客户端的挡法没能换成新地址' "${test_dir}/stderr" || fail "IP 变化后刷新失败时没打警告"
grep -q '"refreshed":true' <<<"${LAST_OUTPUT}" || fail "refresh-domains 失败时订阅刷新没算成：${LAST_OUTPUT}"

echo "通过：恢复、回滚、公网 IP 变化以后照现在的代码重写 Xray 的挡法，失败只警告。"
