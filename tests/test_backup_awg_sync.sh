#!/usr/bin/env bash
# 备份恢复、回滚改到 AWG 以后，server-kit-manager.sh 照恢复后的策略重装规则、清连接（X10，主线 11-19）：
# - restore-apply、restore-rollback（手动的、定时器自动的）改到 AWG 的登记、规则或访问策略，就调 amneziawg-setup.sh restore-sync；
#   没改到不调。回滚要在回滚之前查（回滚以后事务没了）。查不出来也调（照当前策略重装、清一遍，多做无害）。
# - restore-sync 的输出不进标准输出（那里只留 JSON），它失败了恢复照常成功、只打警告。
# 备份模块和 amneziawg-setup.sh 都是假件；真件的「改没改到 AWG」见 tests/test_awg_revoke.py 的 RestoreTests。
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
touches = os.environ["FAKE_TOUCHES"]
log = open(os.environ["FAKE_CALLS"], "a", encoding="utf-8")
log.write(f"backup {operation}\n")
log.close()
if operation == "restore-touches-awg":
    if touches == "error":
        raise SystemExit(1)
    value = os.path.exists(state_path) and touches == "yes"   # 只看待确认的事务：回滚以后再查就是 False
    print(json.dumps({"schema_version": 1, "ok": True, "result": {"touches_awg": value}}))
    raise SystemExit(0)
if operation == "restore-apply":
    raw = sys.stdin.buffer.readline(1025)   # 照真件读走口令，不然 manager 那头的 printf 会吃 SIGPIPE
    if not raw.endswith(b"\n"):
        raise SystemExit(1)
    open(state_path, "w", encoding="utf-8").write("pending")
    state, outcome = "pending", ""
elif operation == "restore-rollback":
    try: os.unlink(state_path)
    except FileNotFoundError: pass
    state, outcome = "idle", "rolled_back"
else:
    raise SystemExit(2)
result = {
    "schema_version": 1, "state": state,
    "backup_id": "backup-20260808T120000Z-abcdef12" if state == "pending" else "",
    "expires_at": "2026-08-08T12:05:00+00:00" if state == "pending" else "",
    "remaining_seconds": 300 if state == "pending" else 0,
    "rollback_seconds": 300, "changed_count": 1 if state == "pending" else 0,
    "categories": ["amneziawg"] if state == "pending" else [],
    "verifications": [], "writes_enabled": True, "last_outcome": outcome,
}
json.dump({"schema_version": 1, "ok": True, "result": result}, sys.stdout, separators=(",", ":"))
print()
PYTHON

# 假的 amneziawg-setup.sh：记下调用，往标准输出打一行（不许混进 manager 的 JSON），按 FAKE_AWG_EXIT 退出
fake_awg="${test_dir}/awg.sh"
cat >"${fake_awg}" <<'BASH'
#!/usr/bin/env bash
printf 'awg %s\n' "$*" >>"${FAKE_CALLS}"
echo "已按当前访问策略重新装上 AWG 防火墙规则"
exit "${FAKE_AWG_EXIT:-0}"
BASH

session="$(printf 'c%.0s' {1..64})"
request() {
  printf '{"passphrase":"测试恢复口令-长度超过十六个字符","session_id":"%s","actor":"owner"}\n' "${session}"
}

# $1 情况名；$2 FAKE_TOUCHES；$3 FAKE_AWG_EXIT；$4 apply / rollback / automatic；$5 期望的调用（换行分开）
check() {
  local name="$1" touches="$2" awg_exit="$3" step="$4" expected="$5"
  local output="" status=0
  rm -f -- "${test_dir}/calls" "${test_dir}/restore.state" "${test_dir}/stderr"
  local -a environment=(
    PATH="${test_dir}/bin:${PATH}" SERVER_KIT_TESTING=1 SERVER_KIT_HIGH_RISK_WRITES=1
    BACKUP_HELPER="${fake_backup}" BACKUP_DIR="${test_dir}/backups" AWG_MANAGER="${fake_awg}"
    BACKUP_CONTEXT_PATH="${test_dir}/contexts/backup_restore.json" SECURITY_CONTEXT_DIR="${test_dir}/contexts"
    MANAGEMENT_LOCK_PATH="${test_dir}/management-change.lock" FAKE_RESTORE_STATE="${test_dir}/restore.state"
    FAKE_TOUCHES="${touches}" FAKE_AWG_EXIT="${awg_exit}" FAKE_CALLS="${test_dir}/calls"
  )
  if [[ "${step}" != apply ]]; then
    echo pending >"${test_dir}/restore.state"
  fi
  case "${step}" in
    apply) output="$(request | env "${environment[@]}" SERVER_KIT_CONTROL=1 bash "${MANAGER}" backup restore-apply \
                       backup-20260808T120000Z-abcdef12 --json 2>"${test_dir}/stderr")" || status=$? ;;
    rollback) output="$(request | env "${environment[@]}" SERVER_KIT_CONTROL=1 bash "${MANAGER}" backup restore-rollback \
                          --json 2>"${test_dir}/stderr")" || status=$? ;;
    automatic) output="$(env "${environment[@]}" bash "${MANAGER}" backup restore-rollback --automatic --json \
                           </dev/null 2>"${test_dir}/stderr")" || status=$? ;;
  esac
  [[ "${status}" == 0 ]] || fail "${name}：manager 退出码 ${status}：$(cat "${test_dir}/stderr")"
  OUTPUT="${output}" python3 -c 'import json, os; assert json.loads(os.environ["OUTPUT"])["ok"] is True' \
    || fail "${name}：标准输出不是一份 JSON：${output}"
  local got=""
  got="$(grep -v '^backup restore-apply$\|^backup restore-rollback$' "${test_dir}/calls" || true)"
  [[ "${got}" == "${expected}" ]] || fail "${name}：调用不对，要 [${expected}]，实际 [${got}]"
  echo "  ${name}：通过"
}

touched=$'backup restore-touches-awg\nawg restore-sync'
untouched='backup restore-touches-awg'
check "恢复改到 AWG：重装规则、清连接" yes 0 apply "${touched}"
check "恢复没改到 AWG：不动" no 0 apply "${untouched}"
check "手动回滚改到 AWG 的恢复：回滚前查、回滚后重装再清" yes 0 rollback "${touched}"
check "定时器自动回滚：一样" yes 0 automatic "${touched}"
check "回滚没改到 AWG 的恢复：不动" no 0 rollback "${untouched}"
check "查不出改没改到：照样重装、清一遍" error 0 apply "${touched}"
check "restore-sync 失败：恢复照常成功" yes 1 apply "${touched}"
grep -q '警告：恢复后照恢复的登记和策略重配 AWG' "${test_dir}/stderr" || fail "restore-sync 失败时没打警告"

echo "通过：恢复、回滚改到 AWG 时照恢复后的登记和策略重配 AWG 再清连接，没改到不动，失败不挡恢复。"
