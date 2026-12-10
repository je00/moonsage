#!/usr/bin/env bash
# X19：debian_vless_manager.sh apply 提交现行策略成功以后，把这次删掉的客户端记进待收拾清单（X16 那份，manager 当场
# 排空、入网对账到点排空）；apply 没成的一律不记（清单排空时还在现行策略里的名字会被当成现有设备、不清就销掉）。
# 清单写不进只警告、照样成功（和删 AWG 一样，说怎么补记）。命令行 apply 拿管理变更锁，manager 拿着锁调它时不再拿。
# 命令行停用、启用照旧等下一次 relay-refresh 撤、加 MID 和转发身份，apply 提示一句。

set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
REPO_DIR="$(cd "${SCRIPT_DIR}/.." && pwd)"
# shellcheck disable=SC1090
source "${REPO_DIR}/debian_vless_manager.sh"

fail() {
  echo "失败：$1"
  exit 1
}

test_dir="$(mktemp -d)"
trap 'rm -rf -- "${test_dir}"' EXIT

CONFIG_DIR="${test_dir}/xray"
CONFIG_PATH="${CONFIG_DIR}/config.json"
SERVER_KIT_DIR="${test_dir}/server-kit"
VLESS_ACCESS_PATH="${SERVER_KIT_DIR}/vless-access.json"
VLESS_ACCESS_PENDING_PATH="${SERVER_KIT_DIR}/vless-access.pending.json"
NODE_DOMAINS_PATH="${SERVER_KIT_DIR}/node-domains.json"
VLESS_ACCESS_AUDIT_PATH="${test_dir}/log/vless-access.log"
AWG_PEER_DB="${test_dir}/amneziawg/peers.tsv"
AWG_STATE_FILE="${test_dir}/amneziawg/manager.conf"
NODE_CLEANUP_PATH="${test_dir}/amneziawg/node-cleanup.json"
MANAGEMENT_LOCK_PATH="${test_dir}/management-change.lock"
PUBLIC_SSH_VERIFIED_PATH="${SERVER_KIT_DIR}/run/verified"
VLESS_SKIP_SSH_GATE=1
XRAY_BIN="${test_dir}/xray-bin"
unset SERVER_KIT_CHANGE_LOCK_HELD

mkdir -p "${CONFIG_DIR}" "${SERVER_KIT_DIR}" "$(dirname "${AWG_PEER_DB}")"
printf 'office-pc\t10.20.0.101\n' > "${AWG_PEER_DB}"
printf 'AWG_SERVER_IP=10.20.0.1\n' > "${AWG_STATE_FILE}"
printf '{"version":1,"nodes":{}}\n' > "${NODE_DOMAINS_PATH}"
cat > "${CONFIG_PATH}" <<'JSON'
{
  "inbounds": [{"tag": "vless-public", "protocol": "vless", "settings": {"clients": [
    {"id": "11111111-1111-4111-8111-111111111111", "email": "generic", "flow": "xtls-rprx-vision"}]}}],
  "outbounds": [{"tag": "direct", "protocol": "freedom"}, {"tag": "block", "protocol": "blackhole"}],
  "routing": {"rules": []}
}
JSON
cat > "${XRAY_BIN}" <<'EOF'
#!/usr/bin/env bash
[[ ! -e "${XRAY_TEST_FAIL_FLAG}" ]] || exit 1
python3 -m json.tool "${@: -1}" >/dev/null
EOF
chmod 700 "${XRAY_BIN}"
export XRAY_TEST_FAIL_FLAG="${test_dir}/xray-test-fails"

restart_fail_flag="${test_dir}/restart-fails"
TEST_SERVICE_USER="$(id -un)"
systemctl() {
  case "${1:-}" in
    show) echo "${TEST_SERVICE_USER}" ;;
    restart) [[ ! -e "${restart_fail_flag}" ]] ;;
    *) return 0 ;;
  esac
}
require_root() { return 0; }
check_debian() { return 0; }

listed() {   # $1 名字：在待收拾清单里
  python3 "${REPO_DIR}/lib/server_kit_node_cleanup.py" has --state "${NODE_CLEANUP_PATH}" --name "$1"
}

vless_access_helper client-add kept-phone --uuid 22222222-2222-4222-8222-222222222222 >/dev/null
vless_access_helper client-add gone-phone --uuid 33333333-3333-4333-8333-333333333333 >/dev/null
vless_access_helper client-add parked-phone --uuid 44444444-4444-4444-8444-444444444444 >/dev/null
vless_access_helper client-disable parked-phone >/dev/null
( main apply >/dev/null ) || fail "建三个客户端的 apply 失败"
[[ ! -e "${NODE_CLEANUP_PATH}" ]] || fail "没删客户端也记了待收拾清单"

# 只改放行：什么都不记
vless_access_helper allow kept-phone office-pc 22 tcp >/dev/null
( main apply >/dev/null ) || fail "改放行的 apply 失败"
[[ ! -e "${NODE_CLEANUP_PATH}" ]] || fail "只改放行也记了待收拾清单"

# apply 没成（xray -test 不过、重启失败、提交失败）：删掉的不记，候选留着
for failure in xray-test restart commit; do
  vless_access_helper client-remove gone-phone >/dev/null
  case "${failure}" in
    xray-test) touch "${XRAY_TEST_FAIL_FLAG}"; ( main apply >/dev/null 2>&1 ) && fail "xray -test 不过时 apply 报了成功" ;;
    restart) touch "${restart_fail_flag}"; ( main apply >/dev/null 2>&1 ) && fail "重启失败时 apply 报了成功" ;;
    commit)
      if (
        eval "original_$(declare -f vless_access_helper)"
        vless_access_helper() { [[ "$1" != commit ]] || return 1; original_vless_access_helper "$@"; }
        main apply >/dev/null 2>&1
      ); then fail "提交失败时 apply 报了成功"; fi
      ;;
  esac
  rm -f -- "${XRAY_TEST_FAIL_FLAG}" "${restart_fail_flag}"
  [[ ! -e "${NODE_CLEANUP_PATH}" ]] || ! listed gone-phone || fail "${failure} 失败、没删成也把 gone-phone 记进了清单"
  rm -f -- "${VLESS_ACCESS_PENDING_PATH}"
done

# 删成了：删掉的（启用的、停用的都算）记进清单，留着的不记；改动和删除一起提交也照记
vless_access_helper client-remove gone-phone >/dev/null
vless_access_helper client-remove parked-phone >/dev/null
vless_access_helper allow kept-phone office-pc 443 tcp >/dev/null
( main apply >/dev/null 2>"${test_dir}/apply.err" ) || fail "删客户端的 apply 失败：$(cat "${test_dir}/apply.err")"
listed gone-phone || fail "删掉的 gone-phone 没记进待收拾清单"
listed parked-phone || fail "删掉的停用客户端 parked-phone 没记进待收拾清单"
! listed kept-phone || fail "留着的 kept-phone 也记进了清单"
python3 - "${VLESS_ACCESS_PATH}" <<'PYTHON' || fail "删成了现行策略里还有删掉的"
import json, sys
assert set(json.load(open(sys.argv[1]))["clients"]) == {"kept-phone"}
PYTHON

# 清单写不进：apply 照样成（客户端当场撤掉了），警告里说怎么补记
vless_access_helper client-add short-phone --uuid 55555555-5555-4555-8555-555555555555 >/dev/null
( main apply >/dev/null ) || fail "建 short-phone 失败"
vless_access_helper client-remove short-phone >/dev/null
( NODE_CLEANUP_PATH="/dev/null/x19/node-cleanup.json" main apply >/dev/null 2>"${test_dir}/apply.err" ) ||
  fail "清单写不进时 apply 报了失败"
grep -q 'network node cleanup short-phone --json' "${test_dir}/apply.err" ||
  fail "清单写不进时没说怎么补记：$(cat "${test_dir}/apply.err")"
python3 - "${VLESS_ACCESS_PATH}" <<'PYTHON' || fail "清单写不进时把删除退回了"
import json, sys
assert "short-phone" not in json.load(open(sys.argv[1]))["clients"]
PYTHON

# 审查低 4：一次删两个、清单只放得下一个（mark 一个一个记，记到一半失败）：只报真没记上的那个
vless_access_helper client-add aa-phone --uuid 77777777-7777-4777-8777-777777777771 >/dev/null
vless_access_helper client-add zz-phone --uuid 77777777-7777-4777-8777-777777777772 >/dev/null
( main apply >/dev/null ) || fail "建 aa-phone、zz-phone 失败"
python3 - "${NODE_CLEANUP_PATH}" <<'PYTHON'
import json, sys
names = json.load(open(sys.argv[1]))["names"]
for index in range(255 - len(names)):
    names[f"filler-{index}"] = {"attempts": 0, "next_epoch": 0}
json.dump({"schema_version": 1, "names": names}, open(sys.argv[1], "w"))
PYTHON
vless_access_helper client-remove aa-phone >/dev/null
vless_access_helper client-remove zz-phone >/dev/null
( main apply >/dev/null 2>"${test_dir}/apply.err" ) || fail "清单记一半时 apply 报了失败"
listed aa-phone && ! listed zz-phone || fail "清单该只记上 aa-phone"
grep -q 'zz-phone 已删除，但没记进待收拾清单' "${test_dir}/apply.err" || fail "没记上的 zz-phone 没警告：$(cat "${test_dir}/apply.err")"
! grep -q 'aa-phone 已删除，但没记进' "${test_dir}/apply.err" || fail "记上了的 aa-phone 也报成没记上"
rm -f -- "${NODE_CLEANUP_PATH}"

# 审查低 6：apply 算完删了谁以后、提交之前，别人（写候选的命令不拿锁）又从候选里删了 race-phone：这次提交、渲染、
# 记清单的都是 apply 开始时那份快照（race-phone 还在现行策略和 xray 里），后来的改动留在候选里；再 apply 一次，
# race-phone 照样记进清单
vless_access_helper client-add x-phone --uuid 88888888-8888-4888-8888-888888888881 >/dev/null
vless_access_helper client-add race-phone --uuid 88888888-8888-4888-8888-888888888882 >/dev/null
( main apply >/dev/null ) || fail "建 x-phone、race-phone 失败"
vless_access_helper client-remove x-phone >/dev/null
real_pending="${VLESS_ACCESS_PENDING_PATH}"
if ! (
  eval "original_$(declare -f vless_access_helper)"
  vless_access_helper() {
    if [[ "$1" == render ]]; then
      python3 - "${real_pending}" <<'PYTHON'
import json, sys
policy = json.load(open(sys.argv[1]))
del policy["clients"]["race-phone"]
json.dump(policy, open(sys.argv[1], "w"))
PYTHON
    fi
    original_vless_access_helper "$@"
  }
  main apply >/dev/null 2>"${test_dir}/apply.err"
); then fail "候选中途被改时 apply 报了失败：$(cat "${test_dir}/apply.err")"; fi
listed x-phone || fail "候选中途被改时，快照里删的 x-phone 没记进清单"
! listed race-phone || fail "候选中途被改时，还没提交的 race-phone 就记进了清单"
python3 - "${VLESS_ACCESS_PATH}" "${CONFIG_PATH}" "${real_pending}" <<'PYTHON' ||
import json, sys
active = json.load(open(sys.argv[1]))["clients"]
assert "race-phone" in active and "x-phone" not in active, sorted(active)
emails = {client.get("email") for client in json.load(open(sys.argv[2]))["inbounds"][0]["settings"]["clients"]}
assert "server-kit-vless:race-phone" in emails and "server-kit-vless:x-phone" not in emails, emails
assert "race-phone" not in json.load(open(sys.argv[3]))["clients"]
PYTHON
  fail "候选中途被改时，提交的、渲染进 xray 的不是快照那份，或者后来的改动没留在候选里"
grep -q '在这次应用期间被改过' "${test_dir}/apply.err" || fail "候选中途被改时没提示：$(cat "${test_dir}/apply.err")"
( main apply >/dev/null 2>&1 ) || fail "再 apply 一次提交后来的改动失败"
listed race-phone || fail "再 apply 一次以后 race-phone 没记进清单"
[[ ! -e "${real_pending}" ]] || fail "再 apply 一次以后候选还在"
rm -f -- "${NODE_CLEANUP_PATH}"

# 命令行停用、启用：提示 MID 和转发身份等下一次 relay-refresh
vless_access_helper client-disable kept-phone >/dev/null
( main apply >/dev/null 2>"${test_dir}/apply.err" ) || fail "停用的 apply 失败"
grep -q 'relay-refresh' "${test_dir}/apply.err" || fail "命令行停用以后没提示 relay-refresh：$(cat "${test_dir}/apply.err")"
! listed kept-phone || fail "停用的也记进了待收拾清单"
vless_access_helper client-enable kept-phone >/dev/null
( main apply >/dev/null 2>"${test_dir}/apply.err" ) || fail "启用的 apply 失败"
grep -q 'relay-refresh' "${test_dir}/apply.err" || fail "命令行启用以后没提示 relay-refresh"

# 命令行 apply 拿管理变更锁：别人拿着时拒绝、候选不动；manager 拿着锁调它（SERVER_KIT_CHANGE_LOCK_HELD=1）时照做，
# 不和自己套着拿（不死锁）。后台那个拿到锁才往 held 写，release 收到一行才放（不靠 sleep 等）
vless_access_helper client-remove kept-phone >/dev/null
pending_before="$(cat "${VLESS_ACCESS_PENDING_PATH}")"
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
if ( main apply >/dev/null 2>"${test_dir}/locked.err" ); then fail "别人拿着锁时 apply 照做了"; fi
grep -q '已有管理变更正在执行' "${test_dir}/locked.err" || fail "apply 拒绝的话不对：$(cat "${test_dir}/locked.err")"
[[ "$(cat "${VLESS_ACCESS_PENDING_PATH}")" == "${pending_before}" ]] && ! listed kept-phone ||
  fail "别人拿着锁时动了候选策略或清单"
( SERVER_KIT_CHANGE_LOCK_HELD=1 main apply >/dev/null ) ||
  fail "manager 拿着锁（SERVER_KIT_CHANGE_LOCK_HELD=1）调 apply 时也去抢锁了"
listed kept-phone || fail "manager 拿着锁调 apply 删了 kept-phone，没记清单"
echo release > "${test_dir}/release"
wait "${lock_holder}"
trap 'rm -rf -- "${test_dir}"' EXIT
# 锁里的 apply 自己用同一把锁的 fd：跑完锁放了，下一个命令行 apply 拿得到
vless_access_helper client-add later-phone --uuid 66666666-6666-4666-8666-666666666666 >/dev/null
( main apply >/dev/null ) || fail "锁放了以后命令行 apply 拿不到锁"

echo "X19 apply 记待收拾清单的题通过。"
