# shellcheck shell=bash
# 66 节点改动题共用的台子（test_amneziawg_node_rollback.sh、test_amneziawg_node_guard.sh source 它）。
# 真的：amneziawg-setup.sh 和 lib/awg_node_change.sh 里的 render_configuration、apply_configuration、事务、enable_forwarding。
# 替身：awg、awg-quick、systemctl、nft、sysctl、ip、install（只拦写 awg0.conf）、规则生成（render-nft）、清连接。
# strict 是子进程，替身的计数和运行态都落在文件里（变量带不回来）：
#   x/running        awg0 里在跑的节点，「公钥 地址」排好序。syncconf 换成配置里的；失败时只加不减、再报错（只做了一半）
#   x/loaded.rules   装上的规则，nft -f 成功才换
#   x/awg-state      active / inactive（systemctl）
#   x/ip_forward     net.ipv4.ip_forward 的生效值（sysctl）
#   x/events         动运行态的先后：awg set、nft -f、awg syncconf、clear-conntrack、sysctl -w
# 失败点：x/fail-<点> 里写 once（失败一次）、always（一直失败）、skip（头一次放过、以后一直失败）。
# 要 bash 4（render_configuration 用 declare -A），送 WSL 检查机跑。

set -euo pipefail

FIXTURE_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
MANAGER_PATH="${FIXTURE_DIR}/../../amneziawg-setup.sh"

# shellcheck disable=SC1090
source "${MANAGER_PATH}"

test_dir="$(mktemp -d)"
x="${test_dir}/x12"
trap 'umount "${x}/sysctl.d" 2>/dev/null || true; rm -rf -- "${test_dir}"' EXIT

DRY_RUN=1
SERVER_KIT_TESTING=1
AWG_DIR="${test_dir}/amneziawg"
AWG_QUICK_CONFIG_DIR="${test_dir}/amnezia-compat"
SERVER_KIT_DIR="${test_dir}/server-kit"
AWG_IFACE="awg-test"
AWG_SUBNET_CIDR="10.20.0.0/24"
AWG_SERVER_IP="10.20.0.1"
AWG_PUBLIC_IP="203.0.113.10"
AWG_PRIMARY_PORT="443"
AWG_BACKUP_PORT1="8443"
AWG_BACKUP_PORT2="5821"
refresh_paths
# 上报口的两份（X16 同名导入时清）指到测试目录：检查机上不碰 /var/lib 下的真文件
HOME_GATEWAYS_PATH="${test_dir}/report/home-gateways.json"
CLIENT_REPORTS_PATH="${test_dir}/report/reports.json"

awg() {   # 安装那一步只用到生成钥匙、算公钥
  local key=""
  local counter=0
  case "${1:-}" in
    genkey|genpsk)
      [[ -r "${test_dir}/key-counter" ]] && counter="$(<"${test_dir}/key-counter")"
      counter=$((counter + 1))
      printf '%s\n' "${counter}" > "${test_dir}/key-counter"
      printf 'K%042d=\n' "${counter}"
      ;;
    pubkey)
      IFS= read -r key
      [[ "${key}" =~ ^[A-Za-z0-9+/]{43}=$ ]] || return 1
      printf 'P%s\n' "${key:1}"
      ;;
    show) return 0 ;;
    *) echo "测试 awg 收到未知命令：${1:-}" >&2; return 1 ;;
  esac
}

install_and_run >/dev/null

DRY_RUN=0
mkdir -p "${x}/sysctl.d" "${x}/lock"
SYSCTL_CONF_PATH="${x}/sysctl.d/90-server-kit-amneziawg.conf"
MANAGEMENT_LOCK_PATH="${x}/lock/management-change.lock"
echo 1 > "${x}/ip_forward"
echo active > "${x}/awg-state"
eval "registered_awg() $(declare -f awg | tail -n +2)"

fail_now() {
  local marker="${x}/fail-$1"
  [[ -e "${marker}" ]] || return 1
  case "$(<"${marker}")" in
    skip) echo always > "${marker}"; return 1 ;;
    always) return 0 ;;
    *) rm -f -- "${marker}"; return 0 ;;
  esac
}
conf_pairs() { awk '$1 == "PublicKey" {key = $3} $1 == "AllowedIPs" {print key " " $3}' "$1" | sort; }
awg() {
  case "$1" in
    syncconf)
      echo "awg syncconf" >> "${x}/events"
      if fail_now syncconf; then   # 只做了一半：新节点加进去了，该拿掉的没拿掉
        sort -u "${x}/running" <(conf_pairs "$3") > "${x}/running.new"
        mv -f "${x}/running.new" "${x}/running"
        return 1
      fi
      conf_pairs "$3" > "${x}/running"
      ;;
    set)   # awg set <接口> peer <公钥> remove
      echo "awg set $4 $5" >> "${x}/events"
      if fail_now awgset; then return 1; fi
      awk -v key="$4" '$1 != key' "${x}/running" > "${x}/running.new"
      mv -f "${x}/running.new" "${x}/running"
      ;;
    show)
      case "${3:-}" in
        peers) awk '{print $1}' "${x}/running" ;;
        latest-handshakes) cat "${x}/handshakes" ;;
      esac
      ;;
    *) registered_awg "$@" ;;
  esac
}
awg-quick() { [[ "$1" == strip ]] && cat "$2"; }
systemctl() {
  case "$1" in
    is-active) [[ "$(<"${x}/awg-state")" == active ]] ;;
    enable)
      echo "systemctl enable" >> "${x}/events"
      if fail_now start; then return 1; fi
      echo active > "${x}/awg-state"
      ;;
    *) return 0 ;;
  esac
}
ip() { [[ "$1" == link ]]; }
sysctl() {
  case "$1" in
    -n) cat "${x}/ip_forward" ;;
    -w) echo "sysctl -w" >> "${x}/events"; echo "${2#*=}" > "${x}/ip_forward" ;;
    *) return 1 ;;
  esac
}
nft() {
  case "$1" in
    --check) ! fail_now check ;;
    -f)
      echo "nft -f" >> "${x}/events"
      if fail_now nft; then return 1; fi
      cp -- "$2" "${x}/loaded.rules"
      ;;
    *) return 0 ;;
  esac
}
install() {
  if [[ "${!#}" == "${CONF}.new" ]] && fail_now conf; then return 1; fi
  command install "$@"
}
timeout() { shift; "$@"; }
python3() {
  if [[ " $* " == *" clear-conntrack "* ]]; then echo "clear-conntrack" >> "${x}/events"; return 0; fi
  if [[ " $* " == *" render-nft "* ]] && fail_now render; then return 1; fi
  if [[ "$*" == *awg_enrollment.py*" start "* ]] && fail_now start; then return 1; fi
  if [[ " $* " == *" forget "* ]] && fail_now forget; then return 1; fi
  if [[ " $* " == *" change mode x12-p1 "* ]] && fail_now change-p1; then return 1; fi
  command python3 "$@"
}
run_op() {   # 照 main 那样平调：set -e 的子进程；退出码进 op_status
  set +e
  ( set -e; "$@" )
  op_status=$?
  set -e
}
state_of() {   # 登记、凭据、策略、入网状态、配置、规则文件，加上 awg0 运行态和装上的规则
  local path=""
  for path in "${PEER_DB}" "${DISABLED_PEER_DB}" "${PEER_CREDENTIAL_DB}" "${AWG_ACCESS_PATH}" "${AWG_ACCESS_PENDING_PATH}" \
      "${ENROLLMENT_STATE}" "${CONF}" "${NFT_RULES_PATH}" "${x}/running" "${x}/loaded.rules"; do
    if [[ -e "${path}" ]]; then printf '%s %s\n' "$(sha256sum < "${path}" | cut -c1-16)" "${path##*/}"; else echo "无 ${path##*/}"; fi
  done
}
disk_state_of() { state_of | grep -v -e ' running$' -e ' loaded.rules$'; }
leftovers() {   # 拍底、临时文件
  find "${AWG_DIR}" "${SERVER_KIT_DIR}" -maxdepth 1 \( -name '.node-change.*' -o -name ".${AWG_IFACE}.*" -o -name '.peers.*' \
    -o -name '.credentials.*' -o -name '*.rollback' -o -name '*.new' -o -name '*.tmp' \)
}
resync() {   # 照盘上的把替身的运行态对齐（收拾完一道失败以后）
  rm -rf -- "${AWG_DIR}"/.node-change.*
  conf_pairs "${CONF}" > "${x}/running"
  cp -- "${NFT_RULES_PATH}" "${x}/loaded.rules"
  echo active > "${x}/awg-state"
}
new_key() { printf '%s' "$(awg genkey)" | awg pubkey; }
expire_item() {   # $1 名字：在入网状态里给它记一条已经过期的待确认
  command python3 - "${ENROLLMENT_STATE}" "$1" "$(awk -F '\t' -v name="$1" '$1 == name {print $2}' "${PEER_CREDENTIAL_DB}")" <<'PYTHON'
import json, sys
path, name, key = sys.argv[1:]
value = json.load(open(path, encoding="utf-8"))
value["items"][name] = {"public_key": key, "created_epoch": 1, "expires_epoch": 2}
json.dump(value, open(path, "w", encoding="utf-8"))
PYTHON
}
pending_names() { command python3 -c 'import json, sys; print(" ".join(sorted(json.load(open(sys.argv[1]))["items"])))' "${ENROLLMENT_STATE}"; }

# 起点：x12-on 启用、x12-off 停用、x12-wait 等首次握手（受限）；awg0 在跑的、装上的规则和盘上一致
printf '{"schema_version":1,"items":{},"history":[]}\n' > "${ENROLLMENT_STATE}"
: > "${x}/handshakes"
resync
run_op add_external_peer x12-on "" "$(new_key)" <<< "$(awg genpsk)" >/dev/null
run_op add_external_peer x12-off "" "$(new_key)" <<< "$(awg genpsk)" >/dev/null
run_op set_peer_enabled x12-off 0 >/dev/null
wait_key="$(new_key)"
run_op enroll_peer x12-wait "" "${wait_key}" <<< "$(awg genpsk)" >/dev/null
[[ "${op_status}" == 0 && "$(pending_names)" == x12-wait ]] || { echo "失败：66 台子的起点没建好" >&2; exit 1; }
[[ "$(conf_pairs "${CONF}")" == "$(cat "${x}/running")" ]] && cmp -s "${NFT_RULES_PATH}" "${x}/loaded.rules" || {
  echo "失败：66 台子起点 awg0 在跑的、装上的规则和盘上不一致" >&2; exit 1
}
