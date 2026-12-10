# shellcheck shell=bash
# AWG 访问策略这一边（X10、X13）：照策略生成、检查、装上 nft 规则（render_nft_rules，节点操作的 render_configuration 也调它）、
# 改访问策略、apply-rules、收权限以后清转发连接、备份恢复以后照恢复的登记和策略重配（restore-sync）、interface-diff、
# peer-ports-status。规则怎么写、哪些连接要清，判法在 lib/awg_access.py（命令行）和它导入的模块里，这里只管调它、装上、退回。
# amneziawg-setup.sh 定好 SCRIPT_DIR 以后 source 进来，用它的变量（AWG_DIR、AWG_IFACE、CONF、NFT_RULES_PATH、登记和策略的路径、
# 端口、DRY_RUN、INSTALL_RENDER_EMPTY）和函数（load_state、ensure_layout、record_audit、render_configuration、
# apply_configuration），以及 lib/awg_node_change.sh 的 strict、take_change_lock、check_registry。
# 本机的钩子题用 bash 3.2 source 整个 amneziawg-setup.sh，这里不用 declare -A 这类 bash 4 才有的写法。

render_nft_rules() {
  local policy_path="${1:-${AWG_ACCESS_PATH}}"
  local helper="${SCRIPT_DIR}/lib/awg_access.py"
  local public_ports="${AWG_PRIMARY_PORT},${AWG_BACKUP_PORT1}"
  [[ -z "${AWG_BACKUP_PORT2}" ]] || public_ports+=",${AWG_BACKUP_PORT2}"
  local empty_ok=""   # 登记是空的也生成：只有 install_and_run 打开 INSTALL_RENDER_EMPTY（X13）
  [[ "${INSTALL_RENDER_EMPTY}" != 1 ]] || empty_ok="--empty-ok"
  [[ -r "${helper}" ]] || { echo "缺少 AWG 访问策略模块：${helper}" >&2; return 1; }
  python3 "${helper}" \
    --active "${AWG_ACCESS_PATH}" --pending "${AWG_ACCESS_PENDING_PATH}" \
    --peers "${PEER_DB}" --server-ip "${AWG_SERVER_IP}" --network-cidr "${AWG_SUBNET_CIDR}" \
    render-nft --policy "${policy_path}" --iface "${AWG_IFACE}" \
    --public-ports "${public_ports}" --output "${NFT_RULES_PATH}" ${empty_ok:+"${empty_ok}"}
}

change_access_policy() {
  local operation="$1"
  local client="$2"
  shift 2
  local helper="${SCRIPT_DIR}/lib/awg_access.py"
  local active_backup=""
  local active_existed=0
  local rollback_failed=0
  local -a helper_arguments=(change "${operation}" "${client}" "$@")
  load_state || return 1
  ensure_layout || return 1
  [[ -r "${helper}" ]] || { echo "缺少 AWG 访问策略模块。" >&2; return 1; }
  check_registry || { echo "节点登记读不出可信的名单，访问策略和规则都没动。" >&2; return 1; }
  if [[ "${operation}" == "allow-batch" ]]; then
    helper_arguments=(allow-batch "${client}")
  elif [[ "${operation}" == "peer-ports" ]]; then
    # 全局开关：client 位置放的是 on / off
    helper_arguments=(set-peer-ports "${client}")
  fi
  # Snapshot before staging so commit failures can restore both persisted and live policy.
  active_backup="$(mktemp "${AWG_ACCESS_PATH}.backup.XXXXXX")" || return 1
  if [[ -e "${AWG_ACCESS_PATH}" ]]; then
    active_existed=1
    cp -p -- "${AWG_ACCESS_PATH}" "${active_backup}" || { rm -f -- "${active_backup}"; return 1; }
  fi
  if ! python3 "${helper}" \
    --active "${AWG_ACCESS_PATH}" --pending "${AWG_ACCESS_PENDING_PATH}" \
    --peers "${PEER_DB}" --server-ip "${AWG_SERVER_IP}" --network-cidr "${AWG_SUBNET_CIDR}" \
    "${helper_arguments[@]}"; then
    rm -f -- "${active_backup}"
    return 1
  fi
  if ! render_nft_rules "${AWG_ACCESS_PENDING_PATH}" || \
     { [[ "${DRY_RUN}" != "1" ]] && ! nft --check -f "${NFT_RULES_PATH}"; } || \
     { [[ "${DRY_RUN}" != "1" ]] && ! nft -f "${NFT_RULES_PATH}"; } || \
     ! python3 "${helper}" \
       --active "${AWG_ACCESS_PATH}" --pending "${AWG_ACCESS_PENDING_PATH}" \
       --peers "${PEER_DB}" --server-ip "${AWG_SERVER_IP}" --network-cidr "${AWG_SUBNET_CIDR}" commit; then
    if [[ "${active_existed}" == "1" ]]; then
      cp -p -- "${active_backup}" "${AWG_ACCESS_PATH}" || {
        echo 'SERVER_KIT_DIAGNOSTIC:permission_recovery_required' >&2
        echo "无法恢复活动策略；保留备份：${active_backup}" >&2; return 1;
      }
    else
      rm -f -- "${AWG_ACCESS_PATH}"
    fi
    python3 "${helper}" \
      --active "${AWG_ACCESS_PATH}" --pending "${AWG_ACCESS_PENDING_PATH}" \
      --peers "${PEER_DB}" --server-ip "${AWG_SERVER_IP}" --network-cidr "${AWG_SUBNET_CIDR}" discard >/dev/null 2>&1 || rollback_failed=1
    if ! render_nft_rules "${AWG_ACCESS_PATH}" >/dev/null 2>&1; then
      rollback_failed=1
    elif [[ "${DRY_RUN}" != "1" ]] && ! nft -f "${NFT_RULES_PATH}" >/dev/null 2>&1; then
      rollback_failed=1
    fi
    if [[ "${rollback_failed}" == "1" ]]; then
      echo 'SERVER_KIT_DIAGNOSTIC:permission_recovery_required' >&2
      echo "AWG 策略恢复未完成，需要人工核验；保留原策略备份：${active_backup}" >&2
      return 1
    fi
    rm -f -- "${active_backup}"
    echo "AWG 访问策略应用失败，已恢复原策略。" >&2
    return 1
  fi
  rm -f -- "${active_backup}"
  record_audit "access-${operation}" "${client}" "-" || echo "警告：策略已生效，但写入审计失败。" >&2
  # 改访问策略一律清一次（主线 11-19）：看着是放宽的也可能收窄（受限节点有一条临时端口段的授权、拦截开着，
  # 改成不受限以后那条反而被拦）。真放宽时一条不清，只空跑一遍列表。
  clear_revoked_connections
  if [[ "${operation}" == "peer-ports" ]]; then
    green "节点互访临时端口拦截已$([[ "${client}" == "on" ]] && echo 开启 || echo 关闭)。"
  else
    green "已更新普通节点访问策略：${client}"
  fi
}

# 清连接（X10）走 ctnetlink，要内核模块 nf_conntrack_netlink。显式加载、写进 modules-load.d（开机自动载）；
# 清连接的进程自己不加载：模块不在就记一笔、不清（lib/awg_conntrack.py 的 missing_modules）。安装时调，发布时可单独跑。
ensure_conntrack_module() {
  local target="${CONNTRACK_MODULES_LOAD:-/etc/modules-load.d/server-kit-conntrack.conf}"
  [[ "${DRY_RUN}" != "1" ]] || target="${AWG_DIR}/server-kit-conntrack.conf"
  mkdir -p "$(dirname "${target}")" || return 1
  printf '%s\n' '# 此文件由 amneziawg-setup.sh 管理：收权限后清连接（X10）要 ctnetlink。' nf_conntrack_netlink > "${target}" || return 1
  [[ "${DRY_RUN}" == "1" ]] || modprobe nf_conntrack_netlink
}

# 照当前生效的策略重新生成、检查、装上 nft 规则，不改策略、不清连接（发布了新的规则写法以后跑一次，状态明确）。
# 命令行 apply-rules：拿 server-kit-manager.sh 改权限用的那把管理变更锁；有待应用的策略（一次改权限没做完）时拒绝，
# 免得装上的规则和策略文件对不上。
apply_rules_command() {
  load_state || return 1
  take_change_lock apply-rules || return 1
  if [[ -e "${AWG_ACCESS_PENDING_PATH}" ]]; then
    echo "有待应用的访问策略（${AWG_ACCESS_PENDING_PATH}），一次改权限没做完；先处理掉它再 apply-rules。" >&2
    return 1
  fi
  reapply_rules
}

reapply_rules() {
  load_state || return 1
  ensure_layout || return 1
  render_nft_rules || return 1
  if [[ "${DRY_RUN}" != "1" ]]; then
    nft --check -f "${NFT_RULES_PATH}" || return 1
    nft -f "${NFT_RULES_PATH}" || return 1
  fi
  green "已按当前访问策略重新装上 AWG 防火墙规则：${NFT_RULES_PATH}"
}

# 收权限、停用、删除、换钥匙以后（X10）：规则已经装上，清掉新规则下不再放行的经 VPS 转发的连接（awg0 进、awg0 出），
# 免得已建立的连接照旧通。参数是已撤的地址（停用、删除、换钥匙那台），它为源或目的的转发连接全清。
# 清不动只报警告、记进 conntrack-clear.json 的计数，不回滚规则、不改返回值：规则是对的，最坏只是旧连接多活一会儿。
clear_revoked_connections() {
  [[ "${DRY_RUN}" != "1" ]] || return 0
  if ! run_clear_conntrack "$@"; then
    echo "警告：新规则已生效，但清旧连接没做完；已建立的旧连接会多活一会儿，详见 ${AWG_DIR}/conntrack-clear.json。" >&2
  fi
  return 0
}

run_clear_conntrack() {   # 参数：已撤的地址；返回清连接那个进程的退出码（被 timeout 杀掉是 124）
  local -a gone=()
  local address=""
  for address in "$@"; do
    [[ -z "${address}" ]] || gone+=(--gone "${address}")
  done
  timeout 30 python3 "${SCRIPT_DIR}/lib/awg_access.py" \
    --active "${AWG_ACCESS_PATH}" --pending "${AWG_ACCESS_PENDING_PATH}" \
    --peers "${PEER_DB}" --server-ip "${AWG_SERVER_IP}" --network-cidr "${AWG_SUBNET_CIDR}" \
    clear-conntrack --policy "${AWG_ACCESS_PATH}" --status "${AWG_DIR}/conntrack-clear.json" ${gone[@]+"${gone[@]}"}
}

# 命令行 clear-connections：按当前策略清一遍，打印这一次的结果；有错、或者这一次没写出结果（被杀、没跑起来）就退非 0，
# 不打印上一次的旧文件。拿来核对上线时也看 at 是不是这一刻。
clear_connections_command() {
  local started="" status=0
  load_state || return 1
  [[ "${DRY_RUN}" != "1" ]] || { echo "DRY_RUN：不清连接。"; return 0; }
  started="$(date -u +%Y-%m-%dT%H:%M:%SZ)"
  run_clear_conntrack || status=$?
  python3 - "${AWG_DIR}/conntrack-clear.json" "${started}" "${status}" <<'PYTHON'
import json
import sys

path, started, status = sys.argv[1], sys.argv[2], int(sys.argv[3])
try:
    with open(path, encoding="utf-8") as source:
        value = json.load(source)
except (OSError, ValueError):
    value = {}
if not isinstance(value, dict) or str(value.get("at", "")) < started:
    print(f"这一次没写出结果（退出码 {status}，被 timeout 杀掉是 124）；{path} 里是上一次的，不算。", file=sys.stderr)
    raise SystemExit(1)
print(json.dumps(value, ensure_ascii=False, indent=2))
raise SystemExit(1 if status or value.get("error") else 0)
PYTHON
}

# 备份恢复写回、回滚了 AWG 的登记、配置或访问策略以后（X10，主线 11-19）：恢复也可能收权限。走节点操作那条完整的路
# （render_configuration、apply_configuration）：照现在的代码和恢复后的登记、策略重新生成 awg0 配置和规则，awg syncconf
# 让 awg0 里在跑的节点和恢复后的登记一致（登记里没了的那台从 awg0 拿掉，不然它照样能发包，而规则里已经没有它的 drop），
# 装上规则（恢复 X10 之前的备份会写回没有 pickup 链的旧规则文件，这一步补上），最后清连接。
# 不重配、不清的情况，都记一次失败、打印补救办法，不改返回值，恢复照常往下走：
# - 恢复后生成的 awg0 配置的 [Interface] 和正在跑的不一样（私钥、端口、混淆参数），或者备用端口不一样：syncconf 会把它们
#   当场换掉，所有节点立刻断（awg0 不重启还在旧端口上听时，nat 里的备用入口也对不上）。只把配置和规则写到盘上，
#   等恢复确认以后重启 AWG（PostUp 装的就是新规则，带 pickup）再清。重启之前凡是只装规则、不 syncconf 的操作（改访问
#   权限、apply-rules、改或删备用端口）都会按恢复后的登记装规则，恢复后登记里没了、awg0 里还在的节点被兜底整个丢掉
#   （X13），所以提示里写明重启前别做。比对只说哪个字段不同，不带值（私钥不进日志、状态文件）。
# - 生成配置、syncconf、装规则失败：照旧的运行态和规则清没意义，清掉的会被接回来。
# 由 server-kit-manager.sh 在恢复、回滚拿着的管理变更锁里调，和改权限不会同时写规则。
sync_after_restore() {
  local mismatch="" restart_hint=""
  restart_hint="确认恢复以后再重启 AWG（awg-quick@${AWG_IFACE}），再 bash ${SCRIPT_DIR}/amneziawg-setup.sh clear-connections"
  restart_hint+="（确认之前重启的话，5 分钟没确认就回滚，回滚后又会比出不一致）；重启 AWG 之前不要改访问权限、不要 apply-rules、"
  restart_hint+="不要改备用端口：它们只装规则、不 syncconf，恢复后登记里没了、awg0 里还在的节点照规则的兜底整个被丢"
  if ! load_state || ! ensure_layout; then
    restore_sync_failed "恢复后读不出 AWG 状态，没重配、没清连接" "${restart_hint}"
    return 0
  fi
  strict render_configuration
  if [[ "${STRICT_STATUS}" != 0 ]]; then
    restore_sync_failed "恢复后照恢复的登记和策略生成 awg0 配置、规则失败，没重配、没清连接" "${restart_hint}"
    return 0
  fi
  if mismatch="$(restore_mismatch)"; then
    restore_sync_failed "恢复后的 AWG 和正在跑的不一致（${mismatch}），没重配、没清连接" \
      "配置和规则已照恢复后的写到盘上，AWG 重启时用上；${restart_hint}"
    return 0
  fi
  strict apply_configuration
  if [[ "${STRICT_STATUS}" != 0 ]]; then
    restore_sync_failed "恢复后重配 AWG 失败（awg syncconf、装规则），没清连接" "${restart_hint}"
    return 0
  fi
  clear_revoked_connections
}

# 恢复后生成的 awg0 配置和正在跑的比，不一致时打印哪里不一样、返回 0；一致返回 1。DRY_RUN 不重配，不比。
# - [Interface]：awg showconf 和 awg-quick strip 恢复后的配置，比私钥、端口、混淆参数（INTERFACE_FIELDS），只说字段名。
# - 备用端口：现装的 nat 规则（udp dport 备用 … redirect to :主）和 state 里的。
restore_mismatch() {
  local fields="" line="" port="" want_list="" live_list="" target_list=""
  local -a wanted=() live=() targets=()
  [[ "${DRY_RUN}" != "1" ]] || return 1
  fields="$(interface_differences)"
  if [[ -n "${fields}" ]]; then
    printf '%s\n' "${fields}"
    return 0
  fi
  for port in "${AWG_BACKUP_PORT1:-}" "${AWG_BACKUP_PORT2:-}"; do
    [[ -z "${port}" ]] || wanted+=("${port}")
  done
  while IFS= read -r line; do
    if [[ "${line}" =~ udp\ dport\ ([0-9]+)\ .*redirect\ to\ :([0-9]+) ]]; then
      live+=("${BASH_REMATCH[1]}")
      targets+=("${BASH_REMATCH[2]}")
    fi
  done < <(nft list chain ip server_kit_amneziawg_nat prerouting 2>/dev/null || true)
  want_list="$(printf '%s\n' ${wanted[@]+"${wanted[@]}"} | sort -n | paste -sd, -)"
  live_list="$(printf '%s\n' ${live[@]+"${live[@]}"} | sort -n | paste -sd, -)"
  target_list="$(printf '%s\n' ${targets[@]+"${targets[@]}"} | sort -nu | paste -sd, -)"
  if [[ "${live_list}" != "${want_list}" ]]; then
    printf '备用端口：恢复后 %s，正在跑 %s\n' "${want_list:-无}" "${live_list:-无}"
  elif [[ -n "${target_list}" && "${target_list}" != "${AWG_PRIMARY_PORT}" ]]; then
    printf '备用入口转到 %s，主端口是 %s\n' "${target_list}" "${AWG_PRIMARY_PORT}"
  else
    return 1
  fi
}

# awg0 正在跑的 [Interface]（awg showconf）和盘上配置的（awg-quick strip）哪些字段不同：打印「awg0 配置里 X、Y 不同」，
# 一样就什么都不打印。两份都从管道读进 awk，私钥不进命令行参数，打印的只有字段名。数值参数缺了按 0 算（showconf
# 可能不打默认值）；读不出正在跑的（AWG 没在跑）也算不一致。
INTERFACE_FIELDS="PrivateKey ListenPort Jc Jmin Jmax S1 S2 S3 S4 H1 H2 H3 H4 I1"
interface_differences() {
  awk -v fields="${INTERFACE_FIELDS}" '
    BEGIN { count = split(fields, order, " ") }
    /^[ \t]*\[/ { section[which] = $0; gsub(/[ \t]/, "", section[which]); next }
    section[which] == "[Interface]" {
      position = index($0, "=")
      if (!position) next
      key = substr($0, 1, position - 1); value = substr($0, position + 1)
      gsub(/^[ \t]+|[ \t]+$/, "", key); gsub(/^[ \t]+|[ \t]+$/, "", value)
      seen[which] = 1; settings[which, key] = value
    }
    END {
      if (!seen["live"]) { print "读不出正在跑的 awg0 配置（AWG 没在跑？）"; exit }
      if (!seen["disk"]) { print "读不出盘上的 awg0 配置"; exit }
      different = ""
      for (i = 1; i <= count; i++) {
        key = order[i]; live = settings["live", key]; disk = settings["disk", key]
        if (key ~ /^(Jc|Jmin|Jmax|S[1-4])$/) { if (live == "") live = "0"; if (disk == "") disk = "0" }
        if (live != disk) different = different (different == "" ? "" : "、") key
      }
      if (different != "") print "awg0 配置里 " different " 不同"
    }
  ' which=live <(awg showconf "${AWG_IFACE}" 2>/dev/null || true) which=disk <(awg-quick strip "${CONF}" 2>/dev/null || true)
}

# 命令行 interface-diff：只读，比正在跑的 awg0 和盘上的配置（不重新生成），打印「一致」或哪些字段不同（不带值）。
# 上线时跑一次：平时两边应当一致，比出不同说明 showconf 的格式和这里想的不一样，恢复时就会一直判成不一致。
interface_diff_command() {
  local fields=""
  load_state || return 1
  fields="$(interface_differences)"
  if [[ -n "${fields}" ]]; then
    printf '%s\n' "${fields}"
    return 1
  fi
  echo "awg0 正在跑的和盘上的配置一致（${INTERFACE_FIELDS}）。"
}

restore_sync_failed() {   # $1 原因（记进 conntrack-clear.json）；$2 补救办法
  echo "警告：$1。$2。" >&2
  [[ "${DRY_RUN}" != "1" ]] || return 0
  timeout 30 python3 "${SCRIPT_DIR}/lib/awg_access.py" \
    --active "${AWG_ACCESS_PATH}" --pending "${AWG_ACCESS_PENDING_PATH}" \
    --peers "${PEER_DB}" --server-ip "${AWG_SERVER_IP}" --network-cidr "${AWG_SUBNET_CIDR}" \
    clear-conntrack --policy "${AWG_ACCESS_PATH}" --status "${AWG_DIR}/conntrack-clear.json" \
    --not-cleared "$1" >/dev/null 2>&1 || true
}

show_peer_ports_status() {
  load_state || return 1
  python3 "${SCRIPT_DIR}/lib/awg_access.py" \
    --active "${AWG_ACCESS_PATH}" --pending "${AWG_ACCESS_PENDING_PATH}" \
    --peers "${PEER_DB}" --server-ip "${AWG_SERVER_IP}" --network-cidr "${AWG_SUBNET_CIDR}" \
    peer-ports-status
}
