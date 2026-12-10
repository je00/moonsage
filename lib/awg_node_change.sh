# shellcheck shell=bash
# AWG 节点改动的事务（66）。amneziawg-setup.sh 定好 SCRIPT_DIR 以后 source 进来，用它的变量（AWG_DIR、AWG_IFACE、CONF、
# NFT_RULES_PATH、登记和策略的路径、DRY_RUN）和函数（render_configuration、record_audit）。本机的钩子题用 bash 3.2 source
# 整个 amneziawg-setup.sh，这里不用 declare -A 这类 bash 4 才有的写法。
#
# 节点操作（import-public、enroll、rekey、remove、enable、disable、入网对账的确认）一律这样走：
#   snapshot="$(begin_node_change)" || { echo "导入节点失败，没动。" >&2; return 1; }   # 有没处理的拍底就拒绝
#   …改登记、凭据、访问策略…
#   strict render_and_apply "${snapshot}"                                              # 平调，不放在条件里
#   [[ "${STRICT_STATUS}" == 0 ]] || { fail_node_change "${snapshot}" "导入节点失败"; return 1; }
#   end_node_change "${snapshot}"
# 拍底的是节点登记（启用、停用）、凭据、访问策略（含待应用的）、awg0.conf、规则文件。失败时整份拷回；动过运行态的，
# awg0 在跑就照拷回的重装（load_configuration 的顺序）。不重新生成：生成那步一直坏着（盘满、模块坏）时重新生成同样失败。
# 退回没做完时拍底留着，写审计、发 permission_recovery_required（面板显示要人工恢复）；删掉它之前节点操作一律拒绝。

# 在单开的 set -e 子进程里跑 "$@"，退出码放进 STRICT_STATUS，自己总是返回 0。在 if、||、&& 里调函数时 set -e 不起作用，
# render_configuration、apply_configuration 半路一步失败也会往下走、最后报成功（install 时它们就是在 set -e 下跑的）。
# 调它的地方不能放在条件里，不然子进程里的 set -e 也不起作用。
strict() {
  local errexit=0
  [[ "$-" != *e* ]] || errexit=1
  set +e
  ( set -e; "$@" )
  STRICT_STATUS=$?
  [[ "${errexit}" != 1 ]] || set -e
  return 0
}

# 改节点、访问策略、备用端口的命令行操作拿管理变更锁（和 server-kit-manager.sh 同一把，fd 9）。manager 拿着锁再调本脚本时
# 设了 SERVER_KIT_CHANGE_LOCK_HELD=1：同一个文件新开一次去 flock 会和它自己冲突，这时不再拿。DRY_RUN 不拿。
take_change_lock() {   # $1 做什么（提示里用）
  local lock="${MANAGEMENT_LOCK_PATH:-/run/server-kit/management-change.lock}"
  [[ "${DRY_RUN}" != "1" && "${SERVER_KIT_CHANGE_LOCK_HELD:-0}" != "1" ]] || return 0
  mkdir -p -- "$(dirname -- "${lock}")" || return 1
  exec 9>"${lock}" || return 1
  flock -n 9 || { echo "已有管理变更正在执行（${lock}），等它做完再 $1。" >&2; return 1; }
}

NODE_CHANGE_FILES="PEER_DB DISABLED_PEER_DB PEER_CREDENTIAL_DB AWG_ACCESS_PATH AWG_ACCESS_PENDING_PATH CONF NFT_RULES_PATH"

pending_node_change() {   # 有没处理的拍底就打印它、返回 0
  local directory=""
  for directory in "${AWG_DIR}"/.node-change.*; do
    [[ -d "${directory}" ]] || continue
    printf '%s\n' "${directory}"
    return 0
  done
  return 1
}

pending_node_change_refused() {   # $1 拍底目录
  echo "有没处理的拍底 $1：之前一次节点操作半路失败、退回没做完（或者被杀掉了）。先照它核 awg show ${AWG_IFACE}、" \
    "nft list ruleset 和登记、凭据、访问策略，收拾好以后删掉它，再做节点操作。" >&2
  echo "SERVER_KIT_DIAGNOSTIC:permission_recovery_required" >&2
  # 被 SIGKILL、超时杀掉留下的拍底没走到 rollback_failed，没写过审计：头一次拒绝时补一条，拍底里落标记，
  # 入网对账每 15 秒拒绝一次也只写这一条（写审计失败不落标记，下次再补）
  [[ ! -e "$1/audited" ]] || return 0
  if record_audit node-change-orphaned "$1" "-"; then
    : > "$1/audited" || true
  else
    echo "警告：写审计也失败了。" >&2
  fi
}

# 严格读一遍节点登记（X13，lib/awg_registry.py；和 render-nft 同一个读法）：读不到、看不懂、空的就报错。
# 只装规则的操作（改访问策略、改备用端口）动手之前先查，查不过什么都不动；不然生成规则那步才失败，退回时再生成一次
# 也失败，会报成「恢复没做完」。
check_registry() {
  python3 "${SCRIPT_DIR}/lib/awg_access.py" \
    --active "${AWG_ACCESS_PATH}" --pending "${AWG_ACCESS_PENDING_PATH}" \
    --peers "${PEER_DB}" --server-ip "${AWG_SERVER_IP}" --network-cidr "${AWG_SUBNET_CIDR}" check-registry
}

begin_node_change() {   # 打印拍底目录（在 AWG 目录里，0700；有私钥和 PSK）
  local directory="" variable="" path=""
  if directory="$(pending_node_change)"; then
    pending_node_change_refused "${directory}"
    return 1
  fi
  directory="$(mktemp -d "${AWG_DIR}/.node-change.XXXXXX")" || return 1
  for variable in ${NODE_CHANGE_FILES}; do
    path="${!variable}"
    [[ -e "${path}" ]] || continue
    cp -p -- "${path}" "${directory}/${variable}" || { rm -rf -- "${directory}"; return 1; }
  done
  printf '%s\n' "${directory}"
}

end_node_change() {
  rm -rf -- "$1"
}

render_and_apply() {   # $1 拍底目录：动运行态之前在里面记一笔 runtime-touched，退回时才知道要不要重装运行态
  NODE_CHANGE_DIR="${1:-}"
  render_configuration
  apply_configuration
}

mark_runtime_touched() {
  [[ -z "${NODE_CHANGE_DIR:-}" ]] || : > "${NODE_CHANGE_DIR}/runtime-touched"
}

check_configuration() {
  awg-quick strip "${CONF}" >/dev/null
  nft --check -f "${NFT_RULES_PATH}"
}

# 照盘上的配置换 awg0 的节点、装规则。顺序是为了哪一刻 awg0 里都没有规则没管到的节点（规则里没有它的地址时走最后的全通）：
# 1. awg0 里有、配置里没有的节点先逐个拿掉（删除、停用的，换钥匙的旧公钥）；
# 2. 装规则；
# 3. syncconf 加上配置里新有的节点（导入、启用的，换钥匙的新公钥）。规则装不上就停在这里，不加。
# 清连接要排在这之后（X10）。
load_configuration() {
  local extras="" key=""
  extras="$(peers_not_in_configuration)"
  mark_runtime_touched
  for key in ${extras}; do
    awg set "${AWG_IFACE}" peer "${key}" remove
  done
  nft -f "${NFT_RULES_PATH}"
  awg syncconf "${AWG_IFACE}" <(awg-quick strip "${CONF}")
}

peers_not_in_configuration() {   # awg0 里在跑、盘上配置里没有的公钥，一行一个
  local running=""
  running="$(awg show "${AWG_IFACE}" peers)" || return 1
  awk -v conf="${CONF}" '
    BEGIN { while ((getline line < conf) > 0) { split(line, field, " "); if (field[1] == "PublicKey") wanted[field[3]] = 1 } }
    NF && !($1 in wanted) { print $1 }
  ' <<< "${running}"
}

# 在 strict 里跑：拍底的文件拷回（拍底时没有的删掉），每份先写临时文件再换上；一个拷不回就停，不拿新旧混着的去装。
# 动过运行态、awg0 又在跑，才照拷回的重装；没走到动运行态那步就失败的只拷文件。awg0 没在跑不启动它。
rollback_node_change() {
  local directory="$1" variable="" path="" failed=0
  for variable in ${NODE_CHANGE_FILES}; do
    path="${!variable}"
    if [[ -e "${directory}/${variable}" ]]; then
      { cp -p -- "${directory}/${variable}" "${path}.rollback" && mv -f -- "${path}.rollback" "${path}"; } || {
        rm -f -- "${path}.rollback"
        failed=1
      }
    else
      rm -f -- "${path}" || failed=1
    fi
  done
  [[ "${failed}" == 0 ]]
  [[ -e "${directory}/runtime-touched" ]] || return 0
  [[ "${DRY_RUN}" != "1" ]] || return 0
  systemctl is-active --quiet "awg-quick@${AWG_IFACE}.service" || return 0
  NODE_CHANGE_DIR=""
  check_configuration
  load_configuration
}

# 节点操作半路失败：退回操作前的样子，照实说退回成没成。$1 拍底目录，$2「导入节点失败」这样的话；再往后的参数是退回以后
# 的核对命令（换钥匙核原公钥回来了），核对不过也算退回没做完。要平调（里面用 strict）；总是返回 0，调的地方接着 return 1。
fail_node_change() {
  local directory="$1" what="$2" added=""
  shift 2
  added="$(peers_added_since "${directory}")"
  strict rollback_node_change "${directory}"
  if [[ "${STRICT_STATUS}" == 0 ]] && { [[ $# == 0 ]] || "$@"; }; then
    end_node_change "${directory}"
    echo "${what}，已退回操作前的节点登记、awg0 和规则。" >&2
    return 0
  fi
  rollback_failed "${directory}" "${what}" "${added}"
}

peers_added_since() {   # 现在的 awg0.conf 里有、拍底那份里没有的节点：「公钥 名字」一行一个
  local old="$1/CONF"
  [[ -r "${CONF}" ]] || return 0
  [[ -r "${old}" ]] || old=/dev/null
  awk -v old="${old}" '
    BEGIN { while ((getline line < old) > 0) { split(line, field, " "); if (field[1] == "PublicKey") seen[field[3]] = 1 } }
    /^# / { name = substr($0, 3) }
    $1 == "PublicKey" && !($3 in seen) { print $3 " " name }
  ' "${CONF}"
}

# 退回没做完：拍底留着，照实说；这次要加的节点还在 awg0 里（或者读不出 awg0）的点名。它们不会没受限：先装规则再加
# 节点，装着的是新规则就按它的权限管；装着的是退回的旧规则，它不在旧登记里，被兜底（X13）整个丢掉。
rollback_failed() {   # $1 拍底目录 $2 原因 $3 这次要加的节点（「公钥 名字」一行一个）
  local directory="$1" what="$2" added="$3" running="" key="" name="" named="" readable=0
  if [[ "${DRY_RUN}" != "1" ]] && running="$(awg show "${AWG_IFACE}" peers 2>/dev/null)"; then
    readable=1
  fi
  while read -r key name; do
    [[ -n "${key}" ]] || continue
    [[ "${readable}" == 0 ]] || grep -Fqx -- "${key}" <<< "${running}" || continue
    named+="${name:-?}（awg set ${AWG_IFACE} peer ${key} remove）、"
  done <<< "${added}"
  echo "${what}；退回操作前的样子也没做完。操作前的登记、凭据、访问策略、awg0.conf 和规则留在 ${directory}，" \
    "请照它核 awg show ${AWG_IFACE}、nft list ruleset 和这几个文件，收拾好以后删掉它（删掉之前节点操作一律拒绝）。" >&2
  [[ -z "${named}" ]] || echo "${named%、} 还在 awg0 里：装着的规则有它就按它的权限管，没有它就被兜底整个丢掉；" \
    "收拾时照括号里的命令拿掉。" >&2
  echo "SERVER_KIT_DIAGNOSTIC:permission_recovery_required" >&2
  if record_audit node-change-rollback-failed "${directory}" "-"; then
    : > "${directory}/audited" || true   # 之后的拒绝不再补写（pending_node_change_refused）
  else
    echo "警告：退回没做完，写审计也失败了。" >&2
  fi
}

# 打开 IPv4 转发（每次应用配置都调）。生效值已经是 1 就什么都不做；要改时 sysctl -w，再补持久化文件。对账服务开着
# ProtectSystem=strict，/etc/sysctl.d 是只读的：持久化写不进只警告、不算失败（重启后的持久化由 install 写）。
SYSCTL_CONF_PATH="${SYSCTL_CONF_PATH:-/etc/sysctl.d/90-server-kit-amneziawg.conf}"
enable_forwarding() {
  if [[ "${DRY_RUN}" != "1" ]]; then
    [[ "$(sysctl -n net.ipv4.ip_forward 2>/dev/null)" != "1" ]] || return 0
    sysctl -w net.ipv4.ip_forward=1 >/dev/null || { echo "打不开 IPv4 转发（sysctl -w net.ipv4.ip_forward=1）。" >&2; return 1; }
  fi
  persist_forwarding || echo "警告：IPv4 转发已打开，但写不进 $(forwarding_conf_path)；重启后要靠 install 再写一次。" >&2
  return 0
}

persist_forwarding() {   # 内容一样不写；先写临时文件再换上。install 调它时写不进就失败
  local target="" content=$'# 此文件由 amneziawg-setup.sh 管理。\nnet.ipv4.ip_forward = 1'
  target="$(forwarding_conf_path)"
  [[ ! -f "${target}" || "$(<"${target}")" != "${content}" ]] || return 0
  if { printf '%s\n' "${content}" > "${target}.tmp" && mv -f -- "${target}.tmp" "${target}"; } 2>/dev/null; then
    return 0
  fi
  rm -f -- "${target}.tmp" 2>/dev/null
  return 1
}

forwarding_conf_path() {
  if [[ "${DRY_RUN}" == "1" ]]; then echo "${AWG_DIR}/90-server-kit-amneziawg.conf"; else echo "${SYSCTL_CONF_PATH}"; fi
}

# 返回 0 换上了、1 一样没换、2 写不进去（临时文件照样删掉）。先写到目标旁边再 mv，盘满时不会把目标截成半截。
# 调它的地方都在 || 里，set -e 管不到，每一步自己判。
install_if_changed() {
  local source="$1"
  local target="$2"
  local mode="${3:-600}"
  if [[ -f "${target}" ]] && cmp -s "${source}" "${target}"; then
    rm -f -- "${source}"
    return 1
  fi
  if ! install -m "${mode}" "${source}" "${target}.new" || ! mv -f -- "${target}.new" "${target}"; then
    rm -f -- "${source}" "${target}.new"
    return 2
  fi
  rm -f -- "${source}"
  return 0
}

# 打印 awg0 服务端配置；节点的公钥、PSK 从调用方 render_configuration 的 public_keys、preshared_keys 读。写的那段在 if 里，
# set -e 管不到，每一步自己判。
write_server_configuration() {
  local prefix="$1" name="" ip=""
  printf '[Interface]\nAddress = %s/%s\nListenPort = %s\nPrivateKey = %s\nMTU = %s\n' \
    "${AWG_SERVER_IP}" "${prefix}" "${AWG_PRIMARY_PORT}" "${SERVER_PRIVATE_KEY}" "${AWG_MTU}" || return 1
  write_awg_interface_fields || return 1
  printf 'PostUp = nft -f %s\n' "${NFT_RULES_PATH}" || return 1
  printf 'PostDown = nft list table inet server_kit_amneziawg_filter >/dev/null 2>&1 && nft delete table inet server_kit_amneziawg_filter || true; nft list table ip server_kit_amneziawg_nat >/dev/null 2>&1 && nft delete table ip server_kit_amneziawg_nat || true\n' || return 1
  while IFS=$'\t' read -r name ip; do
    [[ -n "${name}" ]] || continue
    printf '\n[Peer]\n# %s\nPublicKey = %s\nPresharedKey = %s\nAllowedIPs = %s/32\n' \
      "${name}" "${public_keys[${name}]}" "${preshared_keys[${name}]}" "${ip}" || return 1
  done < "${PEER_DB}"
}
