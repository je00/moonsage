# shellcheck shell=bash
# 删设备收拾（X16）在 server-kit-manager.sh 里的那一块：manager 定好 SCRIPT_DIR 和各路径变量以后 source 进来，用它的
# 变量（NODE_CLEANUP_HELPER、NODE_CLEANUP_PATH、CLASH_CONFIG、FILE_MANAGER、AWG_MANAGER、SYSTEMD_RUN_BIN…）和函数
# （fail、safe_diagnostic）。从 server-kit-manager.sh 挪出来的（大文件门禁；挪的那个提交只挪不改）。

# 删掉的设备留下的东西排空（X16，lib/server_kit_node_cleanup.py）：
# 1. 逐台、逐份清按名字存的（取档案令牌、首次握手记录、转发身份的盐、节点域名、在家直连、待确认网关和上报、停发和纯净
#    模式、出口选择）。哪份没清成只算那一台没成、留在清单里，不挡下一步。
# 2. 整份刷新订阅：订阅目录整个换成按现有节点生成的，删掉的那台的订阅、档案、enroll 文件、下载路由都没了；刷新里的
#    relay-refresh 把它的转发身份从 Xray 撤掉。删到一台不剩、而且现在发着的全是清单里的，才发空的（--allow-empty）。
# 3. 都成了的才从清单里销。没成的下次时间往后拉，原因记进清单；头一次没成、或者原因变了，记审计 node-cleanup-pending
#    （或 node-cleanup-manual：订阅目录在刷新半路没挪回去，自动重试只会一直失败，要人工挪回）；之前没成、这次成了记
#    node-cleanup-done。refresh-clash 自己的话（「已恢复原订阅」「原订阅留在…请挪回」、诊断行）照转到 stderr。
# 结果放在 NODE_CLEANUP_OUTCOME（ok、pending、manual）和 NODE_CLEANUP_DETAIL（manual 时审计记的那样：要挪回的目录、
# payload-missing、relay-recovery+路径、empty-guard+挡着的几台）。
# 返回 1 是没排空。要在管理变更锁里调；调它的地方在 || 里，set -e 管不到，每一步自己判。
NODE_CLEANUP_OUTCOME="ok"
NODE_CLEANUP_DETAIL=""
cleanup_removed_nodes() {   # $1 是 --force-refresh 时清单不在也整份刷新（删设备时清单写不进），$2 是没记上的那台
  local before="" result="" line="" name="" state="" detail="" output="" live="-1" run_ok=1 refresh_reason=""
  local guard_denied=0 blockers="" blocker="" path=""
  local -a finished=() reasons=() refresh_arguments=()
  NODE_CLEANUP_OUTCOME="ok"
  NODE_CLEANUP_DETAIL=""
  [[ -e "${NODE_CLEANUP_PATH}" || "${1:-}" == --force-refresh ]] || return 0
  before="$(python3 "${NODE_CLEANUP_HELPER}" list --state "${NODE_CLEANUP_PATH}")" || before=""
  result="$(python3 "${NODE_CLEANUP_HELPER}" run --state "${NODE_CLEANUP_PATH}" \
      --peers "${AWG_PEERS}" --peers "${AWG_DISABLED_PEERS}" --active-peers "${AWG_PEERS}" \
      --vless-policy "${VLESS_POLICY}" \
      --node-domains "${NODE_DOMAINS_PATH}" --home-lan "${HOME_LAN_PATH}" \
      --home-gateways "${HOME_LAN_PENDING_PATH}" --reports "${CLIENT_REPORTS_PATH}" \
      --publication-state "${CLASH_PUBLICATION_STATE}" --clash-inputs "${CLASH_INPUT_CONFIG}" \
      --server-relay "${SERVER_RELAY_CONFIG}" \
      --profile-tokens "${PROFILE_TOKENS_PATH}" --markers "${ONE_TIME_STATE_DIR}" \
      --enrollments "${AWG_ENROLLMENTS}")" || run_ok=0
  while IFS=$'\t' read -r name state detail; do
    case "${state}" in
      ok) finished+=(--name "${name}") ;;
      failed) reasons+=(--name "${name}=settings_failed") ;;
      *) [[ "${name}" != live ]] || live="${state}" ;;
    esac
  done <<< "${result}"
  # 清单空了（或者里面的都又成了现有节点）就没什么要撤的（--force-refresh 除外）
  if [[ "${1:-}" != --force-refresh && "${run_ok}" == 1 && ${#finished[@]} == 0 && ${#reasons[@]} == 0 ]]; then
    return 0
  fi
  if [[ -r "${CLASH_CONFIG}" ]]; then
    output="$(mktemp)" || return 1
    refresh_arguments=()
    # 删到一台不剩：只有现在发着的全在待收拾清单里才发空的（peers.tsv 坏成空的时不许，免得丢掉所有设备的订阅令牌）
    # 停用的设备也算（停用不刷新订阅，它的条目留到下一次整份刷新）
    if [[ "${live}" == 0 ]]; then
      # 清单写不进、没记上的那台也算（不然清单满了时删最后一台，挡着它的就是它自己）
      if blockers="$(python3 "${NODE_CLEANUP_HELPER}" empty-allowed --state "${NODE_CLEANUP_PATH}" \
           --clash-config "${CLASH_CONFIG}" --disabled-peers "${AWG_DISABLED_PEERS}" --vless-policy "${VLESS_POLICY}" \
           ${2:+--name "$2"} 2>/dev/null)"; then
        refresh_arguments=(--allow-empty)
      else
        guard_denied=1
      fi
    fi
    if [[ "${guard_denied}" == 1 ]]; then
      # 护栏拦下：不调 refresh-clash。它先跑 relay-refresh，peers.tsv 坏成空的时会把 Xray 里所有设备的转发身份撤光，
      # 生成那步又必定失败（一台都没有）。登记里一台启用的都没有、可还有别的设备发着，重试不会自己好，要人工处理；
      # 审计、说法里带上挡着的那几台
      refresh_reason="manual"
      detail="empty-guard"
      if [[ -n "${blockers}" && "${blockers}" != "?" ]]; then   # ? 是读不懂
        # 审计 address 最长 200，前面还可能接「cleanup-list-unwritable+」：名字整个放得下才放，放不下的记一个「...」
        # （不是合法名字），说法里就不给它出补记命令（X19 审查低 2：截了半的名字照抄去补记，补的是一个不存在的名字）
        for blocker in ${blockers}; do
          if (( ${#detail} + 1 + ${#blocker} <= 172 )); then detail+="+${blocker}"; else detail+="+..."; break; fi
        done
      fi
      if [[ "${detail}" == empty-guard ]]; then
        echo "删掉的设备的订阅没刷新：登记里一台启用的都没有，可订阅配置、停用登记、VLESS 策略或待收拾清单读不懂，没发空订阅。" >&2
      else
        echo "删掉的设备的订阅没刷新：登记里一台启用的都没有，可还有别的设备发着（${blockers}），没发空订阅。" >&2
      fi
    elif ! bash "${FILE_MANAGER}" refresh-clash ${refresh_arguments[@]+"${refresh_arguments[@]}"} >"${output}" 2>&1; then
      # refresh-clash 自己说的原订阅变没变、诊断行转出去（别的底层输出不转）；没挪回去、恢复没做完的要人工处理
      forward_refresh_lines "${output}"
      refresh_reason="refresh_failed"
      detail="$(sed -n 's/.*原订阅留在 \([^ ，,]*\).*/\1/p' "${output}" | head -n 1)"
      if [[ -n "${detail}" ]]; then
        refresh_reason="manual"
      elif grep -q '缺少现有订阅目录' "${output}"; then
        refresh_reason="manual"
        detail="payload-missing"
      elif grep -Fqx 'SERVER_KIT_DIAGNOSTIC:permission_recovery_required' "${output}"; then
        refresh_reason="manual"   # 刷新里的 relay-refresh 退回没做完（Xray 或出口 DNS），重试不会自己好
        # 「恢复未完成」那几行里的备份、事务路径记进审计：面板发起的看不到命令行输出
        detail="relay-recovery"
        for path in $(sed -n 's/.*恢复未完成；保留[^：]*：\(\/[A-Za-z0-9_.\/+-]*\).*/\1/p' "${output}"); do
          detail+="+${path}"
        done
        detail="${detail:0:200}"
      fi
      echo "删掉的设备的订阅没刷新掉，见上面 refresh-clash 的话。" >&2
    fi
    rm -f -- "${output}"
  fi
  if [[ -z "${refresh_reason}" && "${run_ok}" == 1 && ${#finished[@]} -gt 0 ]] &&
     ! python3 "${NODE_CLEANUP_HELPER}" finish --state "${NODE_CLEANUP_PATH}" "${finished[@]}"; then
    refresh_reason="finish_failed"
  fi
  if [[ -n "${refresh_reason}" || "${run_ok}" != 1 || ${#reasons[@]} -gt 0 ]]; then
    [[ "${run_ok}" == 1 ]] || refresh_reason="${refresh_reason:-run_failed}"
    node_cleanup_failed "${before}" "${refresh_reason:-settings_failed}" "${detail}" ${reasons[@]+"${reasons[@]}"}
    return 1
  fi
  node_cleanup_audit_done "${before}"
}

# refresh-clash 的输出里能转出去的：它自己说的原订阅变没变、诊断行；别的底层输出（可能带配置内容）不转
# 刷新里 relay-refresh 退回没做完时它打的是 permission_recovery_required：转成 relay_recovery_required，免得 runner 当成
# AWG 节点改动的退回没做完、指到 node-change-rollback-failed 审计。「恢复未完成」那几行带着要核的备份、事务路径。
forward_refresh_lines() {   # $1 输出文件
  grep -E '^SERVER_KIT_DIAGNOSTIC:|订阅同步失败|原订阅|缺少现有订阅目录|恢复未完成' "$1" |
    sed 's/^SERVER_KIT_DIAGNOSTIC:permission_recovery_required$/SERVER_KIT_DIAGNOSTIC:relay_recovery_required/' >&2 || true
}

# 要人工处理时怎么处理（$1 是 node-cleanup-manual 审计记的那样）
node_cleanup_manual_advice() {
  case "${1:-}" in
    /*) printf '%s' "订阅刷新半路失败，原订阅留在 $1：把它挪回 /var/lib/secure-file-service/clash-subscriptions" ;;
    payload-missing) printf '%s' "订阅目录 /var/lib/secure-file-service/clash-subscriptions 不在（上次刷新半路失败没挪回去）：把 /var/lib/secure-file-service/.clash-subscriptions.rollback.* 挪回去" ;;
    relay-recovery*)
      local paths="${1#relay-recovery}"
      printf '%s' "订阅刷新里服务端转发（Xray、出口 DNS）恢复没做完：照「恢复未完成」那几行的备份、事务${paths:+（${paths#+}）}核 Xray 和出口 DNS"
      ;;
    cleanup-list-unwritable*)   # 后面带着的是强制刷新自己要人工处理的那样
      local refresh="${1#cleanup-list-unwritable}"
      printf '%s' "待收拾清单 ${NODE_CLEANUP_PATH} 写不进（坏了或满了），系统不会自动重试：修好或排空清单，再用 network node cleanup <名字> --json 补记这台"
      [[ -z "${refresh}" ]] || printf '；另外%s' "$(node_cleanup_manual_advice "${refresh#+}")"
      ;;
    empty-guard*)
      local blockers="${1#empty-guard}"
      blockers="${blockers#+}"
      if [[ -z "${blockers}" ]]; then
        printf '%s' "登记里一台启用的设备都没有，可现在发着的订阅配置 ${CLASH_CONFIG}、停用登记、VLESS 策略或待收拾清单读不懂，没发空订阅：核这几份"
      else
        # 删 VLESS 也进清单以后，不在清单里还发着的只剩已删除但未清理的 VLESS 客户端，或者 peers.tsv 坏了。
        # 「...」是审计放不下、没列全的（见 cleanup_removed_nodes），不出命令，说去哪看全
        local commands="" blocker="" more=""
        for blocker in ${blockers//+/ }; do
          if [[ "${blocker}" == ... ]]; then
            more="；还有没列全的几台，见 ${CLASH_CONFIG} 的 downloads 里不在待收拾清单、也没停用的，一样补记"
          else
            commands+="${commands:+、}network node cleanup ${blocker} --json"
          fi
        done
        printf '%s' "登记里一台启用的设备都没有，可现在发着的订阅里还有不在待收拾清单里、也没停用的设备（${blockers//+/、}），没发空订阅：是已删除但未清理的 VLESS 客户端的话，逐个补记：${commands}${more}；是启用着的 AWG 设备的话，/etc/amneziawg/peers.tsv 坏了，核它"
      fi
      ;;
    *) printf '%s' "见服务端审计 node-cleanup-manual 记的是哪样" ;;
  esac
}

node_cleanup_listed() {   # $1 名字：还在待收拾清单里（清单读不出来也当在）
  local status=0
  python3 "${NODE_CLEANUP_HELPER}" has --state "${NODE_CLEANUP_PATH}" --name "$1" 2>/dev/null || status=$?
  [[ "${status}" != 1 ]]
}

node_cleanup_reason() {   # $1 名字：清单里记的没成原因（没有就空）
  python3 "${NODE_CLEANUP_HELPER}" list --state "${NODE_CLEANUP_PATH}" 2>/dev/null |
    awk -F '\t' -v name="$1" '$1 == name {print $3}'
}

# 之前没收拾成（失败次数不是 0）、这次从清单里销了的，记 node-cleanup-done
node_cleanup_audit_done() {   # $1 排空之前的清单（list 的输出）
  local name="" attempts="" reason="" after=""
  after="$(python3 "${NODE_CLEANUP_HELPER}" list --state "${NODE_CLEANUP_PATH}" 2>/dev/null)" || return 0
  while IFS=$'\t' read -r name attempts reason; do
    [[ -n "${name}" && "${attempts:-0}" != 0 ]] || continue
    ! awk -F '\t' -v name="${name}" '$1 == name {found = 1} END {exit !found}' <<< "${after}" || continue
    bash "${AWG_MANAGER}" cleanup-audit done "${name}" >/dev/null 2>&1 || echo "警告：${name} 已收拾完，但写审计失败。" >&2
  done <<< "$1"
}

# 这次没排空：清单里每台的下次时间往后拉、记原因（$2 是这次大家的原因，后面「名字=原因」的另记）；头一次没成、或者
# 原因变了，记审计 node-cleanup-pending（原因）或 node-cleanup-manual（要挪回的目录）。
node_cleanup_failed() {   # $1 排空之前的清单 $2 原因 $3 manual 时的目录 $4… --name 名字=原因
  local before="$1" reason="$2" detail="$3" name="" attempts="" old_reason="" now_reason="" after=""
  shift 3
  python3 "${NODE_CLEANUP_HELPER}" failed --state "${NODE_CLEANUP_PATH}" --reason "${reason}" "$@" || true
  after="$(python3 "${NODE_CLEANUP_HELPER}" list --state "${NODE_CLEANUP_PATH}" 2>/dev/null)" || after=""
  if [[ "${reason}" == manual ]]; then
    NODE_CLEANUP_OUTCOME="manual"
    NODE_CLEANUP_DETAIL="${detail}"
  else
    NODE_CLEANUP_OUTCOME="pending"
  fi
  while IFS=$'\t' read -r name attempts now_reason; do
    [[ -n "${name}" ]] || continue
    old_reason="$(awk -F '\t' -v name="${name}" '$1 == name {print $2 "\t" $3}' <<< "${before}")"
    [[ -z "${old_reason}" || "${old_reason%%$'\t'*}" == 0 || "${old_reason#*$'\t'}" != "${now_reason}" ]] || continue
    if [[ "${now_reason}" == manual ]]; then
      bash "${AWG_MANAGER}" cleanup-audit manual "${name}" "${detail:-unknown}" >/dev/null 2>&1 ||
        echo "警告：${name} 没收拾完，写审计也失败了。" >&2
    else
      bash "${AWG_MANAGER}" cleanup-audit pending "${name}" "${now_reason}" >/dev/null 2>&1 ||
        echo "警告：${name} 没收拾完，写审计也失败了。" >&2
    fi
  done <<< "${after}"
}

# 删设备成了、收拾没做完：照实说，并转出诊断行（runner 认它，面板任务详情照它提示）。订阅目录在刷新半路没挪回去的
# 要人工处理，自动重试只会一直失败，不说「会重试」。
node_cleanup_warning() {   # $1 设备名 $2 可选：要人工处理的那样（不看清单里记的）
  local detail="${2:-}"
  if [[ -n "${detail}" || "$(node_cleanup_reason "$1")" == manual ]]; then
    detail="${detail:-${NODE_CLEANUP_DETAIL}}"
    echo "警告：设备 $1 已删除，但收拾它留下的东西没做完，要人工处理（系统重试不会自己好）：" \
      "$(node_cleanup_manual_advice "${detail}")；处理完再跑" \
      "SERVER_KIT_NETWORK_WRITES=1 server-kit-manager.sh network node cleanup --json。" >&2
    safe_diagnostic node_cleanup_manual "$1" || true
  else
    echo "警告：设备 $1 已删除，但它的订阅、取档案令牌等没收拾完；入网对账会按间隔重试，" \
      "也可以在 VPS 上跑 SERVER_KIT_NETWORK_WRITES=1 server-kit-manager.sh network node cleanup $1 --json。" >&2
    safe_diagnostic node_cleanup_pending "$1" || true
  fi
}

cleanup_removed_nodes_json() {   # $1 可选：先把这台记进清单（清单没记上时手动补）
  local name="${1:-}"
  [[ "${SERVER_KIT_NETWORK_WRITES:-0}" == "1" ]] || { fail "节点写操作未启用。"; return 1; }
  if [[ -n "${name}" ]]; then
    [[ "${name}" =~ ^[A-Za-z0-9][A-Za-z0-9_.-]{0,63}$ ]] || { fail "节点名称格式不正确。"; return 1; }
    python3 "${NODE_CLEANUP_HELPER}" mark --state "${NODE_CLEANUP_PATH}" --name "${name}" || {
      fail "记不进待收拾清单 ${NODE_CLEANUP_PATH}。"
      return 1
    }
  fi
  if ! cleanup_removed_nodes; then
    if [[ "${NODE_CLEANUP_OUTCOME}" == manual ]]; then
      fail "删掉的设备没收拾完，要人工处理：$(node_cleanup_manual_advice "${NODE_CLEANUP_DETAIL}")；处理完再重跑。"
    else
      fail "删掉的设备没收拾完，留在待收拾清单里；稍后重跑。"
    fi
    return 1
  fi
  printf '%s\n' '{"schema_version":1,"operation":"node-cleanup","state":"completed"}'
}

# 入网对账跑在沙箱里（ProtectSystem=strict），写不了订阅目录：待收拾的到点了就交给沙箱外的临时 unit 排空（照 duckdns
# 刷新订阅那样）。同名临时 unit 还在跑时 systemd-run 直接失败，不叠加；临时 unit 等这边放了管理变更锁再拿。
# 测试里只在换了 SYSTEMD_RUN_BIN 时才交，检查机上不起真的临时 unit。
launch_node_cleanup() {
  [[ -e "${NODE_CLEANUP_PATH}" ]] || return 0
  python3 "${NODE_CLEANUP_HELPER}" due --state "${NODE_CLEANUP_PATH}" 2>/dev/null || return 0
  [[ "${SERVER_KIT_TESTING:-0}" != "1" || "${SYSTEMD_RUN_BIN}" != /usr/bin/systemd-run ]] || return 0
  "${SYSTEMD_RUN_BIN}" --quiet --collect --unit=server-kit-node-cleanup --setenv=SERVER_KIT_NETWORK_WRITES=1 \
    "${SCRIPT_DIR}/$(basename -- "${SCRIPT_PATH}")" network node cleanup --json >/dev/null 2>&1 || true
}
