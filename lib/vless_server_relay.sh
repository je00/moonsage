# shellcheck shell=bash
# 服务端转发的生命周期（relay-enable、relay-refresh、relay-dns、relay-vless-enable、relay-shadowsocks-disable、
# mid-legacy-retire）：debian_vless_manager.sh 定好 SCRIPT_DIR 和各路径变量以后 source 进来，用它的变量（SERVER_RELAY_*、
# EXIT_DNS_*、CLASH_*、CONFIG_PATH…）和函数（activate_xray_candidate、read_public_inbound、load_public_state、
# save_public_state、clash_public_config、validate_port）。
# 从 debian_vless_manager.sh 挪出来的（X19，按职责拆；挪的那个提交只挪不改）。

ensure_server_relay_helper() {
  [[ -r "${SERVER_RELAY_HELPER}" ]] || {
    echo "缺少服务端中转模块：${SERVER_RELAY_HELPER}" >&2
    return 1
  }
}

render_server_relay_candidate() {
  local output="$1"
  ensure_server_relay_helper
  [[ -r "${CONFIG_PATH}" ]] || { echo "Xray 配置不存在：${CONFIG_PATH}" >&2; return 1; }
  [[ -r "${CLASH_INPUT_CONFIG}" ]] || { echo "缺少已保存的出口代理配置。" >&2; return 1; }
  python3 "${SERVER_RELAY_HELPER}" render-xray \
    --config "${SERVER_RELAY_CONFIG}" \
    --clash-inputs "${CLASH_INPUT_CONFIG}" \
    --xray "${CONFIG_PATH}" \
    --peer-db "${AWG_PEER_DB}" \
    --vless-policy "${VLESS_ACCESS_PATH}" \
    --public-tag "${PUBLIC_INBOUND_TAG}" \
    --awg-state "${AWG_STATE_FILE}" \
    --xray-public-state "${PUBLIC_STATE_FILE}" \
    --output "${output}"
}

exit_dns_lifecycle() {
  local operation="$1"
  local transaction="$2"
  python3 "${EXIT_DNS_HELPER}" "${operation}" \
    --config "${SERVER_RELAY_CONFIG}" --clash-inputs "${CLASH_INPUT_CONFIG}" \
    --worker-dir "${EXIT_DNS_DIR}" --systemd-dir "${EXIT_DNS_SYSTEMD_DIR}" \
    --transaction "${transaction}" --xray-bin "${XRAY_BIN}" \
    --systemctl-bin "${EXIT_DNS_SYSTEMCTL_BIN}"
}

refresh_server_relay() (
  local candidate=""
  local backup=""
  local dns_transaction=""
  local restart_service="0"
  local dns_committed="0"
  local xray_activated="0"
  [[ -r "${SERVER_RELAY_CONFIG}" ]] || {
    echo "服务端中转尚未启用，无需刷新。"
    return 0
  }
  candidate="$(mktemp "${CONFIG_DIR}/.server-relay.XXXXXX.json")"
  trap '
    recovery_status=$?
    if [[ "${dns_committed}" != "1" && -n "${dns_transaction}" ]]; then
      # Restore worker credentials/listeners before routing the old Xray back
      # through them. A failed recovery must remain visible and retryable.
      if ! exit_dns_lifecycle rollback "${dns_transaction}"; then
        echo "SERVER_KIT_DIAGNOSTIC:permission_recovery_required" >&2
        echo "出口 DNS 恢复未完成；保留事务：${dns_transaction}" >&2
        recovery_status=1
      fi
      if [[ "${xray_activated}" == "1" && -r "${backup}" ]]; then
        if ! cp -a -- "${backup}" "${CONFIG_PATH}" ||
           { [[ "${restart_service}" == "1" ]] &&
             { ! systemctl restart "${SERVICE_NAME}" || ! systemctl is-active --quiet "${SERVICE_NAME}"; }; }; then
          echo "SERVER_KIT_DIAGNOSTIC:permission_recovery_required" >&2
          echo "Xray 恢复未完成；保留备份：${backup}" >&2
          recovery_status=1
        fi
      fi
    fi
    rm -f -- "${candidate}"
    exit "${recovery_status}"
  ' EXIT
  trap 'exit 130' INT
  trap 'exit 143' TERM
  render_server_relay_candidate "${candidate}" || return 1
  "${XRAY_BIN}" run -test -format=json -config "${candidate}" || return 1
  install -d -m 700 "${EXIT_DNS_TRANSACTION_ROOT}" || return 1
  dns_transaction="$(mktemp -d "${EXIT_DNS_TRANSACTION_ROOT}/change.XXXXXX")" || return 1
  if ! exit_dns_lifecycle prepare "${dns_transaction}"; then
    echo "出口 DNS 配置未通过预检，现有服务未切换。" >&2
    return 1
  fi
  if ! exit_dns_lifecycle apply "${dns_transaction}"; then
    echo "出口 DNS worker 未能就绪，现有 Xray 配置未切换。" >&2
    return 1
  fi
  if cmp -s -- "${candidate}" "${CONFIG_PATH}"; then
    if ! exit_dns_lifecycle commit "${dns_transaction}"; then
      return 1
    fi
    dns_committed="1"
    rm -f -- "${candidate}"
    echo "服务端中转配置已是最新状态。"
    return 0
  fi
  systemctl is-active --quiet "${SERVICE_NAME}" && restart_service="1"
  backup="$(mktemp "${CONFIG_PATH}.bak.XXXXXXXX")" || return 1
  cp -a -- "${CONFIG_PATH}" "${backup}" || return 1
  # Mark rollback before activation: a signal can arrive after install but before
  # activate_xray_candidate returns to this shell.
  xray_activated="1"
  if ! activate_xray_candidate "${candidate}" "${backup}" "${restart_service}"; then
    return 1
  fi
  if ! exit_dns_lifecycle commit "${dns_transaction}"; then
    echo "出口 DNS 事务提交失败，正在恢复旧 worker 和 Xray 配置。" >&2
    return 1
  fi
  dns_committed="1"
  rm -f -- "${candidate}"
  echo "服务端中转出口已同步，Xray 配置校验通过。"
)

configure_server_relay_dns() (
  local relay_backup=""
  local exit_id=""
  local completed="0"
  local -a arguments=(configure-dns --config "${SERVER_RELAY_CONFIG}" --clash-inputs "${CLASH_INPUT_CONFIG}")
  [[ -r "${SERVER_RELAY_CONFIG}" ]] || { echo "请先启用服务端中转。" >&2; return 1; }
  relay_backup="$(mktemp)" || return 1
  cp -a -- "${SERVER_RELAY_CONFIG}" "${relay_backup}" || return 1
  trap '
    [[ "${completed}" == "1" ]] || cp -a -- "${relay_backup}" "${SERVER_RELAY_CONFIG}"
    rm -f -- "${relay_backup}"
  ' EXIT
  trap 'exit 130' INT
  trap 'exit 143' TERM
  for exit_id in "$@"; do arguments+=(--exit-id "${exit_id}"); done
  if ! python3 "${SERVER_RELAY_HELPER}" "${arguments[@]}" || ! refresh_server_relay; then
    return 1
  fi
  completed="1"
  rm -f -- "${relay_backup}"
  echo "出口一致 DNS 模式已应用。"
)

enable_vless_server_relay() (
  local relay_backup=""
  local xray_backup=""
  local original_xray_active="0"
  local relay_applied="0"
  local completed="0"
  ensure_server_relay_helper
  [[ -r "${SERVER_RELAY_CONFIG}" ]] || {
    echo "请先启用服务端中转基础配置。" >&2
    return 1
  }
  [[ -r "${CLASH_SERVICE_CONFIG}" ]] || {
    echo "Clash 订阅服务尚未安装。" >&2
    return 1
  }
  relay_backup="$(mktemp)" || return 1
  cp -a -- "${SERVER_RELAY_CONFIG}" "${relay_backup}" || return 1
  xray_backup="$(mktemp "${CONFIG_PATH}.vless-enable.XXXXXXXX")" || return 1
  cp -a -- "${CONFIG_PATH}" "${xray_backup}" || return 1
  systemctl is-active --quiet "${SERVICE_NAME}" && original_xray_active="1"
  trap '
    recovery_status=$?
    if [[ "${completed}" != "1" ]]; then
      recovery_failed=0
      if ! cp -a -- "${relay_backup}" "${SERVER_RELAY_CONFIG}"; then
        recovery_failed=1
      elif [[ "${relay_applied}" == "1" ]] && ! refresh_server_relay; then
        recovery_failed=1
      fi
      # Re-rendering the old relay is needed to reconcile workers, but fields
      # newly added to the base (for example local statistics) can survive it.
      # Restore the precise pre-enable Xray bytes and metadata as the final step.
      if ! cmp -s -- "${xray_backup}" "${CONFIG_PATH}"; then
        if ! cp -a -- "${xray_backup}" "${CONFIG_PATH}" ||
           { [[ "${original_xray_active}" == "1" ]] &&
             { ! systemctl restart "${SERVICE_NAME}" || ! systemctl is-active --quiet "${SERVICE_NAME}"; }; }; then
          recovery_failed=1
        fi
      fi
      if [[ "${recovery_failed}" == "1" ]]; then
        echo "SERVER_KIT_DIAGNOSTIC:permission_recovery_required" >&2
        echo "VLESS 转发恢复未完成；保留配置备份：${relay_backup}；Xray：${xray_backup}" >&2
        exit 1
      fi
    fi
    rm -f -- "${relay_backup}" "${xray_backup}"
    exit "${recovery_status}"
  ' EXIT
  trap 'exit 130' INT
  trap 'exit 143' TERM
  python3 "${SERVER_RELAY_HELPER}" enable-vless --config "${SERVER_RELAY_CONFIG}" >/dev/null || return 1
  # Every automatic DNS worker must be validated and ready before the public
  # relay can reference its authenticated loopback listener.
  relay_applied="1"
  refresh_server_relay || return 1
  if ! bash "${FILE_MANAGER}" refresh-clash >/dev/null; then
    echo "VLESS 转发订阅刷新失败，正在恢复原有中转和 DNS worker。" >&2
    return 1
  fi
  completed="1"
  echo "VLESS 服务端转发已启用：复用 443，每份订阅使用独立 UUID。"
  echo "现有 Shadowsocks 2083 保留，待旧设备验证成功后再关闭。"
)

disable_shadowsocks_server_relay() {
  local candidate=""
  local xray_backup=""
  local relay_backup=""
  local port=""
  local firewall_existed="0"
  ensure_server_relay_helper
  [[ -r "${SERVER_RELAY_CONFIG}" ]] || { echo "服务端中转尚未配置。" >&2; return 1; }
  # Reconcile the existing VLESS/DNS baseline before the separate legacy
  # Shadowsocks port transaction. Its rollback then never references unstarted
  # automatic workers; changing only the SS listener does not change workers.
  refresh_server_relay || return 1
  port="$(python3 - "${SERVER_RELAY_CONFIG}" <<'PYTHON'
import json,sys
value=json.load(open(sys.argv[1], encoding="utf-8"))
port=value.get("port")
if isinstance(port, bool) or not isinstance(port, int) or not 1 <= port <= 65535:
    raise SystemExit(1)
print(port)
PYTHON
)" || { echo "无法读取 Shadowsocks 中转端口。" >&2; return 1; }
  if bash "${FIREWALL_MANAGER}" verify-port open "${port}" public both permanent >/dev/null 2>&1; then
    firewall_existed="1"
  fi
  relay_backup="$(mktemp)"
  cp -a -- "${SERVER_RELAY_CONFIG}" "${relay_backup}"
  candidate="$(mktemp "${CONFIG_DIR}/.server-relay-disable.XXXXXX.json")"
  xray_backup="${CONFIG_PATH}.bak.$(date +%Y%m%d%H%M%S)"
  trap 'rm -f -- "${candidate:-}" "${relay_backup:-}"' RETURN

  python3 "${SERVER_RELAY_HELPER}" disable-shadowsocks --config "${SERVER_RELAY_CONFIG}" >/dev/null
  if ! render_server_relay_candidate "${candidate}" || \
     ! activate_xray_candidate "${candidate}" "${xray_backup}" "1"; then
    cp -a -- "${relay_backup}" "${SERVER_RELAY_CONFIG}"
    return 1
  fi
  if ! bash "${SECURITY_MANAGER}" refresh-ports --quiet >/dev/null || \
     ! bash "${FIREWALL_MANAGER}" close-port "${port}" public both --yes >/dev/null; then
    cp -a -- "${xray_backup}" "${CONFIG_PATH}"
    cp -a -- "${relay_backup}" "${SERVER_RELAY_CONFIG}"
    systemctl restart "${SERVICE_NAME}" >/dev/null 2>&1 || true
    [[ "${firewall_existed}" == "1" ]] && bash "${FIREWALL_MANAGER}" open-port "${port}" public both permanent --yes >/dev/null 2>&1 || true
    bash "${SECURITY_MANAGER}" refresh-ports --quiet >/dev/null 2>&1 || true
    echo "2083 入站或防火墙撤销失败，原配置已恢复。" >&2
    return 1
  fi
  if ! bash "${FILE_MANAGER}" refresh-clash >/dev/null; then
    cp -a -- "${xray_backup}" "${CONFIG_PATH}"
    cp -a -- "${relay_backup}" "${SERVER_RELAY_CONFIG}"
    systemctl restart "${SERVICE_NAME}" >/dev/null 2>&1 || true
    [[ "${firewall_existed}" == "1" ]] && bash "${FIREWALL_MANAGER}" open-port "${port}" public both permanent --yes >/dev/null 2>&1 || true
    bash "${SECURITY_MANAGER}" refresh-ports --quiet >/dev/null 2>&1 || true
    echo "订阅移除 Shadowsocks 节点失败，原配置已恢复。" >&2
    return 1
  fi
  rm -f -- "${candidate}" "${relay_backup}"
  candidate=""
  relay_backup=""
  trap - RETURN
  echo "Shadowsocks 服务端中转已删除：Xray 不再监听 ${port}，防火墙和订阅已同步撤销。"
}

enable_server_relay() {
  local port="${1:-2083}"
  local candidate=""
  local xray_backup=""
  local relay_backup=""
  local relay_existed="0"
  local firewall_existed="0"
  local subscriptions_refreshed="0"
  validate_port "${port}" || { echo "服务端中转端口无效：${port}" >&2; return 1; }
  port="$((10#${port}))"
  ensure_server_relay_helper
  [[ -r "${CLASH_INPUT_CONFIG}" ]] || { echo "缺少已保存的出口代理配置。" >&2; return 1; }
  [[ -r "${CONFIG_PATH}" ]] || { echo "Xray 配置不存在：${CONFIG_PATH}" >&2; return 1; }
  if [[ -r "${SERVER_RELAY_CONFIG}" ]]; then
    refresh_server_relay || return 1
  fi

  if [[ ! -r "${SERVER_RELAY_CONFIG}" ]] && ss -H -lntu 2>/dev/null | \
      awk -v wanted=":${port}" '$5 ~ (wanted "$") {found=1} END {exit !found}'; then
    echo "端口 ${port} 已被其他服务监听。" >&2
    return 1
  fi
  relay_backup="$(mktemp)"
  if [[ -r "${SERVER_RELAY_CONFIG}" ]]; then
    cp -a -- "${SERVER_RELAY_CONFIG}" "${relay_backup}"
    relay_existed="1"
  fi
  if bash "${FIREWALL_MANAGER}" verify-port open "${port}" public both permanent >/dev/null 2>&1; then
    firewall_existed="1"
  fi
  candidate="$(mktemp "${CONFIG_DIR}/.server-relay.XXXXXX.json")"
  xray_backup="${CONFIG_PATH}.bak.$(date +%Y%m%d%H%M%S)"
  trap 'rm -f -- "${candidate:-}" "${relay_backup:-}"' RETURN

  python3 "${SERVER_RELAY_HELPER}" init --config "${SERVER_RELAY_CONFIG}" --port "${port}" >/dev/null
  if ! render_server_relay_candidate "${candidate}" || \
     ! activate_xray_candidate "${candidate}" "${xray_backup}" "1"; then
    if [[ "${relay_existed}" == "1" ]]; then cp -a -- "${relay_backup}" "${SERVER_RELAY_CONFIG}"; else rm -f -- "${SERVER_RELAY_CONFIG}"; fi
    return 1
  fi
  if ! bash "${SECURITY_MANAGER}" refresh-ports --quiet >/dev/null; then
    cp -a -- "${xray_backup}" "${CONFIG_PATH}"
    systemctl restart "${SERVICE_NAME}" >/dev/null 2>&1 || true
    if [[ "${relay_existed}" == "1" ]]; then cp -a -- "${relay_backup}" "${SERVER_RELAY_CONFIG}"; else rm -f -- "${SERVER_RELAY_CONFIG}"; fi
    bash "${SECURITY_MANAGER}" refresh-ports --quiet >/dev/null 2>&1 || true
    echo "中转端口事实刷新失败，Xray 和中转配置已恢复。" >&2
    return 1
  fi
  if ! bash "${FIREWALL_MANAGER}" open-port "${port}" public both permanent --yes >/dev/null; then
    cp -a -- "${xray_backup}" "${CONFIG_PATH}"
    systemctl restart "${SERVICE_NAME}" >/dev/null 2>&1 || true
    bash "${SECURITY_MANAGER}" refresh-ports --quiet >/dev/null 2>&1 || true
    if [[ "${relay_existed}" == "1" ]]; then cp -a -- "${relay_backup}" "${SERVER_RELAY_CONFIG}"; else rm -f -- "${SERVER_RELAY_CONFIG}"; fi
    echo "中转端口防火墙放行失败，Xray 和中转配置已恢复。" >&2
    return 1
  fi
  if [[ -r "${CLASH_SERVICE_CONFIG}" ]]; then
    if ! bash "${FILE_MANAGER}" refresh-clash >/dev/null; then
      cp -a -- "${xray_backup}" "${CONFIG_PATH}"
      systemctl restart "${SERVICE_NAME}" >/dev/null 2>&1 || true
      bash "${SECURITY_MANAGER}" refresh-ports --quiet >/dev/null 2>&1 || true
      [[ "${firewall_existed}" == "1" ]] || bash "${FIREWALL_MANAGER}" close-port "${port}" public both --yes >/dev/null 2>&1 || true
      if [[ "${relay_existed}" == "1" ]]; then cp -a -- "${relay_backup}" "${SERVER_RELAY_CONFIG}"; else rm -f -- "${SERVER_RELAY_CONFIG}"; fi
      echo "订阅刷新失败，Xray、中转配置和新增防火墙规则已恢复。" >&2
      return 1
    fi
    subscriptions_refreshed="1"
  fi
  rm -f -- "${candidate}" "${relay_backup}"
  candidate=""
  relay_backup=""
  trap - RETURN
  echo "服务端中转已启用：TCP/UDP ${port}，全部订阅已加入 SERVER.RELAY。"
  [[ "${subscriptions_refreshed}" == "1" ]] || echo "Clash 订阅服务尚未安装；安装后会自动包含该节点。"
}

# X17 第二步：共用 MID 身份（通用客户端，server-kit-mid-legacy）的 UUID 换成哪都不发的值（server_kit_relay
# retire-mid-legacy 算，跑两次第二次不换）。不上线跑：主线看 server-kit-mid-legacy 连续没流量、老板手动更新过订阅
# 以后再跑。先整份刷新订阅（里面先 relay-refresh），核现发布的每份订阅都不用共用的，再换、重启 xray；状态文件和手配
# 用的导出跟着换（改伪装域名、前门、监听事务都从状态文件读 UUID 再写回），最后再刷新一次订阅。新值不往终端打。
retire_mid_legacy() {
  local candidate=""
  local backup=""
  local result=""
  local uuid=""
  ensure_server_relay_helper || return 1
  [[ -r "${SERVER_RELAY_CONFIG}" ]] || {
    echo "服务端中转没配过：设备没有自己的 MID 身份，不能退役共用的。" >&2
    return 1
  }
  [[ -r "${CONFIG_PATH}" ]] || { echo "Xray 配置不存在：${CONFIG_PATH}" >&2; return 1; }
  if [[ -r "${CLASH_SERVICE_CONFIG}" ]] && ! bash "${FILE_MANAGER}" refresh-clash >/dev/null; then
    echo "订阅整份刷新失败，共用 MID 身份没退役。" >&2
    return 1
  fi
  candidate="$(mktemp "${CONFIG_DIR}/.mid-retire.XXXXXX.json")" || return 1
  backup="${CONFIG_PATH}.bak.$(date +%Y%m%d%H%M%S)"
  trap 'rm -f -- "${candidate:-}"' RETURN
  result="$(python3 "${SERVER_RELAY_HELPER}" retire-mid-legacy --config "${SERVER_RELAY_CONFIG}" \
    --xray "${CONFIG_PATH}" --public-tag "${PUBLIC_INBOUND_TAG}" --payload-dir "${CLASH_PAYLOAD_DIR}" \
    --output "${candidate}")" || { echo "共用 MID 身份没退役（原因见上）。" >&2; return 1; }
  if [[ "${result}" == '{"changed": false}' ]]; then
    echo "共用 MID 身份已经退役过，xray 没动。"
  elif ! activate_xray_candidate "${candidate}" "${backup}" "1"; then
    echo "xray 没换成，共用 MID 身份照旧。" >&2
    return 1
  fi
  uuid="$(read_public_inbound | sed -n 3p)" || return 1
  load_public_state
  if [[ -r "${PUBLIC_STATE_FILE}" ]]; then   # 写完再读一次核（审查二低 1）：读回的不是退役值，改伪装域名、前门会写回共用的
    [[ "${VLESS_PUBLIC_UUID:-}" == "${uuid}" ]] || save_public_state "${VLESS_PUBLIC_PORT}" "${uuid}" "${VLESS_PUBLIC_SERVER_NAME}" \
      "${VLESS_PUBLIC_REALITY_KEY}" "${VLESS_PUBLIC_SHORT_ID}" "${VLESS_PUBLIC_LISTEN_ADDRESS}" || true
    VLESS_PUBLIC_UUID=""; load_public_state; [[ "${VLESS_PUBLIC_UUID}" == "${uuid}" ]] || {
      echo "${PUBLIC_STATE_FILE} 读回的 UUID 不是退役值（xray 已退役）：整理这个文件以后重跑 mid-legacy-retire。" >&2; return 1; }
  fi
  # 退役标记（审查一低 4）：订阅骨架带进摘要，以后没了身份密钥时 clash_bundle 拒发，不拿退役值当共用身份发出去
  if ! grep -qx 'VLESS_PUBLIC_MID_LEGACY_RETIRED="1"' "${PUBLIC_STATE_FILE}" 2>/dev/null &&
     ! (umask 077; printf 'VLESS_PUBLIC_MID_LEGACY_RETIRED="1"\n' >> "${PUBLIC_STATE_FILE}"); then
    echo "警告：${PUBLIC_STATE_FILE} 没记上退役标记；以后没了身份密钥时订阅会带退役值，先补上这一行。" >&2
  fi
  if [[ -f "${SERVER_KIT_DIR}/public-vless-clash.yaml" ]] &&
     ! (umask 077; clash_public_config > "${SERVER_KIT_DIR}/public-vless-clash.yaml"); then
    echo "警告：${SERVER_KIT_DIR}/public-vless-clash.yaml 没重写成。" >&2
  fi
  if [[ "${result}" != '{"changed": false}' && -r "${CLASH_SERVICE_CONFIG}" ]] &&
     ! bash "${FILE_MANAGER}" refresh-clash >/dev/null; then
    echo "警告：退役后的订阅刷新失败（订阅里本来就是每台自己的 MID，不影响），稍后再刷新一次。" >&2
  fi
  echo "共用 MID 身份已退役：还拿着共用身份的设备 MID 断了，更新一次订阅（订阅下载直连，不经 MID）就好。"
}
