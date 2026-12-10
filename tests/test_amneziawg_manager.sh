#!/usr/bin/env bash

set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
MANAGER_PATH="${SCRIPT_DIR}/../amneziawg-setup.sh"

# shellcheck disable=SC1090
source "${MANAGER_PATH}"

# Git for Windows 的 install.exe 无法在临时目录设置 Unix 权限；测试只验证内容。
if [[ "${MSYSTEM:-}" != "" ]]; then
  install() {
    local directory_mode=0
    local operands=()
    while (($#)); do
      case "$1" in
        -d) directory_mode=1; shift ;;
        -m|-o|-g) shift 2 ;;
        --) shift ;;
        *) operands+=("$1"); shift ;;
      esac
    done
    if (( directory_mode )); then
      mkdir -p -- "${operands[@]}"
    else
      cp -- "${operands[-2]}" "${operands[-1]}"
    fi
  }

  # Git for Windows 会把软连接落成普通文件；这里仅模拟兼容路径的内容。
  ensure_awg_quick_compat_link() {
    mkdir -p -- "${AWG_QUICK_CONFIG_DIR}"
    cp -- "${CONF}" "${AWG_QUICK_COMPAT_CONF}"
  }
fi

test_dir="$(mktemp -d)"
trap 'rm -rf -- "${test_dir}"' EXIT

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


awg() {
  local action="${1:-}"
  local key=""
  local counter=0
  case "${action}" in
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
    show)
      return 0
      ;;
    *)
      echo "测试 awg 收到未知命令：${action}" >&2
      return 1
      ;;
  esac
}

qrencode() {
  local content=""
  content="$(cat)"
  grep -q '^Endpoint = ' <<< "${content}"
  echo "██ AWG 测试二维码 ██"
}


assert_manual_editor_compatible_h_values() {
  local field=""
  local value=""
  for field in AWG_H1 AWG_H2 AWG_H3 AWG_H4; do
    value="${!field//$'\r'/}"
    [[ "${value}" =~ ^[0-9]{1,9}-[0-9]{1,9}$ ]] || {
      echo "失败：${field}=${value} 超出 Windows 手动编辑器兼容的 9 位范围。"
      return 1
    }
  done
}

# 生成器使用安全随机数；重复取样把旧实现产生 10 位 H 值的复现概率提高到接近 100%。
for _ in {1..8}; do
  unset AWG_JC AWG_JMIN AWG_JMAX AWG_S1 AWG_S2 AWG_S3 AWG_S4
  unset AWG_H1 AWG_H2 AWG_H3 AWG_H4 AWG_I1
  ensure_obfuscation_parameters
  assert_manual_editor_compatible_h_values
done

install_and_run >/dev/null
printf '{"schema_version":1,"fqdn":"vpn.example.com"}\n' > "${SERVER_KIT_DIR}/public-endpoint.json"
context="$(show_enrollment_context)"
python3 - "${context}" <<'PYTHON'
import json, sys
value = json.loads(sys.argv[1])
assert [item["host"] for item in value["endpoints"]] == ["vpn.example.com"] * 3
assert [item["port"] for item in value["endpoints"]] == [443, 8443, 5821]
PYTHON
rm -f -- "${SERVER_KIT_DIR}/public-endpoint.json"
context="$(show_enrollment_context)"
python3 - "${context}" <<'PYTHON'
import json, sys
assert {item["host"] for item in json.loads(sys.argv[1])["endpoints"]} == {"203.0.113.10"}
PYTHON

[[ -f "${CONF}" ]] || { echo "失败：没有生成 AWG 服务端配置。"; exit 1; }
[[ -f "${STATE_FILE}" ]] || { echo "失败：没有保存 AWG 状态。"; exit 1; }
if [[ "${MSYSTEM:-}" != "" ]]; then
  [[ -f "${AWG_QUICK_COMPAT_CONF}" ]] || { echo "失败：没有生成 awg-quick 兼容配置。"; exit 1; }
else
  [[ -L "${AWG_QUICK_COMPAT_CONF}" ]] || { echo "失败：没有生成 awg-quick 兼容软连接。"; exit 1; }
  [[ "$(readlink "${AWG_QUICK_COMPAT_CONF}")" == "${CONF}" ]] || {
    echo "失败：awg-quick 兼容软连接没有指向真实配置。"
    exit 1
  }
fi
[[ ! -s "${PEER_DB}" ]] || { echo "失败：AWG 首次安装创建了默认节点。"; exit 1; }
if grep -q $'^dev\t\|^target\t' "${PEER_DB}"; then
  echo "失败：AWG 创建了 dev/target 默认节点。"
  exit 1
fi
grep -q '^ListenPort = 443$' "${CONF}" || { echo "失败：AWG 主监听端口不正确。"; exit 1; }
if grep -q '^destroy table ' "${NFT_RULES_PATH}"; then
  echo "失败：nftables 规则使用了 Debian 12 不支持的 destroy table。"
  exit 1
fi
grep -q '^table inet server_kit_amneziawg_filter { }$' "${NFT_RULES_PATH}" || {
  echo "失败：nftables 规则没有先声明兼容的过滤表。"
  exit 1
}
grep -q '^flush table inet server_kit_amneziawg_filter$' "${NFT_RULES_PATH}" || {
  echo "失败：nftables 规则没有仅清空 server-kit 过滤表。"
  exit 1
}
grep -q '^table ip server_kit_amneziawg_nat { }$' "${NFT_RULES_PATH}" || {
  echo "失败：nftables 规则没有先声明兼容的 NAT 表。"
  exit 1
}
grep -q '^flush table ip server_kit_amneziawg_nat$' "${NFT_RULES_PATH}" || {
  echo "失败：nftables 规则没有仅清空 server-kit NAT 表。"
  exit 1
}
grep -q 'udp dport 8443.*redirect to :443' "${NFT_RULES_PATH}" || {
  echo "失败：备用端口 8443 没有重定向到主入口。"
  exit 1
}
grep -q 'udp dport 5821.*redirect to :443' "${NFT_RULES_PATH}" || {
  echo "失败：随机备用端口没有重定向到主入口。"
  exit 1
}
# X13：登记是空的（首次安装、还没有节点）时，只装规则的操作一律拒绝、不动（兜底不许照空登记写）。
state_empty="$(sha256sum "${STATE_FILE}" "${NFT_RULES_PATH}")"
if remove_backup_port backup1 >/dev/null 2>&1 || set_backup_port backup1 4321 >/dev/null 2>&1; then
  echo "失败：登记是空的时还能改备用入口。"
  exit 1
fi
[[ "$(sha256sum "${STATE_FILE}" "${NFT_RULES_PATH}")" == "${state_empty}" ]] || {
  echo "失败：登记是空的时改备用入口动了状态或规则。"
  exit 1
}
# 下面备用入口的题要一份非空登记：临时登记一台，题做完清掉（后面要核首次安装的登记是空的）
printf 'port-test\t10.20.0.250\n' > "${PEER_DB}"
if set_backup_port backup2 2053 >/dev/null 2>&1; then
  echo "失败：双入口模式仍允许新增第二个备用端口。"
  exit 1
fi
remove_backup_port backup1 >/dev/null
grep -Fq 'AWG_BACKUP_PORT1=5821' "${STATE_FILE}" || {
  echo "失败：移除 backup1 后没有保留原 backup2 端口。"
  exit 1
}
# shellcheck disable=SC1090
source "${STATE_FILE}"
[[ -z "${AWG_BACKUP_PORT2}" ]] || {
  echo "失败：移除 backup1 后仍保留第二备用入口。"
  exit 1
}
if grep -q 'udp dport 8443' "${NFT_RULES_PATH}"; then
  echo "失败：移除 backup1 后仍生成 8443 转发。"
  exit 1
fi
grep -q 'udp dport 5821.*redirect to :443' "${NFT_RULES_PATH}" || {
  echo "失败：移除 backup1 时破坏了保留的备用入口。"
  exit 1
}
context="$(show_enrollment_context)"
python3 - "${context}" <<'PYTHON'
import json, sys
value = json.loads(sys.argv[1])
assert [item["profile"] for item in value["endpoints"]] == ["main", "backup1"]
assert [item["port"] for item in value["endpoints"]] == [443, 5821]
PYTHON
if remove_backup_port backup1 >/dev/null 2>&1; then
  echo "失败：允许移除最后一个 AWG 备用入口。"
  exit 1
fi
: > "${PEER_DB}"
[[ -r "${AUTO_REBOOT_CONFIG}" ]] || {
  echo "失败：安装前没有写入禁止自动重启配置。"
  exit 1
}

state_before="$(sha256sum "${STATE_FILE}" | awk '{print $1}')"
server_key_before="$(<"${SERVER_KEY_FILE}")"
install_and_run >/dev/null
state_after="$(sha256sum "${STATE_FILE}" | awk '{print $1}')"
[[ "${state_before}" == "${state_after}" ]] || {
  echo "失败：重复 install 改变了端口或混淆参数。"
  exit 1
}
[[ "${server_key_before}" == "$(<"${SERVER_KEY_FILE}")" ]] || {
  echo "失败：重复 install 重置了服务端私钥。"
  exit 1
}

external_private="$(awg genkey)"
external_public="$(printf '%s' "${external_private}" | awg pubkey)"
external_psk="$(awg genpsk)"
printf '%s\n' "${external_psk}" | add_external_peer office-pc 10.20.0.101 "${external_public}" >/dev/null
python3 - "${AWG_ACCESS_PATH}" <<'PYTHON'
import json
import sys

value = json.load(open(sys.argv[1], encoding="utf-8"))
assert "office-pc" not in value.get("clients", {}), "新节点不应继承同名旧访问策略"
PYTHON
grep -Fq "PublicKey = ${external_public}" "${CONF}" || {
  echo "失败：服务端配置没有使用客户端提供的公钥。"
  exit 1
}
grep -Fq "PresharedKey = ${external_psk}" "${CONF}" || {
  echo "失败：服务端配置没有使用客户端提供的预共享密钥。"
  exit 1
}
if grep -q '限制 office-pc' "${NFT_RULES_PATH}"; then
  echo "失败：普通节点默认被访问策略限制。"
  exit 1
fi

phone_private="$(awg genkey)"
phone_public="$(printf '%s' "${phone_private}" | awg pubkey)"
phone_psk="$(awg genpsk)"
printf '%s\n' "${phone_psk}" | add_external_peer home-phone 10.20.0.102 "${phone_public}" >/dev/null
change_access_policy allow office-pc home-phone 22,443 tcp >/dev/null
if grep -q '限制 office-pc' "${NFT_RULES_PATH}"; then
  echo "失败：只保存允许项时不应改变默认完全互通模式。"
  exit 1
fi
change_access_policy mode office-pc restricted >/dev/null
grep -q 'office-pc -> home-phone' "${NFT_RULES_PATH}" || {
  echo "失败：按列表限制后没有生成允许规则。"
  exit 1
}
grep -q '限制 office-pc 横向访问' "${NFT_RULES_PATH}" || {
  echo "失败：按列表限制后没有生成兜底拦截。"
  exit 1
}
change_access_policy mode office-pc unrestricted >/dev/null
if grep -q '限制 office-pc' "${NFT_RULES_PATH}"; then
  echo "失败：恢复完全互通后仍残留拦截规则。"
  exit 1
fi
change_access_policy allow office-pc all 22,443 tcp >/dev/null
change_access_policy allow office-pc all 53 udp >/dev/null
change_access_policy mode office-pc restricted >/dev/null
[[ "$(grep -c 'ip daddr 10.20.0.0/24 tcp dport { 22, 443 }' "${NFT_RULES_PATH}")" -eq 2 ]] || {
  echo "失败：全部节点的指定端口规则没有同时覆盖 VPS 与节点转发。"
  exit 1
}
[[ "$(grep -c 'ip daddr 10.20.0.0/24 udp dport { 53 }' "${NFT_RULES_PATH}")" -eq 2 ]] || {
  echo "失败：同一目标的第二条权限没有追加生效。"
  exit 1
}
change_access_policy deny office-pc all 53 udp >/dev/null
grep -q 'tcp dport { 22, 443 }' "${NFT_RULES_PATH}" || {
  echo "失败：精确删除端口权限时误删了同目标的其他规则。"
  exit 1
}
if grep -q 'udp dport { 53 }' "${NFT_RULES_PATH}"; then
  echo "失败：精确删除后 UDP 端口规则仍然存在。"
  exit 1
fi
change_access_policy allow office-pc home-phone >/dev/null
grep -q 'ip daddr 10.20.0.102 counter accept comment "server-kit office-pc -> home-phone"' "${NFT_RULES_PATH}" || {
  echo "失败：单个节点的全部端口授权没有生效。"
  exit 1
}
change_access_policy allow office-pc all >/dev/null
if grep -q '限制 office-pc' "${NFT_RULES_PATH}"; then
  echo "失败：全部节点与全部端口没有恢复完全互通。"
  exit 1
fi

# 节点互访临时端口拦截：全局开关进访问策略，开启时 forward 链多一条拒绝规则，其余策略变更不会把它冲掉。
peer_ports_rule='tcp dport 49152-65535 counter reject with tcp reset comment "server-kit 节点互访不放行临时端口"'
if grep -Fq "${peer_ports_rule}" "${NFT_RULES_PATH}"; then
  echo "失败：没开启时就生成了节点互访临时端口拦截。"
  exit 1
fi
change_access_policy peer-ports on >/dev/null
grep -Fq "${peer_ports_rule}" "${NFT_RULES_PATH}" || {
  echo "失败：开启后没有生成节点互访临时端口拦截规则。"
  exit 1
}
grep -Fq 'udp dport 49152-65535 counter reject with icmpx type admin-prohibited comment "server-kit 节点互访不放行临时端口"' "${NFT_RULES_PATH}" || {
  echo "失败：开启后没有生成 UDP 拦截规则。"
  exit 1
}
grep -Fq 'log prefix "server-kit-peer-ports: "' "${NFT_RULES_PATH}" || {
  echo "失败：开启后没有生成拦截日志规则。"
  exit 1
}
python3 - "${AWG_ACCESS_PATH}" <<'PYTHON' || { echo "失败：开关没有写进活动访问策略。"; exit 1; }
import json, sys
assert json.load(open(sys.argv[1], encoding="utf-8"))["peer_ephemeral_block"] is True
PYTHON
[[ ! -e "${AWG_ACCESS_PENDING_PATH}" ]] || { echo "失败：开关应用后残留待应用策略。"; exit 1; }
grep -q 'action=access-peer-ports subject=on' "${AUDIT_PATH}" || { echo "失败：开启开关没有写审计。"; exit 1; }
access_before="$(sha256sum "${AWG_ACCESS_PATH}" | awk '{print $1}')"
if change_access_policy peer-ports on >/dev/null 2>&1; then
  echo "失败：已经开启时重复开启没有被拒绝。"
  exit 1
fi
[[ "$(sha256sum "${AWG_ACCESS_PATH}" | awk '{print $1}')" == "${access_before}" ]] || { echo "失败：重复开启改动了访问策略。"; exit 1; }
change_access_policy mode office-pc restricted >/dev/null
grep -Fq "${peer_ports_rule}" "${NFT_RULES_PATH}" || {
  echo "失败：改别的访问策略后节点互访临时端口拦截丢了。"
  exit 1
}
change_access_policy mode office-pc unrestricted >/dev/null
peer_ports_json="$(show_peer_ports_status)" || { echo "失败：读不出节点互访临时端口拦截状态。"; exit 1; }
PEER_PORTS_JSON="${peer_ports_json}" python3 - <<'PYTHON' || { echo "失败：节点互访临时端口拦截状态不正确。"; exit 1; }
import json, os
value = json.loads(os.environ["PEER_PORTS_JSON"])
assert value["schema_version"] == 1 and value["enabled"] is True and value["pending"] is False, value
assert value["range"] == [49152, 65535] and isinstance(value["recent"], list), value
PYTHON
change_access_policy peer-ports off >/dev/null
if grep -Fq "${peer_ports_rule}" "${NFT_RULES_PATH}"; then
  echo "失败：关闭后节点互访临时端口拦截规则仍然存在。"
  exit 1
fi

# 原地换密钥：只换公钥和预共享密钥，名称、IP、访问策略都不动。
rekey_private="$(awg genkey)"
rekey_public="$(printf '%s' "${rekey_private}" | awg pubkey)"
rekey_psk="$(awg genpsk)"
peers_before="$(sha256sum "${PEER_DB}" | awk '{print $1}')"
access_before="$(sha256sum "${AWG_ACCESS_PATH}" | awk '{print $1}')"
nft_before="$(sha256sum "${NFT_RULES_PATH}" | awk '{print $1}')"
printf '%s\n' "${rekey_psk}" | rekey_peer office-pc "${rekey_public}" >/dev/null
python3 - "${CONF}" "${rekey_public}" "${rekey_psk}" "${external_public}" "${external_psk}" "${phone_public}" <<'PYTHON'
import sys
conf, new_key, new_psk, old_key, old_psk, phone_key = sys.argv[1:]
text = open(conf, encoding="utf-8").read()
peers = {block.split("\n", 1)[0].strip("# "): block for block in text.split("[Peer]\n")[1:]}
desk = peers["office-pc"]
assert f"PublicKey = {new_key}\n" in desk, "换密钥后服务端配置没有用新公钥"
assert f"PresharedKey = {new_psk}\n" in desk, "换密钥后服务端配置没有用新预共享密钥"
assert "AllowedIPs = 10.20.0.101/32" in desk, "换密钥改变了节点地址"
assert old_key not in text and old_psk not in text, "换密钥后旧密钥仍在服务端配置里"
assert f"PublicKey = {phone_key}\n" in peers["home-phone"], "换密钥影响了其他节点"
PYTHON
[[ "${peers_before}" == "$(sha256sum "${PEER_DB}" | awk '{print $1}')" ]] || { echo "失败：换密钥改变了节点清单。"; exit 1; }
[[ "${access_before}" == "$(sha256sum "${AWG_ACCESS_PATH}" | awk '{print $1}')" ]] || { echo "失败：换密钥改变了访问策略。"; exit 1; }
[[ "${nft_before}" == "$(sha256sum "${NFT_RULES_PATH}" | awk '{print $1}')" ]] || { echo "失败：换密钥改变了防火墙规则。"; exit 1; }
grep -q 'action=rekey subject=office-pc address=10.20.0.101' "${AUDIT_PATH}" || { echo "失败：换密钥没有写审计。"; exit 1; }
if grep -Fq "${rekey_psk}" "${AUDIT_PATH}"; then echo "失败：审计里出现了预共享密钥。"; exit 1; fi

credentials_before="$(sha256sum "${PEER_CREDENTIAL_DB}" | awk '{print $1}')"
conf_before="$(sha256sum "${CONF}" | awk '{print $1}')"
another_psk="$(awg genpsk)"
if printf '%s\n' "${another_psk}" | rekey_peer office-pc "${rekey_public}" >/dev/null 2>&1; then
  echo "失败：允许用当前公钥换密钥。"; exit 1
fi
if printf '%s\n' "${another_psk}" | rekey_peer office-pc "${phone_public}" >/dev/null 2>&1; then
  echo "失败：允许换成其他节点的公钥。"; exit 1
fi
if printf '%s\n' "${another_psk}" | rekey_peer office-pc "${SERVER_PUBLIC_KEY}" >/dev/null 2>&1; then
  echo "失败：允许换成服务端公钥。"; exit 1
fi
unused_public="$(printf '%s' "$(awg genkey)" | awg pubkey)"
if printf '%s\n' "${another_psk}" | rekey_peer no-such-node "${unused_public}" >/dev/null 2>&1; then
  echo "失败：允许给不存在的节点换密钥。"; exit 1
fi
if printf '%s\n' "not-a-key" | rekey_peer office-pc "${unused_public}" >/dev/null 2>&1; then
  echo "失败：接受了无效的预共享密钥。"; exit 1
fi
enrollment_backup=""
if [[ -e "${ENROLLMENT_STATE}" ]]; then
  enrollment_backup="$(mktemp)"
  cp -p -- "${ENROLLMENT_STATE}" "${enrollment_backup}"
fi
printf '{"schema_version":1,"items":{"home-phone":{"public_key":"%s","created_epoch":1,"expires_epoch":2}},"history":[]}\n' \
  "${phone_public}" > "${ENROLLMENT_STATE}"
if printf '%s\n' "${another_psk}" | rekey_peer home-phone "${unused_public}" >/dev/null 2>&1; then
  echo "失败：允许给等待首次握手的节点换密钥。"; exit 1
fi
printf 'not json\n' > "${ENROLLMENT_STATE}"
if printf '%s\n' "${another_psk}" | rekey_peer home-phone "${unused_public}" >/dev/null 2>&1; then
  echo "失败：首次握手状态读不出时允许换密钥。"; exit 1
fi
if [[ -n "${enrollment_backup}" ]]; then
  cp -p -- "${enrollment_backup}" "${ENROLLMENT_STATE}"
  rm -f -- "${enrollment_backup}"
else
  rm -f -- "${ENROLLMENT_STATE}"
fi
[[ "${credentials_before}" == "$(sha256sum "${PEER_CREDENTIAL_DB}" | awk '{print $1}')" ]] || { echo "失败：被拒绝的换密钥改了凭据。"; exit 1; }
[[ "${conf_before}" == "$(sha256sum "${CONF}" | awk '{print $1}')" ]] || { echo "失败：被拒绝的换密钥改了服务端配置。"; exit 1; }

# 生成、应用半路失败时的退回在 test_amneziawg_node_rollback.sh（66：真的 render/apply，替身落在文件里）。
# 渲染“成功”但服务端配置里没有新公钥（set -e 在 if 条件里不起作用的情形）也要按失败处理。
source_render="$(sed -n '/^render_configuration() {/,/^}/p' "${MANAGER_PATH}")"
render_configuration() { return 0; }
if printf '%s\n' "${another_psk}" | rekey_peer office-pc "${unused_public}" >/dev/null 2>&1; then
  echo "失败：服务端配置没换成新公钥时换密钥仍报成功。"; exit 1
fi
unset -f render_configuration
eval "${source_render}"
render_configuration >/dev/null
[[ "${credentials_before}" == "$(sha256sum "${PEER_CREDENTIAL_DB}" | awk '{print $1}')" ]] || { echo "失败：核对失败后没有恢复原凭据。"; exit 1; }
grep -Fq "PublicKey = ${rekey_public}" "${CONF}" || { echo "失败：核对失败后服务端配置不是原公钥。"; exit 1; }

# 禁用的节点也能换；启用后用的是新密钥。
set_peer_enabled home-phone 0 >/dev/null
phone2_public="$(printf '%s' "$(awg genkey)" | awg pubkey)"
phone2_psk="$(awg genpsk)"
printf '%s\n' "${phone2_psk}" | rekey_peer home-phone "${phone2_public}" >/dev/null
set_peer_enabled home-phone 1 >/dev/null
grep -Fq "PublicKey = ${phone2_public}" "${CONF}" || { echo "失败：禁用期间换的密钥启用后没有生效。"; exit 1; }
if grep -Fq "PublicKey = ${phone_public}" "${CONF}"; then echo "失败：禁用期间换密钥后旧公钥仍在。"; exit 1; fi

remove_peer home-phone >/dev/null

# 普通节点只向 VPS 提交公钥和 PSK，不生成或归档客户端私钥配置。
external_private="$(awg genkey)"
external_public="$(printf '%s' "${external_private}" | awg pubkey)"
external_psk="$(awg genpsk)"
printf '%s\n' "${external_psk}" | add_external_peer client-held 10.20.0.73 "${external_public}" >/dev/null
grep -Fq $'client-held\t' "${PEER_CREDENTIAL_DB}" || {
  echo "失败：普通节点没有写入独立凭据事实。"
  exit 1
}
grep -Fq $'\tclient' "${PEER_CREDENTIAL_DB}" || {
  echo "失败：节点凭据没有标记安全托管类型。"
  exit 1
}
grep -Fq "PublicKey = ${external_public}" "${CONF}" || {
  echo "失败：服务端配置没有使用客户端提供的公钥。"
  exit 1
}
grep -Fq "PresharedKey = ${external_psk}" "${CONF}" || {
  echo "失败：服务端配置没有使用客户端提供的预共享密钥。"
  exit 1
}
peer_list="$(list_peers)"
grep -Fq 'client-held' <<< "${peer_list}" || {
  echo "失败：节点列表没有显示节点名称。"
  exit 1
}
set_peer_enabled client-held 0 >/dev/null
set_peer_enabled client-held 1 >/dev/null
remove_peer client-held >/dev/null
if grep -Fq $'client-held\t' "${PEER_CREDENTIAL_DB}"; then
  echo "失败：删除节点后仍残留预共享密钥。"
  exit 1
fi

if printf 'not-a-key\n' | add_external_peer invalid-held 10.20.0.74 "${external_public}" >/dev/null 2>&1; then
  echo "失败：接受了无效的预共享密钥。"
  exit 1
fi
if any_peer_name_exists invalid-held; then
  echo "失败：无效导入留下了节点记录。"
  exit 1
fi

# X16 删设备、同名导入的题在 tests/test_awg_same_name.sh。

context_json="$(show_enrollment_context)"
python3 - "${context_json}" <<'PYTHON'
import json
import sys
value = json.loads(sys.argv[1])
assert value["schema_version"] == 1
assert value["suggested_address"] == "10.20.0.2"
assert [item["profile"] for item in value["endpoints"]] == ["main", "backup1"]
assert [item["port"] for item in value["endpoints"]] == [443, 5821]
assert value["server_public_key"]
assert "private" not in sys.argv[1].lower()
assert "preshared" not in sys.argv[1].lower()
PYTHON

enroll_private="$(awg genkey)"
enroll_public="$(printf '%s' "${enroll_private}" | awg pubkey)"
enroll_psk="$(awg genpsk)"
printf '%s\n' "${enroll_psk}" | enroll_peer pending-laptop 10.20.0.105 "${enroll_public}" >/dev/null
python3 - "${AWG_ACCESS_PATH}" <<'PYTHON'
import json
import sys
with open(sys.argv[1], encoding="utf-8") as source:
    client = json.load(source)["clients"]["pending-laptop"]
assert client == {"mode": "restricted", "allow": []}
PYTHON
show_enrollments | grep -Fq 'pending-laptop' || {
  echo "失败：新节点没有进入首次握手等待状态。"
  exit 1
}
python3 - "${ENROLLMENT_STATE}" <<'PYTHON'
import json
import os
import sys
path = sys.argv[1]
value = json.load(open(path, encoding="utf-8"))
value["items"]["pending-laptop"]["expires_epoch"] = 0
temporary = path + ".tmp"
with open(temporary, "w", encoding="utf-8") as output:
    json.dump(value, output)
os.replace(temporary, path)
PYTHON
reconcile_enrollments >/dev/null
if any_peer_name_exists pending-laptop; then
  echo "失败：首次握手超时后没有撤销节点。"
  exit 1
fi
show_enrollments | grep -Fq '"items":[]' || {
  echo "失败：超时节点仍残留首次握手状态。"
  exit 1
}
show_enrollments | grep -Fq '"state":"expired"' || {
  echo "失败：页面无法恢复展示首次握手已超时状态。"
  exit 1
}
grep -Fq '"pending-laptop"' "${NODE_CLEANUP_PATH}" || { echo "失败：首次握手超时删掉的设备没记进待收拾清单。"; exit 1; }

if DRY_RUN=1 bash "${MANAGER_PATH}" add forbidden-node 10.20.0.120 >/dev/null 2>&1; then
  echo "失败：公开 CLI 仍可创建服务端持钥节点。"
  exit 1
fi
help_output="$(DRY_RUN=1 bash "${MANAGER_PATH}" help)"
if grep -Fq ' add <名称>' <<< "${help_output}" || grep -Fq ' config <名称>' <<< "${help_output}"; then
  echo "失败：帮助仍在引导服务端生成或读取客户端配置。"
  exit 1
fi
if declare -F show_config >/dev/null || declare -F stage_rotation >/dev/null || declare -F add_peer >/dev/null; then
  echo "失败：脚本仍加载旧服务端持钥或迁移函数。"
  exit 1
fi

# Debian 13 的 DKMS 3.2 会输出多行状态；在 pipefail 下，grep -q 提前退出会让
# 上游收到 SIGPIPE。内核检查必须完整消费输出，不能把已安装模块误判为缺失。
DRY_RUN=0
MODULES_DIR="${test_dir}/empty-modules"
RUNNING_KERNEL="6.12.100-test-running"
DEFAULT_KERNEL="6.12.101-test-default"
mkdir -p "${MODULES_DIR}/${RUNNING_KERNEL}/build" \
  "${MODULES_DIR}/${DEFAULT_KERNEL}/build" \
  "${MODULES_DIR}/4.19.0-stale"
awg-quick() { return 0; }
modinfo() { return 0; }
dkms() {
  local index=0
  printf 'amneziawg/1.0.0, %s, x86_64: installed\n' "${RUNNING_KERNEL}"
  printf 'amneziawg/1.0.0, %s, x86_64: installed\n' "${DEFAULT_KERNEL}"
  for index in {1..20000}; do
    printf 'amneziawg/1.0.0, 6.12.%s-cloud-amd64, x86_64: installed\n' "${index}"
  done
}
if ! kernel_check >/dev/null 2>"${test_dir}/kernel-check.err"; then
  cat "${test_dir}/kernel-check.err" >&2
  echo "失败：DKMS 多行输出被 pipefail/SIGPIPE 误判为模块未安装。" >&2
  exit 1
fi

# 头文件按内核类型装（W1）：认出的类型决定装哪个 linux-headers-<类型> 元包，cloud 内核不能被当成普通 amd64。
while IFS='|' read -r release expected; do
  [[ -n "${release}" ]] || continue
  actual="$(kernel_flavor "${release}" || true)"
  if [[ "${actual}" != "${expected}" ]]; then
    echo "失败：内核 ${release} 应认成「${expected}」，实际「${actual}」。" >&2
    exit 1
  fi
done <<'CASES'
6.12.115+deb13.1-amd64|amd64
6.12.100+deb13-amd64|amd64
6.1.0-56-cloud-amd64|cloud-amd64
6.1.0-54-amd64|amd64
6.12.48+deb13-cloud-arm64|cloud-arm64
6.12.48+deb13-arm64|arm64
6.8.0-45-generic|generic
weird|
CASES

# X10：server-kit-manager.sh 恢复、回滚后调的是命令行 restore-sync。另起一个进程真跑一次（DRY_RUN：只生成、不装、不清），
# 核分发、读状态走得通，规则照当前策略重新生成、带 pickup（恢复 X10 之前的备份会写回没有它的旧文件）。
# 另起的进程里没有上面的 awg 替身，给它一个只会算公钥的
mkdir -p "${test_dir}/restore-bin"
printf '#!/usr/bin/env bash\n[[ "$1" == pubkey ]] || exit 1\nIFS= read -r key\nprintf "P%%s\\n" "${key:1}"\n' > "${test_dir}/restore-bin/awg"
chmod +x "${test_dir}/restore-bin/awg"
printf 'table inet server_kit_amneziawg_filter {\n}\n' > "${NFT_RULES_PATH}"
PATH="${test_dir}/restore-bin:${PATH}" DRY_RUN=1 SERVER_KIT_TESTING=1 AWG_DIR="${AWG_DIR}" SERVER_KIT_DIR="${SERVER_KIT_DIR}" \
  AWG_IFACE="${AWG_IFACE}" AWG_QUICK_CONFIG_DIR="${AWG_QUICK_CONFIG_DIR}" bash "${MANAGER_PATH}" restore-sync \
  >"${test_dir}/restore-sync.out" 2>&1 \
  || { cat "${test_dir}/restore-sync.out" >&2; echo "失败：命令行 restore-sync 没跑通" >&2; exit 1; }
grep -q "jump pickup" "${NFT_RULES_PATH}" || {
  cat "${test_dir}/restore-sync.out" >&2; echo "失败：restore-sync 重新生成的规则里没有 jump pickup" >&2; exit 1;
}

# X10 阻断 1（主线 11-19）：恢复回一份没有某台的备份时，awg0 里在跑的还有它。restore-sync 走节点那条完整的路
# （render_configuration、apply_configuration 都是真的，只把 awg、awg-quick、systemctl、nft、清连接换成替身）：
# awg syncconf 以后 awg0 里只剩登记里的，登记外的那台（10.20.0.150）没了；清连接排在 syncconf 和装规则之后。
# 再跑一次、让 nft --check 失败（systemctl 照旧说在跑）：这两个函数在 if 里调时 set -e 不起作用，会一路走到 syncconf、
# 最后报成功；restore-sync 单开 set -e 的子进程，停在 --check，不 syncconf、不清，只记一次失败。
# 正在跑的 [Interface] 私钥不同、某个混淆参数（H2）不同的两次：不 syncconf、不装、不清，记失败只写字段名，
# 盘上的配置和规则是恢复后生成的；所有输出（提示、记进状态文件的原因）里都没有私钥和 PSK。
(
  DRY_RUN=0
  events="${test_dir}/restore-events"
  running="${test_dir}/running-peers"
  : > "${events}"
  { awk -F '\t' 'NF == 2 {print $2 "/32"}' "${PEER_DB}"; echo "10.20.0.150/32"; } | sort > "${running}"
  eval "registered_awg() $(declare -f awg | tail -n +2)"
  running_mode=""
  awg() {
    if [[ "$1" == showconf ]]; then   # 正在跑的：和盘上的一样，或者按 running_mode 改掉一个字段
      case "${running_mode}" in
        key) sed 's|^PrivateKey = .*|PrivateKey = cnVubmluZy1rZXktdGhhdC1pcy1ub3QtdGhlLXJlc3RvcmVkLQ=|' "${CONF}" ;;
        h2) sed 's|^H2 = .*|H2 = 7|' "${CONF}" ;;
        *) cat "${CONF}" ;;
      esac
      return 0
    fi
    if [[ "$1" == syncconf ]]; then
      echo "awg syncconf" >> "${events}"
      awk '$1 == "AllowedIPs" {print $3}' "$3" | sort > "${running}"
      return 0
    fi
    registered_awg "$@"
  }
  awg-quick() { [[ "$1" == strip ]] && cat "$2"; }
  systemctl() { [[ "$1" == is-active ]]; }
  enable_forwarding() { :; }
  nft() {
    if [[ "$1" == list ]]; then
      local port=""
      for port in "${AWG_BACKUP_PORT1:-}" "${AWG_BACKUP_PORT2:-}"; do
        [[ -z "${port}" ]] || printf 'udp dport %s counter packets 0 bytes 0 redirect to :%s\n' "${port}" "${AWG_PRIMARY_PORT}"
      done
      return 0
    fi
    echo "nft $*" >> "${events}"
    [[ "$1" != --check || -z "${check_fails:-}" ]]
  }
  timeout() { shift; "$@"; }
  python3() {
    if [[ " $* " == *" --not-cleared "* ]]; then echo "not-cleared" >> "${events}"; echo "$*" >> "${test_dir}/not-cleared-args"; return 0; fi
    if [[ " $* " == *" clear-conntrack "* ]]; then echo "clear-conntrack" >> "${events}"; return 0; fi
    command python3 "$@"
  }
  sync_after_restore 2>"${test_dir}/restore-sync-real.err"
  if grep -q '10.20.0.150' "${running}"; then
    cat "${test_dir}/restore-sync-real.err" >&2
    echo "失败：restore-sync 以后登记外的 10.20.0.150 还在 awg0 里" >&2; exit 1
  fi
  diff <(awk -F '\t' 'NF == 2 {print $2 "/32"}' "${PEER_DB}" | sort) "${running}" >&2 || {
    echo "失败：restore-sync 以后 awg0 里在跑的和登记对不上" >&2; exit 1
  }
  order="$(grep -n -m1 -e '^awg syncconf$' "${events}" | cut -d: -f1) $(grep -n -m1 -e '^nft -f ' "${events}" | cut -d: -f1) $(grep -n -m1 -e '^clear-conntrack$' "${events}" | cut -d: -f1)"
  read -r synced installed cleared <<< "${order}"
  [[ -n "${synced}" && -n "${installed}" && -n "${cleared}" ]] && (( synced < cleared && installed < cleared )) || {
    cat "${events}" >&2; echo "失败：restore-sync 没有先 syncconf、装规则再清连接" >&2; exit 1
  }
  : > "${events}"
  check_fails=1
  sync_after_restore 2>"${test_dir}/restore-sync-check.err"
  if grep -qx -e 'awg syncconf' -e 'clear-conntrack' "${events}" || ! grep -qx 'not-cleared' "${events}"; then
    cat "${events}" "${test_dir}/restore-sync-check.err" >&2
    echo "失败：规则检查不过时 restore-sync 还 syncconf 或清了连接，或者没记失败" >&2; exit 1
  fi
  check_fails=""
  for mode_field in key:PrivateKey h2:H2; do
    running_mode="${mode_field%%:*}"
    : > "${events}"
    printf 'table inet server_kit_amneziawg_filter {\n}\n' > "${NFT_RULES_PATH}"   # 恢复回来的旧规则文件
    sync_after_restore 2>"${test_dir}/restore-sync-${running_mode}.err"
    if grep -qx -e 'awg syncconf' -e 'clear-conntrack' "${events}" || grep -q '^nft ' "${events}" || ! grep -qx 'not-cleared' "${events}"; then
      cat "${events}" "${test_dir}/restore-sync-${running_mode}.err" >&2
      echo "失败：正在跑的 ${mode_field#*:} 和恢复后的不同时，restore-sync 还重配、装规则或清了连接，或者没记失败" >&2; exit 1
    fi
    grep -q "awg0 配置里 ${mode_field#*:} 不同" "${test_dir}/not-cleared-args" || {
      cat "${test_dir}/not-cleared-args" >&2; echo "失败：记下的原因里没写是 ${mode_field#*:} 不同" >&2; exit 1
    }
    grep -Fq "PrivateKey = $(<"${SERVER_KEY_FILE}")" "${CONF}" && grep -q "jump pickup" "${NFT_RULES_PATH}" || {
      echo "失败：${mode_field#*:} 不同时盘上的配置、规则不是恢复后生成的" >&2; exit 1
    }
  done
  running_mode=""
  # 私钥、PSK 都不许出现在提示和记下的原因里
  {
    cat "${SERVER_KEY_FILE}"
    awk -F '\t' 'NF >= 3 {print $3}' "${PEER_CREDENTIAL_DB}"
    echo "cnVubmluZy1rZXktdGhhdC1pcy1ub3QtdGhlLXJlc3RvcmVkLQ="
  } > "${test_dir}/secrets"
  while IFS= read -r secret; do
    [[ -n "${secret}" ]] || continue
    if grep -Fq -- "${secret}" "${test_dir}"/restore-sync-*.err "${test_dir}/not-cleared-args" "${events}"; then
      echo "失败：restore-sync 的输出里有私钥或 PSK" >&2; exit 1
    fi
  done < "${test_dir}/secrets"
)

echo "通过：AWG 安装默认不创建任何节点。"
echo "通过：命令行 restore-sync 照当前策略重新生成规则、带上 pickup。"
echo "通过：restore-sync 把登记外的节点从 awg0 拿掉，先 syncconf、装规则再清连接；[Interface] 不同就不重配，输出里没有私钥。"
echo "通过：重复安装不重置端口、混淆参数或服务端密钥。"
echo "通过：普通节点始终使用客户端提交的公钥和预共享密钥。"
echo "通过：旧 add/config/rotate 入口和实现均已移除。"
echo "通过：Debian 13 的 DKMS 多行状态不会触发 SIGPIPE 误判。"
echo "通过：按内核类型装头文件元包，cloud 内核认成 cloud-amd64。"
