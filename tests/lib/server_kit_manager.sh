# shellcheck shell=bash
# server-kit-manager.sh 题共用的台子（94 从 test_server_kit_manager.sh 拆出来）：假 systemctl、journalctl、各管理脚本、
# qrencode、flock，状态文件、端口清单、规则表，和每次调 manager 都带的 common_env。
# 由 tests/test_server_kit_manager*.sh 用 source 读进来，调用方先设好 REPO_DIR、MANAGER；不在 tests/ 这一层，免得被当成测试单跑。
# 每个测试文件自己一份临时目录（test_dir），同时跑互不相干。

fail() {
  echo "失败：$1"
  exit 1
}

test_dir="$(mktemp -d)"
trap 'rm -rf -- "${test_dir}"' EXIT
fake_systemctl="${test_dir}/systemctl"
fake_journalctl="${test_dir}/journalctl"
fake_security="${test_dir}/security-manager.sh"
fake_mosh="${test_dir}/mosh-manager.sh"
fake_file="${test_dir}/file-manager.sh"
fake_awg_manager="${test_dir}/awg-manager.sh"
fake_vless="${test_dir}/vless-manager.sh"
fake_qrencode="${test_dir}/qrencode"
fake_flock="${test_dir}/flock"
action_log="${test_dir}/actions.log"
systemctl_read_log="${test_dir}/systemctl-reads.log"

cat > "${fake_systemctl}" <<'BASH'
#!/usr/bin/env bash
set -euo pipefail
command="$1"
shift
if [[ -n "${SYSTEMCTL_READ_LOG:-}" ]]; then
  printf '%s %s\n' "${command}" "$*" >> "${SYSTEMCTL_READ_LOG}"
fi
[[ "${1:-}" == "--quiet" ]] && shift
unit="${1:-}"
case "${command}" in
  cat)
    case "${unit}" in
      awg-quick@awg0.service|server-kit-web.service|xray.service|secure-clash-service.service|secure-file-cert-renew.timer|server-kit-firewall.service|ssh.service) exit 0 ;;
      *) exit 1 ;;
    esac
    ;;
  is-active) exit 0 ;;
  is-failed) exit 1 ;;
  is-enabled) exit 0 ;;
  show)
    if [[ " $* " == *" --property=Id "* ]]; then
      for argument in "$@"; do
        case "${argument}" in
          *.service|*.timer)
            printf 'Id=%s\nLoadState=loaded\nActiveState=active\nUnitFileState=enabled\n\n' "${argument}"
            ;;
        esac
      done
    else
      case "$*" in
        *ActiveState*) echo active ;;
        *NextElapseUSecRealtime*) echo 'Fri 2026-08-07 12:31:08 UTC' ;;
        *LastTriggerUSec*) echo 'Fri 2026-08-07 00:49:10 UTC' ;;
      esac
    fi
    ;;
  start|stop|restart|enable|disable)
    printf '%s %s\n' "${command}" "${unit}" >> "${ACTION_LOG}"
    ;;
  *) exit 1 ;;
esac
BASH

cat > "${fake_journalctl}" <<'BASH'
#!/usr/bin/env bash
printf '测试日志 %s\n' "$*"
BASH

cat > "${fake_security}" <<'BASH'
#!/usr/bin/env bash
case "${1:-}" in
  refresh-ports) exit 0 ;;
  ports) echo "测试端口清单" ;;
  audit-ports) echo "测试端口审计通过" ;;
  ssh-auth-plan) echo "测试 SSH 认证预览" ;;
  *) exit 1 ;;
esac
BASH

cat > "${fake_mosh}" <<'BASH'
#!/usr/bin/env bash
printf 'mosh %s\n' "${1:-}" >> "${ACTION_LOG}"
BASH
cat > "${fake_file}" <<'BASH'
#!/usr/bin/env bash
[[ "${1:-}" == "refresh-clash" ]] || exit 1
printf 'refresh-clash%s\n' "${ROTATE_TOKEN_NODE:+ rotate=${ROTATE_TOKEN_NODE}}" >> "${ACTION_LOG}"
[[ "${FAIL_CLASH_REFRESH:-0}" != "1" ]]
BASH
cat > "${fake_awg_manager}" <<'BASH'
#!/usr/bin/env bash
set -euo pipefail
# 66：真件半路失败、退回以后退出码非 0、标准输出没有东西（说明都在标准错误）；退回也没做完时另打一行
# permission_recovery_required（FAIL_AWG_NODE_RECOVERY）。
for failing in "${FAIL_AWG_NODE_OP:-}" "${FAIL_AWG_NODE_RECOVERY:-}"; do
  [[ -n "${failing}" && "${failing}" == "${1:-}" ]] || continue
  [[ "$1" != rekey && "$1" != import-public && "$1" != enroll ]] || IFS= read -r psk || true
  echo "节点状态切换失败，退回的话在这里。" >&2
  [[ -z "${FAIL_AWG_NODE_RECOVERY:-}" ]] || echo "SERVER_KIT_DIAGNOSTIC:permission_recovery_required" >&2
  exit 1
done
case "${1:-}" in
  enable|disable)
    # 记下 manager 有没有告诉它锁在手（66：本脚本的命令行改动自己也拿管理变更锁）
    printf 'awg-%s:%s:%s\n' "${1}" "${2}" "${SERVER_KIT_CHANGE_LOCK_HELD:-}" >> "${ACTION_LOG}"
    ;;
  import-public|enroll)
    # 真件 amneziawg-setup.sh 的 add_external_peer、enroll_peer 先从标准输入读走预共享密钥，读不到就失败。
    # 不读的话，manager 那头的 printf 可能赶在假件退出以后才写管道：吃 SIGPIPE，pipefail 下整条判失败。
    IFS= read -r psk || true
    [[ -n "${psk}" ]] || exit 1
    [[ "${FAIL_AWG_ENROLL:-0}" != "1" ]] || exit 1
    printf '%s\t%s\n' "${2}" "${4}" >> "${AWG_PEERS}"
    printf 'awg-%s:%s\n' "${1}" "${2}" >> "${ACTION_LOG}"
    ;;
  rekey)
    IFS= read -r psk
    printf 'awg-rekey:%s:%s:%s\n' "${2}" "${3}" "${#psk}" >> "${ACTION_LOG}"
    [[ -z "${4:-}" ]]
    ;;
  remove)
    temporary="$(mktemp)"
    awk -F '\t' -v name="${2}" '$1 != name' "${AWG_PEERS}" > "${temporary}"
    mv -- "${temporary}" "${AWG_PEERS}"
    printf 'awg-remove:%s\n' "${2}" >> "${ACTION_LOG}"
    ;;
  access-allow|access-deny)
    printf 'awg-%s:%s\n' "${1}" "$*" >> "${ACTION_LOG}"
    ;;
  peer-ports)
    printf 'awg-peer-ports:%s\n' "${2}" >> "${ACTION_LOG}"
    if [[ "${FAIL_PEER_PORTS:-0}" == "recovery" ]]; then
      echo 'SERVER_KIT_DIAGNOSTIC:permission_recovery_required' >&2
      echo '底层：nft 加载失败，恢复也失败' >&2
      exit 1
    fi
    [[ "${FAIL_PEER_PORTS:-0}" != "1" ]]
    printf '%s\n' "${2}" > "${ACTION_LOG}.peer-ports"
    ;;
  enrollment-reconcile)
    printf 'awg-enrollment-reconcile\n' >> "${ACTION_LOG}"
    printf '{"schema_version":1,"items":[],"history":[]}\n'
    [[ "${FAIL_AWG_RECONCILE:-0}" != "1" ]]
    ;;
  peer-ports-status)
    [[ "${FAIL_PEER_PORTS_STATUS:-0}" != "1" ]] || exit 1
    state="$(cat "${ACTION_LOG}.peer-ports" 2>/dev/null || echo off)"
    enabled=false; [[ "${state}" == "on" ]] && enabled=true
    printf '{"schema_version":1,"enabled":%s,"pending":false,"active":%s,"blocked":0,"range":[49152,65535],"recent":[],"error":""}\n' "${enabled}" "${enabled}"
    ;;
  *) exit 1 ;;
esac
BASH
cat > "${fake_vless}" <<'BASH'
#!/usr/bin/env bash
set -euo pipefail
case "${1:-}" in
  client-add)
    python3 - "${VLESS_POLICY}" "${VLESS_PENDING_POLICY}" "${2}" <<'PYTHON'
import json, sys
active, pending, name = sys.argv[1:]
with open(active, encoding="utf-8") as source:
    value = json.load(source)
value.setdefault("clients", {})[name] = {"enabled": True, "allow": []}
with open(pending, "w", encoding="utf-8") as target:
    json.dump(value, target)
PYTHON
    ;;
  client-remove)
    python3 - "${VLESS_POLICY}" "${VLESS_PENDING_POLICY}" "${2}" <<'PYTHON'
import json, sys
active, pending, name = sys.argv[1:]
with open(active, encoding="utf-8") as source:
    value = json.load(source)
value.setdefault("clients", {}).pop(name, None)
with open(pending, "w", encoding="utf-8") as target:
    json.dump(value, target)
PYTHON
    ;;
  apply)
    mv -- "${VLESS_PENDING_POLICY}" "${VLESS_POLICY}"
    ;;
  refresh-domains)
    printf 'refresh-vless-domains\n' >> "${ACTION_LOG}"
    ;;
  relay-refresh)   # 真件往标准输出打一句；恢复也没做完时（refresh_server_relay 的 trap）打这两行退 1
    printf 'relay-refresh\n' >> "${ACTION_LOG}"
    echo "服务端中转配置已是最新状态。"
    if [[ "${FAIL_RELAY_REFRESH:-0}" == "1" ]]; then
      echo "xray 配置没通过检查" >&2
      exit 1
    fi
    if [[ "${FAIL_RELAY_REFRESH:-0}" == "recovery" ]]; then
      echo "SERVER_KIT_DIAGNOSTIC:permission_recovery_required" >&2
      echo "Xray 恢复未完成；保留备份：x" >&2
      exit 1
    fi
    ;;
  *) exit 1 ;;
esac
BASH
cat > "${fake_qrencode}" <<'BASH'
#!/usr/bin/env bash
cat >/dev/null
printf '██  ██\n  ██  \n'
BASH
cat > "${fake_flock}" <<'BASH'
#!/usr/bin/env bash
exit 0
BASH
chmod +x "${fake_systemctl}" "${fake_journalctl}" "${fake_security}" "${fake_mosh}" "${fake_file}" "${fake_awg_manager}" "${fake_vless}" "${fake_qrencode}" "${fake_flock}"

printf 'AWG_IFACE=awg0\nAWG_SERVER_IP=10.20.0.1\n' > "${test_dir}/awg.conf"
printf 'office-pc\t10.20.0.101\napie-p15v\t10.20.0.201\n' > "${test_dir}/awg.tsv"
printf '{"clients":{"home-iphone":{"enabled":true}}}\n' > "${test_dir}/vless.json"
printf '{"version":1,"disabled":["home-nas"]}\n' > "${test_dir}/publications.json"
printf '{}\n' > "${test_dir}/xray.json"
cat > "${test_dir}/clash.json" <<'JSON'
{
  "mode": "clash",
  "server_address": "203.0.113.10",
  "port": 52541,
  "downloads": [
    {"peer_name":"office-pc","download_name":"desk.yaml","token":"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"},
    {"peer_name":"home-iphone","download_name":"phone.yaml","token":"bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb"}
  ]
}
JSON
cat > "${test_dir}/clash-inputs.json" <<'JSON'
{
  "version": 3,
  "airports": [
    {
      "id": "111111111111",
      "name": "主用机场",
      "url": "https://airport.test/sub?token=private-token",
      "enabled": true,
      "countries": ["hk"]
    }
  ],
  "exit_proxy": {
    "name": "chain.mid.proxy",
    "type": "socks5",
    "server": "exit.test",
    "port": 1080,
    "password": "private-password",
    "dialer-proxy": "MID"
  }
}
JSON
cat > "${test_dir}/ssh-auth.conf" <<'EOF'
PubkeyAuthentication yes
PasswordAuthentication no
KbdInteractiveAuthentication no
PermitRootLogin prohibit-password
AuthenticationMethods publickey
EOF
cat > "${test_dir}/mosh.conf" <<'EOF'
MOSH_ENABLED=yes
MOSH_PORT=60001
MOSH_PORT_START=60001
MOSH_PORT_END=60010
MOSH_BIND_IP=10.20.0.1
MOSH_INTERFACE=awg0
MOSH_SUBNET_CIDR=10.20.0.0/24
EOF
cat > "${test_dir}/management.conf" <<'EOF'
MANAGEMENT_ENABLED=yes
MANAGEMENT_AWG_IP=10.20.0.1
MANAGEMENT_PORT=9080
MANAGEMENT_ADMIN_PEER=home-admin
MANAGEMENT_OWNER=owner
EOF
install -d "${test_dir}/git-home/.ssh"
printf 'ssh-ed25519 test\n' > "${test_dir}/git-home/.ssh/authorized_keys"
cat > "${test_dir}/ports.json" <<'JSON'
{
  "policy": {"unmanaged_firewall_action":"deny_by_default"},
  "listeners": [
    {"service":"awg-quick@awg0.service","protocol":"udp","port":443,"exposure":"public","enabled":true,"service_active":true,"listening":true},
    {"service":"xray.service","protocol":"tcp","port":443,"exposure":"public","enabled":true,"service_active":true,"listening":true},
    {"service":"ssh.service","protocol":"tcp","port":62222,"exposure":"public","enabled":true,"service_active":true,"listening":true},
    {"id":"ssh-amneziawg","service":"ssh.service","protocol":"tcp","port":22,"exposure":"amneziawg","enabled":true,"service_active":true,"listening":true},
    {"id":"management-web","service":"server-kit-web.service","protocol":"tcp","port":9080,"exposure":"amneziawg","enabled":true,"service_active":true,"listening":true},
    {"id":"mosh-awg","service":"server-kit-mosh","protocol":"udp","bind_addresses":["10.20.0.1"],"port":60001,"exposure":"amneziawg","enabled":true,"service_active":true,"listening":false,"on_demand":true,"purpose":"Mosh 按需远程终端"},
    {"id":"mosh-awg-60002","service":"server-kit-mosh","protocol":"udp","bind_addresses":["10.20.0.1"],"port":60002,"exposure":"amneziawg","enabled":true,"service_active":true,"listening":false,"on_demand":true,"purpose":"Mosh 按需远程终端"},
    {"id":"mosh-awg-60003","service":"server-kit-mosh","protocol":"udp","bind_addresses":["10.20.0.1"],"port":60003,"exposure":"amneziawg","enabled":true,"service_active":true,"listening":false,"on_demand":true,"purpose":"Mosh 按需远程终端"},
    {"id":"mosh-awg-60004","service":"server-kit-mosh","protocol":"udp","bind_addresses":["10.20.0.1"],"port":60004,"exposure":"amneziawg","enabled":true,"service_active":true,"listening":false,"on_demand":true,"purpose":"Mosh 按需远程终端"},
    {"id":"mosh-awg-60005","service":"server-kit-mosh","protocol":"udp","bind_addresses":["10.20.0.1"],"port":60005,"exposure":"amneziawg","enabled":true,"service_active":true,"listening":false,"on_demand":true,"purpose":"Mosh 按需远程终端"},
    {"id":"mosh-awg-60006","service":"server-kit-mosh","protocol":"udp","bind_addresses":["10.20.0.1"],"port":60006,"exposure":"amneziawg","enabled":true,"service_active":true,"listening":false,"on_demand":true,"purpose":"Mosh 按需远程终端"},
    {"id":"mosh-awg-60007","service":"server-kit-mosh","protocol":"udp","bind_addresses":["10.20.0.1"],"port":60007,"exposure":"amneziawg","enabled":true,"service_active":true,"listening":false,"on_demand":true,"purpose":"Mosh 按需远程终端"},
    {"id":"mosh-awg-60008","service":"server-kit-mosh","protocol":"udp","bind_addresses":["10.20.0.1"],"port":60008,"exposure":"amneziawg","enabled":true,"service_active":true,"listening":false,"on_demand":true,"purpose":"Mosh 按需远程终端"},
    {"id":"mosh-awg-60009","service":"server-kit-mosh","protocol":"udp","bind_addresses":["10.20.0.1"],"port":60009,"exposure":"amneziawg","enabled":true,"service_active":true,"listening":false,"on_demand":true,"purpose":"Mosh 按需远程终端"},
    {"id":"mosh-awg-60010","service":"server-kit-mosh","protocol":"udp","bind_addresses":["10.20.0.1"],"port":60010,"exposure":"amneziawg","enabled":true,"service_active":true,"listening":false,"on_demand":true,"purpose":"Mosh 按需远程终端"},
    {"service":"secure-clash-service.service","protocol":"tcp","port":8444,"exposure":"public","enabled":true,"service_active":true,"listening":true}
  ]
}
JSON
cat > "${test_dir}/firewall.nft" <<'NFT'
table inet server_kit_filter {
    set public_tcp_ports {
        type inet_service
        elements = { 443, 8444, 62222 }
    }
    set public_udp_ports {
        type inet_service
        elements = { 443 }
    }
    set awg_tcp_ports {
        type inet_service
        elements = { 22, 9080 }
    }
    set awg_udp_ports {
        type inet_service
        elements = { 60001, 60002, 60003, 60004, 60005, 60006, 60007, 60008, 60009, 60010 }
    }
    chain input {
        type filter hook input priority 10; policy drop;
        iifname "awg0" ip saddr 10.20.0.0/24 ip daddr 10.20.0.1 tcp dport @awg_tcp_ports accept
        iifname "awg0" ip saddr 10.20.0.0/24 ip daddr 10.20.0.1 udp dport @awg_udp_ports accept
    }
}
NFT

common_env=(
  PATH="${test_dir}:${PATH}"
  SERVER_KIT_TESTING=1
  # Mock services only: do not inherit the test host's real SSH transport.
  # The SSH protection cases below provide their own explicit connection.
  SSH_CONNECTION=""
  SERVER_KIT_QR_TEST_BASE64='iVBORw0KGgoAAAANSUhEUgAAAIAAAACA'
  SYSTEMCTL_BIN="${fake_systemctl}"
  QRENCODE_BIN="${fake_qrencode}"
  JOURNALCTL_BIN="${fake_journalctl}"
  SECURITY_MANAGER="${fake_security}"
  MOSH_MANAGER="${fake_mosh}"
  FILE_MANAGER="${fake_file}"
  AWG_MANAGER="${fake_awg_manager}"
  VLESS_MANAGER="${fake_vless}"
  PORTS_PATH="${test_dir}/ports.json"
  FIREWALL_ACTIVE_RULES="${test_dir}/firewall.nft"
  FIREWALL_CANDIDATE_RULES="${test_dir}/firewall-candidate.nft"
  FIREWALL_TRANSACTION="${test_dir}/firewall-transaction.json"
  SSH_AUTH_TRANSACTION="${test_dir}/ssh-auth-transaction.json"
  AWG_STATE="${test_dir}/awg.conf"
  AWG_PEERS="${test_dir}/awg.tsv"
  AWG_DISABLED_PEERS="${test_dir}/awg-disabled.tsv"
  AWG_ACCESS_POLICY="${test_dir}/awg-access.json"
  AWG_ACCESS_PENDING_POLICY="${test_dir}/awg-access.pending.json"
  NODE_DOMAINS_PATH="${test_dir}/node-domains.json"
  HOME_LAN_PATH="${test_dir}/home-lan.json"
  HOME_LAN_PENDING_PATH="${test_dir}/home-gateways.json"
  CLIENT_REPORTS_PATH="${test_dir}/reports.json"
  SERVER_RELAY_CONFIG="${test_dir}/server-relay.json"
  NODE_CLEANUP_PATH="${test_dir}/node-cleanup.json"
  PROFILE_TOKENS_PATH="${test_dir}/profile-tokens.json"
  ONE_TIME_STATE_DIR="${test_dir}/once"
  AWG_ENROLLMENTS="${test_dir}/enrollments.json"
  PUBLIC_ENDPOINT_PATH="${test_dir}/public-endpoint.json"
  DUCKDNS_CONFIG_PATH="${test_dir}/duckdns.json"
  VLESS_POLICY="${test_dir}/vless.json"
  VLESS_PENDING_POLICY="${test_dir}/vless.pending.json"
  XRAY_CONFIG_PATH="${test_dir}/xray.json"
  CLASH_CONFIG="${test_dir}/clash.json"
  CLASH_INPUT_CONFIG="${test_dir}/clash-inputs.json"
  CLASH_PUBLICATION_STATE="${test_dir}/publications.json"
  MOSH_STATE="${test_dir}/mosh.conf"
  MANAGEMENT_STATE="${test_dir}/management.conf"
  MANAGEMENT_LOCK_PATH="${test_dir}/management-change.lock"
  SECURITY_CONTEXT_DIR="${test_dir}/security-contexts"
  SSH_AUTH_CONFIG="${test_dir}/ssh-auth.conf"
  ACTION_LOG="${action_log}"
  SYSTEMCTL_READ_LOG="${systemctl_read_log}"
)

: > "${test_dir}/awg-disabled.tsv"
printf '%s\n' '{"version":1,"clients":{}}' > "${test_dir}/awg-access.json"
printf '%s\n' '{"schema_version":1,"fqdn":"gateway-demo.managed.example.com"}' > "${test_dir}/public-endpoint.json"
