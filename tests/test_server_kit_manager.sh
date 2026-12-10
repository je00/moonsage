#!/usr/bin/env bash
# 总管的查看和服务操作：概览（窄屏、宽屏）、快照、专用清单、敏感资源、安全事务、批量停止和 SSH 保护、端口、日志、
# 自启、帮助、动态 DNS 刷新订阅。节点改动在 test_server_kit_manager_node.sh，网络设置在 _network.sh；台子在 tests/lib/server_kit_manager.sh。

set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
REPO_DIR="$(cd "${SCRIPT_DIR}/.." && pwd)"
MANAGER="${REPO_DIR}/server-kit-manager.sh"
# shellcheck source=tests/lib/server_kit_manager.sh
source "${SCRIPT_DIR}/lib/server_kit_manager.sh"

status_output="$(env "${common_env[@]}" COLUMNS=36 bash "${MANAGER}")"
grep -Fq 'server-kit 服务概览' <<< "${status_output}" || fail "缺少服务概览"
grep -Fq 'amneziawg' <<< "${status_output}" || fail "状态缺少 AmneziaWG"
grep -Fq '2 个普通节点' <<< "${status_output}" || fail "没有统计 AWG 节点"
grep -Fq 'UDP 443' <<< "${status_output}" || fail "没有显示 AWG 协议和端口"
grep -Fq '公网 · 监听中' <<< "${status_output}" || fail "没有显示 AWG 范围和状态"
grep -Fq '1 个受限客户端' <<< "${status_output}" || fail "没有统计 VLESS 客户端"
grep -Fq 'Mosh 终端 [mosh]' <<< "${status_output}" || fail "状态缺少 Mosh"
grep -Fq '管理网站 [management]' <<< "${status_output}" || fail "状态缺少管理网站"
grep -Fq '内网 TCP 9080' <<< "${status_output}" || fail "状态缺少管理网站端口"
grep -Fq 'UDP 60001' <<< "${status_output}" || fail "没有显示 Mosh 协议和端口"
grep -Fq 'AWG 内网 · 按需' <<< "${status_output}" || fail "没有显示 Mosh 范围和状态"
grep -Fq '防火墙策略' <<< "${status_output}" || fail "状态缺少防火墙策略"
grep -Fq '方案：nftables 独立表' <<< "${status_output}" || fail "没有说明防火墙方案"
grep -Fq 'nft list table inet \' <<< "${status_output}" || fail "手机端缺少原始规则命令"
grep -Fq 'server_kit_filter' <<< "${status_output}" || fail "没有显示防火墙规则表名"
grep -Fq '状态：已生效' <<< "${status_output}" || fail "没有显示防火墙生效状态"
grep -Fq '默认入站：拒绝' <<< "${status_output}" || fail "没有显示默认入站策略"
grep -Fq '公网 TCP：443/8444/62222' <<< "${status_output}" || fail "没有汇总公网 TCP 策略"
grep -Fq 'AWG TCP：22/9080' <<< "${status_output}" || fail "没有显示完整的 AWG TCP 策略"
grep -Fq 'AWG UDP：60001-60010' <<< "${status_output}" || fail "没有显示完整的 AWG UDP 策略"
grep -Fq '未登记入口：拒绝' <<< "${status_output}" || fail "没有显示未登记入口策略"
if grep -Fq '· 公网 · ✓' <<< "${status_output}"; then
  fail "手机布局仍将端口、范围和状态挤在一行"
fi
grep -Fq '只读保护项' <<< "${status_output}" || fail "没有标记 SSH 保护状态"
if grep -Fq '状态=' <<< "${status_output}"; then
  fail "状态仍在使用窄屏易错位的表格格式"
fi
STATUS_OUTPUT="${status_output}" python3 - <<'PYTHON' || fail "手机窄屏输出存在过长行"
import os

for line in os.environ["STATUS_OUTPUT"].splitlines():
    if line.startswith("  /"):
        continue
    if len(line) > 40:
        raise SystemExit(1)
PYTHON

wide_status_output="$(env "${common_env[@]}" COLUMNS=140 bash "${MANAGER}")"
grep -Eq '状态 +服务 +标识 +运行状态 +启动方式 +详情' <<< "${wide_status_output}" ||
  fail "宽屏状态没有使用对齐表头"
grep -Eq '✓ +AmneziaWG +amneziawg +运行中 +自启' <<< "${wide_status_output}" ||
  fail "宽屏状态没有对齐 AWG 数据"
grep -Fq '监听端口' <<< "${wide_status_output}" || fail "宽屏状态缺少独立端口表"
grep -Eq '服务 +协议 +端口 +范围 +状态' <<< "${wide_status_output}" ||
  fail "宽屏端口表缺少分列表头"
grep -Eq 'AmneziaWG +UDP +443 +公网 +监听中' <<< "${wide_status_output}" ||
  fail "宽屏端口表没有对齐 AWG 端口"
grep -Eq '方案 +nftables 独立 inet 规则表' <<< "${wide_status_output}" ||
  fail "宽屏状态没有说明防火墙方案"
grep -Eq '原始命令 +nft list table inet server_kit_filter' <<< "${wide_status_output}" ||
  fail "宽屏状态缺少原始规则命令"
grep -Eq '策略 +范围 +协议 +端口或动作' <<< "${wide_status_output}" ||
  fail "宽屏状态缺少防火墙策略表"
grep -Eq '默认入站 +全部 +全部 +拒绝' <<< "${wide_status_output}" ||
  fail "宽屏状态没有显示默认拒绝策略"
grep -Eq '公网入口 +公网 +TCP +443/8444/62222' <<< "${wide_status_output}" ||
  fail "宽屏状态没有显示公网 TCP 放行策略"
grep -Eq '内网入口 +AWG +TCP +22/9080' <<< "${wide_status_output}" ||
  fail "宽屏状态没有解析 AWG TCP 端口集合"
grep -Eq '内网入口 +AWG +UDP +60001-60010' <<< "${wide_status_output}" ||
  fail "宽屏状态没有解析 AWG UDP 端口集合"

mv -- "${test_dir}/firewall.nft" "${test_dir}/firewall.nft.saved"
fallback_status_output="$(env "${common_env[@]}" COLUMNS=140 bash "${MANAGER}")"
mv -- "${test_dir}/firewall.nft.saved" "${test_dir}/firewall.nft"
grep -Eq '内网入口 +AWG +TCP +22/9080' <<< "${fallback_status_output}" ||
  fail "规则文件不可读时没有从端口清单恢复 AWG TCP 策略"
grep -Eq '内网入口 +AWG +UDP +60001-60010' <<< "${fallback_status_output}" ||
  fail "规则文件不可读时没有从端口清单恢复 AWG UDP 策略"

: > "${systemctl_read_log}"
snapshot_output="$(env "${common_env[@]}" bash "${MANAGER}" snapshot)"
SNAPSHOT_OUTPUT="${snapshot_output}" python3 - <<'PYTHON' || fail "JSON 快照结构不正确"
import json
import os

data = json.loads(os.environ["SNAPSHOT_OUTPUT"])
assert data["schema_version"] == 1
services = {item["id"]: item for item in data["services"]}
# 管理脚本采集的 8 个都在跑；登记表里其余的服务（按 systemd 通用采集）也都列出来，按登记表的顺序
manager_ids = ["amneziawg", "management", "vless", "clash", "mosh", "cert-renew", "firewall", "ssh"]
assert all(services[name]["state"] == "运行中" for name in manager_ids), services
order = [item["id"] for item in data["services"]]
assert order[:4] == ["amneziawg", "management", "agent", "vless"], order
assert {"agent", "frontdoor", "wstunnel", "exit-dns", "duckdns", "awg-enrollment"} <= set(order), order
assert "msgrelay" not in order, order
assert sum(data["summary"].values()) == len(order)
assert isinstance(data["unregistered_units"], list)
assert services["amneziawg"]["detail"] == "2 个普通节点"
assert services["amneziawg"]["ports"][0]["protocol"] == "udp"
assert services["mosh"]["detail"] == "UDP 60001-60010（按需分配）"
assert services["mosh"]["ports"][0]["scope"] == "AWG 内网"
assert services["mosh"]["ports"][0]["port"] == "60001-60010"
PYTHON
# 管理脚本批量读一次它采集的服务，渲染器再批量读一次登记表里其余的服务
[[ "$(grep -c '^show ' "${systemctl_read_log}" || true)" == "2" ]] ||
  fail "JSON 快照没有分两批读取 systemd 状态"
if grep -Eq '^(cat|is-active|is-failed|is-enabled) ' "${systemctl_read_log}"; then
  fail "JSON 快照仍在逐项调用 systemctl"
fi

vless_inventory="$(env "${common_env[@]}" bash "${MANAGER}" inventory vless --json)"
VLESS_INVENTORY="${vless_inventory}" python3 - <<'PYTHON' || fail "VLESS 专用清单不正确"
import json
import os

inventory = json.loads(os.environ["VLESS_INVENTORY"])
assert inventory["service_id"] == "vless"
assert inventory["items"] == [
    {"name": "home-iphone", "state": "已启用", "detail": "0 条访问授权"}
]
PYTHON

mosh_inventory="$(env "${common_env[@]}" bash "${MANAGER}" inventory mosh --json)"
MOSH_INVENTORY="${mosh_inventory}" python3 - <<'PYTHON' || fail "Mosh 专用清单不正确"
import json
import os

inventory = json.loads(os.environ["MOSH_INVENTORY"])
assert inventory["facts"]["UDP 范围"] == "60001-60010"
assert inventory["facts"]["访问范围"] == "仅 AWG 内网"
PYTHON

firewall_inventory="$(env "${common_env[@]}" bash "${MANAGER}" inventory firewall --json)"
FIREWALL_INVENTORY="${firewall_inventory}" python3 - <<'PYTHON' || fail "防火墙网页清单不正确"
import json
import os

inventory = json.loads(os.environ["FIREWALL_INVENTORY"])
assert inventory["facts"]["方案"] == "nftables 独立 inet 规则表"
assert inventory["facts"]["当前状态"] == "已生效"
assert {item["detail"]: item["state"] for item in inventory["items"]}["AWG 内网 · UDP"] == "60001-60010"
PYTHON

for inventory_service in amneziawg management cert-renew ssh; do
  inventory_output="$(env "${common_env[@]}" bash "${MANAGER}" inventory "${inventory_service}" --json)"
  INVENTORY_OUTPUT="${inventory_output}" python3 - <<'PYTHON' || fail "服务网页清单为空：${inventory_service}"
import json
import os

inventory = json.loads(os.environ["INVENTORY_OUTPUT"])
assert inventory["facts"]
PYTHON
done

secret_output="$(env "${common_env[@]}" bash "${MANAGER}" reveal clash subscription-link office-pc --json)"
SECRET_OUTPUT="${secret_output}" python3 - <<'PYTHON' || fail "Clash 单节点链接输出不正确"
import json
import os

resource = json.loads(os.environ["SECRET_OUTPUT"])
assert resource["resource"] == "clash_subscription_link"
assert resource["item_id"] == "office-pc"
assert resource["value"] == "https://203.0.113.10:52541/aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa/desk.yaml"
PYTHON

airport_link_output="$(env "${common_env[@]}" bash "${MANAGER}" reveal clash airport-link 111111111111 --json)"
AIRPORT_LINK_OUTPUT="${airport_link_output}" python3 - <<'PYTHON' || fail "机场敏感链接读取不正确"
import json
import os

data = json.loads(os.environ["AIRPORT_LINK_OUTPUT"])
assert data["resource"] == "proxy_airport_link"
assert data["name"] == "主用机场"
assert data["value"] == "https://airport.test/sub?token=private-token"
PYTHON

exit_config_output="$(env "${common_env[@]}" bash "${MANAGER}" reveal clash exit-config current --json)"
EXIT_CONFIG_OUTPUT="${exit_config_output}" python3 - <<'PYTHON' || fail "出口节点敏感配置读取不正确"
import json
import os

data = json.loads(os.environ["EXIT_CONFIG_OUTPUT"])
assert data["resource"] == "proxy_exit_config"
assert "private-password" in data["value"]
assert "dialer-proxy: MID" in data["value"]
PYTHON
qr_output="$(env "${common_env[@]}" bash "${MANAGER}" reveal clash subscription-qr office-pc --json)"
QR_OUTPUT="${qr_output}" python3 - <<'PYTHON' || fail "Clash 单节点二维码输出不正确"
import base64
import json
import os

resource = json.loads(os.environ["QR_OUTPUT"])
assert resource["resource"] == "clash_subscription_qr"
assert base64.b64decode(resource["image_base64"]).startswith(b"\x89PNG\r\n\x1a\n")
assert "value" not in resource and "url" not in resource
PYTHON
if env "${common_env[@]}" bash "${MANAGER}" reveal git repository server-kit --json >/dev/null 2>&1; then
  fail "总管错误地允许读取未登记敏感资源"
fi

transaction_output="$(env "${common_env[@]}" bash "${MANAGER}" transaction ssh_auth preview --json)"
TRANSACTION_OUTPUT="${transaction_output}" python3 - <<'PYTHON' || fail "SSH 安全事务预览不正确"
import json
import os

transaction = json.loads(os.environ["TRANSACTION_OUTPUT"])
assert transaction["transaction_type"] == "ssh_auth"
assert transaction["state"] == "idle"
assert transaction["writes_enabled"] is False
assert transaction["rollback_seconds"] == 300
PYTHON
if env "${common_env[@]}" bash "${MANAGER}" transaction ssh_auth apply --json >/dev/null 2>&1; then
  fail "总管在开关关闭时错误地允许 SSH 高风险写操作"
fi

# 101：一次性 VLESS 公网监听迁移删了，安全事务不再认 vless_listener
if printf '{"session_id":"%s","actor":"owner"}\n' "$(printf 'a%.0s' {1..64})" | env "${common_env[@]}" \
  SERVER_KIT_CONTROL=1 SERVER_KIT_HIGH_RISK_WRITES=1 \
  bash "${MANAGER}" transaction vless_listener status --json >/dev/null 2>&1; then
  fail "总管还认已删的 VLESS 监听迁移事务"
fi

if env "${common_env[@]}" bash "${MANAGER}" stop ssh >/dev/null 2>&1; then
  fail "总管错误地允许停止 SSH"
fi
if env "${common_env[@]}" bash "${MANAGER}" stop firewall >/dev/null 2>&1; then
  fail "总管错误地允许停止防火墙"
fi
: > "${action_log}"
batch_output="${test_dir}/batch-output.log"
if ! env "${common_env[@]}" bash "${MANAGER}" stop all --yes >"${batch_output}" 2>&1; then
  sed 's/^/批量停止输出：/' "${batch_output}" >&2
  fail "批量停止返回失败"
fi
grep -Fq 'stop xray.service' "${action_log}" || fail "批量停止没有处理 Xray"
grep -Fq 'stop awg-quick@awg0.service' "${action_log}" || fail "批量停止没有处理 AWG"
grep -Fq 'mosh stop' "${action_log}" || fail "批量停止没有处理 Mosh"
if grep -Fq 'ssh.service' "${action_log}"; then
  fail "批量停止触碰了 SSH"
fi

if env "${common_env[@]}" SSH_CONNECTION='192.0.2.10 50000 10.20.0.1 22' \
  bash "${MANAGER}" restart amneziawg >/dev/null 2>&1; then
  fail "当前 SSH 走 AWG 时没有阻止重启"
fi
: > "${action_log}"
if env "${common_env[@]}" SSH_CONNECTION='192.0.2.10 50000 10.20.0.1 22' \
  bash "${MANAGER}" stop all --yes >/dev/null 2>&1; then
  fail "当前 SSH 走 AWG 时没有阻止批量停止"
fi
[[ ! -s "${action_log}" ]] || fail "入口预检失败后仍执行了部分批量操作"
env "${common_env[@]}" SSH_CONNECTION='192.0.2.10 50000 10.20.0.1 22' \
  bash "${MANAGER}" restart amneziawg --force >/dev/null
grep -Fq 'restart awg-quick@awg0.service' "${action_log}" || fail "--force 没有执行 AWG 重启"

ports_output="$(env "${common_env[@]}" COLUMNS=140 bash "${MANAGER}" ports)"
grep -Eq '协议 +监听地址 +端口 +范围 +状态 +用途' <<< "${ports_output}" ||
  fail "宽屏端口清单没有使用 Tab 表格"
grep -Eq 'UDP +10.20.0.1 +60001 +AWG 内网 +按需' <<< "${ports_output}" ||
  fail "宽屏端口清单没有对齐 Mosh"
compact_ports_output="$(env "${common_env[@]}" COLUMNS=36 bash "${MANAGER}" ports)"
grep -Fq -- '- UDP 10.20.0.1:60001' <<< "${compact_ports_output}" ||
  fail "手机端口清单没有使用短列表"
logs_output="$(env "${common_env[@]}" bash "${MANAGER}" logs vless 20)"
grep -Fq 'xray.service' <<< "${logs_output}" || fail "logs 没有读取 Xray 日志"

autostart_output="$(env "${common_env[@]}" COLUMNS=36 bash "${MANAGER}" autostart)"
grep -Fq '开机启动' <<< "${autostart_output}" || fail "自启状态缺少开机启动分组"
grep -Fq '  - AmneziaWG [amneziawg]' <<< "${autostart_output}" || fail "自启状态缺少 AWG"
grep -Fq '随 SSH 按需启动' <<< "${autostart_output}" || fail "缺少按需启动分组"
grep -Fq '  - Mosh 终端 [mosh]' <<< "${autostart_output}" || fail "没有说明 Mosh 无需独立自启"
grep -Fq '开机启动（保护）' <<< "${autostart_output}" || fail "缺少自启保护分组"
grep -Fq '  - 主机防火墙 [firewall]' <<< "${autostart_output}" || fail "没有保护防火墙自启"

wide_autostart_output="$(env "${common_env[@]}" COLUMNS=140 bash "${MANAGER}" autostart)"
grep -Eq '服务 +标识 +自启方式 +当前状态' <<< "${wide_autostart_output}" ||
  fail "宽屏自启状态没有使用对齐表头"
grep -Eq 'Mosh 终端 +mosh +随 SSH 按需 +运行中' <<< "${wide_autostart_output}" ||
  fail "宽屏自启状态没有对齐 Mosh 数据"

wide_help_output="$(env "${common_env[@]}" COLUMNS=140 bash "${MANAGER}" help)"
grep -Eq '类别 +命令 +说明' <<< "${wide_help_output}" || fail "宽屏帮助没有使用 Tab 表格"
compact_help_output="$(env "${common_env[@]}" COLUMNS=36 bash "${MANAGER}" help)"
grep -Fq '查看：' <<< "${compact_help_output}" || fail "手机帮助没有切换为短列表"

: > "${action_log}"
env "${common_env[@]}" bash "${MANAGER}" enable-autostart vless >/dev/null
grep -Fq 'enable xray.service' "${action_log}" || fail "不能启用 Xray 自启"
if grep -Fq 'start xray.service' "${action_log}"; then
  fail "启用自启错误地立即启动了 Xray"
fi

: > "${action_log}"
if env "${common_env[@]}" bash "${MANAGER}" disable-autostart clash >/dev/null 2>&1; then
  fail "禁用自启没有要求显式确认"
fi
[[ ! -s "${action_log}" ]] || fail "确认前已经修改自启状态"
env "${common_env[@]}" bash "${MANAGER}" disable-autostart clash --yes >/dev/null
grep -Fq 'disable secure-clash-service.service' "${action_log}" || fail "不能禁用 Clash 自启"
if grep -Fq 'stop secure-clash-service.service' "${action_log}"; then
  fail "禁用自启错误地停止了当前服务"
fi

if env "${common_env[@]}" bash "${MANAGER}" disable-autostart firewall --yes >/dev/null 2>&1; then
  fail "总管错误地允许禁用防火墙自启"
fi
if env "${common_env[@]}" bash "${MANAGER}" disable-autostart amneziawg --yes >/dev/null 2>&1; then
  fail "未加 --force 时允许禁用 AWG 自启"
fi
env "${common_env[@]}" bash "${MANAGER}" disable-autostart amneziawg --yes --force >/dev/null
grep -Fq 'disable awg-quick@awg0.service' "${action_log}" || fail "强制确认后仍不能禁用 AWG 自启"

# 动态 DNS 发现公网 IP 变了：记下待刷新，refresh-subscriptions 重新生成订阅（订阅里按 IP 写死了 VPS 直连）后清掉
fake_duckdns="${test_dir}/fake-duckdns.py"
cat > "${fake_duckdns}" <<PYTHON
import json, os, sys
if sys.argv[1].startswith("refresh-") or sys.argv[1] == "status":
    os.execv(sys.executable, [sys.executable, "${REPO_DIR}/lib/server_kit_duckdns.py", *sys.argv[1:]])
state = sys.argv[sys.argv.index("--state") + 1]
ip = open(state + ".next").read().strip()
json.dump({"last_ipv4": ip}, open(state, "w"))
print(json.dumps({"schema_version": 2, "operation": "update", "last_ipv4": ip}))
PYTHON
ddns_env=(DUCKDNS_HELPER="${fake_duckdns}" DUCKDNS_STATE_PATH="${test_dir}/ddns-state.json" CLASH_IP_REFRESH_PENDING="${test_dir}/ip-refresh-pending" FILE_DATA_DIR="${test_dir}/file-data")
mkdir -p "${test_dir}/file-data/clash-subscriptions"
printf '{"last_ipv4":"203.0.113.10"}' > "${test_dir}/ddns-state.json"
echo 203.0.113.10 > "${test_dir}/ddns-state.json.next"
env "${common_env[@]}" "${ddns_env[@]}" bash "${MANAGER}" network duckdns update --json >/dev/null || fail "动态 DNS 更新失败"
[[ ! -e "${test_dir}/ip-refresh-pending" ]] || fail "IP 没变却记下了待刷新订阅"
echo 198.51.100.20 > "${test_dir}/ddns-state.json.next"
env "${common_env[@]}" "${ddns_env[@]}" bash "${MANAGER}" network duckdns update --json >/dev/null || fail "动态 DNS 更新失败"
[[ -e "${test_dir}/ip-refresh-pending" ]] || fail "公网 IP 变了却没记下待刷新订阅"
: > "${action_log}"
touch "${test_dir}/clash.json"
env "${common_env[@]}" "${ddns_env[@]}" bash "${MANAGER}" network duckdns refresh-subscriptions --json | grep -q '"refreshed":true' ||
  fail "IP 变了以后没有重新生成订阅"
grep -qx 'refresh-clash' "${action_log}" || fail "refresh-subscriptions 没有调用 refresh-clash"
[[ ! -e "${test_dir}/ip-refresh-pending" ]] || fail "订阅刷新成功后待刷新标记没清掉"
env "${common_env[@]}" "${ddns_env[@]}" bash "${MANAGER}" network duckdns refresh-subscriptions --json | grep -q '"refreshed":false' ||
  fail "没有待刷新时不该重新生成订阅"
# 刷新失败：记下次数、按退避间隔推迟，状态里给出说明
echo 198.51.100.30 > "${test_dir}/ddns-state.json.next"
env "${common_env[@]}" "${ddns_env[@]}" bash "${MANAGER}" network duckdns update --json >/dev/null || fail "动态 DNS 更新失败"
if env "${common_env[@]}" "${ddns_env[@]}" FAIL_CLASH_REFRESH=1 bash "${MANAGER}" network duckdns refresh-subscriptions --json >/dev/null 2>&1; then
  fail "订阅刷新失败却报告成功"
fi
python3 -c 'import json,sys; d=json.load(open(sys.argv[1])); assert d["attempts"] == 1 and d["next_at"] > d["since"], d' "${test_dir}/ip-refresh-pending" ||
  fail "订阅刷新失败后没有记下重试次数和退避时间"
env "${common_env[@]}" "${ddns_env[@]}" bash "${MANAGER}" network duckdns status --json | grep -q '订阅还没按当前公网 IP 重新生成' ||
  fail "动态 DNS 状态里没有提示待刷新的订阅"
rm -f "${test_dir}/ip-refresh-pending"
# IP 没变，但线上订阅里还是旧 IP（比如回滚放回了旧订阅）：照样记下待刷新
printf 'rules:\n  - IP-CIDR,8.8.4.4/32,DIRECT,no-resolve\n' > "${test_dir}/file-data/clash-subscriptions/clash-a.yaml"
echo 198.51.100.30 > "${test_dir}/ddns-state.json.next"
env "${common_env[@]}" "${ddns_env[@]}" bash "${MANAGER}" network duckdns update --json >/dev/null || fail "动态 DNS 更新失败"
[[ ! -e "${test_dir}/ip-refresh-pending" ]] || fail "198.51.100.30 是文档地址、生成器不写，不该记待刷新"
echo 8.8.8.8 > "${test_dir}/ddns-state.json.next"
env "${common_env[@]}" "${ddns_env[@]}" bash "${MANAGER}" network duckdns update --json >/dev/null || fail "动态 DNS 更新失败"
rm -f "${test_dir}/ip-refresh-pending"
env "${common_env[@]}" "${ddns_env[@]}" bash "${MANAGER}" network duckdns update --json >/dev/null || fail "动态 DNS 更新失败"
[[ -e "${test_dir}/ip-refresh-pending" ]] || fail "线上订阅里不是当前公网 IP，却没记下待刷新"

echo "通过：总管可汇总服务、节点、订阅和端口状态。"
echo "通过：批量操作保护 SSH，并能识别当前 SSH 所依赖的隧道。"
echo "通过：总管可查看和管理自启，按需服务与保护项不会被误操作。"
