#!/usr/bin/env bash

set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
MANAGER_PATH="${SCRIPT_DIR}/../debian_vless_manager.sh"

# shellcheck disable=SC1090
source "${MANAGER_PATH}"

fail() {
  echo "失败：$1"
  exit 1
}

temp_dir="$(mktemp -d)"
trap 'rm -rf -- "${temp_dir}"' EXIT

(
  dpkg() { printf '%s\n' "${architecture}"; }
  curl() { printf '%s\n' "$*" >> "${temp_dir}/xray-downloads"; printf 'damaged' > "${@: -1}"; }
  unzip() { touch "${temp_dir}/unzip-called"; return 1; }
  for architecture in amd64 arm64; do
    if install_pinned_xray >"${temp_dir}/pin-output" 2>&1; then fail "损坏的 Xray 发布包通过校验"; fi
    grep -Fq 'SHA-256 校验失败' "${temp_dir}/pin-output" || fail "没报告校验失败"
  done
  [[ ! -e "${temp_dir}/unzip-called" ]] || fail "在校验前解压了发布包"
  grep -Fq "/v${XRAY_VERSION}/Xray-linux-64.zip" "${temp_dir}/xray-downloads" || fail "amd64 未下载钉住的发布包"
  grep -Fq "/v${XRAY_VERSION}/Xray-linux-arm64-v8a.zip" "${temp_dir}/xray-downloads" || fail "arm64 未下载钉住的发布包"
)

fake_xray="${temp_dir}/xray"
cat > "${fake_xray}" <<'EOF'
#!/usr/bin/env bash
if [[ "${1:-}" == "x25519" ]]; then
  cat <<'OUTPUT'
PrivateKey: private-key-value
Password (PublicKey): public-key-value
Hash32: hash-value
OUTPUT
fi
# 照 Xray 26.11：-config 的文件没有 .json 扩展名就不认
if [[ "${1:-}" == "run" && "${*: -1}" != *.json ]]; then
  echo "unsupported config file extension" >&2
  exit 1
fi
exit 0
EOF
chmod 700 "${fake_xray}"
XRAY_BIN="${fake_xray}"

actual="$(generate_reality_keypair)"
[[ "${actual}" == "private-key-value public-key-value" ]] ||
  fail "无法解析 Xray 的 REALITY 密钥输出"
[[ "${DEFAULT_SERVER_NAME}" == "www.amazon.com" ]] ||
  fail "默认 REALITY 域名不正确"

grep -q '"clients": \[' "${MANAGER_PATH}" || fail "VLESS 入站没有使用 clients 字段"
if grep -q 'disable-private)' "${MANAGER_PATH}" || grep -q 'install-public)' "${MANAGER_PATH}"; then
  fail "脚本仍暴露旧内网 VLESS 迁移命令"
fi
if grep -q '^[[:space:]]*bind-public-any)\|listener-' "${MANAGER_PATH}"; then
  fail "脚本仍暴露旧安装的一次性公网监听迁移命令"
fi
if grep -q 'WireGuard 内网\|WG_SERVER_IP\|vless-private' "${MANAGER_PATH}"; then
  fail "脚本仍维护旧 WireGuard VLESS 入站"
fi

CONFIG_DIR="${temp_dir}/config"
CONFIG_PATH="${CONFIG_DIR}/config.json"
PUBLIC_STATE_FILE="${temp_dir}/vless-manager-public"
SERVER_KIT_DIR="${temp_dir}/server-kit"
SERVICE_NAME="xray"
export SERVER_KIT_TESTING=1
mkdir -p "${SERVER_KIT_DIR}"
printf '{"schema_version":1,"fqdn":"vpn.example.com"}\n' > "${SERVER_KIT_DIR}/public-endpoint.json"

systemctl() {
  [[ "${1:-}" == "show" ]] && printf '\n'
  return 0
}
id() {
  if [[ "${1:-}" == "-gn" ]]; then
    printf 'root\n'
  fi
  return 0
}
install() {
  local args=("$@")
  local count="${#args[@]}"
  command cp "${args[count - 2]}" "${args[count - 1]}"
}

write_public_inbound "223e4567-e89b-12d3-a456-426614174000" "443" \
  "203.0.113.10" "www.apple.com" "private-key-value" "0123456789abcdef"
python3 - "${CONFIG_PATH}" <<'PYTHON'
import json
import sys

with open(sys.argv[1], encoding="utf-8") as config_file:
    config = json.load(config_file)
# 公网只留 443（ADR 0009）：不再建 2053 救援入站
assert len(config["inbounds"]) == 1
inbound = next(item for item in config["inbounds"] if item["tag"] == "vless-public")
client = inbound["settings"]["clients"][0]
reality = inbound["streamSettings"]["realitySettings"]
assert inbound["tag"] == "vless-public"
assert inbound["listen"] == "203.0.113.10"
assert inbound["port"] == 443
assert inbound["streamSettings"]["security"] == "reality"
assert client["flow"] == "xtls-rprx-vision"
assert reality["target"] == "www.apple.com:443"
PYTHON

save_public_state "443" "223e4567-e89b-12d3-a456-426614174000" \
  "www.apple.com" "public-key-value" "0123456789abcdef" "203.0.113.10"
clash_output="$(clash_public_config public-test)"
grep -q 'server: "vpn.example.com"' <<< "${clash_output}" ||
  fail "公网 Clash 节点没有使用稳定入口"
grep -q 'public-key: "public-key-value"' <<< "${clash_output}" ||
  fail "公网 Clash 节点缺少 REALITY 公钥"

# 旧机器上还留着 2053 救援入站（带着 PROXY 协议头的设置）：改伪装站时一并删掉，xver 归零
python3 - "${CONFIG_PATH}" <<'PYTHON'
import copy, json, sys
path = sys.argv[1]
with open(path, encoding="utf-8") as source:
    config = json.load(source)
primary = config["inbounds"][0]
primary["streamSettings"]["realitySettings"]["xver"] = 1
retired = copy.deepcopy(primary)
retired["tag"] = "vless-public-rescue"
retired["port"] = 2053
config["inbounds"].append(retired)
with open(path, "w", encoding="utf-8") as output:
    json.dump(config, output)
    output.write("\n")
PYTHON
set_public_server_name "www.amazon.com" >/dev/null
python3 - "${CONFIG_PATH}" <<'PYTHON'
import json
import sys

with open(sys.argv[1], encoding="utf-8") as config_file:
    inbounds = json.load(config_file)["inbounds"]
assert [inbound["tag"] for inbound in inbounds] == ["vless-public"]
for inbound in inbounds:
    reality = inbound["streamSettings"]["realitySettings"]
    assert reality["target"] == "www.amazon.com:443"
    assert reality["serverNames"] == ["www.amazon.com"]
    assert reality["xver"] == 0
PYTHON

grep -Fq 'listen_address="0.0.0.0"' "${MANAGER_PATH}" ||
  fail "新安装仍绑定易变的公网 IP"

# X17（审查二低 7）：install 重建入站换了新的通用客户端 UUID，退役标记作废要删；手加的 CLIENT_ADDRESS 留着
cp -a "${CONFIG_PATH}" "${temp_dir}/config.before-install"; cp -a "${PUBLIC_STATE_FILE}" "${temp_dir}/state.before-install"
printf 'VLESS_PUBLIC_MID_LEGACY_RETIRED="1"\nVLESS_PUBLIC_CLIENT_ADDRESS="203.0.113.7"\n' >> "${PUBLIC_STATE_FILE}"
( install_dependencies() { :; }; clash_public_config() { :; }; FRONTDOOR_CONFIG="${temp_dir}/no-frontdoor.json"
  VLESS_INSTALL_NONINTERACTIVE=1; install_public_inbound >/dev/null 2>&1 ) || fail "install 重建入站失败"
! grep -q 'MID_LEGACY_RETIRED' "${PUBLIC_STATE_FILE}" || fail "install 重建入站没删退役标记"
grep -Fqx 'VLESS_PUBLIC_CLIENT_ADDRESS="203.0.113.7"' "${PUBLIC_STATE_FILE}" || fail "install 冲掉了手加的 CLIENT_ADDRESS"
cp -a "${temp_dir}/config.before-install" "${CONFIG_PATH}"; cp -a "${temp_dir}/state.before-install" "${PUBLIC_STATE_FILE}"

echo "通过：VLESS 只维护公网 REALITY 入站并使用 clients 字段。"
echo "通过：公网 Clash 节点和 SNI 更新保持密钥与身份不变。"
echo "通过：新安装公网 VLESS 监听 0.0.0.0，一次性监听迁移命令已删。"
