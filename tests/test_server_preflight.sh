#!/usr/bin/env bash
# 第四节验收 2：预检门禁（方案 1.2）。Debian 12/13、Ubuntu 22.04/24.04 × amd64/arm64 过；
# Debian 11、Ubuntu 20.04、别的发行版、armhf、Secure Boot 开、没有 IPv4 路由、没跑 systemd 各自拒绝并说出认到的值。
# 判定在 lib/server_kit_preflight.sh 的 server_kit_platform_check [--allow-secure-boot]，server-kit preflight
# 和一条命令安装的 install.sh 用的是同一份。系统文件和命令全用假的，经这几个变量指过去：
#   SERVER_KIT_OS_RELEASE、SERVER_KIT_DPKG_BIN、SERVER_KIT_IP_BIN、SERVER_KIT_MOKUTIL_BIN、SERVER_KIT_SYSTEMD_RUN_DIR
# 假命令的回答由 FAKE_ARCH、FAKE_ROUTE（ok/fail）、FAKE_SB（enabled/disabled/noefi）定。

set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
REPO_DIR="$(cd "${SCRIPT_DIR}/.." && pwd)"
CLI="${REPO_DIR}/server-kit"
PREFLIGHT_LIB="${REPO_DIR}/lib/server_kit_preflight.sh"
export PYTHON_BIN="$(command -v python3)"
test_dir="$(mktemp -d)"
trap 'rm -rf -- "${test_dir}"' EXIT

fail() {
  echo "失败：$1"
  exit 1
}

bin="${test_dir}/bin"
install -d "${bin}" "${test_dir}/run-systemd"
cat > "${bin}/dpkg" <<'BASH'
#!/usr/bin/env bash
[[ "$*" == "--print-architecture" ]] || exit 2
printf '%s\n' "${FAKE_ARCH}"
BASH
cat > "${bin}/ip" <<'BASH'
#!/usr/bin/env bash
printf '%s\n' "$*" >> "${FAKE_IP_LOG}"
[[ "$*" == "-4 route get 1.1.1.1" ]] || exit 2
if [[ "${FAKE_ROUTE}" == ok ]]; then
  echo "1.1.1.1 via 10.128.0.1 dev ens4 src 10.128.0.5 uid 0"
  exit 0
fi
echo "RTNETLINK answers: Network is unreachable" >&2
exit 2
BASH
cat > "${bin}/mokutil" <<'BASH'
#!/usr/bin/env bash
[[ "$*" == "--sb-state" ]] || exit 2
case "${FAKE_SB}" in
  enabled) echo "SecureBoot enabled" ;;
  disabled) echo "SecureBoot disabled" ;;
  noefi) echo "EFI variables are not supported on this system" >&2; exit 255 ;;
esac
BASH
chmod +x "${bin}/dpkg" "${bin}/ip" "${bin}/mokutil"

export SERVER_KIT_OS_RELEASE="${test_dir}/os-release"
export SERVER_KIT_DPKG_BIN="${bin}/dpkg"
export SERVER_KIT_IP_BIN="${bin}/ip"
export SERVER_KIT_MOKUTIL_BIN="${bin}/mokutil"
export SERVER_KIT_SYSTEMD_RUN_DIR="${test_dir}/run-systemd"
export FAKE_IP_LOG="${test_dir}/ip.log"
: > "${FAKE_IP_LOG}"

# 写一份假的 os-release；带上 ID_LIKE 和带引号的 VERSION_ID，和真文件一样
os_release() {
  local id="$1" version="$2" like="${3:-}"
  {
    printf 'PRETTY_NAME="%s %s"\n' "${id}" "${version}"
    printf 'ID=%s\n' "${id}"
    [[ -z "${like}" ]] || printf 'ID_LIKE="%s"\n' "${like}"
    printf 'VERSION_ID="%s"\n' "${version}"
  } > "${SERVER_KIT_OS_RELEASE}"
}

# 直接调共用文件里的判定。退出码进 check_rc，输出进 check_out
check() {
  set +e
  check_out="$(bash -c 'source "$1"; shift; server_kit_platform_check "$@"' _ "${PREFLIGHT_LIB}" "$@" 2>&1)"
  check_rc=$?
  set -e
}

expect_pass() {
  local label="$1"
  shift
  check "$@"
  [[ "${check_rc}" == 0 ]] || fail "${label} 应当过预检，实际退出 ${check_rc}：${check_out}"
}

expect_refuse() {
  local label="$1"
  shift
  check "$@"
  [[ "${check_rc}" != 0 ]] || fail "${label} 应当被预检拒绝，实际通过了"
  [[ -n "${check_out}" ]] || fail "${label} 被拒绝时没有说原因"
}

[[ -r "${PREFLIGHT_LIB}" ]] || fail "缺少共用预检文件 lib/server_kit_preflight.sh"

# 四种系统两种架构都过；Secure Boot 关着、读不到 EFI 变量、没装 mokutil 都不挡
export FAKE_ROUTE=ok FAKE_SB=disabled
for system in debian:12 debian:13 ubuntu:22.04 ubuntu:24.04; do
  for FAKE_ARCH in amd64 arm64; do
    export FAKE_ARCH
    os_release "${system%%:*}" "${system#*:}" "$([[ "${system%%:*}" == ubuntu ]] && echo debian)"
    expect_pass "${system} ${FAKE_ARCH}"
  done
done
grep -Fxq -- '-4 route get 1.1.1.1' "${FAKE_IP_LOG}" || fail "预检没有用 ip -4 route get 1.1.1.1 判断有没有 IPv4 出口"
FAKE_SB=noefi expect_pass "读不到 EFI 变量（不是 EFI 启动）"
SERVER_KIT_MOKUTIL_BIN="${test_dir}/没有这个命令" expect_pass "没装 mokutil"

# 版本和发行版不对：报出认到的 ID 和 VERSION_ID
export FAKE_ARCH=amd64
os_release debian 11
expect_refuse "Debian 11"
grep -Fq 'debian' <<< "${check_out}" && grep -Fq '11' <<< "${check_out}" ||
  fail "拒绝 Debian 11 时没有报出认到的 ID 和 VERSION_ID：${check_out}"
os_release ubuntu 20.04 debian
expect_refuse "Ubuntu 20.04"
grep -Fq 'ubuntu' <<< "${check_out}" && grep -Fq '20.04' <<< "${check_out}" ||
  fail "拒绝 Ubuntu 20.04 时没有报出认到的 ID 和 VERSION_ID：${check_out}"
os_release ubuntu 23.10 debian
expect_refuse "Ubuntu 23.10（非长期支持版）"
os_release linuxmint 21.3 "ubuntu debian"
expect_refuse "Linux Mint（ID_LIKE 是 ubuntu 也不算）"
grep -Fq 'linuxmint' <<< "${check_out}" || fail "拒绝别的发行版时没有报出认到的 ID：${check_out}"
rm -f -- "${SERVER_KIT_OS_RELEASE}"
expect_refuse "没有 os-release"

# 架构不对：报出认到的架构
os_release debian 13
FAKE_ARCH=armhf expect_refuse "armhf"
grep -Fq 'armhf' <<< "${check_out}" || fail "拒绝 armhf 时没有报出认到的架构：${check_out}"
FAKE_ARCH=i386 expect_refuse "i386"

# 没有 IPv4 出口（纯 IPv6）：拒绝并说明
FAKE_ROUTE=fail expect_refuse "没有 IPv4 路由"
grep -Fq 'IPv4' <<< "${check_out}" && grep -Fq 'IPv6' <<< "${check_out}" ||
  fail "拒绝没有 IPv4 路由的主机时没有说明纯 IPv6 不支持：${check_out}"

# Secure Boot 开着：拒绝，说明怎么放过；带 --allow-secure-boot 就过
FAKE_SB=enabled expect_refuse "Secure Boot 开"
grep -Fq 'Secure Boot' <<< "${check_out}" || fail "拒绝 Secure Boot 时没有说原因：${check_out}"
grep -Fq -- '--allow-secure-boot' <<< "${check_out}" || fail "拒绝 Secure Boot 时没有说明 --allow-secure-boot：${check_out}"
FAKE_SB=enabled expect_pass "Secure Boot 开但带了 --allow-secure-boot" --allow-secure-boot

# 没跑 systemd
SERVER_KIT_SYSTEMD_RUN_DIR="${test_dir}/没有-systemd" expect_refuse "没有运行 systemd"

# 读 os-release 不把里面的变量漏到调用方（install.sh 和 server-kit 都 source 这份文件）
os_release ubuntu 24.04 debian
leak="$(bash -c 'source "$1"; ID=调用方; server_kit_platform_check >/dev/null 2>&1; printf "%s" "${ID}"' _ "${PREFLIGHT_LIB}")"
[[ "${leak}" == "调用方" ]] || fail "预检读 os-release 时改掉了调用方的变量 ID：${leak}"

# server-kit preflight 走同一套判定：SERVER_KIT_TESTING=1 也不再整段跳过系统检查
run_cli_preflight() {
  set +e
  cli_out="$(SERVER_KIT_TESTING=1 bash "${CLI}" preflight "$@" 2>&1)"
  cli_rc=$?
  set -e
}
os_release ubuntu 24.04 debian
FAKE_ARCH=arm64 run_cli_preflight
[[ "${cli_rc}" == 0 ]] || fail "server-kit preflight 在 Ubuntu 24.04 arm64 上没过：${cli_out}"
grep -Fq '初始化预检通过' <<< "${cli_out}" || fail "server-kit preflight 过了却没说"
os_release debian 11
run_cli_preflight
[[ "${cli_rc}" != 0 ]] || fail "server-kit preflight 在 Debian 11 上过了（系统检查被跳过）"
grep -Fq '11' <<< "${cli_out}" || fail "server-kit preflight 拒绝 Debian 11 时没有报出版本：${cli_out}"
os_release debian 13
FAKE_SB=enabled run_cli_preflight
[[ "${cli_rc}" != 0 ]] || fail "server-kit preflight 在 Secure Boot 开着时过了"
FAKE_SB=enabled run_cli_preflight --allow-secure-boot
[[ "${cli_rc}" == 0 ]] || fail "server-kit preflight --allow-secure-boot 没有放过 Secure Boot：${cli_out}"
FAKE_ROUTE=fail run_cli_preflight
[[ "${cli_rc}" != 0 ]] || fail "server-kit preflight 在没有 IPv4 路由时过了"

echo "通过：预检认 Debian 12/13、Ubuntu 22.04/24.04 的 amd64/arm64，其余各自拒绝并说出认到的值。"
echo "通过：Secure Boot 要 --allow-secure-boot 才放过，纯 IPv6 主机拒绝；server-kit preflight 用同一套判定。"
