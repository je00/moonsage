# shellcheck shell=bash
# 安装入口和已安装的命令共用这一套平台预检。
server_kit_platform_check() (
  local os_release="${SERVER_KIT_OS_RELEASE:-/etc/os-release}"
  local dpkg_bin="${SERVER_KIT_DPKG_BIN:-dpkg}"
  local ip_bin="${SERVER_KIT_IP_BIN:-ip}"
  local mokutil_bin="${SERVER_KIT_MOKUTIL_BIN:-mokutil}"
  local systemd_run_dir="${SERVER_KIT_SYSTEMD_RUN_DIR:-/run/systemd/system}"
  local ID="" VERSION_ID="" architecture="" secure_boot=""
  if [[ ! -r "${os_release}" ]]; then
    echo "无法识别操作系统：${os_release}" >&2
    return 1
  fi
  # shellcheck disable=SC1090
  source "${os_release}" || return 1
  case "${ID}:${VERSION_ID}" in
    debian:12|debian:13|ubuntu:22.04|ubuntu:24.04) ;;
    *) echo "不支持 ${ID:-未知} ${VERSION_ID:-未知}，请用 Debian 12/13 或 Ubuntu 22.04/24.04。" >&2; return 1 ;;
  esac
  architecture="$("${dpkg_bin}" --print-architecture 2>/dev/null || true)"
  case "${architecture}" in
    amd64|arm64) ;;
    *) echo "不支持架构 ${architecture:-未知}，请用 amd64 或 arm64。" >&2; return 1 ;;
  esac
  [[ -d "${systemd_run_dir}" ]] || { echo "当前系统没有运行 systemd。" >&2; return 1; }
  "${ip_bin}" -4 route get 1.1.1.1 >/dev/null 2>&1 || {
    echo "没有可用的 IPv4 路由，纯 IPv6 主机暂不支持。" >&2
    return 1
  }
  if [[ "${1:-}" != "--allow-secure-boot" ]]; then
    if command -v "${mokutil_bin}" >/dev/null 2>&1; then
      secure_boot="$(LC_ALL=C "${mokutil_bin}" --sb-state 2>/dev/null || true)"
    elif [[ -r /sys/firmware/efi/efivars/SecureBoot-8be4df61-93ca-11d2-aa0d-00e098032b8c ]] &&
         [[ "$(od -An -t u1 -j 4 -N 1 /sys/firmware/efi/efivars/SecureBoot-8be4df61-93ca-11d2-aa0d-00e098032b8c 2>/dev/null)" =~ ^[[:space:]]*1$ ]]; then
      secure_boot="SecureBoot enabled"
    fi
    if [[ "${secure_boot}" == *"SecureBoot enabled"* ]]; then
      echo "Secure Boot 已开启，内核会拒绝未签名的 AmneziaWG DKMS 模块。请关闭 Secure Boot，或配置 MOK 签名后带 --allow-secure-boot 重试。" >&2
      return 1
    fi
  fi
)
