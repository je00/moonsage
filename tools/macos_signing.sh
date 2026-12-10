#!/usr/bin/env bash
# 发布流水线里 macOS 签名的几步（release-client.yml、sign-wstunnel.yml；docs/oss-ci-release-方案.md 第三、五节）。只在 macOS runner 上跑。
#
#   tools/macos_signing.sh import            配了证书就导入临时钥匙串，设 MOONSAGE_CODESIGN_IDENTITY；没配就只记 codesigned=false
#   tools/macos_signing.sh verify <文件…>     核每个文件有 Developer ID 签名、强化运行时，TeamIdentifier 等于 IN_APPLE_TEAM_ID
#   tools/macos_signing.sh cleanup           删临时钥匙串和证书文件
#
# Secret 由调用的步骤在自己的 env 里换名接进来（IN_APPLE_CERTIFICATE、IN_APPLE_CERTIFICATE_PASSWORD、
# IN_APPLE_SIGNING_IDENTITY、IN_APPLE_TEAM_ID），原名不进 job 级 env：没配的 Secret 展开成空串，要按「空」判断。
# import 把 codesigned=true|false 写进 GITHUB_OUTPUT；--require 时没配证书直接红（sign-wstunnel.yml 用）。
set -euo pipefail

KEYCHAIN="${RUNNER_TEMP:?只在 GitHub Actions 里跑}/moonsage-signing.keychain-db"
P12="${RUNNER_TEMP}/moonsage-signing.p12"

import_certificate() {
  if [[ -z "${IN_APPLE_CERTIFICATE:-}" ]]; then
    if [[ "${1:-}" == --require ]]; then
      echo "::error::没配 Apple 证书（环境 release 里的 APPLE_CERTIFICATE），这条流水线只做签名，停下"
      exit 1
    fi
    echo "::notice::没配 Apple 证书：macOS 的程序不签名，发布说明标「未公证」"
    echo "codesigned=false" >>"${GITHUB_OUTPUT}"
    return
  fi
  if [[ -z "${IN_APPLE_CERTIFICATE_PASSWORD:-}" || -z "${IN_APPLE_SIGNING_IDENTITY:-}" || -z "${IN_APPLE_TEAM_ID:-}" ]]; then
    echo "::error::配了 APPLE_CERTIFICATE，但 APPLE_CERTIFICATE_PASSWORD、APPLE_SIGNING_IDENTITY、APPLE_TEAM_ID 没配齐"
    exit 1
  fi
  local password
  password="$(openssl rand -hex 24)"
  security create-keychain -p "${password}" "${KEYCHAIN}"
  security set-keychain-settings -lut 21600 "${KEYCHAIN}"
  security unlock-keychain -p "${password}" "${KEYCHAIN}"
  # 证书文件只给自己读，导入成不成都删（set -e 中途退出也删）；cleanup 再兜一次
  trap 'rm -f -- "${P12}"' EXIT
  (umask 077 && printf '%s' "${IN_APPLE_CERTIFICATE}" | base64 --decode >"${P12}")
  security import "${P12}" -k "${KEYCHAIN}" -f pkcs12 -P "${IN_APPLE_CERTIFICATE_PASSWORD}" -T /usr/bin/codesign >/dev/null
  rm -f -- "${P12}"
  security set-key-partition-list -S apple-tool:,apple: -s -k "${password}" "${KEYCHAIN}" >/dev/null
  # 搜索列表里加上这把临时钥匙串，codesign 才找得到身份
  local line
  local -a current=()
  while IFS= read -r line; do
    line="${line#"${line%%[![:space:]]*}"}"
    current+=("${line//\"/}")
  done < <(security list-keychains -d user)
  security list-keychains -d user -s "${KEYCHAIN}" "${current[@]}"
  if ! grep -Fq "\"${IN_APPLE_SIGNING_IDENTITY}\"" <<<"$(security find-identity -p codesigning "${KEYCHAIN}")"; then
    echo "::error::导入的证书里没有 APPLE_SIGNING_IDENTITY 写的那个签名身份"
    exit 1
  fi
  echo "MOONSAGE_CODESIGN_IDENTITY=${IN_APPLE_SIGNING_IDENTITY}" >>"${GITHUB_ENV}"
  echo "codesigned=true" >>"${GITHUB_OUTPUT}"
}

verify_files() {
  [[ -n "${IN_APPLE_TEAM_ID:-}" ]] || { echo "::error::核签名要 APPLE_TEAM_ID"; exit 1; }
  (($#)) || { echo "::error::没给要核的文件"; exit 1; }
  local file details
  for file in "$@"; do
    codesign --verify --strict --verbose=2 "${file}"
    details="$(codesign -dv --verbose=2 "${file}" 2>&1)"
    grep -Eq '^CodeDirectory .*flags=0x[0-9a-f]+\([^)]*runtime' <<<"${details}" || {
      echo "::error::${file} 没有强化运行时（runtime）标志"; exit 1; }
    grep -Fxq "TeamIdentifier=${IN_APPLE_TEAM_ID}" <<<"${details}" || {
      echo "::error::${file} 的 TeamIdentifier 不是 APPLE_TEAM_ID"; exit 1; }
    grep -q '^Timestamp=' <<<"${details}" || { echo "::error::${file} 没有安全时间戳"; exit 1; }
  done
}

case "${1:-}" in
  import) shift; import_certificate "$@" ;;
  verify) shift; verify_files "$@" ;;
  cleanup) rm -f -- "${P12}"; [[ ! -e "${KEYCHAIN}" ]] || security delete-keychain "${KEYCHAIN}" ;;
  *) echo "用法：$0 import [--require] | verify <文件…> | cleanup" >&2; exit 2 ;;
esac
