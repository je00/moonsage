#!/usr/bin/env bash
# tools/macos_signing.sh（docs/oss-ci-release-方案.md 第三、五节）：没配证书只记 codesigned=false，--require 时停；
# 证书配不齐就停；证书文件只给自己读、导入成不成都不留在 RUNNER_TEMP；签名身份不在导入的证书里就停；cleanup 删钥匙串。
# 不碰真钥匙串：security、openssl 是记参数的假件。

set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
REPO_DIR="$(cd "${SCRIPT_DIR}/.." && pwd)"
SIGNING="${REPO_DIR}/tools/macos_signing.sh"
test_dir="$(mktemp -d)"
trap 'rm -rf -- "${test_dir}"' EXIT

fail() {
  echo "失败：$1"
  exit 1
}

install -d "${test_dir}/bin" "${test_dir}/runner"
cat > "${test_dir}/bin/security" <<'BASH'
#!/usr/bin/env bash
echo "security $*" >> "${FAKE_LOG}"
case "$1" in
  create-keychain) : > "${@: -1}" ;;
  delete-keychain) rm -f -- "$2" ;;
  import)
    # 导入那一刻证书文件的权限
    { stat -c %a "$2" 2>/dev/null || stat -f %Lp "$2"; } > "${FAKE_P12_MODE}"
    exit "${FAKE_IMPORT_RC:-0}" ;;
  list-keychains) [[ "$2" == -d && "$#" == 3 ]] && echo '    "/Users/runner/Library/Keychains/login.keychain-db"' ;;
  find-identity) echo '  1) 0123456789ABCDEF "Developer ID Application: MoonSage Test (TEAM123456)"' ;;
esac
exit 0
BASH
printf '#!/usr/bin/env bash\necho 00112233445566778899aabbccddeeff0011223344556677\n' > "${test_dir}/bin/openssl"
chmod 755 "${test_dir}/bin/security" "${test_dir}/bin/openssl"

export PATH="${test_dir}/bin:${PATH}"
export RUNNER_TEMP="${test_dir}/runner"
export FAKE_LOG="${test_dir}/security.log"
export FAKE_P12_MODE="${test_dir}/p12-mode"
export GITHUB_OUTPUT="${test_dir}/output" GITHUB_ENV="${test_dir}/env"
p12="${RUNNER_TEMP}/moonsage-signing.p12"
keychain="${RUNNER_TEMP}/moonsage-signing.keychain-db"
certificate="$(printf 'not-a-real-p12' | base64)"
identity='Developer ID Application: MoonSage Test (TEAM123456)'

run_signing() {
  : > "${GITHUB_OUTPUT}"; : > "${GITHUB_ENV}"; : > "${FAKE_LOG}"; rm -f -- "${FAKE_P12_MODE}"
  set +e
  signing_out="$(bash "${SIGNING}" "$@" 2>&1)"
  signing_rc=$?
  set -e
}

# 没配证书：只记 codesigned=false，不建钥匙串
unset IN_APPLE_CERTIFICATE IN_APPLE_CERTIFICATE_PASSWORD IN_APPLE_SIGNING_IDENTITY IN_APPLE_TEAM_ID
run_signing import
[[ "${signing_rc}" == 0 ]] || fail "没配证书时 import 退 ${signing_rc}：${signing_out}"
grep -Fxq codesigned=false "${GITHUB_OUTPUT}" || fail "没配证书时没写 codesigned=false"
[[ ! -s "${FAKE_LOG}" && ! -s "${GITHUB_ENV}" ]] || fail "没配证书时也动了钥匙串或签名身份"

# sign-wstunnel 用的 --require：没配证书就停
run_signing import --require
[[ "${signing_rc}" != 0 ]] || fail "--require 没配证书也退 0"
! grep -q codesigned "${GITHUB_OUTPUT}" || fail "--require 没配证书还写了 codesigned"

# 配了证书但其余三项不齐：停，不写证书文件
export IN_APPLE_CERTIFICATE="${certificate}" IN_APPLE_CERTIFICATE_PASSWORD=pw IN_APPLE_SIGNING_IDENTITY="${identity}"
run_signing import
[[ "${signing_rc}" != 0 ]] || fail "缺 APPLE_TEAM_ID 也退 0"
[[ ! -e "${p12}" && ! -s "${FAKE_LOG}" ]] || fail "证书配不齐还写了证书文件或动了钥匙串"

# 导入失败：退非 0，证书文件不留；cleanup 删钥匙串
export IN_APPLE_TEAM_ID=TEAM123456
FAKE_IMPORT_RC=1 run_signing import
[[ "${signing_rc}" != 0 ]] || fail "security import 失败也退 0"
[[ ! -e "${p12}" ]] || fail "导入失败后证书文件留在 RUNNER_TEMP"
[[ "$(cat "${FAKE_P12_MODE}")" == 600 ]] || fail "证书文件不是只给自己读：$(cat "${FAKE_P12_MODE}")"
run_signing cleanup
[[ "${signing_rc}" == 0 && ! -e "${keychain}" ]] || fail "cleanup 没删掉钥匙串：${signing_out}"

# 导入成功：设签名身份、codesigned=true，证书文件不留，钥匙串加进搜索列表
run_signing import
[[ "${signing_rc}" == 0 ]] || fail "导入成功却退 ${signing_rc}：${signing_out}"
grep -Fxq codesigned=true "${GITHUB_OUTPUT}" || fail "导入成功没写 codesigned=true"
grep -Fxq "MOONSAGE_CODESIGN_IDENTITY=${identity}" "${GITHUB_ENV}" || fail "没把签名身份交给打包脚本"
[[ ! -e "${p12}" ]] || fail "导入成功后证书文件还在"
grep -Fq "security list-keychains -d user -s ${keychain} /Users/runner/Library/Keychains/login.keychain-db" "${FAKE_LOG}" ||
  fail "临时钥匙串没加进搜索列表：$(cat "${FAKE_LOG}")"
run_signing cleanup
[[ ! -e "${keychain}" ]] || fail "cleanup 没删掉钥匙串"

# 签名身份不在导入的证书里：停
IN_APPLE_SIGNING_IDENTITY='Developer ID Application: Someone Else (OTHER00000)' run_signing import
[[ "${signing_rc}" != 0 ]] || fail "签名身份不在证书里也退 0"
! grep -q MOONSAGE_CODESIGN_IDENTITY "${GITHUB_ENV}" || fail "签名身份不对还交给了打包脚本"
run_signing cleanup

echo "通过：macOS 签名没配证书只记 codesigned=false，配不齐、导入失败、身份不对都停，证书文件不留、cleanup 删钥匙串。"
