#!/usr/bin/env bash
# 方案 3.2：一条命令安装的 management/install.sh.in。发布流水线把 @VERSION@、@TARBALL_SHA256@、@TARBALL_URL@ 填死；
# tar 包顶层一个目录 moonsage-server-<版本>/，解包去掉这一层。
# 核：跑和 server-kit 同一套预检（root、系统、版本、架构、IPv4、Secure Boot）；只用 HTTPS 下载（curl --proto =https
# --proto-redir =https）；sha256 对不上就退出、什么都不装、临时文件清掉；tar --no-same-owner --no-same-permissions
# 解到 SERVER_KIT_SRC_DIR（默认 /opt/server-kit/src）/<版本>，root 755；跑解出来的 install-server-kit.sh install；
# 带 --yes 才调解出来的 moonsage-server init 并把全部参数原样带过去，不带就停下提示 sudo moonsage-server init；
# 整个脚本包在函数里，下载断在任何一处（按行、按最后一行的每个字节）都不会执行半截。
# 不联网：curl、tar 是记参数的假件（tar 记完交给真 tar），tar 包和预检用的系统文件、命令都是台子里的。

set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
REPO_DIR="$(cd "${SCRIPT_DIR}/.." && pwd)"
TEMPLATE="${REPO_DIR}/management/install.sh.in"
test_dir="$(mktemp -d)"
trap 'rm -rf -- "${test_dir}"' EXIT
chmod 755 "${test_dir}"

fail() {
  echo "失败：$1"
  exit 1
}

[[ -r "${TEMPLATE}" ]] || fail "缺少一条命令安装模板 management/install.sh.in"
version="1.2.3"
url="https://releases.invalid/moonsage-server-${version}.tar.gz"

# 发布包：照真包的样子放 install-server-kit.sh 和 moonsage-server（都是记参数的假件），再放一个 777 的文件；
# 包里记的属主是 4242，看解出来是不是 root
payload="${test_dir}/payload/moonsage-server-${version}"
install -d "${payload}/lib"
cat > "${payload}/install-server-kit.sh" <<'BASH'
#!/usr/bin/env bash
{ printf 'install-server-kit.sh'; printf ' %q' "$@"; printf '\n'; } >> "${FAKE_STEPS_LOG}"
BASH
cat > "${payload}/moonsage-server" <<'BASH'
#!/usr/bin/env bash
{ printf 'moonsage-server'; printf ' %q' "$@"; printf '\n'; } >> "${FAKE_STEPS_LOG}"
BASH
printf 'data\n' > "${payload}/lib/data.txt"
chmod 777 "${payload}/lib/data.txt"
tarball="${test_dir}/moonsage-server-${version}.tar.gz"
tar --owner=4242 --group=4242 -C "${test_dir}/payload" -czf "${tarball}" "moonsage-server-${version}"
tar --numeric-owner -tvzf "${tarball}" | grep -q ' 4242/4242 ' || fail "台子没造出属主 4242 的 tar 包"
good_sha="$(sha256sum "${tarball}" | cut -d' ' -f1)"

render() {
  local sha="$1" link="$2" out="$3"
  sed -e "s|@VERSION@|${version}|g" -e "s|@TARBALL_SHA256@|${sha}|g" -e "s|@TARBALL_URL@|${link}|g" \
    "${TEMPLATE}" > "${out}"
  chmod 755 "${out}"
}
render "${good_sha}" "${url}" "${test_dir}/install.sh"
leftover="$(grep -oE '@[A-Z0-9_]+@' "${test_dir}/install.sh" | sort -u || true)"
[[ -z "${leftover}" ]] || fail "模板里有发布流水线不知道的占位符：${leftover}"

# 假件：curl 记参数，把台子的 tar 包写到 -o/--output 指的地方；tar 记参数后交给真 tar；预检用的系统文件和命令
fake="${test_dir}/fake-bin"
install -d -m 755 "${fake}"
cat > "${fake}/curl" <<'BASH'
#!/usr/bin/env bash
printf '%s\n' "$*" >> "${FAKE_CURL_LOG}"
output=""
while (($#)); do
  case "$1" in
    -o|--output) output="$2"; shift 2 ;;
    *) shift ;;
  esac
done
[[ "${FAKE_CURL_FAIL:-0}" != 1 ]] || exit 22
[[ -n "${output}" ]] || exit 2
cp -- "${FAKE_TARBALL}" "${output}"
BASH
cat > "${fake}/tar" <<'BASH'
#!/usr/bin/env bash
printf '%s\n' "$*" >> "${FAKE_TAR_LOG}"
exec "${REAL_TAR}" "$@"
BASH
cat > "${fake}/dpkg" <<'BASH'
#!/usr/bin/env bash
printf '%s\n' "${FAKE_ARCH}"
BASH
cat > "${fake}/ip" <<'BASH'
#!/usr/bin/env bash
echo "1.1.1.1 via 10.0.0.1 dev eth0 src 10.0.0.5 uid 0"
BASH
cat > "${fake}/mokutil" <<'BASH'
#!/usr/bin/env bash
echo "SecureBoot ${FAKE_SB}"
BASH
chmod 755 "${fake}"/*
export REAL_TAR="$(command -v tar)"
export PATH="${fake}:${PATH}"
export FAKE_TARBALL="${tarball}"
export FAKE_CURL_LOG="${test_dir}/curl.log"
export FAKE_TAR_LOG="${test_dir}/tar.log"
export FAKE_STEPS_LOG="${test_dir}/steps.log"
export FAKE_ARCH=arm64 FAKE_SB=disabled
export SERVER_KIT_OS_RELEASE="${test_dir}/os-release"
export SERVER_KIT_DPKG_BIN="${fake}/dpkg"
export SERVER_KIT_IP_BIN="${fake}/ip"
export SERVER_KIT_MOKUTIL_BIN="${fake}/mokutil"
export SERVER_KIT_SYSTEMD_RUN_DIR="${test_dir}"
src_root="${test_dir}/opt/server-kit/src"
export SERVER_KIT_SRC_DIR="${src_root}"
export TMPDIR="${test_dir}/tmp"
printf 'ID=ubuntu\nID_LIKE=debian\nVERSION_ID="24.04"\n' > "${SERVER_KIT_OS_RELEASE}"
chmod 644 "${SERVER_KIT_OS_RELEASE}"

reset_host() {
  rm -rf -- "${test_dir}/opt" "${TMPDIR}"
  install -d -m 1777 "${TMPDIR}"
  : > "${FAKE_CURL_LOG}"
  : > "${FAKE_TAR_LOG}"
  : > "${FAKE_STEPS_LOG}"
  chmod 666 "${FAKE_CURL_LOG}" "${FAKE_TAR_LOG}" "${FAKE_STEPS_LOG}"
}

# 照 curl … | sudo bash -s -- <参数> 的样子跑：脚本从标准输入进 bash
run_install() {
  local script="$1"
  shift
  set +e
  install_out="$(umask 000; bash -s -- "$@" < "${script}" 2>&1)"
  install_rc=$?
  set -e
}

nothing_installed() {
  [[ ! -e "${src_root}/${version}" ]] || fail "$1：还是解到了 ${src_root}/${version}"
  [[ ! -s "${FAKE_STEPS_LOG}" ]] || fail "$1：还是跑了安装步骤：$(cat "${FAKE_STEPS_LOG}")"
  [[ -z "$(ls -A "${TMPDIR}")" ]] || fail "$1：临时目录没清：$(ls -A "${TMPDIR}")"
}

# 1. 不带 --yes：预检、下载、核对、解包、建命令软链，然后停下提示 sudo moonsage-server init
reset_host
run_install "${test_dir}/install.sh"
[[ "${install_rc}" == 0 ]] || fail "一条命令安装失败（退出 ${install_rc}）：${install_out}"
curl_args="$(cat "${FAKE_CURL_LOG}")"
[[ "$(wc -l < "${FAKE_CURL_LOG}")" == 1 ]] || fail "下载调了不止一次 curl：${curl_args}"
grep -Fq -- '--proto =https' <<< "${curl_args}" || fail "curl 没有限定只走 HTTPS（--proto =https）：${curl_args}"
grep -Fq -- '--proto-redir =https' <<< "${curl_args}" || fail "curl 没有限定跳转也只走 HTTPS：${curl_args}"
grep -Fq -- "${url}" <<< "${curl_args}" || fail "curl 下载的不是写死的地址：${curl_args}"
tar_args="$(cat "${FAKE_TAR_LOG}")"
grep -Fq -- '--no-same-owner' <<< "${tar_args}" || fail "解包没有带 --no-same-owner：${tar_args}"
grep -Fq -- '--no-same-permissions' <<< "${tar_args}" || fail "解包没有带 --no-same-permissions：${tar_args}"
target="${src_root}/${version}"
[[ -f "${target}/install-server-kit.sh" && -f "${target}/lib/data.txt" ]] || fail "没有解到 ${target}（去掉包里顶层目录）"
for path in "${src_root}" "${target}"; do
  [[ "$(stat -c '%u %a' "${path}")" == "0 755" ]] || fail "${path} 不是 root 755：$(stat -c '%u %a' "${path}")"
done
while IFS= read -r -d '' path; do
  [[ "$(stat -c '%u' "${path}")" == 0 ]] || fail "解出来的 ${path#"${target}/"} 没有归 root（照搬了包里记的属主）"
  [[ "$(( 8#$(stat -c '%a' "${path}") & 8#022 ))" == 0 ]] || fail "解出来的 ${path#"${target}/"} 组或别人可写"
done < <(find "${target}" -print0)
[[ "$(cat "${FAKE_STEPS_LOG}")" == "install-server-kit.sh install" ]] ||
  fail "不带 --yes 时应只跑 install-server-kit.sh install：$(cat "${FAKE_STEPS_LOG}")"
grep -Fq 'sudo moonsage-server init' <<< "${install_out}" || fail "不带 --yes 时没有提示 sudo moonsage-server init"
[[ -z "$(ls -A "${TMPDIR}")" ]] || fail "装完临时目录没清：$(ls -A "${TMPDIR}")"

# 2. 带 --yes：接着跑 moonsage-server init，参数原样（带空格的也一样）
reset_host
run_install "${test_dir}/install.sh" --yes --owner admin --password-file "/root/my admin.pass"
[[ "${install_rc}" == 0 ]] || fail "带 --yes 的一条命令安装失败：${install_out}"
expected_init="moonsage-server init --yes --owner admin --password-file $(printf '%q' "/root/my admin.pass")"
[[ "$(sed -n 2p "${FAKE_STEPS_LOG}")" == "${expected_init}" ]] ||
  fail "带 --yes 时 moonsage-server init 收到的参数不对：$(sed -n 2p "${FAKE_STEPS_LOG}")"
[[ "$(head -n 1 "${FAKE_STEPS_LOG}")" == "install-server-kit.sh install" ]] || fail "init 之前没有先建命令软链"

# 3. sha256 对不上：退出，什么都不装，下载的文件清掉
reset_host
render "$(printf '0%.0s' {1..64})" "${url}" "${test_dir}/install-badsha.sh"
run_install "${test_dir}/install-badsha.sh" --yes
[[ "${install_rc}" != 0 ]] || fail "sha256 对不上还退出 0"
grep -Fq 'sha256' <<< "${install_out}" || fail "sha256 对不上时没有说原因：${install_out}"
nothing_installed "sha256 对不上"

# 4. 下载失败：退出，什么都不装
reset_host
FAKE_CURL_FAIL=1 run_install "${test_dir}/install.sh" --yes
[[ "${install_rc}" != 0 ]] || fail "下载失败还退出 0"
nothing_installed "下载失败"

# 5. 地址不是 HTTPS：不下载
reset_host
render "${good_sha}" "http://releases.invalid/moonsage-server-${version}.tar.gz" "${test_dir}/install-http.sh"
run_install "${test_dir}/install-http.sh" --yes
[[ "${install_rc}" != 0 ]] || fail "地址是 http:// 还退出 0"
[[ ! -s "${FAKE_CURL_LOG}" ]] || fail "地址是 http:// 还去下载了"
nothing_installed "地址是 http://"

# 6. 预检和 server-kit 是同一套：Debian 11 拒绝、Secure Boot 开拒绝（带 --allow-secure-boot 放过）、不是 root 拒绝。都不下载
reset_host
printf 'ID=debian\nVERSION_ID="11"\n' > "${SERVER_KIT_OS_RELEASE}"
run_install "${test_dir}/install.sh" --yes
printf 'ID=ubuntu\nID_LIKE=debian\nVERSION_ID="24.04"\n' > "${SERVER_KIT_OS_RELEASE}"
[[ "${install_rc}" != 0 ]] || fail "Debian 11 上一条命令安装没有被预检拒绝"
grep -Fq '11' <<< "${install_out}" || fail "预检拒绝 Debian 11 时没有报出版本：${install_out}"
[[ ! -s "${FAKE_CURL_LOG}" ]] || fail "预检没过还去下载了"
reset_host
FAKE_SB=enabled run_install "${test_dir}/install.sh" --yes
[[ "${install_rc}" != 0 ]] || fail "Secure Boot 开着时一条命令安装没有被拒绝"
[[ ! -s "${FAKE_CURL_LOG}" ]] || fail "Secure Boot 开着还去下载了"
reset_host
FAKE_SB=enabled run_install "${test_dir}/install.sh" --yes --allow-secure-boot
[[ "${install_rc}" == 0 ]] || fail "带 --allow-secure-boot 没有放过 Secure Boot：${install_out}"
grep -Fq -- '--allow-secure-boot' <<< "$(sed -n 2p "${FAKE_STEPS_LOG}")" || fail "--allow-secure-boot 没有带给 moonsage-server init"
reset_host
set +e
nobody_out="$(runuser -u nobody -- env PATH="${PATH}" FAKE_CURL_LOG="${FAKE_CURL_LOG}" bash -s -- --yes < "${test_dir}/install.sh" 2>&1)"
nobody_rc=$?
set -e
[[ "${nobody_rc}" != 0 ]] || fail "不是 root 跑一条命令安装退出 0"
grep -Fq 'sudo' <<< "${nobody_out}" || fail "不是 root 时没有提示用 sudo：${nobody_out}"
[[ ! -s "${FAKE_CURL_LOG}" ]] || fail "不是 root 还去下载了"

# 7. 防半截执行：按行截断的每一份、最后一行截到每个字节的每一份，都不许下载或装任何东西
lines="$(wc -l < "${test_dir}/install.sh")"
for ((cut = 1; cut < lines; cut++)); do
  head -n "${cut}" "${test_dir}/install.sh" > "${test_dir}/cut.sh"
  run_install "${test_dir}/cut.sh" --yes
  [[ ! -s "${FAKE_CURL_LOG}" && ! -s "${FAKE_STEPS_LOG}" ]] || fail "下载断在第 ${cut} 行时执行了半截脚本"
done
last_line="$(tail -n 1 "${test_dir}/install.sh")"
[[ -n "${last_line}" ]] || fail "模板最后一行是空行，看不出最后才调用"
head -n "$((lines - 1))" "${test_dir}/install.sh" > "${test_dir}/body.sh"
for ((cut = 1; cut < ${#last_line}; cut++)); do
  { cat "${test_dir}/body.sh"; printf '%s' "${last_line:0:cut}"; } > "${test_dir}/cut.sh"
  run_install "${test_dir}/cut.sh" --yes
  [[ ! -s "${FAKE_CURL_LOG}" && ! -s "${FAKE_STEPS_LOG}" ]] ||
    fail "下载断在最后一行「${last_line:0:cut}」时执行了半截脚本"
done

echo "通过：install.sh 先预检，只走 HTTPS，sha256 不对什么都不装，解包不认包里的属主和权限。"
echo "通过：带 --yes 才接着 init 并原样传参；下载断在任何一处都不执行半截脚本。"
