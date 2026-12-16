#!/usr/bin/env bash
# 第四节验收 16：对外入口 moonsage-server（方案 3.1，跨块约定 C3）。
# 每个子命令转到对的脚本、参数原样带过去、退出码原样带回；从 /usr/local/bin 的软链调用也找得到同目录的脚本；
# 不是 root 时报「请用 sudo moonsage-server …」，自己不调 sudo；help 不要 root。
# 装命令时十个软链（九个旧的加 moonsage-server）都在；server-kit 和 install-server-kit.sh 给人看的提示写 moonsage-server。

set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
REPO_DIR="$(cd "${SCRIPT_DIR}/.." && pwd)"
ENTRY="${REPO_DIR}/moonsage-server"
test_dir="$(mktemp -d)"
trap 'rm -rf -- "${test_dir}"' EXIT
# 不是 root 的那几题以 nobody 跑，要能进这个目录
chmod 755 "${test_dir}"

fail() {
  echo "失败：$1"
  exit 1
}

[[ -f "${ENTRY}" ]] || fail "仓库根没有 moonsage-server"

# 假仓库：真 moonsage-server 加一组假的目标脚本，假脚本把自己的名字和参数记下来
fake_repo="${test_dir}/repo"
link_dir="${test_dir}/usr-local-bin"
install -d -m 755 "${fake_repo}" "${link_dir}" "${test_dir}/path"
cp -- "${ENTRY}" "${fake_repo}/moonsage-server"
chmod 755 "${fake_repo}/moonsage-server"
for target in server-kit debian_security_manager.sh debian_firewall_manager.sh amneziawg-setup.sh \
  debian_file_manager.sh debian_vless_manager.sh debian_mosh_manager.sh server-kit-manager.sh; do
  cat > "${fake_repo}/${target}" <<'BASH'
#!/usr/bin/env bash
{ printf '%s' "$(basename -- "$0")"; printf ' [%s]' "$@"; printf '\n'; } >> "${DISPATCH_LOG}"
exit "${DISPATCH_EXIT:-0}"
BASH
  chmod 755 "${fake_repo}/${target}"
done
ln -s -- "${fake_repo}/moonsage-server" "${link_dir}/moonsage-server"
# PATH 最前面放一个假 sudo：入口自己去调 sudo 的话会留下记录
cat > "${test_dir}/path/sudo" <<'BASH'
#!/usr/bin/env bash
echo "sudo $*" >> "${SUDO_LOG}"
exit 0
BASH
chmod 755 "${test_dir}/path/sudo"
export DISPATCH_LOG="${test_dir}/dispatch.log"
export SUDO_LOG="${test_dir}/sudo.log"
export PATH="${test_dir}/path:${PATH}"

dispatch() {
  : > "${DISPATCH_LOG}"
  set +e
  dispatch_out="$("${link_dir}/moonsage-server" "$@" 2>&1)"
  dispatch_rc=$?
  set -e
}

# 约定 C3 的映射；参数里带空格的那个要原样到目标脚本
expect_route() {
  local subcommand="$1" expected="$2"
  dispatch "${subcommand}" "带 空格" --flag
  [[ "${dispatch_rc}" == 0 ]] || fail "moonsage-server ${subcommand} 退出 ${dispatch_rc}：${dispatch_out}"
  [[ "$(cat "${DISPATCH_LOG}")" == "${expected} [带 空格] [--flag]" ]] ||
    fail "moonsage-server ${subcommand} 应转给「${expected}」，实际：$(cat "${DISPATCH_LOG}")"
}
for subcommand in preflight init status recovery service task tasks approve client-packages; do
  expect_route "${subcommand}" "server-kit [${subcommand}]"
done
expect_route update "server-kit [update-web]"
expect_route ssh "debian_security_manager.sh"
expect_route firewall "debian_firewall_manager.sh"
expect_route awg "amneziawg-setup.sh"
expect_route files "debian_file_manager.sh"
expect_route xray "debian_vless_manager.sh"
expect_route mosh "debian_mosh_manager.sh"
expect_route manager "server-kit-manager.sh"

# 目标脚本的退出码原样带回
DISPATCH_EXIT=7 dispatch firewall status
[[ "${dispatch_rc}" == 7 ]] || fail "moonsage-server 没有把目标脚本的退出码带回：${dispatch_rc}"

# 不认识的子命令：不转给任何脚本，报用法、非 0 退出
dispatch 不认识的命令
[[ "${dispatch_rc}" != 0 ]] || fail "moonsage-server 不认识的子命令也退出 0"
[[ ! -s "${DISPATCH_LOG}" ]] || fail "moonsage-server 把不认识的子命令转出去了：$(cat "${DISPATCH_LOG}")"

# help 列出全部子命令
for help_word in help --help; do
  dispatch "${help_word}"
  [[ "${dispatch_rc}" == 0 ]] || fail "moonsage-server ${help_word} 退出 ${dispatch_rc}"
  for subcommand in preflight init update status recovery service task tasks approve client-packages ssh firewall awg files xray mosh manager; do
    grep -Eq "moonsage-server ${subcommand}([^a-z-]|$)" <<< "${dispatch_out}" ||
      fail "moonsage-server ${help_word} 没有列出 ${subcommand}"
  done
  [[ ! -s "${DISPATCH_LOG}" ]] || fail "moonsage-server ${help_word} 不该转给别的脚本"
done

# 不是 root：报「请用 sudo moonsage-server …」，不转、不自己调 sudo；help 照常
: > "${SUDO_LOG}"
chmod 666 "${DISPATCH_LOG}" "${SUDO_LOG}"
as_nobody() {
  set +e
  nobody_out="$(runuser -u nobody -- env PATH="${PATH}" DISPATCH_LOG="${DISPATCH_LOG}" SUDO_LOG="${SUDO_LOG}" \
    "${link_dir}/moonsage-server" "$@" 2>&1)"
  nobody_rc=$?
  set -e
}
for subcommand in status init firewall; do
  : > "${DISPATCH_LOG}"
  as_nobody "${subcommand}" apply
  [[ "${nobody_rc}" != 0 ]] || fail "不是 root 跑 moonsage-server ${subcommand} 退出 0"
  grep -Fq "请用 sudo moonsage-server ${subcommand}" <<< "${nobody_out}" ||
    fail "不是 root 跑 moonsage-server ${subcommand} 没有提示用 sudo：${nobody_out}"
  [[ ! -s "${DISPATCH_LOG}" ]] || fail "不是 root 也转给了目标脚本：$(cat "${DISPATCH_LOG}")"
done
[[ ! -s "${SUDO_LOG}" ]] || fail "moonsage-server 自己去调了 sudo：$(cat "${SUDO_LOG}")"
as_nobody help
[[ "${nobody_rc}" == 0 ]] || fail "不是 root 看 moonsage-server help 也被拒绝：${nobody_out}"

# 装命令：九个旧命令和 moonsage-server 十个软链都指向仓库
bin_dir="${test_dir}/bin"
BIN_DIR="${bin_dir}" bash "${REPO_DIR}/install-server-kit.sh" install >/dev/null
for name in server-kit amneziawg-setup.sh debian_file_manager.sh debian_vless_manager.sh debian_mosh_manager.sh \
  debian_security_manager.sh debian_firewall_manager.sh server-kit-manager.sh install-server-kit.sh moonsage-server; do
  [[ -L "${bin_dir}/${name}" && "$(readlink -- "${bin_dir}/${name}")" == "${REPO_DIR}/${name}" ]] ||
    fail "装命令后缺少指向仓库的软链：${name}"
done
# 经真软链调真入口：help 不碰系统
real_help="$("${bin_dir}/moonsage-server" help)"
grep -Fq 'moonsage-server init' <<< "${real_help}" || fail "经 /usr/local/bin 软链调 moonsage-server help 没有列出 init"
firewall_help="$("${bin_dir}/moonsage-server" firewall --help)"
grep -Eq '^[[:space:]]*moonsage-server firewall plan([[:space:]]|$)' <<< "${firewall_help}" ||
  fail "防火墙帮助没有列出 moonsage-server firewall plan"
[[ "${firewall_help}" != *debian_firewall_manager.sh* ]] || fail "防火墙帮助仍在显示内部脚本路径"

# 给人看的提示写 moonsage-server，不再叫人敲 server-kit 或 bash …/debian_*.sh
sk_help="$(bash "${REPO_DIR}/server-kit" help)"
for hint in 'moonsage-server init' 'moonsage-server update' 'moonsage-server recovery' 'moonsage-server status' \
  'moonsage-server service' 'moonsage-server task' 'moonsage-server approve --yes'; do
  grep -Fq -- "${hint}" <<< "${sk_help}" || fail "server-kit help 缺少提示：${hint}"
done
grep -Eq '(^|[[:space:]])server-kit (preflight|init|update-web|status|recovery|service|task|tasks|approve)' <<< "${sk_help}" &&
  fail "server-kit help 还在叫人敲 server-kit 子命令"
set +e
installer_usage="$(bash "${REPO_DIR}/install-server-kit.sh" 2>&1)"
set -e
for hint in 'moonsage-server preflight' 'moonsage-server init' 'moonsage-server recovery'; do
  grep -Fq -- "${hint}" <<< "${installer_usage}" || fail "install-server-kit.sh 用法缺少提示：${hint}"
done
grep -Eq '(^|[[:space:]])server-kit (preflight|init|recovery)' <<< "${installer_usage}" &&
  fail "install-server-kit.sh 用法还在叫人敲 server-kit 子命令"

echo "通过：moonsage-server 每个子命令转到对的脚本，参数和退出码原样带过，经软链也找得到。"
echo "通过：不是 root 时提示用 sudo、不自己提权；十个命令软链都在，提示统一写 moonsage-server。"
