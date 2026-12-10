#!/usr/bin/env bash
# 第四节验收 12 前半：私有依赖目录（方案 1.4）。
# install_private_pydeps（server-kit source 的 lib/server_kit_pydeps_install.sh）用 web 虚拟环境里的 pip
#   pip install --no-deps --only-binary=:all: --require-hashes --target <临时目录> -r <锁文件>
# 装进同一父目录下一个临时名字，用系统 Python 导入一次核版本（锁文件里 ruamel.yaml== 后面那个），再改名成
# pydeps-<锁文件 sha256 前 12 位>，最后用 mv -Tf 把软链 pydeps 切过去。最终目录已在就不装、只切软链；
# 中途失败不留最终名字的目录、也不留临时目录，软链不动。目录 root 755、文件 644（不随调用方 umask）。
# 测试经 PYDEPS_LOCK（默认 仓库/management/pydeps.lock）、PYDEPS_LINK（默认 /opt/server-kit/pydeps）、VENV_DIR 指到假件。
# 另核 install_python_environment：web 锁的 pip 安装带 --only-binary=:all:，装完调 install_private_pydeps。

set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
REPO_DIR="$(cd "${SCRIPT_DIR}/.." && pwd)"
CLI="${REPO_DIR}/server-kit"
REAL_PYTHON_BIN="$(command -v python3)"
test_dir="$(mktemp -d)"
trap 'rm -rf -- "${test_dir}"' EXIT

fail() {
  echo "失败：$1"
  exit 1
}

# 假 pip：照真 wheel 的样子在 --target 下写 ruamel/yaml/__init__.py（ruamel 是命名空间包，没有 __init__.py）。
# 版本取锁文件里的 ruamel.yaml==X（FAKE_PIP_VERSION 可以改成别的），MARK 记下这次用的锁文件摘要，好分辨导入的是哪个目录。
# FAKE_PIP_FAIL 指的文件在：写了一半就失败。
venv="${test_dir}/web-venv"
install -d "${venv}/bin"
cat > "${venv}/bin/python" <<'BASH'
#!/usr/bin/env bash
set -euo pipefail
printf '%s\n' "$*" >> "${FAKE_PIP_LOG}"
[[ "${1:-} ${2:-} ${3:-}" == "-m pip install" ]] || exit 3
target="" lock=""
while (($#)); do
  case "$1" in
    --target) target="$2"; shift 2 ;;
    -r) lock="$2"; shift 2 ;;
    *) shift ;;
  esac
done
[[ -n "${target}" && -r "${lock}" ]] || exit 4
version="${FAKE_PIP_VERSION:-$(sed -n 's/^ruamel\.yaml==\([0-9.]*\).*/\1/p' "${lock}")}"
mark="$(sha256sum "${lock}" | cut -c1-12)"
mkdir -p "${target}/ruamel/yaml" "${target}/ruamel.yaml-${version}.dist-info"
printf '__version__ = "%s"\nMARK = "%s"\n' "${version}" "${mark}" > "${target}/ruamel/yaml/__init__.py"
printf 'Name: ruamel.yaml\nVersion: %s\n' "${version}" > "${target}/ruamel.yaml-${version}.dist-info/METADATA"
if [[ -e "${FAKE_PIP_FAIL:-/nonexistent}" ]]; then
  echo "ERROR: 模拟下载中断" >&2
  exit 1
fi
BASH
chmod 755 "${venv}/bin/python"
export FAKE_PIP_LOG="${test_dir}/pip.log"
: > "${FAKE_PIP_LOG}"

opt="${test_dir}/opt-server-kit"
install -d -m 755 "${opt}"
link="${opt}/pydeps"
hash_hex='30f22513ab2301b3d2b577adc121c6471f28734d3d9728581245f1e76468b4f1'
lock_a="${test_dir}/pydeps-a.lock"
lock_b="${test_dir}/pydeps-b.lock"
lock_c="${test_dir}/pydeps-c.lock"
printf 'ruamel.yaml==0.18.10 \\\n    --hash=sha256:%s\n' "${hash_hex}" > "${lock_a}"
printf '# 锁文件改过一次\nruamel.yaml==0.18.10 \\\n    --hash=sha256:%s\n' "${hash_hex}" > "${lock_b}"
printf '# 第三版\nruamel.yaml==0.18.10 \\\n    --hash=sha256:%s\n' "${hash_hex}" > "${lock_c}"
digest() { sha256sum "$1" | cut -c1-12; }
dir_a="${opt}/pydeps-$(digest "${lock_a}")"
dir_b="${opt}/pydeps-$(digest "${lock_b}")"
dir_c="${opt}/pydeps-$(digest "${lock_c}")"

# source server-kit 以后在子 shell 里调 install_private_pydeps；umask 077 模拟安全自动化
run_install() {
  local lock="$1"
  set +e
  (
    # shellcheck disable=SC1090
    source "${CLI}" help >/dev/null
    PYTHON_BIN="${REAL_PYTHON_BIN}"
    VENV_DIR="${venv}"
    PYDEPS_LOCK="${lock}"
    PYDEPS_LINK="${link}"
    umask 077
    install_private_pydeps
  ) > "${test_dir}/install.out" 2>&1
  install_rc=$?
  set -e
}

imported_mark() {
  "${REAL_PYTHON_BIN}" -I -c 'import sys; sys.path.insert(0, sys.argv[1]); import ruamel.yaml as y; print(y.__version__, y.MARK)' "${link}"
}

pip_calls() { wc -l < "${FAKE_PIP_LOG}" | tr -d ' '; }

# 第一次装：进 pydeps-<A 摘要>，软链指过去，导入得到 0.18.10
run_install "${lock_a}"
[[ "${install_rc}" == 0 ]] || fail "第一次装私有依赖失败：$(cat "${test_dir}/install.out")"
pip_args="$(head -n 1 "${FAKE_PIP_LOG}")"
for flag in '-m pip install' '--no-deps' '--only-binary=:all:' '--require-hashes' "-r ${lock_a}"; do
  grep -Fq -- "${flag}" <<< "${pip_args}" || fail "私有依赖的 pip 安装缺少 ${flag}：${pip_args}"
done
pip_target="$(sed -n 's/.*--target \([^ ]*\).*/\1/p' <<< "${pip_args}")"
[[ "$(dirname -- "${pip_target}")" == "${opt}" ]] || fail "pip 没有装进和 pydeps 同一父目录下的临时目录：${pip_target}"
[[ "${pip_target}" != "${dir_a}" ]] || fail "pip 直接装进了最终目录名，装到一半断掉会留下名字对、内容不全的目录"
[[ -L "${link}" && "$(readlink -- "${link}")" == "${dir_a}" || "$(readlink -- "${link}")" == "$(basename -- "${dir_a}")" ]] ||
  fail "软链 pydeps 没有指向 pydeps-<锁文件摘要>：$(readlink -- "${link}" 2>&1)"
[[ "$(imported_mark)" == "0.18.10 $(digest "${lock_a}")" ]] || fail "经软链导入的不是这次装的 0.18.10"

# 权限：root 所有，目录 755、文件 644，不随 umask 077
[[ "$(stat -c '%u %a' "${dir_a}")" == "0 755" ]] || fail "私有依赖目录不是 root 755：$(stat -c '%u %a' "${dir_a}")"
while IFS= read -r -d '' path; do
  if [[ -d "${path}" ]]; then expected="0 755"; else expected="0 644"; fi
  [[ "$(stat -c '%u %a' "${path}")" == "${expected}" ]] ||
    fail "私有依赖里 ${path#"${opt}/"} 不是 ${expected}：$(stat -c '%u %a' "${path}")"
done < <(find "${dir_a}" -mindepth 1 -print0)

# 锁文件变了：装进新目录、切软链，旧目录里的版本不再被导入
run_install "${lock_b}"
[[ "${install_rc}" == 0 ]] || fail "锁文件变了以后重装失败：$(cat "${test_dir}/install.out")"
[[ -d "${dir_b}" ]] || fail "锁文件变了以后没有装进新目录 pydeps-<新摘要>"
[[ "$(imported_mark)" == "0.18.10 $(digest "${lock_b}")" ]] || fail "锁文件变了以后导入的还是旧目录里的那份"
[[ "$(pip_calls)" == 2 ]] || fail "锁文件变了以后没有重新装"

# 最终目录已在：不再跑 pip，只把软链切回去
run_install "${lock_a}"
[[ "${install_rc}" == 0 ]] || fail "最终目录已在时失败：$(cat "${test_dir}/install.out")"
[[ "$(pip_calls)" == 2 ]] || fail "最终目录已在还又跑了一次 pip"
[[ "$(imported_mark)" == "0.18.10 $(digest "${lock_a}")" ]] || fail "最终目录已在时没有把软链切到它"

# 中途失败：pip 写了一半退出 1。不留最终目录、不留临时目录，软链不动
before_entries="$(ls -A "${opt}")"
export FAKE_PIP_FAIL="${test_dir}/pip-fail"
touch "${FAKE_PIP_FAIL}"
run_install "${lock_c}"
rm -f -- "${FAKE_PIP_FAIL}"
[[ "${install_rc}" != 0 ]] || fail "pip 失败了 install_private_pydeps 还退出 0"
[[ ! -e "${dir_c}" ]] || fail "pip 装到一半失败，留下了最终名字的目录"
[[ "$(ls -A "${opt}")" == "${before_entries}" ]] || fail "pip 失败后父目录里多了东西：$(ls -A "${opt}")"
[[ "$(imported_mark)" == "0.18.10 $(digest "${lock_a}")" ]] || fail "pip 失败后软链被改了"

# 装出来的版本不对（导入核对没过）：同样不留最终目录、软链不动
FAKE_PIP_VERSION=0.17.21 run_install "${lock_c}"
[[ "${install_rc}" != 0 ]] || fail "装出来是 0.17.21 也当成功了"
[[ ! -e "${dir_c}" ]] || fail "版本核对没过，留下了最终名字的目录"
[[ "$(ls -A "${opt}")" == "${before_entries}" ]] || fail "版本核对没过后父目录里多了东西：$(ls -A "${opt}")"
[[ "$(imported_mark)" == "0.18.10 $(digest "${lock_a}")" ]] || fail "版本核对没过后软链被改了"

# 默认读仓库里的 management/pydeps.lock（由依赖那块提供）
grep -Eq '^ruamel\.yaml==0\.18\.10' "${REPO_DIR}/management/pydeps.lock" ||
  fail "仓库里的 management/pydeps.lock 没有钉 ruamel.yaml==0.18.10"

# install_python_environment：web 锁装时带 --only-binary=:all: 和 --require-hashes，装完调 install_private_pydeps。
# 重建虚拟环境和沿用旧环境两条路都核
mock_bin="${test_dir}/mock-bin"
install -d "${mock_bin}"
printf '#!/usr/bin/env bash\nexit 0\n' > "${mock_bin}/apt-get"
cat > "${mock_bin}/install" <<'BASH'
#!/usr/bin/env bash
for argument in "$@"; do target="${argument}"; done
mkdir -p "${target}"
BASH
cat > "${mock_bin}/python3" <<'BASH'
#!/usr/bin/env bash
set -euo pipefail
if [[ "${1:-}" == "-c" ]]; then
  printf '3.13\n'
elif [[ "${1:-}" == "-m" && "${2:-}" == "venv" ]]; then
  mkdir -p "$3/bin"
  printf 'version = 3.13.5\n' > "$3/pyvenv.cfg"
  printf '#!/usr/bin/env bash\nprintf "%%s\\n" "$*" >> "${WEB_PIP_LOG}"\n' > "$3/bin/python"
  chmod +x "$3/bin/python"
else
  exit 1
fi
BASH
chmod +x "${mock_bin}/apt-get" "${mock_bin}/install" "${mock_bin}/python3"
export WEB_PIP_LOG="${test_dir}/web-pip.log"
web_venv="${test_dir}/web-venv-2"
for round in 重建 沿用; do
  : > "${WEB_PIP_LOG}"
  set +e
  (
    # shellcheck disable=SC1090
    source "${CLI}" help >/dev/null
    install_private_pydeps() { echo "pydeps" >> "${WEB_PIP_LOG}"; }
    APT_GET_BIN="${mock_bin}/apt-get"
    INSTALL_BIN="${mock_bin}/install"
    PYTHON_BIN="${mock_bin}/python3"
    VENV_DIR="${web_venv}"
    install_python_environment
  ) > "${test_dir}/env.out" 2>&1
  env_rc=$?
  set -e
  [[ "${env_rc}" == 0 ]] || fail "${round}虚拟环境时 install_python_environment 失败：$(cat "${test_dir}/env.out")"
  web_pip="$(grep -F 'web/requirements.lock' "${WEB_PIP_LOG}" || true)"
  [[ -n "${web_pip}" ]] || fail "${round}虚拟环境时没有装 web/requirements.lock"
  grep -Fq -- '--only-binary=:all:' <<< "${web_pip}" || fail "${round}虚拟环境时 web 锁的 pip 安装没有带 --only-binary=:all:"
  grep -Fq -- '--require-hashes' <<< "${web_pip}" || fail "${round}虚拟环境时 web 锁的 pip 安装没有带 --require-hashes"
  [[ "$(tail -n 1 "${WEB_PIP_LOG}")" == pydeps ]] || fail "${round}虚拟环境后没有接着装私有依赖目录"
done

echo "通过：私有依赖按锁文件摘要分目录、先装临时目录核版本再改名切软链，失败不留半截目录，权限 root 755/644。"
echo "通过：web 锁只装 wheel（--only-binary=:all:），装完虚拟环境接着装私有依赖。"
