# shellcheck shell=bash

install_private_pydeps() (
  local parent="" digest="" target="" staging="" temporary_link="" lock_fd
  parent="$(dirname -- "${PYDEPS_LINK}")"
  install -d -m 755 -o root -g root "${parent}" || return 1
  exec {lock_fd}<"${parent}"
  flock -x "${lock_fd}" || return 1
  digest="$(sha256sum "${PYDEPS_LOCK}")" || return 1
  target="${PYDEPS_LINK}-${digest:0:12}"
  if [[ -L "${target}" || ( -e "${target}" && ! -d "${target}" ) ]]; then
    fail "私有 Python 依赖目录类型异常：${target}"
    return 1
  fi
  if [[ -e "${PYDEPS_LINK}" && ! -L "${PYDEPS_LINK}" ]]; then
    fail "私有 Python 依赖入口不是软链接：${PYDEPS_LINK}"
    return 1
  fi
  trap 'if [[ -n "${staging}" ]]; then rm -rf -- "${staging}"; fi
        if [[ -n "${temporary_link}" ]]; then rm -rf -- "${temporary_link}"; fi' EXIT
  if [[ ! -d "${target}" ]]; then
    staging="$(mktemp -d "${parent}/.pydeps.XXXXXX")" || return 1
    "${VENV_DIR}/bin/python" -m pip install --no-deps --only-binary=:all: --require-hashes \
      --target "${staging}" -r "${PYDEPS_LOCK}" || return 1
    "${PYTHON_BIN}" -I -B - "${staging}" <<'PYTHON' || return 1
import sys
from pathlib import Path
sys.path.insert(0, sys.argv[1])
import ruamel.yaml

if ruamel.yaml.__version__ != "0.18.10" or not Path(ruamel.yaml.__file__).is_relative_to(sys.argv[1]):
    raise SystemExit("私有依赖的 ruamel.yaml 未安装为 0.18.10")
PYTHON
    find "${staging}" -type d -exec chmod 755 {} + || return 1
    find "${staging}" -type f -exec chmod 644 {} + || return 1
    mv -T -- "${staging}" "${target}" || return 1
    staging=""
  fi
  temporary_link="$(mktemp -d "${parent}/.pydeps-link.XXXXXX")" || return 1
  ln -s -- "${target}" "${temporary_link}/link" || return 1
  mv -Tf -- "${temporary_link}/link" "${PYDEPS_LINK}"
)
