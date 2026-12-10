#!/usr/bin/env bash
# 不靠 pg 和内网检查机的测试入口，公开 CI（.github/workflows/ci.yml）和外部贡献者都用它（docs/oss-ci-release-方案.md 第三节）。
#
#   tools/ci.sh <段>        段：py-compile node go secrets unit web shell
#
# 段名和 tools/check.py 一样。Python 用 MOONSAGE_PY（默认 python3）：unit、web 要 Python 3.13 加
#   pip install --only-binary=:all: --require-hashes -r web/requirements.lock -r tools/ci-requirements.lock
# shell 要在 Linux 上以 root 跑（sudo tools/ci.sh shell），用系统的 python3，apt 包见 docs/testing.md「公开 CI」。
# 不在这里的：pg health 的用时门禁和架构基线、tools/linux_check*.sh（连内网检查机），它们只在 tools/check.py 里。
# secrets 那条式子只在这里，tools/check.py 的 secrets 段也调这里。
set -euo pipefail
# 客户端的权限题（hooks.d、/etc/moonsage 拒组可写）按 022 建临时目录；有的机器默认 002（Lima 的 Ubuntu）
umask 022

ROOT="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")/.." && pwd -P)"
cd "${ROOT}"
PY="${MOONSAGE_PY:-python3}"

SECRET_PATTERN='-----BEGIN [A-Z ]*PRIVATE KEY-----|(Private|Preshared)Key[[:space:]]*=[[:space:]]*[A-Za-z0-9+/]{42,43}='
SECRET_PATTERN+='|gh[pousr]_[A-Za-z0-9]{36}|glpat-[A-Za-z0-9_-]{20}|xox[abprs]-[A-Za-z0-9-]{10,}|AKIA[0-9A-Z]{16}'
SECRET_PATTERN+='|(^|[^a-z0-9_-])sk-(ant-|proj-)?[A-Za-z0-9_-]{32,}'

files() { git -c core.quotepath=off ls-files -z -- "$@"; }

case "${1:-}" in
  py-compile)
    files '*.py' | xargs -0 "${PY}" -m py_compile
    ;;
  node)
    files '*.js' '*.cjs' '*.mjs' | xargs -0 -n1 -P4 node --check
    ;;
  go)
    cd client
    go mod verify
    unformatted="$(files '*.go' ':(exclude,glob)**/testdata/**' | xargs -0 gofmt -l)"
    if [[ -n "${unformatted}" ]]; then
      printf 'gofmt 有差异（gofmt -w 改好再提交）：\n%s\n' "${unformatted}" >&2
      exit 1
    fi
    go vet ./...
    for target in linux/amd64 windows/amd64 windows/arm64 darwin/amd64 darwin/arm64; do
      GOOS="${target%/*}" GOARCH="${target#*/}" go vet ./...
    done
    GOOS=linux GOARCH=amd64 go vet -tags lab ./internal/lab/...
    GOOS=windows GOARCH=amd64 go vet -tags lab ./internal/lab/...
    go test ./...
    ;;
  secrets)
    # 退出码 1 是「没命中」；命中（0）和出错（2）都算红
    set +e
    git grep -n -I -E -e "${SECRET_PATTERN}" -- . ':!*.lock' ':!tests/test_awg_linux_client_manager.sh'
    status=$?
    set -e
    [[ ${status} -eq 1 ]]
    ;;
  unit)
    PG_QUOTA_JOBS="${PG_QUOTA_JOBS:-$(nproc 2>/dev/null || sysctl -n hw.ncpu)}" "${PY}" tools/test_share.py suite unit
    ;;
  web)
    "${PY}" tools/test_share.py suite web
    ;;
  shell)
    exec bash tools/shell_tests.sh
    ;;
  *)
    echo "用法：$0 <py-compile|node|go|secrets|unit|web|shell>" >&2
    exit 2
    ;;
esac
