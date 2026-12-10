#!/usr/bin/env bash
# 在 Linux 上以 root 同时跑 tests/*.sh：每个测试一个独立的挂载和网络命名空间，
# /etc/server-kit、/etc/amneziawg、/etc/secure-file-service、/etc/server-kit-web 用空 tmpfs 盖住，
# 测试读不到也改不了这台机器的配置和 nft；回环网卡单独起来。
#
#   sudo tools/shell_tests.sh [-j 并发数] [-o 日志目录] [-f] [测试名 ...]
#
# 默认并发是 CPU 数的一半，每个测试在 nice 10 下跑，给同一检查机上对时间敏感的检查留余量。
# 每个测试的日志写到 日志目录/<测试>.log，耗时写到 日志目录/times.txt（「测试 退出码 秒」一行一个）。
# 有一个失败就退出 1，并打印失败测试的日志末尾。-f 另把失败测试的整份日志打出来，每行前加「LOG <测试> 」：
# 检查机上的目录跑完就删，tools/linux_check.sh 靠这些行把日志带回本机。
set -euo pipefail

ROOT="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")/.." && pwd -P)"
JOBS="$(( $(nproc 2>/dev/null || echo 4) / 2 ))"
((JOBS >= 1)) || JOBS=1
LOGS=""
FULL=0
while getopts 'j:o:f' option; do
  case "${option}" in
    j) JOBS="${OPTARG}" ;;
    o) LOGS="${OPTARG}" ;;
    f) FULL=1 ;;
    *) echo "用法：$0 [-j 并发数] [-o 日志目录] [-f] [测试名 ...]" >&2; exit 2 ;;
  esac
done
shift $((OPTIND - 1))
[[ "$(uname -s)" == "Linux" && "${EUID}" -eq 0 ]] || { echo "要在 Linux 上以 root 跑（测试要 unshare 和 tmpfs）。" >&2; exit 2; }
[[ "${JOBS}" =~ ^[1-9][0-9]*$ ]] || { echo "并发数无效：${JOBS}" >&2; exit 2; }
LOGS="${LOGS:-$(mktemp -d)}"
mkdir -p -- "${LOGS}"

if (($#)); then
  tests=("$@")
else
  mapfile -t tests < <(cd "${ROOT}/tests" && ls -- *.sh)
fi

run_one() {
  local name="$1" started ended rc
  started="$(date +%s%N)"
  set +e
  nice -n 10 unshare -m -n --propagation private bash -c '
    set -e
    ip link set lo up
    for dir in /etc/server-kit /etc/amneziawg /etc/secure-file-service /etc/server-kit-web; do
      mkdir -p "${dir}"
      mount -t tmpfs tmpfs "${dir}"
    done
    cd "$1"
    exec timeout 600 bash "tests/$2"
  ' shell-test "${ROOT}" "${name}" >"${LOGS}/${name}.log" 2>&1 </dev/null
  rc=$?
  set -e
  ended="$(date +%s%N)"
  printf '%s %s %d.%01d\n' "${name}" "${rc}" $(((ended - started) / 1000000000)) $((((ended - started) / 100000000) % 10)) >>"${LOGS}/times.txt"
}
export -f run_one
export ROOT LOGS

: >"${LOGS}/times.txt"
started="$(date +%s%N)"
printf '%s\n' "${tests[@]}" | xargs -P "${JOBS}" -I{} bash -c 'run_one "$1"' run-one {}
ended="$(date +%s%N)"

sort -k3 -rn "${LOGS}/times.txt" >"${LOGS}/times.sorted" && mv "${LOGS}/times.sorted" "${LOGS}/times.txt"
failed="$(awk '$2 != 0 {print $1}' "${LOGS}/times.txt")"
total="$(awk '{sum += $3} END {printf "%.1f", sum}' "${LOGS}/times.txt")"
wall="$(awk -v ns=$((ended - started)) 'BEGIN {printf "%.1f", ns / 1e9}')"
printf 'shell 测试 %d 个，同时 %s 个：用时 %s 秒（串行合计 %s 秒），最慢的：\n' "${#tests[@]}" "${JOBS}" "${wall}" "${total}"
head -3 "${LOGS}/times.txt" | sed 's/^/  /'
if [[ -n "${failed}" ]]; then
  for name in ${failed}; do
    echo "失败：${name}（日志 ${LOGS}/${name}.log）"
    # awk 每行都补换行：日志最后一行没换行时，后面的输出不会粘上去。
    tail -n 15 "${LOGS}/${name}.log" | awk '{print "  | " $0}'
  done
  if ((FULL)); then
    for name in ${failed}; do
      awk -v name="${name}" '{print "LOG " name " " $0}' "${LOGS}/${name}.log"
    done
  fi
  exit 1
fi
echo "全部通过。日志 ${LOGS}"
