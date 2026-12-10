#!/usr/bin/env python3
"""推 main 检查。各段同时跑，只打印失败的段、日志末尾和一行总结。

    tools/check.py [--only 段[,段]] [--logs 目录] [--no-shell]

段包括 py-compile、node、go、secrets、unit、web、pg-arch 和 shell。
unit、web 和有测试的 Go 模块通过 pg health run 领并行额度、记录 CPU 用时。
shell 在 Linux 检查机上单独跑。日志目录的 times.json 记录各段墙钟和 CPU 用时，
以及有检查机时的逐项 Shell 用时。测试健康门禁由 pg check 统一执行。
"""
from __future__ import annotations

import argparse
import concurrent.futures
import json
import os
import subprocess
import sys
import tempfile
import time
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
PY = os.environ.get("MOONSAGE_PY") or str(Path.home() / "Projects/moonsage/.venv/bin/python")
# 依赖只进 go.mod、go.sum，不 vendor（X6，项目管理 11-17）。检查不联网：go.mod、go.sum 不许改（-mod=readonly），
# 不找代理下模块（GOPROXY=off），也不自动下新工具链（GOTOOLCHAIN=local）；调用方环境里的这几项一律盖掉。
# 先 go mod verify：缓存缺模块就在这里红（go 报 GOPROXY=off），打一行怎么补；缓存里的模块被改过也在这里红。
GO_SCRIPT = r"""
set -e
export GOFLAGS=-mod=readonly GOPROXY=off GOTOOLCHAIN=local
git -c core.quotepath=off ls-files -- go.mod '*/go.mod' | while IFS= read -r m; do
  d="$(dirname "$m")"
  echo "Go 模块 ${d}：go mod verify、gofmt、go vet（本机、linux/amd64，有 Windows 代码的再加 windows/arm64、amd64）、go test"
  (cd "$d"
   if ! out="$(go mod verify 2>&1)"; then
     printf '%s\n' "$out" >&2
     case "$out" in
       *"GOPROXY=off"*) printf '缺依赖：在 %s/ 下跑 go mod download（检查不联网，见 docs/testing.md「Go 依赖」）\n' "$d" >&2 ;;
       *"has been modified"*) printf '模块缓存里的依赖被改过：go clean -modcache，再在 %s/ 下跑 go mod download\n' "$d" >&2 ;;
     esac
     exit 1
   fi
   f="$(git -c core.quotepath=off ls-files -z -- '*.go' ':(exclude,glob)**/testdata/**' ':(exclude,glob)**/vendor/**' | xargs -0 gofmt -l)"
   if [ -n "$f" ]; then printf '%s：gofmt 有差异（gofmt -w 改好再提交）：\n%s\n' "$d" "$f" >&2; exit 1; fi
   go vet ./...
   GOOS=linux GOARCH=amd64 go vet ./...
   if [ "$d" = client ]; then
     GOOS=linux GOARCH=amd64 go vet -tags lab ./internal/lab/...
     GOOS=windows GOARCH=amd64 go vet -tags lab ./internal/lab/...
   fi
   # 有 Windows 代码的模块（client/，Z9a）：两个架构都 vet，连测试文件一起编
   if git -c core.quotepath=off ls-files -- '*_windows.go' | grep -q .; then
     GOOS=windows GOARCH=arm64 go vet ./...
     GOOS=windows GOARCH=amd64 go vet ./...
   fi
   # 有测试的模块由 pg health run 在下方统一执行。
   case "$d" in
     client|docs/client/实测/z12) ;;
     *) go test ./... ;;
   esac) </dev/null
done
pg health run go-client go-z12
"""


def git_files(*patterns: str) -> list[str]:
    out = subprocess.run(["git", "-c", "core.quotepath=off", "ls-files", "-z", "--", *patterns],
                         cwd=ROOT, capture_output=True, check=True).stdout
    return [name for name in out.decode().split("\0") if name]


def steps(logs: Path, shell: bool) -> dict[str, list[str]]:
    groups: dict[str, list[str]] = {
        "py-compile": [PY, "-m", "py_compile", *git_files("*.py")],
        "node": ["bash", "-c", "printf '%s\\0' \"$@\" | xargs -0 -n1 -P4 node --check", "node",
                 *git_files("*.js", "*.cjs", "*.mjs")],
        "go": ["bash", "-c", GO_SCRIPT],
        # 式子和公开 CI 共用一份（tools/ci.sh）
        "secrets": ["bash", "tools/ci.sh", "secrets"],
        "unit": ["env", f"MOONSAGE_PY={PY}", "pg", "health", "run", "unit"],
        "web": ["env", f"MOONSAGE_PY={PY}", "pg", "health", "run", "web"],
        "pg-arch": ["pg", "health", "arch"],
    }
    if shell:
        groups["shell"] = ["bash", "tools/linux_check.sh", "--times", str(logs / "shell.times.txt"),
                           "--logs", str(logs / "shell")]
    return groups


CPU: dict[str, float] = {}


def run(name: str, argv: list[str], logs: Path) -> tuple[str, int, float]:
    """跑一段；另记这段进程连同它等到的子进程用的 CPU 时间（user+sys），跟墙上时间并排看（项目管理 11-17 建议）。"""
    started = time.monotonic()
    with open(logs / f"{name}.log", "wb") as log:
        process = subprocess.Popen(argv, cwd=ROOT, stdout=log, stderr=subprocess.STDOUT, stdin=subprocess.DEVNULL)
        _, status, usage = os.wait4(process.pid, 0)
        process.returncode = code = os.waitstatus_to_exitcode(status)
    CPU[name] = usage.ru_utime + usage.ru_stime
    return name, code, time.monotonic() - started


def tail(path: Path, lines: int = 25) -> str:
    try:
        return "\n".join(path.read_text(errors="replace").splitlines()[-lines:])
    except OSError:
        return ""


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("--only", default="")
    parser.add_argument("--logs", type=Path)
    parser.add_argument("--no-shell", action="store_true", help="不跑 tests/*.sh（也可设 MOONSAGE_LINUX_CHECK=none）")
    args = parser.parse_args()

    logs = (args.logs or Path(tempfile.mkdtemp(prefix="moonsage-check-"))).resolve()
    logs.mkdir(parents=True, exist_ok=True)
    groups = steps(logs, not args.no_shell)
    if args.only:
        wanted = set(args.only.split(","))
        groups = {name: argv for name, argv in groups.items() if name in wanted}
    started = time.monotonic()
    results = {}
    with concurrent.futures.ThreadPoolExecutor(max_workers=len(groups) or 1) as pool:
        for future in concurrent.futures.as_completed(
                [pool.submit(run, name, argv, logs) for name, argv in groups.items()]):
            name, code, seconds = future.result()
            results[name] = (code, seconds)
            if code:
                print(f"红  {name:<10} {seconds:5.1f} 秒", flush=True)
    wall = time.monotonic() - started
    shell_times = {}
    if "shell" in results and (logs / "shell.times.txt").exists():
        for line in (logs / "shell.times.txt").read_text().splitlines():
            parts = line.split()
            if len(parts) == 3:
                shell_times[f"tests/{parts[0]}"] = float(parts[2])
    times = {"version": 1,
             "times": {"groups": {name: round(seconds, 2) for name, (_, seconds) in sorted(results.items())},
                       **({"shell": shell_times} if shell_times else {})},
             "cpu": {"groups": {name: round(CPU[name], 2) for name in sorted(results)}},
             "wall": round(wall, 1)}
    (logs / "times.json").write_text(json.dumps(times, ensure_ascii=False, indent=1))

    failed = sorted(name for name, (code, _) in results.items() if code != 0)
    for name in failed:
        print(f"\n—— {name} 的日志末尾（全文 {logs / (name + '.log')}）——\n{tail(logs / (name + '.log'))}")
    shell_note = tail(logs / "shell.log", 1) if "shell" in results else "没跑（--no-shell）"
    print(f"\n推 main 检查：{len(results)} 段同时跑，用时 {wall:.1f} 秒；shell 测试：{shell_note}；日志 {logs}")
    if failed:
        print("红：" + "、".join(failed))
        return 1
    print("全过")
    return 0


if __name__ == "__main__":
    sys.exit(main())
