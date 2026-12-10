#!/usr/bin/env python3
"""给 `pg health tests` 数固定等待。每个文件打印没有理由的等待行数。

    test_style.py waits

固定 sleep 达 0.2 秒或 timeout 达 2 秒时，在该行或上一行写 `# wait: 为什么`。
检查 tests/ 中的 Python 和 Shell 测试，以及 web/dashboard 的测试。
"""
from __future__ import annotations

import json
import re
import subprocess
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
SLEEP = re.compile(r"\btime\.sleep\(\s*([0-9.]+)\s*\)|(?:^|[\s;(])sleep\s+([0-9.]+)\b")
TIMEOUT = re.compile(r"\btimeout\s*=\s*([0-9.]+)\b")
WHY = re.compile(r"#\s*wait:\s*\S")


def test_files() -> list:
    out = subprocess.run(["git", "-c", "core.quotepath=off", "ls-files", "-z", "--cached", "--others",
                          "--exclude-standard", "--", "tests", "web/dashboard"],
                         cwd=ROOT, capture_output=True, text=True, check=True).stdout
    return [ROOT / n for n in out.split("\0") if n and (ROOT / n).is_file() and (
        re.search(r"(^|/)tests/test_[^/]*\.(py|sh)$", n) or re.search(r"web/dashboard/tests?(_[^/]*)?\.py$", n))]


def rel(path: Path) -> str:
    return path.relative_to(ROOT).as_posix()


def waits(path: Path) -> int:
    count, previous = 0, ""
    for line in path.read_text(errors="replace").splitlines():
        long_sleep = any(float(a or b) >= 0.2 for a, b in SLEEP.findall(line))
        long_timeout = any(float(v) >= 2 for v in TIMEOUT.findall(line))
        if (long_sleep or long_timeout) and not WHY.search(line) and not WHY.search(previous):
            count += 1
        previous = line
    return count


def main() -> int:
    if sys.argv[1:] != ["waits"]:
        print(__doc__, file=sys.stderr)
        return 2
    found = {rel(p): n for p in test_files() if (n := waits(p))}
    print(json.dumps(found, ensure_ascii=False, sort_keys=True))
    return 0


if __name__ == "__main__":
    sys.exit(main())
