#!/usr/bin/env python3
"""跑 Python 测试套，或按测试编号轮流发牌跑第 K 份。

    test_share.py suite unit|web    按 PG_QUOTA_JOBS 启动测试进程
    test_share.py unit|web K N    手工跑第 K 份（共 N 份）
"""
from __future__ import annotations

import argparse
import os
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]


def flatten(suite):
    for item in suite:
        if isinstance(item, unittest.TestSuite):
            yield from flatten(item)
        else:
            yield item


def pick(suite, k: int, n: int) -> unittest.TestSuite:
    tests = list(flatten(suite))
    broken = [t for t in tests if type(t).__name__ in {"_FailedTest", "ModuleImportFailure"}]
    normal = sorted((t for t in tests if t not in broken), key=lambda t: t.id())
    chosen = normal[k - 1::n] + (broken if k == 1 else [])
    return unittest.TestSuite(chosen)


def run_unit(k: int, n: int) -> bool:
    os.chdir(ROOT)
    sys.path.insert(0, str(ROOT))
    sys.path.insert(0, str(ROOT / "tests"))
    suite = unittest.defaultTestLoader.discover("tests", pattern="test_*.py", top_level_dir="tests")
    result = unittest.TextTestRunner(verbosity=1).run(pick(suite, k, n))
    return result.wasSuccessful()


def run_web(k: int, n: int) -> bool:
    os.chdir(ROOT / "web")
    sys.path.insert(0, str(ROOT / "web"))
    sys.path.insert(0, str(ROOT))
    os.environ.setdefault("DJANGO_SETTINGS_MODULE", "server_kit_web.settings")
    import django
    from django.test.runner import DiscoverRunner

    django.setup()

    class ShareRunner(DiscoverRunner):
        def build_suite(self, *args, **kwargs):
            return pick(super().build_suite(*args, **kwargs), k, n)

    return ShareRunner(verbosity=1).run_tests(["dashboard"]) == 0


def run_suite(kind: str) -> int:
    jobs = max(1, int(os.environ.get("PG_QUOTA_JOBS", "1")))
    workers = []
    try:
        for k in range(1, jobs + 1):
            workers.append(subprocess.Popen(
                [sys.executable, __file__, kind, str(k), str(jobs)],
            ))
        results = [worker.wait() for worker in workers]
        return int(any(results))
    finally:
        for worker in workers:
            if worker.poll() is None:
                worker.terminate()
                worker.wait()


def main() -> int:
    if len(sys.argv) == 3 and sys.argv[1] == "suite" and sys.argv[2] in ("unit", "web"):
        return run_suite(sys.argv[2])
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("kind", choices=("unit", "web"))
    parser.add_argument("k", type=int)
    parser.add_argument("n", type=int)
    args = parser.parse_args()
    if not 1 <= args.k <= args.n:
        parser.error("要 1 ≤ K ≤ N")
    if args.kind == "unit":
        return 0 if run_unit(args.k, args.n) else 1
    with tempfile.TemporaryDirectory(prefix="moonsage-web-test-") as directory:
        secret = Path(directory) / "secret"
        secret.write_text(os.urandom(48).hex() + "\n", encoding="utf-8")
        os.environ.update(SERVER_KIT_TESTING="1", SERVER_KIT_WEB_STATE=directory,
                          SERVER_KIT_SECRET_KEY_FILE=str(secret))
        return 0 if run_web(args.k, args.n) else 1


if __name__ == "__main__":
    raise SystemExit(main())
