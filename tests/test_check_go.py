#!/usr/bin/env python3
"""推 main 检查的 go 段不联网（X6，项目管理 11-17）：只用本机模块缓存，缺依赖直接红、打一行怎么补，不在检查里下载。

在临时 git 仓库里造一个 client/ 模块，跑 tools/check.py 里那段脚本本身。调用方环境故意放宽（GOFLAGS=-mod=mod、
GOPROXY 指一个本机关着的口、GOTOOLCHAIN=auto），核检查照样盖掉；模块缓存、编译缓存都放临时目录。
"""

from __future__ import annotations

import importlib.util
import os
import shutil
import subprocess
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
_spec = importlib.util.spec_from_file_location("moonsage_check", ROOT / "tools/check.py")
check = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(check)

MAIN = 'package main\n\nimport "golang.org/x/sys/unix"\n\nfunc main() { _ = unix.Getpid() }\n'
SUM = ("golang.org/x/sys v0.25.0 h1:r+8e+loiHxRqhXVl6ML1nO3l1+oFoWbnlu2Ehimmi34=\n"
       "golang.org/x/sys v0.25.0/go.mod h1:/VUhepiaJMQUp4+oa/7Zr1D23ma6VTLIYjOOTFZPUcA=\n")


@unittest.skipUnless(shutil.which("go") and shutil.which("git"), "要本机装着 go 和 git")
class GoOfflineTests(unittest.TestCase):
    def setUp(self) -> None:
        directory = tempfile.TemporaryDirectory()
        self.addCleanup(directory.cleanup)
        self.root = Path(directory.name)
        self.repo = self.root / "repo"
        (self.repo / "client").mkdir(parents=True)
        self.cache = self.root / "modcache"
        self.env = {**os.environ, "GOMODCACHE": str(self.cache), "GOCACHE": str(self.root / "build"),
                    "GOPATH": str(self.root / "gopath"),
                    # 调用方放宽的这几项，检查都要盖掉：真去联网的话也只会撞到本机关着的 9 号口
                    "GOFLAGS": "-mod=mod", "GOPROXY": "http://127.0.0.1:9", "GOTOOLCHAIN": "auto"}

    def module(self, go_mod: str, files: dict[str, str]) -> None:
        (self.repo / "client/go.mod").write_text(go_mod, encoding="utf-8")
        for name, text in files.items():
            (self.repo / "client" / name).write_text(text, encoding="utf-8")
        for command in (["git", "init", "-q"], ["git", "add", "-A"]):
            subprocess.run(command, cwd=self.repo, check=True, capture_output=True)

    def run_go_segment(self) -> subprocess.CompletedProcess:
        # wait: go mod verify 在缓存缺模块时立刻失败，平时不到一秒；60 秒只防 go 卡住时测试挂住
        return subprocess.run(["bash", "-c", check.GO_SCRIPT], cwd=self.repo, env=self.env, capture_output=True, text=True, timeout=60)

    def test_missing_dependency_is_red_with_one_hint_and_nothing_is_downloaded(self) -> None:
        self.module("module example.test/client\n\ngo 1.23\n\nrequire golang.org/x/sys v0.25.0\n",
                    {"main.go": MAIN, "go.sum": SUM})
        result = self.run_go_segment()
        self.assertNotEqual(result.returncode, 0)
        self.assertIn("GOPROXY=off", result.stderr)   # 盖掉了调用方的代理，没去找它
        hints = [line for line in result.stderr.splitlines() if line.startswith("缺依赖：")]
        self.assertEqual(hints, ["缺依赖：在 client/ 下跑 go mod download（检查不联网，见 docs/testing.md「Go 依赖」）"])
        self.assertEqual(list(self.cache.rglob("*.zip")), [])   # 什么都没下
        self.assertEqual(len(result.stderr.splitlines()), 2)   # go 的一行加提示一行：在 verify 就停了，没往下跑 vet
        self.assertEqual((self.repo / "client/go.mod").read_text(encoding="utf-8").count("require"), 1)

    def test_a_newer_go_is_not_fetched_as_a_toolchain(self) -> None:
        self.module("module example.test/client\n\ngo 1.999\n", {"main.go": "package main\n\nfunc main() {}\n"})
        result = self.run_go_segment()
        self.assertNotEqual(result.returncode, 0)
        self.assertIn("GOTOOLCHAIN=local", result.stderr)
        self.assertFalse(any(self.cache.rglob("golang.org/toolchain*")))


if __name__ == "__main__":
    unittest.main()
