"""验证 wstunnel 服务端按宿主机架构选二进制清单。

清单文件名按 `dpkg --print-architecture` 拼：amd64、arm64 各有一份 management/binaries/wstunnel-linux-<架构>.json，
别的架构报错（不退回 amd64：在 arm64 上装 amd64 的二进制跑不起来，还会一直核不上哈希）。
"""

from __future__ import annotations

import json
import subprocess
import sys
import unittest
from pathlib import Path
from unittest import mock

REPO = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(REPO))

from lib import server_kit_wstunnel as ws  # noqa: E402

BINARIES = REPO / "management/binaries"


class ManifestNameTests(unittest.TestCase):
    def test_supported_architectures_map_to_their_manifest(self):
        self.assertEqual(ws.manifest_name("amd64"), "wstunnel-linux-amd64.json")
        self.assertEqual(ws.manifest_name("arm64"), "wstunnel-linux-arm64.json")
        for arch in ("amd64", "arm64"):
            self.assertTrue((BINARIES / ws.manifest_name(arch)).is_file())

    def test_other_architectures_are_refused(self):
        for arch in ("armhf", "i386", "riscv64", "ppc64el", "", "x86_64", "../amd64"):
            with self.subTest(arch=arch):
                with self.assertRaises(ws.WstunnelError) as caught:
                    ws.manifest_name(arch)
                self.assertIn(arch or "架构", str(caught.exception))

    def test_both_manifests_ship_the_same_version(self):
        versions = {json.loads((BINARIES / ws.manifest_name(arch)).read_text(encoding="utf-8"))["version"]
                    for arch in ("amd64", "arm64")}
        self.assertEqual(len(versions), 1)


class HostArchitectureTests(unittest.TestCase):
    def test_reads_dpkg_print_architecture(self):
        answer = subprocess.CompletedProcess(["dpkg"], 0, "arm64\n", "")
        with mock.patch.object(ws.subprocess, "run", return_value=answer) as run:
            self.assertEqual(ws.dpkg_architecture(), "arm64")
        self.assertEqual(run.call_args.args[0], ["dpkg", "--print-architecture"])

    def test_unreadable_architecture_is_an_error(self):
        failed = subprocess.CompletedProcess(["dpkg"], 1, "", "boom")
        for patch in (dict(return_value=failed), dict(side_effect=OSError("没有 dpkg"))):
            with self.subTest(patch=patch), mock.patch.object(ws.subprocess, "run", **patch):
                with self.assertRaises(ws.WstunnelError):
                    ws.dpkg_architecture()


class PathsTests(unittest.TestCase):
    def test_default_manifest_follows_the_host_architecture(self):
        for arch in ("amd64", "arm64"):
            with self.subTest(arch=arch), mock.patch.object(ws, "dpkg_architecture", return_value=arch):
                self.assertEqual(ws.Paths.from_env({}).binary_manifest.name, f"wstunnel-linux-{arch}.json")

    def test_unsupported_host_architecture_is_an_error(self):
        with mock.patch.object(ws, "dpkg_architecture", return_value="riscv64"), self.assertRaises(ws.WstunnelError):
            ws.Paths.from_env({})

    def test_explicit_manifest_does_not_ask_dpkg(self):
        with mock.patch.object(ws, "dpkg_architecture", side_effect=AssertionError("不该问 dpkg")) as asked:
            paths = ws.Paths.from_env({"WSTUNNEL_BINARY_MANIFEST": "/srv/m.json"})
        self.assertEqual(paths.binary_manifest, Path("/srv/m.json"))
        asked.assert_not_called()

    def test_no_architecture_is_written_into_the_module(self):
        # 两处写死（默认路径、仓库里的退路）和注释都改成同一个函数拼出来的名字
        source = (REPO / "lib/server_kit_wstunnel.py").read_text(encoding="utf-8")
        self.assertEqual(source.count("wstunnel-linux-amd64"), 0)


if __name__ == "__main__":
    unittest.main()
