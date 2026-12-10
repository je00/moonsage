#!/usr/bin/env python3
"""server-kit-manager.sh 的 network 派发必须覆盖动作目录和 manage_*_json 接受的全部操作。

管理代理执行变更时调的是 `server-kit-manager.sh network <功能> <操作> --json`。操作名在三处
各列一遍：CLI 派发的 case、manage_*_json 的 case、动作目录。c36a3be 给 wstunnel 加 channels
时漏了 CLI 派发那一处，面板上通道的增删改启停预览能过、执行必失败，而既有测试都在 CLI 之下
（动作目录、lib 单测）或之上（网页层 mock 了管理代理），没有一处会碰到。
"""

from __future__ import annotations

import re
import unittest
from pathlib import Path

from control_plane.actions import registered_actions


REPOSITORY = Path(__file__).resolve().parent.parent
MANAGER = (REPOSITORY / "server-kit-manager.sh").read_text(encoding="utf-8")

# CLI 子命令名 → 动作目录命名空间（CLI 用连字符，目录用下划线）。
FEATURES = (("wstunnel", "wstunnel"),)

# case 分支标签，例如 `enable|disable|configure|channels)`；不匹配 `*)`。
ARM_PATTERN = re.compile(r"^[ \t]+([a-z][a-z0-9|_-]*)\)[ \t]*$", re.M)


def _arms(body: str) -> frozenset[str]:
    return frozenset(
        operation for label in ARM_PATTERN.findall(body) for operation in label.split("|")
    )


def dispatch_operations(subcommand: str) -> frozenset[str]:
    """`network <subcommand>` 的 case 分支接受的操作。"""
    match = re.search(
        r"^[ \t]+" + re.escape(subcommand) + r"\)\n[ \t]+case \"\$\{3:-\}\" in\n(.*?)\n[ \t]+esac$",
        MANAGER,
        re.S | re.M,
    )
    if match is None:
        raise AssertionError(f"找不到 network {subcommand} 的派发分支，解析需要更新")
    return _arms(match.group(1))


def helper_operations(function: str) -> frozenset[str]:
    """manage_*_json 的 case 分支接受的操作。"""
    match = re.search(r"^" + re.escape(function) + r"\(\) \{\n(.*?)\n\}$", MANAGER, re.S | re.M)
    if match is None:
        raise AssertionError(f"找不到 {function}，解析需要更新")
    return _arms(match.group(1))


def catalog_operations(namespace: str) -> frozenset[str]:
    """动作目录里 network.<namespace>.* 的操作名。"""
    prefix = f"network.{namespace}."
    return frozenset(
        action.name[len(prefix):] for action in registered_actions()
        if action.name.startswith(prefix)
    )


class ManagerCliContractTests(unittest.TestCase):
    def test_dispatch_covers_every_catalogued_operation(self) -> None:
        for subcommand, namespace in FEATURES:
            with self.subTest(subcommand=subcommand):
                missing = catalog_operations(namespace) - dispatch_operations(subcommand)
                self.assertEqual(
                    missing, frozenset(),
                    f"动作目录登记了这些操作，但 network {subcommand} 的 CLI 派发收不到："
                    f"{sorted(missing)}；管理代理会拿到“动作未登记”",
                )

    def test_dispatch_covers_every_helper_operation(self) -> None:
        for subcommand, namespace in FEATURES:
            function = f"manage_{namespace}_json"
            with self.subTest(function=function):
                missing = helper_operations(function) - dispatch_operations(subcommand)
                self.assertEqual(
                    missing, frozenset(),
                    f"{function} 接受这些操作，但 network {subcommand} 的 CLI 派发收不到："
                    f"{sorted(missing)}",
                )

    def test_parsing_actually_finds_operations(self) -> None:
        """解析失配会让上面两个用例的集合差变空而假通过，这里钉住已知操作。"""
        self.assertIn("channels", dispatch_operations("wstunnel"))
        self.assertIn("channels", helper_operations("manage_wstunnel_json"))
        self.assertIn("channels", catalog_operations("wstunnel"))
        self.assertIn("firewall-restore", dispatch_operations("wstunnel"))
        # TCP 中转已下线：CLI 不再有 network tcp-split，动作目录也没有 network.tcp_split.*。
        with self.assertRaises(AssertionError):
            dispatch_operations("tcp-split")
        self.assertEqual(catalog_operations("tcp_split"), frozenset())
        for subcommand, namespace in FEATURES:
            with self.subTest(subcommand=subcommand):
                self.assertIn("status", dispatch_operations(subcommand))
                self.assertGreaterEqual(len(catalog_operations(namespace)), 5)


if __name__ == "__main__":
    unittest.main()
