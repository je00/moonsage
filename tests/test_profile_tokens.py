#!/usr/bin/env python3
"""一次性取档案令牌的待取清单：到点作废、取过作废、只从标准输入收令牌（设计 7.4）。"""

from __future__ import annotations

import json
import os
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

from lib import server_kit_profile_tokens as tokens


REPO = Path(__file__).resolve().parent.parent
TOKEN_A, TOKEN_B = "a" * 64, "b" * 64


class ProfileTokenTests(unittest.TestCase):
    def setUp(self) -> None:
        directory = tempfile.TemporaryDirectory()
        self.addCleanup(directory.cleanup)
        self.root = Path(directory.name)
        self.state = self.root / "client-profile-tokens.json"
        self.markers = self.root / "once"
        self.markers.mkdir()

    def test_add_then_pending_until_expired(self) -> None:
        # 和首次握手窗口一样 5 分钟（主会话 11-16 定）：节点超时被撤时令牌也跟着作废
        self.assertEqual(tokens.TTL_SECONDS, 5 * 60)
        expires = tokens.add(self.state, "new-laptop", TOKEN_A, 1000, self.markers)
        self.assertEqual(expires, 1000 + 300)
        self.assertEqual(tokens.pending(self.state, 1299, self.markers),
                         {"new-laptop": {"token": TOKEN_A, "expires_epoch": 1300}})
        self.assertEqual(tokens.pending(self.state, 1300, self.markers), {})
        self.assertEqual(self.state.stat().st_mode & 0o777, 0o600)

    def test_fetched_token_is_gone_and_its_marker_cleaned_later(self) -> None:
        tokens.add(self.state, "new-laptop", TOKEN_A, 1000, self.markers)
        marker = self.markers / tokens.marker_name(TOKEN_A)
        marker.touch()
        os.utime(marker, (1001, 1001))  # 订阅服务在 1001 取走
        self.assertEqual(tokens.pending(self.state, 1001, self.markers), {})
        # 用过的令牌不能再登记
        with self.assertRaises(tokens.TokenStateError):
            tokens.add(self.state, "other", TOKEN_A, 1002, self.markers)
        tokens.prune(self.state, 1002, self.markers)
        self.assertEqual(tokens.load(self.state), {})
        # 清单里清掉了，记号还留着：跑着的订阅服务还挂着这条路由，要等下次刷新重启才撤
        self.assertTrue(marker.exists())
        tokens.prune(self.state, 1001 + tokens.TTL_SECONDS - 1, self.markers)
        self.assertTrue(marker.exists())
        tokens.prune(self.state, 1001 + tokens.TTL_SECONDS, self.markers)
        self.assertFalse(marker.exists())

    def test_approving_another_device_keeps_the_fetched_marker(self) -> None:
        """审查第 3 条：5 分钟内连批两台，第二次登记时的清理不能删掉第一台「已取」的记号。"""
        tokens.add(self.state, "first", TOKEN_A, 1000, self.markers)
        marker = self.markers / tokens.marker_name(TOKEN_A)
        marker.touch()
        os.utime(marker, (1010, 1010))
        tokens.add(self.state, "second", TOKEN_B, 1020, self.markers)
        self.assertTrue(marker.exists())
        self.assertEqual(set(tokens.load(self.state)), {"second"})

    def test_remove_only_the_token_that_was_registered(self) -> None:
        """批准半路失败时撤掉刚登记的那条；同名设备已换了令牌就不动。"""
        tokens.add(self.state, "new-laptop", TOKEN_A, 1000, self.markers)
        self.assertFalse(tokens.remove(self.state, "new-laptop", TOKEN_B, 1001, self.markers))
        self.assertEqual(tokens.load(self.state)["new-laptop"]["token"], TOKEN_A)
        self.assertTrue(tokens.remove(self.state, "new-laptop", TOKEN_A, 1001, self.markers))
        self.assertEqual(tokens.load(self.state), {})
        completed = subprocess.run(
            [sys.executable, str(REPO / "lib/server_kit_profile_tokens.py"), "remove", "--state", str(self.state),
             "--markers", str(self.markers), "--node", "new-laptop"],
            input=TOKEN_A + "\n", capture_output=True, text=True)
        self.assertEqual(completed.returncode, 0, completed.stderr)

    def test_forget_drops_the_device_whatever_its_token(self) -> None:
        """X16：删设备时它那条一律撤，别的设备的、「已取」记号都不动。"""
        tokens.add(self.state, "gone", TOKEN_A, 1000, self.markers)
        tokens.add(self.state, "kept", TOKEN_B, 1000, self.markers)
        fetched = self.markers / tokens.marker_name("c" * 64)
        fetched.touch()
        os.utime(fetched, (1000, 1000))
        self.assertTrue(tokens.forget_node(self.state, "gone", 1001, self.markers))
        self.assertEqual(set(tokens.load(self.state)), {"kept"})
        self.assertTrue(fetched.exists())
        self.assertFalse(tokens.forget_node(self.state, "gone", 1002, self.markers))   # 重跑不报错
        completed = subprocess.run(
            [sys.executable, str(REPO / "lib/server_kit_profile_tokens.py"), "forget", "--state", str(self.state),
             "--markers", str(self.markers), "--node", "kept"], capture_output=True, text=True)
        self.assertEqual(completed.returncode, 0, completed.stderr)
        self.assertEqual(tokens.load(self.state), {})

    def test_reapproving_a_device_replaces_its_token_and_tokens_are_unique(self) -> None:
        tokens.add(self.state, "new-laptop", TOKEN_A, 1000, self.markers)
        tokens.add(self.state, "new-laptop", TOKEN_B, 1100, self.markers)
        self.assertEqual(tokens.load(self.state), {"new-laptop": {"token": TOKEN_B, "expires_epoch": 1400}})
        with self.assertRaises(tokens.TokenStateError):
            tokens.add(self.state, "other", TOKEN_B, 1101, self.markers)

    def test_bad_input_and_bad_state_are_refused(self) -> None:
        for node, token in (("../x", TOKEN_A), ("ok", "A" * 64), ("ok", "a" * 63), ("ok", "")):
            with self.subTest(node=node, token=token), self.assertRaises(tokens.TokenStateError):
                tokens.add(self.state, node, token, 1000, self.markers)
        for text in ("{", '{"schema_version": 2, "items": {}}',
                     json.dumps({"schema_version": 1, "items": {"x": {"token": TOKEN_A, "expires_epoch": "1"}}}),
                     json.dumps({"schema_version": 1, "items": {"x": {"token": TOKEN_A, "expires_epoch": 1, "extra": 1}}})):
            self.state.write_text(text)
            with self.subTest(text=text), self.assertRaises(tokens.TokenStateError):
                tokens.load(self.state)

    def test_cli_takes_the_token_from_stdin_only(self) -> None:
        completed = subprocess.run(
            [sys.executable, str(REPO / "lib/server_kit_profile_tokens.py"), "add", "--state", str(self.state),
             "--markers", str(self.markers), "--node", "new-laptop"],
            input=TOKEN_A + "\n", capture_output=True, text=True, check=True)
        self.assertNotIn(TOKEN_A, completed.stdout)
        self.assertEqual(json.loads(completed.stdout)["node"], "new-laptop")
        self.assertEqual(tokens.load(self.state)["new-laptop"]["token"], TOKEN_A)

    def test_names(self) -> None:
        self.assertEqual(tokens.payload_name("new-laptop"), "moonsage-enroll+new-laptop.json")
        # 审查第 1 条：一次性那份不能和任何节点的常规档案 moonsage-<节点>.json 同名（节点名里没有「+」）
        for node in ("pc", "enroll-pc", "a", "x" * 64):
            stem = tokens.payload_name(node)[len("moonsage-"):-len(".json")]
            with self.subTest(node=node):
                self.assertIsNone(tokens.NAME_PATTERN.fullmatch(stem))
        self.assertEqual(tokens.DOWNLOAD_NAME, "moonsage-enroll.json")


if __name__ == "__main__":
    unittest.main()
