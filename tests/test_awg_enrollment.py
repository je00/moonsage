#!/usr/bin/env python3
"""验证 AWG 新节点以首次握手提交，超时节点可安全清理。"""

from __future__ import annotations

import json
import tempfile
import unittest
from pathlib import Path

from lib.awg_enrollment import EnrollmentStore


class EnrollmentStoreTests(unittest.TestCase):
    def setUp(self) -> None:
        temporary = tempfile.TemporaryDirectory()
        self.addCleanup(temporary.cleanup)
        self.now = 1_800_000_000
        self.store = EnrollmentStore(Path(temporary.name) / "enrollments.json", now=lambda: self.now)
        self.public_key = "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA="

    def test_first_handshake_commits_and_state_contains_no_private_material(self) -> None:
        pending = self.store.start("laptop", self.public_key)
        self.assertEqual(pending["expires_in"], 300)
        self.assertEqual(self.store.plan({self.public_key: self.now}), [{"action": "commit", "name": "laptop"}])
        self.store.complete("laptop")
        overview = self.store.overview()
        self.assertEqual(overview["items"], [])
        self.assertEqual(overview["history"][0]["state"], "active")

    def test_offline_enrollment_ignores_handshakes_after_thirty_minutes(self) -> None:
        pending = self.store.start("laptop", self.public_key, offline=True)
        self.assertEqual(pending["expires_in"], 1800)
        self.now += 1801
        for delta in (-1, 0):
            with self.subTest(delta=delta):
                self.assertEqual(self.store.plan({self.public_key: self.now + delta}), [{"action": "expire", "name": "laptop"}])

    def test_retry_keeps_a_timely_handshake_after_deadline(self) -> None:
        self.store.start("laptop", self.public_key, offline=True)
        self.now += 1799
        expected = [{"action": "commit", "name": "laptop"}]
        self.assertEqual(self.store.plan({self.public_key: self.now}), expected)
        state = json.loads(self.store.path.read_text(encoding="utf-8"))
        self.assertEqual(set(state["items"]["laptop"]), {"public_key", "created_epoch", "expires_epoch"})
        self.now += 2
        restarted = EnrollmentStore(self.store.path, now=lambda: self.now)
        self.assertEqual(restarted.plan({self.public_key: self.now}), expected)

    def test_removed_device_is_recorded_as_removed_not_forgotten(self) -> None:
        """X16：删掉的设备 history 记成 removed（不删记录）；等握手的撤掉；超时的照旧是 expired（面板要提醒）；
        没走过首次握手的不加记录。再走一次首次握手照常。"""
        self.store.start("pending", self.public_key)
        self.store.start("active", "B" * 43 + "=")
        self.store.complete("active")
        self.store.start("timeout", "C" * 43 + "=")
        self.now += 400
        self.store.complete("timeout", "expired")
        self.assertTrue(self.store.remove("pending"))
        self.assertTrue(self.store.remove("active"))
        self.assertFalse(self.store.remove("timeout"))
        self.assertFalse(self.store.remove("imported"))
        self.assertFalse(self.store.remove("active"))   # 重跑不再动
        overview = self.store.overview()
        self.assertEqual(overview["items"], [])
        self.assertEqual({item["name"]: item["state"] for item in overview["history"]},
                         {"pending": "removed", "active": "removed", "timeout": "expired"})
        self.store.start("active", "D" * 43 + "=")
        self.assertNotIn("active", {item["name"] for item in self.store.overview()["history"]})

    def test_missing_handshake_expires_after_five_minutes(self) -> None:
        self.store.start("laptop", self.public_key)
        self.now += 299
        self.assertEqual(self.store.plan({}), [])
        self.now += 1
        self.assertEqual(self.store.plan({}), [{"action": "expire", "name": "laptop"}])
        self.store.complete("laptop", "expired")
        self.assertEqual(self.store.overview()["history"][0]["state"], "expired")

    def test_older_handshake_does_not_commit_new_enrollment(self) -> None:
        self.store.start("laptop", self.public_key)
        self.assertEqual(self.store.plan({self.public_key: self.now - 1}), [])

    def test_pending_enrollment_survives_service_restart(self) -> None:
        path = self.store.path
        self.store.start("laptop", self.public_key)
        restarted = EnrollmentStore(path, now=lambda: self.now)
        self.assertEqual(
            restarted.plan({self.public_key: self.now}),
            [{"action": "commit", "name": "laptop"}],
        )
