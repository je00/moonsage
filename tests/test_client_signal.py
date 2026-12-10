#!/usr/bin/env python3
"""名单变了的信号（Z13b，设计 7.7；方案接口二、D4，验收 B1、B2 的单元那半；实测那半在测试机上）。

上报口进程里一条后台线每秒读取数文件，名单变了的那一对两头各发一个固定内容的 UDP 包到 9082；发送器在这里换成假的。
- B1：收权限、停用、换钥匙、加回来以后，该收的都收到一个（停用的那台不在登记里，发不到）；
- B2：名单没变不发；同一台 2 秒内最多一个，2 秒内又变了满 2 秒补一个；只读取数文件；
- 另：上报口重启、第一次读到不群发；名单是 null（503 direct）、取数文件不能用时不发，恢复时那一份只当基线。
"""

from __future__ import annotations

import contextlib
import io
import json
import socket
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

from test_client_direct import NOW, Clock, Files, key
from lib.server_kit_client_facts import Facts, FactsReader
from lib.server_kit_client_peers import Projector
from lib import server_kit_client_signal as signal_module
from lib.server_kit_client_signal import (
    MIN_GAP_SECONDS, PAYLOAD, SIGNAL_PORT, DirectSignaler, UdpSender, changed_nodes, start,
)

ROOT = Path(__file__).resolve().parents[1]
A, B, C = "10.20.0.2", "10.20.0.3", "10.20.0.4"
REGISTRY = {A: "a", B: "b", C: "c"}


def peer(name: str, seed: int | None = None) -> dict[str, str]:
    address = {"a": A, "b": B, "c": C}[name]
    return {"name": name, "address": address, "public_key": key(seed if seed is not None else ord(name))}


def facts(nodes: dict | None, registry: dict | None = None) -> Facts:
    direct = None if nodes is None else {"stun": [], "stun_error": None, "nodes": nodes}
    return Facts(registry=REGISTRY if registry is None else registry, home_lan=None, views=None, direct=direct)


ALL = {"a": [peer("b"), peer("c")], "b": [peer("a"), peer("c")], "c": [peer("a"), peer("b")]}


class Rig:
    """假的取数文件、假的发送器、假的单调钟。"""

    def __init__(self, first: Facts | None) -> None:
        self.current: Facts | None = first
        self.now = 100.0
        self.sent: list[tuple[float, str]] = []
        self.fail: dict[str, str] = {}
        self.logs: list[str] = []
        self.signaler = DirectSignaler(lambda: self.current, self.send, monotonic=lambda: self.now,
                                       log=self.logs.append)

    def send(self, address: str) -> str | None:
        self.sent.append((self.now, address))
        return self.fail.get(address)

    def step(self, current: Facts | None = None, after: float = 1.0) -> set[str]:
        """过 after 秒、读一次，返回这一轮发到的地址。"""
        if current is not None:
            self.current = current
        self.now += after
        before = len(self.sent)
        self.signaler.step()
        return {address for _, address in self.sent[before:]}


class ChangedNodesTests(unittest.TestCase):
    def test_a_changed_entry_signals_both_ends(self) -> None:
        cases = (
            ("收权限 a↔c", {"a": [peer("b")], "b": [peer("a"), peer("c")], "c": [peer("b")]}, {"a", "c"}),
            ("c 停用", {"a": [peer("b")], "b": [peer("a")]}, {"a", "b", "c"}),
            # c 换钥匙：变的是 a、b 名单里 c 那一项，c 自己的名单没变；按对算，c 也收一个
            ("c 换钥匙", {"a": [peer("b"), peer("c", 7)], "b": [peer("a"), peer("c", 7)], "c": [peer("a"), peer("b")]},
             {"a", "b", "c"}),
            ("没变", json.loads(json.dumps(ALL)), set()),
        )
        for why, after, expected in cases:
            with self.subTest(why=why):
                self.assertEqual(changed_nodes(ALL, after), expected)

    def test_adding_a_pair_signals_both_and_a_new_empty_node_nobody(self) -> None:
        before = {"a": [], "b": []}
        self.assertEqual(changed_nodes(before, {"a": [peer("b")], "b": [peer("a")]}), {"a", "b"})
        self.assertEqual(changed_nodes(before, {"a": [], "b": [], "c": []}), set())


class SignalerTests(unittest.TestCase):
    def test_first_read_is_only_a_baseline_and_no_change_sends_nothing(self) -> None:
        rig = Rig(facts(ALL))
        for _ in range(5):
            self.assertEqual(rig.step(), set())
        self.assertEqual(rig.sent, [])
        # 上报口重启：新的一条线，读到的已经是改过的名单，也只当基线
        restarted = Rig(facts({"a": [peer("b")], "b": [peer("a")], "c": []}))
        self.assertEqual(restarted.step(), set())

    def test_revoke_disable_rekey_reach_the_registered_ends(self) -> None:
        rig = Rig(facts(ALL))
        rig.step()
        revoked = {"a": [peer("b")], "b": [peer("a"), peer("c")], "c": [peer("b")]}
        self.assertEqual(rig.step(facts(revoked), after=3), {A, C})
        rekeyed = {"a": [peer("b", 77)], "b": [peer("a"), peer("c")], "c": [peer("b", 77)]}
        self.assertEqual(rig.step(facts(rekeyed), after=3), {A, B, C})
        # b 停用：登记里没了它，也就不在 awg0 里；只发留下的两台
        disabled = {"a": [], "c": []}
        self.assertEqual(rig.step(facts(disabled, {A: "a", C: "c"}), after=3), {A, C})
        self.assertEqual(rig.signaler.counts["no_address"], 1)
        self.assertTrue(any("不在登记里不发 b" in line for line in rig.logs))

    def test_at_most_one_per_device_every_two_seconds_and_the_last_change_is_not_lost(self) -> None:
        rig = Rig(facts(ALL))
        rig.step()
        first = {"a": [peer("b")], "b": [peer("a"), peer("c")], "c": [peer("b")]}
        self.assertEqual(rig.step(facts(first), after=1), {A, C})
        second = {"a": [], "b": [peer("c")], "c": [peer("b")]}
        third = {"a": [], "b": [], "c": []}
        self.assertEqual(rig.step(facts(second), after=0.5), {B})     # b 这 2 秒里还没收过
        self.assertEqual(rig.step(facts(third), after=0.5), set())    # 2 秒没满：a、b、c 都等着
        self.assertEqual(rig.step(after=0.5), set())
        self.assertEqual(rig.step(after=0.5), {A, C})                  # a、c 满 2 秒，补一个（second、third 并成一个）
        self.assertEqual(rig.step(after=0.5), {B})                     # b 也满 2 秒
        self.assertEqual(rig.step(after=5), set())                      # 补完就没了，不重发
        for address in (A, B, C):
            times = [at for at, sent in rig.sent if sent == address]
            with self.subTest(address=address):
                self.assertTrue(all(later - earlier >= MIN_GAP_SECONDS for earlier, later in zip(times, times[1:])))

    def test_null_list_or_unusable_facts_send_nothing_and_recovery_is_a_baseline(self) -> None:
        for broken in (facts(None), None):
            with self.subTest(broken="direct null" if broken is not None else "facts None"):
                rig = Rig(facts(ALL))
                rig.step()
                rig.current = broken
                self.assertEqual(rig.step(after=3), set())
                # 恢复时名单已经变了：只当基线，不当成「全变了」
                changed = {"a": [], "b": [], "c": []}
                self.assertEqual(rig.step(facts(changed), after=3), set())
                self.assertEqual(rig.step(facts(ALL), after=3), {A, B, C})   # 之后的变化照发
        # 名单变了还没等满 2 秒就变 null：没发的也丢掉，不在恢复后补
        rig = Rig(facts(ALL))
        rig.step()
        rig.step(facts({"a": [peer("b")], "b": [peer("a"), peer("c")], "c": [peer("b")]}))
        rig.step(facts({"a": [], "b": [peer("c")], "c": [peer("b")]}), after=0.5)
        self.assertEqual(rig.signaler.pending, {"a"})
        rig.step(facts(None), after=0.5)
        self.assertEqual(rig.step(facts(ALL), after=3), set())

    def test_send_failures_are_counted_never_retried(self) -> None:
        rig = Rig(facts(ALL))
        rig.step()
        rig.fail[C] = "ENOKEY"
        self.assertEqual(rig.step(facts({"a": [peer("b")], "b": [peer("a"), peer("c")], "c": [peer("b")]})), {A, C})
        self.assertEqual(rig.signaler.counts, {"sent": 1, "failed": 1, "no_address": 0})
        self.assertEqual(rig.step(after=5), set())
        self.assertTrue(any("发不出去 c（10.20.0.4）：ENOKEY" in line for line in rig.logs))

    def test_an_error_inside_a_round_never_stops_the_thread(self) -> None:
        calls = []

        def broken() -> Facts:
            calls.append(1)
            if len(calls) >= 3:
                raise SystemExit   # 只为让 run 停下来
            raise ValueError("取数文件的形状变了")

        logs: list[str] = []
        signaler = DirectSignaler(broken, lambda _address: None, log=logs.append)
        with self.assertRaises(SystemExit):
            signaler.run(every=0)
        self.assertEqual(len(calls), 3)
        self.assertEqual(logs, ["直连信号：出错（ValueError），下一轮再来"] * 2)


class ProjectedChangesTests(unittest.TestCase):
    """从 VPS 上那几份文件经投影服务、取数文件、上报口的 FactsReader 一路到发送器（B1、B2 的单元那半）。"""

    def setUp(self) -> None:
        directory = tempfile.TemporaryDirectory()
        self.addCleanup(directory.cleanup)
        self.files = Files(Path(directory.name))
        self.files.nodes({"a": A, "b": B, "c": C})
        self.files.policy({"version": 1, "clients": {}})
        self.out = self.files.root / "facts.json"
        self.wall = Clock(float(NOW))
        self.projector = Projector(self.out, peers=self.files.peers, home_lan=self.files.root / "home-lan.json",
                                   agent=self.files.root / "no-such.sock", clock=self.wall, direct=self.files.sources)
        quiet = contextlib.redirect_stderr(io.StringIO())
        quiet.__enter__()
        self.addCleanup(quiet.__exit__, None, None, None)
        self.reader = FactsReader(self.out, self.wall)
        self.sent: list[str] = []
        self.monotonic = 0.0
        self.signaler = DirectSignaler(self.reader.current, lambda address: self.sent.append(address),
                                       monotonic=lambda: self.monotonic, log=lambda _line: None)

    def round(self) -> set[str]:
        self.wall.now += 3
        self.monotonic += 3
        self.projector.refresh_files()
        before = len(self.sent)
        self.signaler.step()
        return set(self.sent[before:])

    def test_panel_changes_signal_the_pair_and_nothing_else(self) -> None:
        self.assertEqual(self.round(), set())   # 基线
        steps = (
            ("没变", lambda: None, set()),
            ("收权限 c", lambda: self.files.policy({"version": 1, "clients": {"c": {"mode": "restricted", "allow": []}}}),
             {A, B, C}),
            ("没变", lambda: None, set()),
            ("放回", lambda: self.files.policy({"version": 1, "clients": {}}), {A, B, C}),
            ("b 换钥匙", lambda: self.files.credentials({"a": key(0), "b": key(42), "c": key(2)}), {A, B, C}),
            ("b 停用", lambda: self.files.peers.write_text(f"a\t{A}\nc\t{C}\n", encoding="utf-8"), {A, C}),
            ("切临时端口拦截", lambda: self.files.policy({"version": 1, "clients": {}, "peer_ephemeral_block": True}),
             {A, C}),
        )
        for why, change, expected in steps:
            with self.subTest(why=why):
                change()
                self.assertEqual(self.round(), expected)

    def test_policy_that_cannot_be_read_sends_nothing_and_comes_back_as_a_baseline(self) -> None:
        self.round()
        self.files.sources.access.write_text("{", encoding="utf-8")
        self.assertEqual(self.round(), set())
        self.files.policy({"version": 1, "clients": {"c": {"mode": "restricted", "allow": []}}})
        self.assertEqual(self.round(), set())   # 恢复时名单已经变了：只当基线
        self.files.policy({"version": 1, "clients": {}})
        self.assertEqual(self.round(), {A, B, C})


class UdpSenderTests(unittest.TestCase):
    def test_sends_the_fixed_payload_from_the_bound_address_without_blocking(self) -> None:
        listener = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        self.addCleanup(listener.close)
        listener.bind(("127.0.0.1", 0))
        listener.settimeout(5)   # wait: 本机回环收一个包，平时立刻到；5 秒只防丢包时测试挂住
        sender = UdpSender("127.0.0.1", port=listener.getsockname()[1])
        self.addCleanup(sender.close)
        self.assertFalse(sender.sock.getblocking())
        self.assertIsNone(sender("127.0.0.1"))
        data, source = listener.recvfrom(2048)
        self.assertEqual(data, PAYLOAD)
        self.assertEqual(source[0], "127.0.0.1")
        self.assertEqual(sender.sock.getsockname()[0], "127.0.0.1")

    def test_payload_and_port_follow_the_interface(self) -> None:
        self.assertEqual(SIGNAL_PORT, 9082)
        self.assertEqual(PAYLOAD, b"moonsage-direct v1")   # 固定内容，不带名单

    def test_send_errors_come_back_as_a_reason(self) -> None:
        sender = UdpSender("127.0.0.1", port=SIGNAL_PORT)
        self.addCleanup(sender.close)
        # 没开 SO_BROADCAST 往广播地址发，内核一定拒（EACCES），不查 DNS、不靠网络
        self.assertEqual(sender("255.255.255.255"), "EACCES")

    def test_start_without_the_source_address_only_logs(self) -> None:
        with contextlib.redirect_stderr(io.StringIO()) as log:
            self.assertIsNone(start(lambda: None, "192.0.2.123"))   # 本机没有这个地址
        self.assertIn("不发信号", log.getvalue())


class BoundaryTests(unittest.TestCase):
    def test_signal_module_reads_nothing_but_what_it_is_handed(self) -> None:
        """B2：发信号这一半只经上报口的 FactsReader 拿数据，自己不开文件、不导入名单的算法、不碰管理代理。"""
        text = (ROOT / "lib" / "server_kit_client_signal.py").read_text(encoding="utf-8").split('"""', 2)[2]   # 说明不算
        for word in ("open(", "read_text", "read_bytes", "/etc/", "/run/", "subprocess", "control_plane",
                     "server_kit_client_direct", "awg_access", "awg_rules", "awg_policy", "manager.sock"):
            with self.subTest(word=word):
                self.assertNotIn(word, text)
        probe = ("import sys\nsys.path.insert(0, sys.argv[1])\nimport server_kit_client_signal\n"
                 "print(sorted(m for m in sys.modules if m.startswith('server_kit') or m.startswith('awg_')))\n")
        command = [sys.executable, "-I", "-c", probe, str(ROOT / "lib")]
        # wait: 起一个干净的解释器导入一次，平时不到一秒；60 秒只防导入卡住时测试挂住
        result = subprocess.run(command, capture_output=True, text=True, timeout=60, check=True)
        self.assertEqual(result.stdout.strip(), "['server_kit_client_facts', 'server_kit_client_signal']")

    def test_report_starts_the_signal_thread_on_its_listen_address(self) -> None:
        text = (ROOT / "lib" / "server_kit_client_report.py").read_text(encoding="utf-8")
        self.assertIn("direct_signal.start(server.facts.current, address)", text)
        self.assertIs(signal_module.start, start)


if __name__ == "__main__":
    unittest.main()
