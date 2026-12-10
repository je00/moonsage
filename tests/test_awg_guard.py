#!/usr/bin/env python3
"""X13 兜底：awg0 进来、来源不在启用登记（peers.tsv）里的包，input、forward 都丢；登记读不出可信的名单时不重写规则。

防什么：
- 登记和运行态对不上（恢复、半截失败时 awg0 里多出一台），多出的那台不受任何规则管，走到最后的全通；
- 反过来，兜底照一份读坏了的登记写（读不到、空的、少一行），在跑的节点被整个挡在外面，最坏全网断。
"""

from __future__ import annotations

import argparse
import json
import os
import tempfile
import unittest
from pathlib import Path

import revoke_cases as cases
from direct_cases import NODES, policy as table_policy
from lib.awg_access import check_registry
from lib.awg_policy import PolicyError
from lib.awg_rules import (
    GUARD_COMMENT, IPV6_COMMENT, Flow, forward_rules, new_flow_allowed, pickup_allowed, render_nft, revoked_flows,
)
from lib.awg_registry import RegistryError, read_registry
from lib.awg_scope import forward_scope

STRAY = "10.20.0.250"   # 在 awg0 里、不在登记里的那台


class Fixture:
    def setUp(self) -> None:
        temporary = tempfile.TemporaryDirectory()
        self.addCleanup(temporary.cleanup)
        self.root = Path(temporary.name)
        self.peers = self.root / "peers.tsv"
        self.policy = self.root / "awg-access.json"
        self.output = self.root / "rules.nft"
        self.peers.write_text("desk\t10.20.0.10\nphone\t10.20.0.11\n", encoding="utf-8")
        self.policy.write_text(json.dumps({"version": 1, "clients": {
            "phone": {"mode": "restricted", "allow": [{"target": "desk", "ip": "10.20.0.10", "ports": [22],
                                                       "network": "tcp"}]}}}), encoding="utf-8")

    def render(self, **extra: object) -> str:
        render_nft(argparse.Namespace(
            active=self.policy, pending=self.root / "pending.json", peers=self.peers, server_ip="10.20.0.1",
            network_cidr="10.20.0.0/24", policy=self.policy, iface="awg0", public_ports="443,8443",
            output=self.output, **extra))
        return self.output.read_text(encoding="utf-8")


def chain(text: str, name: str) -> list[str]:
    body = text[text.index(f"  chain {name} {{"):]
    body = body[:body.index("\n  }")]
    return [line.strip() for line in body.splitlines()[1:] if line.strip() and not line.strip().startswith("#")]


class GuardRenderTests(Fixture, unittest.TestCase):
    def test_guard_is_the_first_rule_of_input_and_forward(self) -> None:
        """排在已建立的放行之前（连已经建立的也挡；VPS 自己的连接不归 X10 清），也排在全员放行的探测口、上报口之前。"""
        text = self.render()
        guard = f'iifname "awg0" ip saddr != {{ 10.20.0.10, 10.20.0.11 }} counter drop comment "{GUARD_COMMENT}"'
        ipv6 = f'iifname "awg0" meta nfproto ipv6 counter drop comment "{IPV6_COMMENT}"'
        self.assertEqual(text.count(guard), 2)
        self.assertEqual(text.count(ipv6), 2)
        for name in ("input", "forward"):
            lines = chain(text, name)
            with self.subTest(chain=name):
                self.assertTrue(lines[0].startswith("type filter hook"))
                self.assertEqual(lines[1:3], [ipv6, guard])
                self.assertEqual(lines[3], "ct state established,related counter accept")
        self.assertEqual(chain(text, "pickup")[:2],
                         ["meta nfproto ipv6 counter drop", "ip daddr != { 10.20.0.10, 10.20.0.11 } counter drop"])
        # 只认 iifname：awg0 进来去哪儿都挡（不只 awg0 → awg0）
        self.assertNotIn("oifname", guard)

    def test_guard_set_is_exactly_the_registry(self) -> None:
        self.peers.write_text("".join(f"{name}\t{address}\n" for name, address in NODES.items()), encoding="utf-8")
        self.policy.write_text(json.dumps(table_policy(True)), encoding="utf-8")
        text = self.render()
        line = chain(text, "forward")[2]
        listed = line[line.index("{") + 1:line.index("}")].replace(",", " ").split()
        self.assertEqual(sorted(listed), sorted(NODES.values()))

    def test_unreadable_or_untrustworthy_registry_keeps_the_rules_file(self) -> None:
        """读不到、不是 UTF-8、空的、有一行看不懂、地址不对、重复：报错，盘上的规则文件一字不差、不换文件、不留临时文件。"""
        original = self.render()
        inode = self.output.stat().st_ino
        bad = {
            "空文件": b"",
            "只有空行": b"\n\n",
            "不是 UTF-8": b"desk\t10.20.0.10\n\xff\xfe\n",
            "三列": b"desk\t10.20.0.10\textra\n",
            "名字不对": b"desk\t10.20.0.10\n-bad\t10.20.0.12\n",
            "地址看不懂": b"desk\t10.20.0.10\nphone\t10.20.0.999\n",
            "网段外": b"desk\t10.20.0.10\nphone\t10.30.0.11\n",
            "VPS 自己": b"desk\t10.20.0.10\nphone\t10.20.0.1\n",
            "网段地址": b"desk\t10.20.0.10\nphone\t10.20.0.0\n",
            "广播地址": b"desk\t10.20.0.10\nphone\t10.20.0.255\n",
            "IPv6": b"desk\t10.20.0.10\nphone\tfd00::2\n",
            "名字重复": b"desk\t10.20.0.10\ndesk\t10.20.0.11\n",
            "地址重复": b"desk\t10.20.0.10\nphone\t10.20.0.10\n",
            "Windows 换行": b"desk\t10.20.0.10\r\nphone\t10.20.0.11\r\n",
            "行尾 tab": b"desk\t10.20.0.10\t\nphone\t10.20.0.11\n",
            "连续两个 tab": b"desk\t10.20.0.10\nphone\t\t10.20.0.11\n",
            "空格分隔": b"desk 10.20.0.10\n",
        }
        for label, content in bad.items():
            with self.subTest(label):
                self.peers.write_bytes(content)
                with self.assertRaises(ValueError):
                    self.render()
                self.assertEqual(self.output.read_text(encoding="utf-8"), original)
                self.assertEqual(self.output.stat().st_ino, inode)
                self.assertEqual(sorted(path.name for path in self.root.iterdir()),
                                 ["awg-access.json", "peers.tsv", "rules.nft"])
        for label, make in (("没有这个文件", lambda: self.peers.unlink()), ("是个目录", lambda: self.peers.mkdir())):
            with self.subTest(label):
                make()
                with self.assertRaisesRegex(ValueError, "读不到节点登记"):
                    self.render()
                self.assertEqual(self.output.read_text(encoding="utf-8"), original)
                os.rmdir(self.peers) if self.peers.is_dir() else None

    def test_check_registry_uses_the_same_reader(self) -> None:
        args = argparse.Namespace(peers=self.peers, server_ip="10.20.0.1", network_cidr="10.20.0.0/24")
        check_registry(args)
        self.peers.write_text("", encoding="utf-8")
        with self.assertRaisesRegex(RegistryError, "是空的"):
            check_registry(args)

    def test_only_first_install_may_render_an_empty_registry(self) -> None:
        """首次安装 awg0 里本来没有节点：写成 awg0 进来的一律丢（集合不能是空的），pickup 里也是一律丢。"""
        self.peers.write_text("", encoding="utf-8")
        with self.assertRaisesRegex(ValueError, "是空的"):
            self.render()
        text = self.render(empty_ok=True)
        guard = f'iifname "awg0" counter drop comment "{GUARD_COMMENT}"'
        self.assertEqual(chain(text, "input")[2], guard)
        self.assertEqual(chain(text, "forward")[2], guard)
        self.assertEqual(chain(text, "pickup")[:2], ["meta nfproto ipv6 counter drop", "counter drop"])
        self.assertNotIn("!= {", text)
        # empty_ok 只放过「空的」，看不懂的照样报错
        self.peers.write_text("desk\t10.20.0.10\textra\n", encoding="utf-8")
        with self.assertRaises(ValueError):
            self.render(empty_ok=True)


class GuardJudgeTests(unittest.TestCase):
    """判法只一份：render_nft 写的、清连接判的、面板显示的，都是 forward_rules 的兜底。"""

    def test_stray_source_is_dropped_for_everything(self) -> None:
        for block in (False, True):
            rules = forward_rules(table_policy(block), NODES, "awg0")
            for target in (*NODES.values(), STRAY):
                for protocol, port in (("tcp", 22), ("tcp", 50000), ("udp", 53), ("icmp", None), ("47", None)):
                    with self.subTest(block=block, target=target, protocol=protocol, port=port):
                        self.assertFalse(new_flow_allowed(rules, STRAY, target, protocol, port))
                self.assertFalse(pickup_allowed(rules, target, STRAY, 22), "回给登记外地址的半路包接上了")
                scope = forward_scope(rules, STRAY, target)
                self.assertEqual((scope.tcp, scope.udp, scope.other), ([], [], False))

    def test_registered_pairs_are_judged_as_before(self) -> None:
        """兜底只挡登记外的来源：去掉兜底那条，登记内每一对、每种协议的判法一样。"""
        for block in (False, True):
            rules = forward_rules(table_policy(block), NODES, "awg0")
            for source in NODES.values():
                for target in NODES.values():
                    for protocol, port in (("tcp", 22), ("tcp", 50000), ("udp", 60000), ("icmp", None)):
                        with self.subTest(block=block, pair=(source, target), protocol=protocol, port=port):
                            body = [rule for rule in rules if not rule.head]
                            self.assertEqual(new_flow_allowed(rules, source, target, protocol, port),
                                             new_flow_allowed(body, source, target, protocol, port))
                            self.assertEqual(pickup_allowed(rules, source, target, port or 1),
                                             pickup_allowed(body, source, target, port or 1))

    def test_ipv6_from_awg0_is_dropped_by_the_same_rules(self) -> None:
        """审查低 4：ip saddr 只配 IPv4，IPv6 另有一条 head 丢掉；判法、显示、pickup 都照这一份（awg0 本来收不进 IPv6，
        AllowedIPs 只有 IPv4 /32）。登记里的 IPv4 来源不受这条影响。"""
        rules = forward_rules(table_policy(False), NODES, "awg0")
        v6 = "fd00::5"
        for target in (*NODES.values(), "fd00::6"):
            with self.subTest(target=target):
                self.assertFalse(new_flow_allowed(rules, v6, target, "tcp", 22))
                self.assertFalse(new_flow_allowed(rules, v6, target, "icmp", None))
                scope = forward_scope(rules, v6, target)
                self.assertEqual((scope.tcp, scope.udp, scope.other), ([], [], False))
        self.assertFalse(pickup_allowed(rules, "fd00::6", v6, 22))
        ipv6 = [rule for rule in rules if rule.family == 6]
        self.assertEqual(len(ipv6), 1)
        self.assertFalse(ipv6[0].between(next(iter(NODES.values())), "10.20.0.1"))

    def test_empty_registry_never_becomes_a_rule_or_a_clearing(self) -> None:
        """「谁都不在登记里」不写成规则，也不拿去清连接（会清掉全网的转发连接）。"""
        with self.assertRaisesRegex(PolicyError, "是空的"):
            forward_rules(cases.policy(), {}, "awg0")
        table = [Flow(cases.A, cases.B, "tcp", 40000, 22)]
        with self.assertRaisesRegex(PolicyError, "是空的"):
            revoked_flows(cases.policy(), {}, cases.SERVER_IP, cases.NETWORK, table)

    def test_stray_flows_are_cleared_and_vps_own_are_not(self) -> None:
        table = [Flow(STRAY, cases.B, "tcp", 40000, 22), Flow(cases.B, STRAY, "udp", 40000, 53),
                 Flow(cases.A, cases.B, "tcp", 40000, 22), Flow(STRAY, cases.SERVER_IP, "tcp", 40000, 22)]
        found = revoked_flows(cases.policy(), cases.PEERS, cases.SERVER_IP, cases.NETWORK, table)
        self.assertEqual(found, table[:2])


class RegistryReaderTests(unittest.TestCase):
    def test_reads_tab_separated_lines_and_skips_blank_ones(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "peers.tsv"
            path.write_text("desk\t10.20.0.10\n\nphone\t10.20.0.11", encoding="utf-8")
            self.assertEqual(read_registry(path, "10.20.0.0/24", "10.20.0.1"),
                             {"desk": "10.20.0.10", "phone": "10.20.0.11"})

    def test_errors_do_not_echo_the_line(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "peers.tsv"
            path.write_text("desk\t10.20.0.10\nsecret-name\t10.99.0.1\n", encoding="utf-8")
            with self.assertRaises(RegistryError) as raised:
                read_registry(path, "10.20.0.0/24", "10.20.0.1")
            self.assertIn("第 2 行", str(raised.exception))
            self.assertNotIn("secret-name", str(raised.exception))
            self.assertNotIn("10.99.0.1", str(raised.exception))


if __name__ == "__main__":
    unittest.main()
