#!/usr/bin/env python3
"""收权限后清连接（X10）：判哪些要清（照 tests/revoke_cases.py 那张表）、清的命令、netlink 消息的拼和拆。"""

from __future__ import annotations

import argparse
import contextlib
import errno
import io
import json
import os
import signal
import socket
import struct
import tempfile
import unittest
from pathlib import Path
from unittest import mock

import revoke_cases as cases
from lib import awg_conntrack
from lib.awg_access import clear_conntrack
from lib.awg_policy import PolicyError
from lib.awg_rules import Flow, forward_rules, new_flow_allowed, pickup_allowed, revoked_flows
from lib.server_kit_backup import BackupStore


def flows(rows: tuple) -> list[Flow]:
    return [Flow(*row) for row in rows]


def as_rows(found: list[Flow]) -> set[tuple]:
    return {(f.source, f.destination, f.protocol, f.source_port, f.destination_port) for f in found}


class RevokeTableTests(unittest.TestCase):
    def test_every_row_of_the_table(self) -> None:
        for name, before, peers_before, after, peers_after, gone, existing, expected in cases.ROWS:
            with self.subTest(name):
                table = flows(existing + cases.VPS_OWN)
                self.assertEqual(
                    revoked_flows(before, peers_before, cases.SERVER_IP, cases.NETWORK, table), [],
                    "表写错了：改之前的规则下这些连接本来就该全放行",
                )
                found = revoked_flows(after, peers_after, cases.SERVER_IP, cases.NETWORK, table, set(gone))
                self.assertEqual(as_rows(found), set(expected))

    def test_vps_own_connections_survive_even_when_their_node_is_gone(self) -> None:
        found = revoked_flows(cases.policy(a=cases.restricted()), {"b": cases.B}, cases.SERVER_IP, cases.NETWORK,
                              flows(cases.VPS_OWN), {cases.A, cases.C})
        self.assertEqual(found, [])

    def test_judge_reads_the_same_rules_render_nft_writes(self) -> None:
        policy = cases.policy(block=True, a=cases.restricted(cases.grant("b", "tcp", [22])))
        rules = forward_rules(policy, cases.PEERS, "awg0")
        self.assertEqual([rule.verdict for rule in rules],
                         ["drop", "drop", "accept", "drop", "log", "reject", "reject", "accept"])
        self.assertIn('meta nfproto ipv6 counter drop', rules[0].text)
        self.assertIn('ip saddr != { 10.20.0.10, 10.20.0.11, 10.20.0.12 } counter drop', rules[1].text)
        self.assertIn("ip saddr 10.20.0.10 ip daddr 10.20.0.11 tcp dport { 22 } counter accept", rules[2].text)
        self.assertTrue(new_flow_allowed(rules, cases.A, cases.B, "tcp", 22))
        self.assertFalse(new_flow_allowed(rules, cases.A, cases.B, "udp", 22))
        self.assertFalse(new_flow_allowed(rules, cases.B, cases.C, "udp", 49152))
        self.assertTrue(new_flow_allowed(rules, cases.B, cases.C, "icmp", None))


def resumes(rules: list, source: str, destination: str, source_port: int, destination_port: int) -> bool:
    """条目没了以后，一个没有 SYN 的 TCP 包 source:source_port → destination:destination_port 能不能接上：
    先过 pickup 链（反过来也要放行），再按正方向判。"""
    return (pickup_allowed(rules, source, destination, source_port)
            and new_flow_allowed(rules, source, destination, "tcp", destination_port))


class PickupTests(unittest.TestCase):
    def test_cleared_tcp_flows_cannot_be_resumed_from_either_end(self) -> None:
        """清掉的 TCP 连接，两头谁再发包都接不回来。已撤地址的、改后不在登记里的不算：那台的 peer 已经从 awg0 拿掉
        （停用、删除、换钥匙、restore-sync 都走 awg syncconf），它发不进来，发给它的也出不去；万一还在 awg0 里，
        兜底（X13）把它进来的包和 pickup 里回给它的包都丢掉。"""
        for name, _before, _peers_before, after, peers_after, gone, _existing, expected in cases.ROWS:
            rules = forward_rules(after, peers_after, "awg0")
            unreachable = set(gone) | ({cases.A, cases.B, cases.C} - set(peers_after.values()))
            for source, destination, protocol, sport, dport in expected:
                if protocol != "tcp" or source in unreachable or destination in unreachable:
                    continue
                with self.subTest(name, flow=(source, destination, dport)):
                    self.assertFalse(resumes(rules, source, destination, sport, dport), "发起的那头接回来了")
                    self.assertFalse(resumes(rules, destination, source, dport, sport), "对面那头接回来了")

    def test_fully_open_pairs_still_resume_mid_stream(self) -> None:
        """Z13 直连回落 VPS 时连接从半路进来：两头全通的照常接上。"""
        for policy in (cases.policy(), cases.policy(a=cases.restricted(cases.grant("b")),
                                                    b=cases.restricted(cases.grant("a")))):
            rules = forward_rules(policy, cases.PEERS, "awg0")
            self.assertTrue(resumes(rules, cases.A, cases.B, 40000, 22))
            self.assertTrue(resumes(rules, cases.B, cases.A, 22, 40000))

    def test_pickup_is_the_forward_rules_mirrored(self) -> None:
        """pickup 链一行对一条正向规则（log 和只管 UDP 的不进）：源、目的对调，目的端口换成源端口，accept 换成 return。"""
        from direct_cases import peers_tsv, policy as table_policy
        from lib.awg_policy import parse_peers_text
        from lib.awg_rules import pickup_rules
        peers = parse_peers_text(peers_tsv())
        for block in (False, True):
            rules = forward_rules(table_policy(block), peers, "awg0")
            mirrored = [rule for rule in rules if rule.verdict != "log" and (not rule.protocols or "tcp" in rule.protocols)]
            lines = pickup_rules(rules)
            self.assertEqual(len(lines), len(mirrored))
            for rule, line in zip(mirrored, lines):
                with self.subTest(block=block, rule=rule.text.strip()):
                    words = line.split()
                    self.assertEqual(words[-1], "return" if rule.verdict == "accept" else "drop")
                    self.assertEqual(rule.source is not None, f"daddr {rule.source}" in line)
                    self.assertEqual(rule.destination is not None, f"saddr {rule.destination}" in line)
                    self.assertEqual(rule.ports is not None, "tcp sport" in line)
                    self.assertEqual(rule.outside is not None, f"ip daddr != {{ " in line)
                    self.assertNotIn("dport", line)

    def test_every_listed_direct_pair_resumes_both_ways(self) -> None:
        """名单里的每一对（D11：两个方向全部协议、全部端口都放行）在 pickup 下照常半路接续，Z13 回落 VPS 不受影响。"""
        from direct_cases import EXPECTED, NODES, peers_tsv, policy as table_policy
        from lib.awg_policy import parse_peers_text
        peers = parse_peers_text(peers_tsv())
        for block, pairs in EXPECTED.items():
            rules = forward_rules(table_policy(block), peers, "awg0")
            for pair in pairs:
                first, second = (NODES[name] for name in sorted(pair))
                for port in (22, 50000):
                    with self.subTest(block=block, pair=sorted(pair), port=port):
                        self.assertTrue(resumes(rules, first, second, 40000, port))
                        self.assertTrue(resumes(rules, second, first, port, 40000))
                        self.assertTrue(resumes(rules, second, first, 40000, port))
                        self.assertTrue(resumes(rules, first, second, port, 40000))

    def test_resume_needs_the_answering_end_to_reach_the_caller(self) -> None:
        """代价：回应方够不到发起方的临时端口时，条目丢了（重启、过期）的连接也接不回来。"""
        rules = forward_rules(cases.policy(a=cases.restricted(cases.grant("b", "tcp", [22])), b=cases.restricted()),
                              cases.PEERS, "awg0")
        self.assertTrue(new_flow_allowed(rules, cases.A, cases.B, "tcp", 22))
        self.assertFalse(resumes(rules, cases.A, cases.B, 40000, 22))
        self.assertFalse(resumes(rules, cases.B, cases.A, 22, 40000))
        rules = forward_rules(cases.policy(block=True), cases.PEERS, "awg0")
        self.assertTrue(resumes(rules, cases.A, cases.B, 40000, 22))
        self.assertFalse(resumes(rules, cases.B, cases.A, 22, 50000))

    def test_render_puts_the_jump_first_and_mirrors_the_rules(self) -> None:
        policy = cases.policy(block=True, a=cases.restricted(cases.grant("b", "tcp", [22, 80])))
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            (root / "peers.tsv").write_text("a\t10.20.0.10\nb\t10.20.0.11\n", encoding="utf-8")
            (root / "policy.json").write_text(json.dumps(policy), encoding="utf-8")
            from lib.awg_rules import render_nft
            render_nft(argparse.Namespace(
                active=root / "policy.json", pending=root / "p", peers=root / "peers.tsv", server_ip=cases.SERVER_IP,
                network_cidr=cases.NETWORK, policy=root / "policy.json", iface="awg0", public_ports="51820",
                output=root / "rules.nft"))
            text = (root / "rules.nft").read_text(encoding="utf-8")
        pickup = text[text.index("  chain pickup {"):text.index("  chain forward {")]
        self.assertEqual([line.strip() for line in pickup.splitlines()[1:-2] if not line.strip().startswith("#")], [
            "meta nfproto ipv6 counter drop",
            "ip daddr != { 10.20.0.10, 10.20.0.11 } counter drop",
            "ip saddr 10.20.0.11 ip daddr 10.20.0.10 tcp sport { 22, 80 } counter return",
            "ip daddr 10.20.0.10 counter drop",
            "tcp sport 49152-65535 counter drop",
            "counter return",
        ])
        forward = text[text.index("  chain forward {"):].splitlines()
        self.assertIn("meta nfproto ipv6 counter drop", forward[2])
        self.assertIn("ip saddr != { 10.20.0.10, 10.20.0.11 } counter drop", forward[3])
        self.assertEqual(forward[4].strip(), "ct state established,related counter accept")
        self.assertIn("ct state new tcp flags & (syn | ack) != syn counter jump pickup", forward[5])


def mid(source: str, destination: str, sport: int, dport: int) -> Flow:
    return Flow(source, destination, "tcp", sport, dport, midstream=True)


class MidstreamTests(unittest.TestCase):
    """半路接上的 TCP 条目：原始方向是「谁先发了包」，不一定是谁先连的；两个方向都放行才留。"""

    def judge(self, policy: dict, flows: list[Flow]) -> set[tuple]:
        return as_rows(revoked_flows(policy, cases.PEERS, cases.SERVER_IP, cases.NETWORK, flows))

    def test_entry_picked_up_by_the_answering_end_is_still_revoked(self) -> None:
        # a 连 b:7022，b 一直往 a 推；条目丢过一次，被 b 的包接上，记成 b:7022 → a:40000。然后 a 改成受限、没有授权。
        picked = mid(cases.B, cases.A, 7022, 40000)
        self.assertEqual(self.judge(cases.policy(a=cases.restricted()), [picked]),
                         {(cases.B, cases.A, "tcp", 7022, 40000)})
        # 正常握手建的同样方向的条目（真的是 b 连 a）只看原始方向：b 不受限，留
        handshake = Flow(cases.B, cases.A, "tcp", 7022, 40000)
        self.assertEqual(self.judge(cases.policy(a=cases.restricted()), [handshake]), set())

    def test_partial_ports_and_open_pairs(self) -> None:
        policy = cases.policy(a=cases.restricted(cases.grant("b", "tcp", [22])))
        self.assertEqual(self.judge(policy, [mid(cases.B, cases.A, 22, 40000), mid(cases.A, cases.B, 40000, 22),
                                             mid(cases.B, cases.A, 80, 40000)]),
                         {(cases.B, cases.A, "tcp", 80, 40000)})
        self.assertEqual(self.judge(cases.policy(), [mid(cases.B, cases.A, 50000, 40000),
                                                     mid(cases.A, cases.B, 40000, 50000)]), set())
        # 开着临时端口拦截：不受限的一对里，源端口落在 49152 以上的那头接上的条目两个方向不全通，清
        self.assertEqual(self.judge(cases.policy(block=True), [mid(cases.B, cases.A, 22, 50000)]),
                         {(cases.B, cases.A, "tcp", 22, 50000)})

    def test_what_clear_keeps_pickup_would_let_back_in(self) -> None:
        """清和 pickup 一个判法：留下的半路条目，删了以后两头的包也都接得回来；清掉的，两头都接不回来。"""
        policies = [cases.policy(), cases.policy(block=True), cases.policy(a=cases.restricted()),
                    cases.policy(a=cases.restricted(cases.grant("b", "tcp", [22])), b=cases.restricted())]
        flows = [mid(x, y, sport, dport) for x, y in ((cases.A, cases.B), (cases.B, cases.A))
                 for sport, dport in ((40000, 22), (22, 40000), (50000, 22), (22, 50000))]
        for policy in policies:
            rules = forward_rules(policy, cases.PEERS, "awg0")
            cleared = self.judge(policy, flows)
            for flow in flows:
                row = (flow.source, flow.destination, "tcp", flow.source_port, flow.destination_port)
                back = (resumes(rules, flow.source, flow.destination, flow.source_port, flow.destination_port)
                        and resumes(rules, flow.destination, flow.source, flow.destination_port, flow.source_port))
                with self.subTest(policy=policy, flow=row):
                    self.assertEqual(row not in cleared, back)


class FakeTable:
    def __init__(self, entries: list[Flow], fail_delete: bool = False) -> None:
        self.entries, self.fail_delete, self.deleted = entries, fail_delete, []

    def __enter__(self) -> "FakeTable":
        return self

    def __exit__(self, *_exc: object) -> None:
        return None

    def flows(self) -> list[Flow]:
        return list(self.entries)

    def delete(self, flow: Flow) -> bool:
        if self.fail_delete:
            raise awg_conntrack.ConntrackError("Operation not permitted")
        self.deleted.append(flow)
        return flow.destination_port != 80   # 80 那条装作已经过期


class ClearCommandTests(unittest.TestCase):
    def setUp(self) -> None:
        temporary = tempfile.TemporaryDirectory()
        self.addCleanup(temporary.cleanup)
        self.root = Path(temporary.name)
        (self.root / "peers.tsv").write_text("a\t10.20.0.10\nb\t10.20.0.11\nc\t10.20.0.12\n", encoding="utf-8")
        (self.root / "policy.json").write_text(json.dumps(cases.policy(a=cases.restricted())), encoding="utf-8")
        self.status = self.root / "conntrack-clear.json"

    def run_clear(self, table: FakeTable, gone: list[str] | None = None) -> None:
        args = argparse.Namespace(
            active=self.root / "policy.json", pending=self.root / "pending.json", peers=self.root / "peers.tsv",
            server_ip=cases.SERVER_IP, network_cidr=cases.NETWORK, policy=self.root / "policy.json",
            gone=gone or [], status=self.status,
        )
        with (mock.patch.object(awg_conntrack, "Conntrack", lambda: table),
              mock.patch.object(awg_conntrack, "missing_modules", lambda: []),
              contextlib.redirect_stdout(io.StringIO())):
            clear_conntrack(args)

    def test_deletes_only_revoked_forward_flows_and_records_counts(self) -> None:
        table = FakeTable(flows((cases.flow(cases.A, cases.B, "tcp", 22), cases.flow(cases.A, cases.B, "tcp", 80),
                                 cases.flow(cases.B, cases.A, "tcp", 22), *cases.VPS_OWN)))
        self.run_clear(table)
        self.assertEqual(as_rows(table.deleted), {cases.flow(cases.A, cases.B, "tcp", 22),
                                                  cases.flow(cases.A, cases.B, "tcp", 80)})
        status = json.loads(self.status.read_text(encoding="utf-8"))
        self.assertEqual((status["examined"], status["revoked"], status["cleared"], status["vanished"]),
                         (3 + len(cases.VPS_OWN), 2, 1, 1))
        self.assertEqual((status["error"], status["failures_total"]), ("", 0))

    def test_gone_address_clears_everything_forwarded_through_it(self) -> None:
        table = FakeTable(flows((cases.flow(cases.B, cases.C, "udp", 53), cases.flow(cases.C, cases.B, "tcp", 22))))
        self.run_clear(table, gone=[cases.C])
        self.assertEqual(len(table.deleted), 2)

    def test_midstream_entries_are_judged_both_ways(self) -> None:
        """全局 be_liberal 开不开都一样：内核只给半路接上的条目打 BE_LIBERAL（Lima 6.12 实测，11-19）。"""
        picked = mid(cases.B, cases.A, 7022, 40000)   # policy.json 里 a 受限、没有授权
        table = FakeTable([picked])
        self.run_clear(table)
        self.assertEqual(len(table.deleted), 1)

    def args(self, **changes: object) -> argparse.Namespace:
        values = dict(active=self.root / "policy.json", pending=self.root / "pending.json", peers=self.root / "peers.tsv",
                      server_ip=cases.SERVER_IP, network_cidr=cases.NETWORK, policy=self.root / "policy.json",
                      gone=[], status=self.status)
        values.update(changes)
        return argparse.Namespace(**values)

    def clear_fails(self, args: argparse.Namespace, table: object, pattern: str) -> dict:
        """跑一次清连接，要它失败：记一次失败、error 里有 pattern；回状态文件。"""
        with (mock.patch.object(awg_conntrack, "Conntrack", lambda: table),
              mock.patch.object(awg_conntrack, "missing_modules", lambda: []),
              self.assertRaisesRegex(PolicyError, "累计 1 次"), contextlib.redirect_stdout(io.StringIO())):
            clear_conntrack(args)
        status = json.loads(self.status.read_text(encoding="utf-8"))
        self.assertEqual(status["failures_total"], 1)
        self.assertRegex(status["error"], pattern)
        return status

    def test_unreadable_registry_is_a_failure_and_deletes_nothing(self) -> None:
        """读不到 peers.tsv 不能当成「谁都不在登记里」：那样全网的转发连接都会被清。"""
        table = FakeTable(flows((cases.flow(cases.A, cases.B, "tcp", 22), cases.flow(cases.B, cases.C, "tcp", 22))))
        (self.root / "peers.tsv").unlink()
        self.clear_fails(self.args(), table, "读不到节点登记")
        self.assertEqual(table.deleted, [])

    def test_broken_policy_is_a_failure_and_deletes_nothing(self) -> None:
        table = FakeTable(flows((cases.flow(cases.A, cases.B, "tcp", 22),)))
        for text in ("{坏的", "[]", '{"version": 1, "clients": {"a": {"mode": "什么"}}}'):
            with self.subTest(text=text):
                self.status.unlink(missing_ok=True)
                (self.root / "policy.json").write_text(text, encoding="utf-8")
                self.clear_fails(self.args(), table, ".")
                self.assertEqual(table.deleted, [])

    def test_sigterm_in_the_error_path_is_still_recorded(self) -> None:
        """SIGTERM 落在里层记错误的那几行里（这里用 str() 时抛 Terminated 的异常来模拟）：外层接住，照样写状态文件、
        记一次失败、报 PolicyError；Terminated 本身也是 PolicyError，万一漏到 main() 也只是报一行错、退 1。"""
        from lib import awg_access

        class Interrupted(OSError):
            def __str__(self) -> str:
                raise awg_access.Terminated("收到 SIGTERM（多半是 30 秒的 timeout 到了），没清完")

        def broken(_args: argparse.Namespace, _result: dict) -> None:
            raise Interrupted()

        before = signal.getsignal(signal.SIGTERM)
        with (mock.patch.object(awg_access, "_clear_flows", broken),
              self.assertRaisesRegex(PolicyError, "累计 1 次.*SIGTERM"), contextlib.redirect_stdout(io.StringIO())):
            clear_conntrack(self.args())
        status = json.loads(self.status.read_text(encoding="utf-8"))
        self.assertEqual(status["failures_total"], 1)
        self.assertIn("SIGTERM", status["error"])
        self.assertIs(signal.getsignal(signal.SIGTERM), before)
        self.assertTrue(issubclass(awg_access.Terminated, PolicyError))

    def test_sigterm_from_timeout_is_recorded(self) -> None:
        """amneziawg-setup.sh 用 timeout 30 跑它：被 SIGTERM 打断时照样记一次失败，删到哪算哪。"""
        class SlowTable(FakeTable):
            def flows(self) -> list[Flow]:
                os.kill(os.getpid(), signal.SIGTERM)
                return super().flows()

        before = signal.getsignal(signal.SIGTERM)
        table = SlowTable(flows((cases.flow(cases.A, cases.B, "tcp", 22),)))
        self.clear_fails(self.args(), table, "SIGTERM")
        self.assertEqual(table.deleted, [])
        self.assertIs(signal.getsignal(signal.SIGTERM), before)

    def test_missing_helper_module_is_a_counted_failure(self) -> None:
        args = argparse.Namespace(
            active=self.root / "policy.json", pending=self.root / "pending.json", peers=self.root / "peers.tsv",
            server_ip=cases.SERVER_IP, network_cidr=cases.NETWORK, policy=self.root / "policy.json",
            gone=[], status=self.status,
        )
        real_import = __import__

        def no_helper(name, globals=None, locals=None, fromlist=(), level=0):
            if "awg_conntrack" in name or "awg_conntrack" in (fromlist or ()):
                raise ModuleNotFoundError(f"No module named {name!r}")
            return real_import(name, globals, locals, fromlist, level)

        with (mock.patch("builtins.__import__", no_helper),
              self.assertRaisesRegex(PolicyError, "读不进 awg_conntrack"), contextlib.redirect_stdout(io.StringIO())):
            clear_conntrack(args)
        self.assertEqual(json.loads(self.status.read_text(encoding="utf-8"))["failures_total"], 1)

    def test_not_cleared_records_a_failure_without_touching_netlink_or_the_policy(self) -> None:
        """恢复后规则没装上：不清（照旧规则清没意义），只记一次失败；写回的策略文件坏了也照样记得上。"""
        (self.root / "policy.json").write_text("{坏的", encoding="utf-8")
        args = argparse.Namespace(
            active=self.root / "policy.json", pending=self.root / "pending.json", peers=self.root / "peers.tsv",
            server_ip=cases.SERVER_IP, network_cidr=cases.NETWORK, policy=self.root / "policy.json",
            gone=[], status=self.status, not_cleared="恢复后重装防火墙规则失败，没清连接",
        )

        def no_netlink() -> None:
            raise AssertionError("不该开 netlink")

        with (mock.patch.object(awg_conntrack, "Conntrack", no_netlink),
              mock.patch.object(awg_conntrack, "missing_modules", no_netlink),
              self.assertRaisesRegex(PolicyError, "累计 1 次"), contextlib.redirect_stdout(io.StringIO())):
            clear_conntrack(args)
        status = json.loads(self.status.read_text(encoding="utf-8"))
        self.assertEqual((status["failures_total"], status["examined"], status["error"]),
                         (1, 0, "恢复后重装防火墙规则失败，没清连接"))

    def test_failure_is_reported_and_counted_not_swallowed(self) -> None:
        self.status.write_text(json.dumps({"failures_total": 2}), encoding="utf-8")
        with self.assertRaisesRegex(PolicyError, "累计 3 次"), contextlib.redirect_stdout(io.StringIO()):
            self.run_clear(FakeTable(flows((cases.flow(cases.A, cases.B, "tcp", 22),)), fail_delete=True))
        status = json.loads(self.status.read_text(encoding="utf-8"))
        self.assertEqual((status["failures_total"], status["cleared"]), (3, 0))
        self.assertIn("Operation not permitted", status["error"])

    def test_netlink_unavailable_is_a_counted_failure(self) -> None:
        def broken() -> None:
            raise OSError(93, "Protocol not supported")
        args = argparse.Namespace(
            active=self.root / "policy.json", pending=self.root / "pending.json", peers=self.root / "peers.tsv",
            server_ip=cases.SERVER_IP, network_cidr=cases.NETWORK, policy=self.root / "policy.json",
            gone=[], status=self.status,
        )
        with (mock.patch.object(awg_conntrack, "Conntrack", broken), self.assertRaises(PolicyError),
              mock.patch.object(awg_conntrack, "missing_modules", lambda: []),
              contextlib.redirect_stdout(io.StringIO())):
            clear_conntrack(args)
        self.assertEqual(json.loads(self.status.read_text(encoding="utf-8"))["failures_total"], 1)


    def test_missing_module_sends_no_request_and_counts_a_failure(self) -> None:
        """缺 nf_conntrack_netlink 时一个 netlink 请求都不发（一发内核就自己去加载），记一次失败，规则照样生效。"""
        def must_not_open() -> None:
            raise AssertionError("缺模块还开了 netlink")
        args = argparse.Namespace(
            active=self.root / "policy.json", pending=self.root / "pending.json", peers=self.root / "peers.tsv",
            server_ip=cases.SERVER_IP, network_cidr=cases.NETWORK, policy=self.root / "policy.json",
            gone=[], status=self.status,
        )
        with (mock.patch.object(awg_conntrack, "Conntrack", must_not_open),
              mock.patch.object(awg_conntrack, "missing_modules", lambda: ["nf_conntrack_netlink"]),
              self.assertRaisesRegex(PolicyError, "缺内核模块 nf_conntrack_netlink"),
              contextlib.redirect_stdout(io.StringIO())):
            clear_conntrack(args)
        status = json.loads(self.status.read_text(encoding="utf-8"))
        self.assertEqual((status["failures_total"], status["examined"]), (1, 0))

    def test_module_ready_reads_sys_proc_and_builtin_only(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            (root / "sys/module/nfnetlink").mkdir(parents=True)
            self.assertEqual(awg_conntrack.missing_modules(root), ["nf_conntrack_netlink"])
            (root / "proc").mkdir()
            (root / "proc/modules").write_text("nf_conntrack_netlink 57344 0 - Live 0x0\n", encoding="utf-8")
            self.assertEqual(awg_conntrack.missing_modules(root), [])
            (root / "proc/modules").write_text("", encoding="utf-8")
            builtin = root / "lib/modules" / os.uname().release
            builtin.mkdir(parents=True)
            (builtin / "modules.builtin").write_text(
                "kernel/net/netfilter/nf_conntrack_netlink.ko\n", encoding="utf-8")
            self.assertEqual(awg_conntrack.missing_modules(root), [])

def nested(kind: int, *children: bytes) -> bytes:
    return awg_conntrack.attribute(kind | awg_conntrack.NLA_F_NESTED, b"".join(children))


def ct_message(source: str, destination: str, protocol: int, ports: tuple[int, int] | None, identity: int,
               liberal: tuple[int, int] | None = None) -> bytes:
    """内核 dump 回来的一条 IPCTNL_MSG_CT_NEW 的样子（只带这里读的字段，外加一个不认识的属性）。"""
    a = awg_conntrack.attribute
    proto = [a(awg_conntrack.CTA_PROTO_NUM, bytes([protocol]))]
    if ports:
        proto += [a(awg_conntrack.CTA_PROTO_SRC_PORT, struct.pack("!H", ports[0])),
                  a(awg_conntrack.CTA_PROTO_DST_PORT, struct.pack("!H", ports[1]))]
    original = nested(
        awg_conntrack.CTA_TUPLE_ORIG,
        nested(awg_conntrack.CTA_TUPLE_IP, a(awg_conntrack.CTA_IP_V4_SRC, socket.inet_aton(source)),
               a(awg_conntrack.CTA_IP_V4_DST, socket.inet_aton(destination))),
        nested(awg_conntrack.CTA_TUPLE_PROTO, *proto),
    )
    body = (awg_conntrack.NFGEN.pack(socket.AF_INET, 0, 0) + original + a(3, struct.pack("!I", 8))
            + a(awg_conntrack.CTA_ID, struct.pack("!I", identity)))
    if liberal is not None:   # CTA_PROTOINFO → CTA_PROTOINFO_TCP → 状态、两个方向的 flags（flags、mask 各一字节）
        body += nested(awg_conntrack.CTA_PROTOINFO, nested(
            awg_conntrack.CTA_PROTOINFO_TCP, a(1, b"\x03"),
            a(awg_conntrack.CTA_PROTOINFO_TCP_FLAGS_ORIGINAL, bytes([liberal[0], 0])),
            a(awg_conntrack.CTA_PROTOINFO_TCP_FLAGS_REPLY, bytes([liberal[1], 0]))))
    return awg_conntrack.HEADER.pack(awg_conntrack.HEADER.size + len(body), 0x100, 2, 7, 0) + body


class NetlinkTests(unittest.TestCase):
    def test_dump_message_round_trips_into_a_delete_request(self) -> None:
        data = ct_message("10.20.0.10", "10.20.0.11", 6, (40000, 22), 0xABCD) + ct_message(
            "10.20.0.10", "10.20.0.1", 1, None, 5)
        parsed = [awg_conntrack.parse_flow(body) for _kind, _seq, body in awg_conntrack.messages(data)]
        self.assertEqual(parsed, [Flow("10.20.0.10", "10.20.0.11", "tcp", 40000, 22),
                                  Flow("10.20.0.10", "10.20.0.1", "icmp", None, None)])
        payload = awg_conntrack.delete_payload(parsed[0])
        top = awg_conntrack.attributes(payload)
        self.assertEqual(top[awg_conntrack.CTA_ID], struct.pack("!I", 0xABCD))
        self.assertEqual(awg_conntrack.parse_flow(awg_conntrack.NFGEN.pack(2, 0, 0) + payload), parsed[0])
        request = awg_conntrack.request(awg_conntrack.IPCTNL_MSG_CT_DELETE, 5, 9, payload)
        length, kind, flags, sequence, _ = awg_conntrack.HEADER.unpack_from(request)
        self.assertEqual((length, kind, flags, sequence), (len(request), 0x102, 5, 9))

    def test_midstream_is_both_directions_be_liberal(self) -> None:
        def parse(liberal):
            data = ct_message("10.20.0.11", "10.20.0.10", 6, (7022, 40000), 1, liberal)
            return [awg_conntrack.parse_flow(body) for _k, _s, body in awg_conntrack.messages(data)][0].midstream
        self.assertTrue(parse((0x0C, 0x0C)))     # SACK_PERM | BE_LIBERAL，tcp_new 接半路时两边都这样
        self.assertFalse(parse((0x04, 0x0C)))
        self.assertFalse(parse((0x05, 0x01)))
        self.assertFalse(parse(None))

    def test_truncated_messages_are_refused(self) -> None:
        data = ct_message("10.20.0.10", "10.20.0.11", 17, (1, 2), 1)
        with self.assertRaises(awg_conntrack.ConntrackError):
            list(awg_conntrack.messages(data[:-2]))
        with self.assertRaises(awg_conntrack.ConntrackError):
            awg_conntrack.attributes(b"\x40\x00\x01\x00")


class FakeNetlink:
    """假的 ctnetlink 套接字：每次列表请求按 dumps 里的下一项回，(条目消息, 哪一条带 NLM_F_DUMP_INTR)；
    NLMSG_DONE 里带 done_code（列到一半出错时内核这样回）。删除按 delete_codes 依次回错误码（0 是删了，
    -ENOENT 是已经没了），没给就回 0；delete_codes 里放 bytes 就把它原样当 NLMSG_ERROR 的消息体（过短、坏数据）。"""

    def __init__(self, dumps: list[tuple[list[bytes], int | None]], done_code: int = 0,
                 delete_codes: list[int | bytes] | None = None) -> None:
        self.dumps, self.queue, self.kinds = list(dumps), [], []
        self.done_code, self.delete_codes = done_code, list(delete_codes or [])

    @staticmethod
    def frame(message: bytes, kind: int | None, flags: int, sequence: int) -> bytes:
        length, original_kind, _flags, _sequence, port = awg_conntrack.HEADER.unpack_from(message)
        return awg_conntrack.HEADER.pack(length, original_kind if kind is None else kind, flags, sequence, port) + message[
            awg_conntrack.HEADER.size:]

    def send(self, data: bytes) -> int:
        _length, kind, _flags, sequence, _port = awg_conntrack.HEADER.unpack_from(data)
        self.kinds.append(kind & 0xFF)
        if kind & 0xFF == awg_conntrack.IPCTNL_MSG_CT_GET:
            entries, interrupted_at = self.dumps.pop(0)
            done = awg_conntrack.HEADER.pack(awg_conntrack.HEADER.size + 4, awg_conntrack.NLMSG_DONE, 2, 0, 0) + struct.pack(
                "=i", self.done_code)
            parts = [*entries, done]
            self.queue += [self.frame(part, None, 2 | (awg_conntrack.NLM_F_DUMP_INTR if index == interrupted_at else 0),
                                      sequence) for index, part in enumerate(parts)]
        else:
            code = self.delete_codes.pop(0) if self.delete_codes else 0
            ack = code if isinstance(code, bytes) else struct.pack("=i", code) + data[:awg_conntrack.HEADER.size]
            self.queue.append(awg_conntrack.HEADER.pack(awg_conntrack.HEADER.size + len(ack), awg_conntrack.NLMSG_ERROR,
                                                        0, sequence, 0) + ack)
        return len(data)

    def recv(self, _size: int) -> bytes:
        return self.queue.pop(0)

    def close(self) -> None:
        return None


class DumpInterruptedTests(unittest.TestCase):
    """列表中途表变了（NLM_F_DUMP_INTR）：丢掉这一份从头再列，最多 3 次；都被打断算一次失败、一条不删（主线 11-19）。"""

    ENTRY = ct_message("10.20.0.10", "10.20.0.11", 6, (40000, 22), 1)
    OTHER = ct_message("10.20.0.10", "10.20.0.11", 6, (40001, 80), 2)

    def test_interrupted_dump_is_thrown_away_and_listed_again(self) -> None:
        for interrupted_at in (0, 1, 2):   # 打在第一条、中间、NLMSG_DONE 上都算
            with self.subTest(interrupted_at=interrupted_at):
                fake = FakeNetlink([([self.ENTRY, self.OTHER], interrupted_at), ([self.ENTRY], None)])
                flows = awg_conntrack.Conntrack(sock=fake).flows()
                self.assertEqual(flows, [Flow("10.20.0.10", "10.20.0.11", "tcp", 40000, 22)])
                self.assertEqual(fake.kinds, [awg_conntrack.IPCTNL_MSG_CT_GET] * 2)

    def test_three_interrupted_dumps_is_an_error(self) -> None:
        fake = FakeNetlink([([self.ENTRY], 0)] * 4)
        with self.assertRaisesRegex(awg_conntrack.ConntrackError, "NLM_F_DUMP_INTR"):
            awg_conntrack.Conntrack(sock=fake).flows()
        self.assertEqual(fake.kinds, [awg_conntrack.IPCTNL_MSG_CT_GET] * 3)


class NetlinkErrorTests(unittest.TestCase):
    """netlink 的各种回法：删除回 ENOENT 是「已经没了」、回别的错要报；DONE 里带错误码、过短的错误消息、坏数据都报
    ConntrackError，不许漏成 struct.error（main() 接不住，状态文件不写、失败不计）。"""

    ENTRY = ct_message("10.20.0.10", "10.20.0.11", 6, (40000, 22), 1)
    FLOW = Flow("10.20.0.10", "10.20.0.11", "tcp", 40000, 22)

    def table(self, **options: object) -> awg_conntrack.Conntrack:
        return awg_conntrack.Conntrack(sock=FakeNetlink([([self.ENTRY], None)], **options))

    def test_delete_enoent_means_already_gone_and_other_errors_raise(self) -> None:
        table = self.table(delete_codes=[0, -errno.ENOENT, -errno.EPERM])
        flow = table.flows()[0]
        self.assertTrue(table.delete(flow))
        self.assertFalse(table.delete(flow))
        with self.assertRaisesRegex(awg_conntrack.ConntrackError, "删不掉"):
            table.delete(flow)

    def test_error_in_done_is_a_failed_dump(self) -> None:
        with self.assertRaisesRegex(awg_conntrack.ConntrackError, "中途出错"):
            self.table(done_code=-errno.EBUSY).flows()

    def test_short_error_messages_raise_conntrack_error(self) -> None:
        table = self.table(delete_codes=[b"\x01\x02"])
        flow = table.flows()[0]
        with self.assertRaisesRegex(awg_conntrack.ConntrackError, "过短"):
            table.delete(flow)
        short = awg_conntrack.HEADER.pack(awg_conntrack.HEADER.size + 2, awg_conntrack.NLMSG_ERROR, 0, 7, 0) + b"\0\0"
        with self.assertRaisesRegex(awg_conntrack.ConntrackError, "过短"):
            awg_conntrack.Conntrack(sock=FakeNetlink([([self.ENTRY, short], None)])).flows()

    def test_garbage_in_a_dump_raises_conntrack_error(self) -> None:
        body = awg_conntrack.NFGEN.pack(2, 0, 0) + b"\x02\x00\x01\x80"   # 属性长度 2，比属性头还短
        garbage = awg_conntrack.HEADER.pack(awg_conntrack.HEADER.size + len(body), 0x100, 2, 7, 0) + body
        with self.assertRaises(awg_conntrack.ConntrackError):
            awg_conntrack.Conntrack(sock=FakeNetlink([([garbage], None)])).flows()

    def test_clear_counts_vanished_and_records_delete_errors(self) -> None:
        clear = DumpInterruptedClearTests()
        clear.setUp()
        try:
            clear.run_clear(awg_conntrack.Conntrack(sock=FakeNetlink([([self.ENTRY], None)], delete_codes=[-errno.ENOENT])))
            status = json.loads(clear.status.read_text(encoding="utf-8"))
            self.assertEqual((status["cleared"], status["vanished"], status["error"]), (0, 1, ""))
            with self.assertRaisesRegex(PolicyError, "累计 1 次"):
                clear.run_clear(awg_conntrack.Conntrack(sock=FakeNetlink([([self.ENTRY], None)],
                                                                         delete_codes=[-errno.EPERM])))
            self.assertIn("删不掉", json.loads(clear.status.read_text(encoding="utf-8"))["error"])
        finally:
            clear.doCleanups()


class DumpInterruptedClearTests(unittest.TestCase):
    """清连接那一步：一直被打断时记失败、写明原因、一条不删；打断一次以后照常清。"""

    setUp = ClearCommandTests.setUp
    run_clear = ClearCommandTests.run_clear

    def test_always_interrupted_records_failure_and_deletes_nothing(self) -> None:
        fake = FakeNetlink([([DumpInterruptedTests.ENTRY], 0)] * 3)
        with self.assertRaisesRegex(PolicyError, "累计 1 次"):
            self.run_clear(awg_conntrack.Conntrack(sock=fake))
        self.assertNotIn(awg_conntrack.IPCTNL_MSG_CT_DELETE, fake.kinds)
        status = json.loads(self.status.read_text(encoding="utf-8"))
        self.assertEqual((status["failures_total"], status["cleared"]), (1, 0))
        self.assertIn("NLM_F_DUMP_INTR", status["error"])

    def test_interrupted_once_then_cleared(self) -> None:
        fake = FakeNetlink([([DumpInterruptedTests.ENTRY], 0), ([DumpInterruptedTests.ENTRY], None)])
        self.run_clear(awg_conntrack.Conntrack(sock=fake))   # a 受限、没有授权：a → b:22 要清
        self.assertEqual(fake.kinds, [awg_conntrack.IPCTNL_MSG_CT_GET] * 2 + [awg_conntrack.IPCTNL_MSG_CT_DELETE])
        status = json.loads(self.status.read_text(encoding="utf-8"))
        self.assertEqual((status["cleared"], status["error"], status["failures_total"]), (1, "", 0))


class NoScheduler:
    def schedule(self, _seconds: int) -> None:
        return None

    def cancel(self) -> None:
        return None


class RestoreTests(unittest.TestCase):
    """备份恢复、回滚也是改权限（主线 11-19）：真的备份模块写回策略，再用清连接的同一个判法看恢复后的策略要清哪些。
    恢复成宽的、窄 → 宽的回滚一条不清；恢复成窄的、宽 → 窄的回滚清掉窄策略不放行的。manager 什么时候调重装和清，
    见 tests/test_backup_awg_sync.sh。"""

    PASSPHRASE = "测试恢复口令-长度超过十六个字符"
    WIDE = cases.policy()
    NARROW = cases.policy(a=cases.restricted(cases.grant("b", "tcp", [22])))
    EXISTING = (cases.flow(cases.A, cases.B, "tcp", 22), cases.flow(cases.A, cases.B, "tcp", 80),
                cases.flow(cases.A, cases.C, "udp", 53), cases.flow(cases.B, cases.A, "tcp", 22))
    NARROWED = {cases.flow(cases.A, cases.B, "tcp", 80), cases.flow(cases.A, cases.C, "udp", 53)}

    def setUp(self) -> None:
        temporary = tempfile.TemporaryDirectory()
        self.addCleanup(temporary.cleanup)
        self.root = Path(temporary.name)
        self.policy_path = self.root / "etc/server-kit/awg-access.json"
        self.policy_path.parent.mkdir(parents=True)
        (self.root / "etc/server-kit/ports.conf").write_text("SSH_PUBLIC_PORT=62222\n", encoding="utf-8")
        self.store = BackupStore(self.root / "backups", self.root, scheduler=NoScheduler(), writes_enabled=True)

    def write(self, policy: dict) -> None:
        self.policy_path.write_text(json.dumps(policy), encoding="utf-8")

    def backup_of(self, policy: dict) -> str:
        self.write(policy)
        return str(self.store.create(self.PASSPHRASE)["backup_id"])

    def live(self, policy: dict) -> list[Flow]:
        """这份策略生效时还在的连接：改之前就在、这份策略也放行的。"""
        table = flows(self.EXISTING)
        revoked = revoked_flows(policy, cases.PEERS, cases.SERVER_IP, cases.NETWORK, table)
        return [flow for flow in table if flow not in revoked]

    def to_clear(self, live: list[Flow]) -> set[tuple]:
        restored = json.loads(self.policy_path.read_text(encoding="utf-8"))
        return as_rows(revoked_flows(restored, cases.PEERS, cases.SERVER_IP, cases.NETWORK, live))

    def test_restoring_wide_clears_nothing_and_rolling_back_to_narrow_clears(self) -> None:
        wide = self.backup_of(self.WIDE)
        self.write(self.NARROW)
        self.store.apply_restore(wide, self.PASSPHRASE)
        self.assertTrue(self.store.restore_touches_awg())
        self.assertEqual(self.to_clear(self.live(self.NARROW)), set())
        self.store.rollback_restore()                 # 宽 → 窄的回滚也是收窄
        self.assertEqual(self.to_clear(self.live(self.WIDE)), self.NARROWED)

    def test_restoring_narrow_clears_and_rolling_back_to_wide_clears_nothing(self) -> None:
        narrow = self.backup_of(self.NARROW)
        self.write(self.WIDE)
        self.store.apply_restore(narrow, self.PASSPHRASE)
        self.assertTrue(self.store.restore_touches_awg())
        self.assertEqual(self.to_clear(self.live(self.WIDE)), self.NARROWED)
        self.store.rollback_restore()
        self.assertEqual(self.to_clear(self.live(self.NARROW)), set())

    def test_clear_status_is_not_backed_up(self) -> None:
        """conntrack-clear.json 是运行记录：不进备份，恢复不把失败计数写回旧值，也不因为它算「改到了 AWG」。"""
        status = self.root / "etc/amneziawg/conntrack-clear.json"
        status.parent.mkdir(parents=True)
        status.write_text(json.dumps({"failures_total": 0}), encoding="utf-8")
        backup = self.backup_of(self.NARROW)
        status.write_text(json.dumps({"failures_total": 5}), encoding="utf-8")
        with self.assertRaisesRegex(Exception, "没有可在线恢复的配置差异"):
            self.store.apply_restore(backup, self.PASSPHRASE)
        self.assertEqual(json.loads(status.read_text(encoding="utf-8")), {"failures_total": 5})

    def test_restore_not_touching_awg_is_told_apart(self) -> None:
        backup = self.backup_of(self.NARROW)
        (self.root / "etc/server-kit/ports.conf").write_text("SSH_PUBLIC_PORT=63333\n", encoding="utf-8")
        self.assertFalse(self.store.restore_touches_awg())   # 没有待确认的事务
        self.store.apply_restore(backup, self.PASSPHRASE)
        self.assertFalse(self.store.restore_touches_awg())   # 只改回了 ports.conf
        self.store.rollback_restore()
        (self.root / "etc/amneziawg").mkdir()
        (self.root / "etc/amneziawg/peers.tsv").write_text("a\t10.20.0.10\n", encoding="utf-8")
        (self.root / "etc/amneziawg/peer-credentials.tsv").write_text(f"a\tx\ty\tclient\n", encoding="utf-8")
        with_peers = str(self.store.create(self.PASSPHRASE)["backup_id"])
        (self.root / "etc/amneziawg/peers.tsv").write_text("a\t10.20.0.10\nb\t10.20.0.11\n", encoding="utf-8")
        self.store.apply_restore(with_peers, self.PASSPHRASE)
        self.assertTrue(self.store.restore_touches_awg())    # 改回了节点登记


if __name__ == "__main__":
    unittest.main()
