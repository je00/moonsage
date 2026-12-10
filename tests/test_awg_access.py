#!/usr/bin/env python3
"""验证普通 AWG 节点默认互通，并仅在显式受限后生成拦截规则。"""

from __future__ import annotations

import argparse
import json
import tempfile
import unittest
from pathlib import Path

from direct_cases import EXPECTED, NODES, ROWS, policy as case_policy
from lib.awg_access import change, commit, forget
from lib.awg_policy import PolicyError, normalize_policy, parse_peers_text
from lib.awg_rules import direct_pairs, forward_rules, full_forward, new_flow_allowed, render_nft
from lib.awg_scope import _rule_intervals, _split, forward_scope


class AwgAccessFixture:
    def setUp(self) -> None:
        self.temporary = tempfile.TemporaryDirectory()
        self.addCleanup(self.temporary.cleanup)
        self.root = Path(self.temporary.name)
        self.active = self.root / "awg-access.json"
        self.pending = self.root / "awg-access.pending.json"
        self.peers = self.root / "peers.tsv"
        self.output = self.root / "rules.nft"
        self.peers.write_text(
            "desk\t10.20.0.10\nphone\t10.20.0.11\n",
            encoding="utf-8",
        )

    def common(self, **values: object) -> argparse.Namespace:
        return argparse.Namespace(
            active=self.active,
            pending=self.pending,
            peers=self.peers,
            server_ip="10.20.0.1",
            network_cidr="10.20.0.0/24",
            **values,
        )

    def render(self, policy: dict) -> str:
        self.active.write_text(json.dumps(policy), encoding="utf-8")
        render_nft(self.common(
            policy=self.active,
            iface="awg0",
            public_ports="52114,1848,8443",
            output=self.output,
        ))
        return self.output.read_text(encoding="utf-8")



class AwgAccessTests(AwgAccessFixture, unittest.TestCase):
    def test_missing_policy_keeps_all_nodes_and_ports_unrestricted(self) -> None:
        rendered = self.render({"version": 1, "clients": {}})
        self.assertIn('iifname "awg0" oifname "awg0" counter accept', rendered)
        self.assertNotIn("限制 desk", rendered)
        self.assertNotIn("限制 phone", rendered)

    def test_restricted_node_allows_saved_ports_then_drops_other_access(self) -> None:
        rendered = self.render({"version": 1, "clients": {
            "desk": {"mode": "restricted", "allow": [
                {"target": "phone", "ip": "10.20.0.99", "ports": [22, 443], "network": "tcp"},
                {"target": "vps", "ip": "192.0.2.1", "ports": [9080], "network": "tcp"},
            ]},
        }})
        self.assertIn("ip saddr 10.20.0.10 ip daddr 10.20.0.11 tcp dport { 22, 443 }", rendered)
        self.assertIn("ip saddr 10.20.0.10 ip daddr 10.20.0.1 tcp dport { 9080 }", rendered)
        self.assertIn('ip saddr 10.20.0.10 counter drop comment "server-kit 限制 desk 横向访问"', rendered)
        self.assertIn('ip daddr 10.20.0.1 counter drop comment "server-kit 限制 desk 访问 VPS"', rendered)
        self.assertLess(
            rendered.index("ct state established,related counter accept"),
            rendered.index('comment "server-kit 限制 desk 访问 VPS"'),
        )

    def test_every_node_may_ping_the_vps_even_when_restricted(self) -> None:
        """客户端的探测口（docs/client/客户端设计.md 5.1、11 节第 2 问）：受限节点（含等首次握手的）也能 ping
        10.20.0.1，只放 ICMP echo，别的照旧拦；放行排在各节点的 drop 之前，不然拦在前面就白放。"""
        rendered = self.render({"version": 1, "clients": {"desk": {"mode": "restricted", "allow": []}}})
        probe = ('iifname "awg0" ip daddr 10.20.0.1 icmp type echo-request counter accept '
                 'comment "server-kit 客户端探测口"')
        self.assertEqual(rendered.count(probe), 1)
        self.assertLess(rendered.index(probe), rendered.index('comment "server-kit 限制 desk 访问 VPS"'))
        input_chain = rendered[rendered.index("chain input"):rendered.index("chain forward")]
        self.assertIn(probe, input_chain)
        self.assertNotIn("icmp", rendered[rendered.index("chain forward"):])
        # 上报口（主会话 11-16 定 TCP 9081）同样放行，也在 drop 前；只此两样
        report = ('iifname "awg0" ip daddr 10.20.0.1 tcp dport 9081 counter accept '
                  'comment "server-kit 客户端上报口"')
        self.assertEqual(rendered.count(report), 1)
        self.assertLess(rendered.index(report), rendered.index('comment "server-kit 限制 desk 访问 VPS"'))
        self.assertIn(report, input_chain)
        before_drop = input_chain[:input_chain.index('comment "server-kit 限制 desk 访问 VPS"')]
        self.assertEqual(sorted(line.strip() for line in before_drop.splitlines() if "accept" in line and "daddr 10.20.0.1" in line),
                         sorted([probe, report]))
        # 没有受限节点时也写着（策略本来就放行，写着无害、规则稳定）
        self.assertIn(probe, self.render({"version": 1, "clients": {}}))

    def test_unrestricted_mode_ignores_saved_allow_list(self) -> None:
        rendered = self.render({"version": 1, "clients": {
            "desk": {"mode": "unrestricted", "allow": [
                {"target": "phone", "ip": "10.20.0.11", "ports": [22], "network": "tcp"},
            ]},
        }})
        self.assertNotIn("desk -> phone", rendered)
        self.assertNotIn("限制 desk", rendered)

    def test_policy_changes_are_pending_until_commit(self) -> None:
        change(self.common(operation="allow", client="desk", arguments=["phone", "22,443", "tcp"]))
        self.assertFalse(self.active.exists())
        pending = json.loads(self.pending.read_text(encoding="utf-8"))
        self.assertEqual(pending["clients"]["desk"]["mode"], "unrestricted")
        change(self.common(operation="mode", client="desk", arguments=["restricted"]))
        commit(self.common())
        active = json.loads(self.active.read_text(encoding="utf-8"))
        self.assertEqual(active["clients"]["desk"]["mode"], "restricted")
        self.assertFalse(self.pending.exists())

    def test_all_nodes_can_use_specific_ports(self) -> None:
        change(self.common(operation="allow", client="desk", arguments=["all", "22,443", "tcp"]))
        change(self.common(operation="mode", client="desk", arguments=["restricted"]))
        commit(self.common())
        active = json.loads(self.active.read_text(encoding="utf-8"))
        self.assertEqual(active["clients"]["desk"]["mode"], "restricted")
        self.assertEqual(active["clients"]["desk"]["allow"], [{
            "target": "all", "ip": "10.20.0.0/24", "ports": [22, 443],
            "network": "tcp",
        }])
        rendered = self.render(active)
        self.assertEqual(rendered.count("ip daddr 10.20.0.0/24 tcp dport { 22, 443 }"), 2)

    def test_same_target_rules_append_and_can_be_deleted_exactly(self) -> None:
        change(self.common(operation="allow", client="desk", arguments=["phone", "22", "tcp"]))
        change(self.common(operation="allow", client="desk", arguments=["phone", "53", "udp"]))
        change(self.common(operation="deny", client="desk", arguments=["phone", "22", "tcp"]))
        commit(self.common())
        active = json.loads(self.active.read_text(encoding="utf-8"))
        self.assertEqual(active["clients"]["desk"]["allow"], [{
            "target": "phone", "ip": "10.20.0.11", "ports": [53],
            "network": "udp",
        }])

    def test_specific_node_can_use_all_ports(self) -> None:
        change(self.common(operation="allow", client="desk", arguments=["phone"]))
        change(self.common(operation="mode", client="desk", arguments=["restricted"]))
        commit(self.common())
        rendered = self.render(json.loads(self.active.read_text(encoding="utf-8")))
        self.assertIn("ip daddr 10.20.0.11 counter accept", rendered)
        self.assertNotIn("desk -> phone\" tcp dport", rendered)

    def test_self_target_is_rejected(self) -> None:
        with self.assertRaisesRegex(PolicyError, "自身"):
            change(self.common(operation="allow", client="desk", arguments=["desk", "22", "tcp"]))

    def test_range_round_trip_duplicate_detection_and_exact_delete(self) -> None:
        change(self.common(operation="allow", client="desk", arguments=["phone", "22,8000-8003,8002-8005", "tcp"]))
        with self.assertRaises(PolicyError):
            change(self.common(operation="allow", client="desk", arguments=["phone", "8000-8005,22", "tcp"]))
        change(self.common(operation="allow", client="desk", arguments=["phone", "53", "udp"]))
        change(self.common(operation="mode", client="desk", arguments=["restricted"]))
        commit(self.common())
        policy = json.loads(self.active.read_text())
        tcp = next(item for item in policy["clients"]["desk"]["allow"] if item["network"] == "tcp")
        self.assertEqual(tcp["ports"], [22, *range(8000, 8006)])
        rendered = self.render(policy)
        self.assertIn("tcp dport { 22, 8000-8005 }", rendered)
        change(self.common(operation="deny", client="desk", arguments=["phone", "22,8000-8005", "tcp"]))
        remaining = json.loads(self.pending.read_text())["clients"]["desk"]["allow"]
        self.assertEqual([item["network"] for item in remaining], ["udp"])

    def test_bad_range_does_not_write_pending_policy(self) -> None:
        for ports in ("8005-8000", "65535-65536", "22-", ""):
            with self.subTest(ports=ports), self.assertRaises(PolicyError):
                change(self.common(operation="allow", client="desk", arguments=["phone", ports, "tcp"]))
        self.assertFalse(self.pending.exists())

    def test_forget_makes_reused_name_default_to_unrestricted(self) -> None:
        self.active.write_text(json.dumps({"version": 1, "clients": {
            "desk": {"mode": "restricted", "allow": []},
            "phone": {"mode": "restricted", "allow": [{
                "target": "desk", "ip": "10.20.0.10", "ports": [22],
                "network": "tcp",
            }]},
        }}), encoding="utf-8")
        forget(self.common(client="desk"))
        commit(self.common())
        active = json.loads(self.active.read_text(encoding="utf-8"))
        self.assertNotIn("desk", active["clients"])
        self.assertEqual(active["clients"]["phone"]["allow"], [])



class PeerPortsTests(AwgAccessFixture, unittest.TestCase):
    """节点互访临时端口拦截：开关进访问策略，开启时 forward 链多两条规则，状态只读。"""

    def test_switch_adds_rules_after_node_grants_and_before_general_accept(self) -> None:
        rendered = self.render({"version": 1, "peer_ephemeral_block": True, "clients": {
            "desk": {"mode": "restricted", "allow": [
                {"target": "phone", "ip": "10.20.0.11", "ports": [55000], "network": "tcp"},
            ]},
        }})
        reject = rendered.index('tcp dport 49152-65535 counter reject with tcp reset comment "server-kit 节点互访不放行临时端口"')
        udp = rendered.index('udp dport 49152-65535 counter reject with icmpx type admin-prohibited comment "server-kit 节点互访不放行临时端口"')
        log = rendered.index('log prefix "server-kit-peer-ports: " level info')
        grant = rendered.index('ip daddr 10.20.0.11 tcp dport { 55000 } counter accept')
        drop = rendered.index("限制 desk 横向访问")
        general = rendered.index('counter accept comment "server-kit AWG 普通节点互访"')
        # 受限节点明确授权的高位端口照样放行；拦截在普通节点互访放行之前
        self.assertLess(grant, drop)
        self.assertLess(drop, log)
        self.assertLess(log, reject)
        self.assertLess(reject, udp)
        self.assertLess(udp, general)
        self.assertIn(
            'iifname "awg0" oifname "awg0" ct state new meta l4proto { tcp, udp } th dport 49152-65535 ', rendered,
        )
        self.assertIn("limit rate 6/minute burst 6 packets", rendered)

    def test_switch_off_or_missing_renders_no_block(self) -> None:
        for policy in ({"version": 1, "clients": {}}, {"version": 1, "peer_ephemeral_block": False, "clients": {}}):
            with self.subTest(policy=policy):
                rendered = self.render(policy)
                self.assertNotIn("节点互访不放行临时端口", rendered)
                self.assertNotIn("server-kit-peer-ports", rendered)

    def test_switch_must_be_boolean(self) -> None:
        for value in ("true", 1, None):
            with self.subTest(value=value), self.assertRaisesRegex(PolicyError, "开关必须是"):
                self.render({"version": 1, "peer_ephemeral_block": value, "clients": {}})

    def test_set_peer_ports_writes_pending_keeps_clients_and_refuses_no_change(self) -> None:
        from lib.awg_access import set_peer_ports

        clients = {"desk": {"mode": "restricted", "allow": []}}
        self.active.write_text(json.dumps({"version": 1, "clients": clients}), encoding="utf-8")
        with self.assertRaisesRegex(PolicyError, "已经是关闭状态"):
            set_peer_ports(self.common(state="off"))
        self.assertFalse(self.pending.exists())
        set_peer_ports(self.common(state="on"))
        pending = json.loads(self.pending.read_text(encoding="utf-8"))
        self.assertIs(pending["peer_ephemeral_block"], True)
        self.assertEqual(pending["clients"], clients)
        # 提交前活动策略不变；提交后再开会被拒
        self.assertNotIn("peer_ephemeral_block", json.loads(self.active.read_text(encoding="utf-8")))
        commit(self.common())
        with self.assertRaisesRegex(PolicyError, "已经是开启状态"):
            set_peer_ports(self.common(state="on"))
        set_peer_ports(self.common(state="off"))
        self.assertIs(json.loads(self.pending.read_text(encoding="utf-8"))["peer_ephemeral_block"], False)

    def test_switch_survives_other_policy_writes(self) -> None:
        from lib.awg_access import set_peer_ports

        set_peer_ports(self.common(state="on"))
        commit(self.common())
        change(self.common(operation="mode", client="desk", arguments=["restricted"]))
        forget(self.common(client="phone"))
        commit(self.common())
        policy = json.loads(self.active.read_text(encoding="utf-8"))
        self.assertIs(policy["peer_ephemeral_block"], True)
        self.assertEqual(policy["clients"]["desk"]["mode"], "restricted")
        self.assertIn("节点互访不放行临时端口", self.render(policy))

    def _status(self, nft: tuple[int, str, str], journal: tuple[int, str]) -> dict:
        import io
        import subprocess
        from contextlib import redirect_stdout
        from unittest import mock

        from lib import awg_access

        def fake_run(command: list[str]) -> subprocess.CompletedProcess[str]:
            if command[0] == "nft":
                return subprocess.CompletedProcess(command, nft[0], nft[1], nft[2])
            self.assertEqual(command[0], "journalctl")
            return subprocess.CompletedProcess(command, journal[0], journal[1], "")

        output = io.StringIO()
        with mock.patch.object(awg_access, "_run", fake_run), redirect_stdout(output):
            awg_access.peer_ports_status(self.common())
        return json.loads(output.getvalue())

    def test_status_reports_switch_live_rule_counter_and_recent_blocks(self) -> None:
        self.active.write_text(json.dumps({"version": 1, "peer_ephemeral_block": True, "clients": {}}), encoding="utf-8")
        nft = json.dumps({"nftables": [
            {"metainfo": {"json_schema_version": 1}},
            {"rule": {"comment": "server-kit AWG 普通节点互访", "expr": [{"counter": {"packets": 9, "bytes": 1}}]}},
            {"rule": {"comment": "server-kit 节点互访不放行临时端口",
                      "expr": [{"match": {}}, {"counter": {"packets": 30, "bytes": 1800}}, {"reject": None}]}},
            {"rule": {"comment": "server-kit 节点互访不放行临时端口",
                      "expr": [{"match": {}}, {"counter": {"packets": 7, "bytes": 420}}, {"reject": None}]}},
        ]})
        lines = [
            {"__REALTIME_TIMESTAMP": "1762852360000000", "MESSAGE":
             "server-kit-peer-ports: IN=awg0 OUT=awg0 MAC= SRC=10.20.0.11 DST=10.20.0.10 LEN=60 TOS=0x00 "
             "PREC=0x00 TTL=63 ID=1 DF PROTO=TCP SPT=54336 DPT=54063 WINDOW=64240 RES=0x00 SYN URGP=0"},
            {"__REALTIME_TIMESTAMP": "1762852350000000", "MESSAGE":
             "server-kit-peer-ports: IN=awg0 OUT=awg0 SRC=10.20.0.77 DST=10.20.0.11 LEN=40 PROTO=UDP SPT=1 DPT=56871 LEN=20"},
            {"__REALTIME_TIMESTAMP": "1762852340000000", "MESSAGE": "something else SRC=1.1.1.1"},
            {"__REALTIME_TIMESTAMP": "bad", "MESSAGE": "server-kit-peer-ports: SRC=10.20.0.11 DST=10.20.0.10 DPT=60000"},
        ]
        status = self._status((0, nft, ""), (0, "\n".join(json.dumps(line) for line in lines) + "\nnot json\n"))
        self.assertEqual(status["error"], "")
        self.assertIs(status["enabled"], True)
        self.assertIs(status["active"], True)
        self.assertEqual(status["blocked"], 37)
        self.assertIs(status["pending"], False)
        self.assertEqual(status["range"], [49152, 65535])
        self.assertEqual(status["recent"], [
            {"at": "2025-11-11T09:12:40Z", "source": "10.20.0.11", "source_name": "phone",
             "target": "10.20.0.10", "target_name": "desk", "protocol": "TCP", "port": 54063},
            {"at": "2025-11-11T09:12:30Z", "source": "10.20.0.77", "source_name": "",
             "target": "10.20.0.11", "target_name": "phone", "protocol": "UDP", "port": 56871},
        ])

    def test_status_without_rule_table_or_logs(self) -> None:
        # 没有策略文件：关闭；表不存在：确实没有规则；journalctl 无匹配返回 1
        status = self._status((1, "", "Error: No such file or directory"), (1, ""))
        self.assertEqual((status["enabled"], status["active"], status["blocked"], status["recent"], status["error"]),
                         (False, False, None, [], ""))
        self.pending.write_text("{}", encoding="utf-8")
        # journalctl 出错也返回 1，但会报错：不能当成“没有记录”
        status = self._status((1, "", "Operation not permitted"), (1, ""))
        self.assertEqual(status["recent"], [])
        import subprocess
        from unittest import mock
        from lib import awg_access
        with mock.patch.object(awg_access, "_run", return_value=subprocess.CompletedProcess([], 1, "", "Failed to open journal")):
            self.assertIsNone(awg_access.recent_peer_ports_blocks({}))
        status = self._status((1, "", "Operation not permitted"), (2, ""))
        self.assertIs(status["pending"], True)
        self.assertIsNone(status["active"])
        self.assertIn("读不到 VPS 防火墙规则", status["error"])
        self.assertIn("读不到内核日志", status["error"])


class DirectPairsTests(unittest.TestCase):
    """D11（方案 A1）：A→B 全通，当且仅当 A 是 unrestricted 且临时端口拦截关着，或者 A 是 restricted 且有一条
    network=all 的授权覆盖 B；名单只放两个方向都全通的一对。和 render_nft 读同一份策略、同一份登记。"""

    def pairs(self, value: dict, peers: dict | None = None) -> set:
        return direct_pairs(normalize_policy(json.loads(json.dumps(value))), NODES if peers is None else peers)

    def test_every_row_of_the_table(self) -> None:
        for block in (False, True):
            pairs = self.pairs(case_policy(block))
            for why, pair, off, on in ROWS:
                with self.subTest(why=why, block=block):
                    self.assertEqual(frozenset(pair) in pairs, on if block else off)
            with self.subTest(block=block):
                self.assertEqual(pairs, set(EXPECTED[block]))

    def test_one_way_full_is_not_enough(self) -> None:
        """单向全通（re→rf）在出向表里，名单里没有；unrestricted 开拦截时出向一条都不剩。"""
        value = normalize_policy(case_policy(False))
        self.assertIn(("re", "rf"), full_forward(value, NODES))
        self.assertNotIn(("rf", "re"), full_forward(value, NODES))
        blocked = full_forward(normalize_policy(case_policy(True)), NODES)
        self.assertFalse({pair for pair in blocked if pair[0] in {"ua", "ub", "ui"}})

    def test_missing_policy_is_everyone_unrestricted(self) -> None:
        peers = {"a": "10.20.0.2", "b": "10.20.0.3", "c": "10.20.0.4"}
        self.assertEqual(self.pairs({"version": 1, "clients": {}}, peers),
                         {frozenset(("a", "b")), frozenset(("a", "c")), frozenset(("b", "c"))})
        self.assertEqual(self.pairs({"version": 1, "clients": {}, "peer_ephemeral_block": True}, peers), set())

    def test_only_nodes_in_the_enabled_registry(self) -> None:
        """停用的节点不在 peers.tsv：策略里给它的授权、它自己的策略都不算，nft 也不生成。"""
        peers = {"a": "10.20.0.2", "b": "10.20.0.3"}
        value = {"version": 1, "peer_ephemeral_block": True, "clients": {
            "a": {"mode": "restricted", "allow": [{"target": "off", "ip": "10.20.0.9", "ports": [], "network": "all"},
                                                  {"target": "b", "ip": "10.20.0.3", "ports": [], "network": "all"}]},
            "b": {"mode": "restricted", "allow": [{"target": "a", "ip": "10.20.0.2", "ports": [], "network": "all"}]},
            "off": {"mode": "restricted", "allow": [{"target": "a", "ip": "10.20.0.2", "ports": [], "network": "all"}]},
        }}
        self.assertEqual(self.pairs(value, peers), {frozenset(("a", "b"))})

    def test_vps_grant_is_not_a_peer_grant(self) -> None:
        peers = {"a": "10.20.0.2", "b": "10.20.0.3"}
        value = {"version": 1, "clients": {
            "a": {"mode": "restricted", "allow": [{"target": "vps", "ip": "10.20.0.1", "ports": [], "network": "all"}]}}}
        self.assertEqual(self.pairs(value, peers), set())

    def test_a_shared_address_is_never_listed(self) -> None:
        """两个名字同一个地址：nft 按地址匹配，分不清是谁的规则，这两台都不进名单。"""
        peers = parse_peers_text("a\t10.20.0.2\ntwin1\t10.20.0.3\ntwin2\t10.20.0.3\nb\t10.20.0.4\n")
        self.assertEqual(self.pairs({"version": 1, "clients": {}}, peers), {frozenset(("a", "b"))})

    def test_peers_text_is_read_like_the_registry_render_nft_gets(self) -> None:
        self.assertEqual(parse_peers_text("a\t10.20.0.2\nbad name\t10.20.0.3\nc\tnope\nd\t10.20.0.5\textra\ne\t10.20.0.6\n"),
                         {"a": "10.20.0.2", "e": "10.20.0.6"})


class ForwardScopeTests(unittest.TestCase):
    """X11：面板、设备视图按段显示的放行范围（forward_scope）和逐个判的 new_flow_allowed 是同一个判法。"""

    PEERS = {"a": "10.20.0.2", "b": "10.20.0.3", "c": "10.20.0.4", "d": "10.20.0.5"}

    @classmethod
    def ports_policy(cls, block: bool) -> dict:
        """直连情况表只有全部协议、全部端口那种授权；这份补零散端口、临时端口段里的、target all 的。"""
        def grant(target, network, ports, ip=None):
            return {"target": target, "ip": ip or cls.PEERS[target], "network": network, "ports": ports}
        return {"version": 1, "peer_ephemeral_block": block, "clients": {
            "a": {"mode": "restricted", "allow": [grant("b", "tcp", [22, 50000, 65535]),
                                                  grant("b", "udp", [1, 53, *range(50000, 50011)])]},
            "c": {"mode": "restricted", "allow": [grant("all", "tcp", [443, 60000], "10.20.0.0/30")]},
        }}

    def test_split_keeps_every_port_on_exactly_one_side(self) -> None:
        self.assertEqual(_split([(1, 10), (20, 30)], [(2, 2), (4, 5), (10, 21), (30, 40)]),
                         ([(2, 2), (4, 5), (10, 10), (20, 21), (30, 30)], [(1, 1), (3, 3), (6, 9), (22, 29)]))
        self.assertEqual(_split([(1, 65535)], []), ([], [(1, 65535)]))

    def test_scope_agrees_with_the_per_port_verdict_on_every_edge(self) -> None:
        cases = [(case_policy(block), NODES, block) for block in (False, True)]
        cases += [(self.ports_policy(block), self.PEERS, block) for block in (False, True)]
        for policy_value, nodes, block in cases:
            value = normalize_policy(policy_value)
            rules = forward_rules(value, nodes, "awg0")
            full = full_forward(value, nodes)
            edges = {1, 65535, 49151, 49152, 65534}
            for rule in rules:   # 每条规则端口段的两头和两头外面一个
                for low, high in _rule_intervals(rule.ports) if rule.ports is not None else []:
                    edges |= {low - 1, low, low + 1, high - 1, high, high + 1}
            edges = sorted(port for port in edges if 1 <= port <= 65535)
            for source, source_ip in nodes.items():
                for target, target_ip in nodes.items():
                    if source == target:
                        continue
                    scope = forward_scope(rules, source_ip, target_ip)
                    with self.subTest(block=block, pair=f"{source}->{target}"):
                        self.assertEqual(scope.other, new_flow_allowed(rules, source_ip, target_ip, "icmp", None))
                        self.assertEqual(scope.full, (source, target) in full)
                        for protocol, allowed in (("tcp", scope.tcp), ("udp", scope.udp)):
                            shown = [port for port in edges if any(low <= port <= high for low, high in allowed)]
                            actual = [port for port in edges
                                      if new_flow_allowed(rules, source_ip, target_ip, protocol, port)]
                            self.assertEqual(shown, actual, protocol)
                            # 段在 1–65535 里，排好、不重叠、不相邻（显示时一段一行，不拆不并）
                            self.assertTrue(all(1 <= low <= high <= 65535 for low, high in allowed))
                            self.assertTrue(all(a[1] + 1 < b[0] for a, b in zip(allowed, allowed[1:])))


class LabRulesTests(AwgAccessFixture, unittest.TestCase):
    """A2 装进 netns 的那份：只许把 reject 换成 drop、去掉 log 语句，别的一字不差（主线 11-18：检查机不加载
    nft_reject_inet、nft_log）。reject 本身的写法由上面 PeerPortsTests 核 render_nft 的文本管。"""

    def test_only_reject_and_log_change(self) -> None:
        import direct_nft_lab as lab
        rendered = self.render({"version": 1, "peer_ephemeral_block": True, "clients": {}})
        rules = lab.without_reject_and_log(rendered)
        self.assertEqual(lab.rewrite_problems(rendered, rules), [])
        changed = [(old, new) for old, new in zip(rendered.split("\n"), rules.split("\n")) if old != new]
        self.assertEqual(len(changed), 3)   # 记日志那一行、TCP、UDP 的 reject
        self.assertIn('th dport 49152-65535 limit rate 6/minute burst 6 packets', changed[0][1])
        self.assertTrue(changed[1][1].endswith('tcp dport 49152-65535 counter drop comment "server-kit 节点互访不放行临时端口"'))
        self.assertTrue(changed[2][1].endswith('udp dport 49152-65535 counter drop comment "server-kit 节点互访不放行临时端口"'))
        quiet = self.render({"version": 1, "clients": {}})
        self.assertEqual(lab.without_reject_and_log(quiet), quiet)

    def test_any_other_change_is_caught(self) -> None:
        import direct_nft_lab as lab
        rendered = self.render({"version": 1, "peer_ephemeral_block": True, "clients": {}})
        rules = lab.without_reject_and_log(rendered)
        for why, tampered in (
            ("顺手把放行改成丢弃", rules.replace("counter accept comment \"server-kit AWG 普通节点互访\"",
                                                "counter drop comment \"server-kit AWG 普通节点互访\"")),
            ("改了端口段", rules.replace("tcp dport 49152-65535 counter drop", "tcp dport 49152-65000 counter drop")),
            ("少了一行", rules.replace("    ct state established,related counter accept\n", "", 1)),
            ("reject 没换", rendered.replace(" log prefix \"server-kit-peer-ports: \" level info", "")),
            ("换 drop 时还动了别的", rules.replace("counter drop comment \"server-kit 节点互访", "drop comment \"server-kit 节点互访", 1)),
        ):
            with self.subTest(why=why):
                self.assertNotEqual(tampered, rules)
                self.assertTrue(lab.rewrite_problems(rendered, tampered))


if __name__ == "__main__":
    unittest.main()
