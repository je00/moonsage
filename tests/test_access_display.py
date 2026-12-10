#!/usr/bin/env python3
"""X11 对照题：面板（连接视图）和设备视图说放行的，和 forward 链（lib/awg_rules.new_flow_allowed）一一对上。

一组策略从策略文件起，经真的节点概览（lib/server_kit_network.build_overview）、管理代理的格式校验
（control_plane/runner.ScriptRunner.network_overview）到面板投影（web/dashboard/topology.build_topology）
和设备视图（lib/server_kit_client_peers.related）。显示一侧只读输出的状态和范围串，按串解回端口段再判；
规则一侧照 render_nft 写进去的同一份 forward_rules 逐个抽样判。只比 AWG 节点之间（forward 链）：
到 VPS 的走 input 链，VLESS 不经这条链。
"""

from __future__ import annotations

import json
import subprocess
import tempfile
import unittest
from pathlib import Path
from unittest.mock import Mock

from control_plane.runner import ScriptRunner
from lib.awg_policy import normalize_policy, parse_peers
from lib.awg_rules import forward_rules, new_flow_allowed
from lib.server_kit_client_peers import _build_topology, parse_scope, related
from lib.server_kit_network import NetworkPaths, build_overview

build_topology = _build_topology()

PEERS = {"desk": "10.20.0.10", "nas": "10.20.0.12", "lab": "10.20.0.13", "cam": "10.20.0.14"}
SAMPLES = [(protocol, port) for protocol in ("tcp", "udp") for port in (22, 443, 50000)] + [("icmp", None)]
NOW = 1_800_000_000


def grant(target: str, network: str = "tcp", ports=(), ip: str = "") -> dict:
    return {"target": target, "ip": ip or PEERS.get(target, ""), "network": network, "ports": list(ports)}


def policy(block: bool, **clients: list[dict] | None) -> dict:
    """clients：名字 → 授权列表（受限）或 None（不受限）；没写的节点按缺省不受限。"""
    return {"version": 1, "peer_ephemeral_block": block, "clients": {
        name: {"mode": "unrestricted", "allow": []} if allow is None else {"mode": "restricted", "allow": allow}
        for name, allow in clients.items()
    }}


RESTRICTED = dict(
    # desk：nas 的 TCP 22、临时端口段里的 50000，UDP 53 和 50000-50010；lab 全部协议
    desk=[grant("nas", "tcp", [22, 50000]), grant("nas", "udp", [53, *range(50000, 50011)]), grant("lab", "all")],
    # lab：全部节点网段的 TCP 443、60000
    lab=[grant("all", "tcp", [443, 60000], ip="10.20.0.0/24")],
    # cam：受限、什么都没授权
    cam=[],
    nas=None,
)
POLICIES = {
    "不受限，拦截关": policy(False),
    "不受限，拦截开": policy(True),
    "受限加授权，拦截开": policy(True, **RESTRICTED),
    "受限加授权，拦截关": policy(False, **RESTRICTED),
}


def claims(status: str, scopes: list[str], protocol: str, port: int | None) -> bool:
    """显示一侧说这一个新连接放不放：只认 allowed、partial，范围串按设备视图的解法解回端口段。"""
    if status not in {"allowed", "partial", "full"}:
        return False
    for scope in map(parse_scope, scopes):
        if scope["protocol"] == "all" and (not scope["ports"] or protocol not in {"tcp", "udp"}):
            return True     # 全部协议：不带端口段是全通；带端口段（X11）时别的协议全放
        if scope["protocol"] in {protocol, "all"} and any(low <= port <= high for low, high in scope["ports"]):
            return True
    return False


class AccessDisplayParityTests(unittest.TestCase):
    def setUp(self) -> None:
        temporary = tempfile.TemporaryDirectory()
        self.addCleanup(temporary.cleanup)
        self.root = Path(temporary.name)
        names = ("active.tsv", "disabled.tsv", "credentials.tsv", "enrollments.json", "awg-access.json",
                 "awg-access.pending.json", "vless.json", "vless.pending.json", "clash.json", "publications.json",
                 "node-domains.json", "clash-inputs.json", "management.conf")
        self.paths = NetworkPaths(*(self.root / name for name in names))
        self.paths.awg_active.write_text("".join(f"{name}\t{address}\n" for name, address in PEERS.items()),
                                         encoding="utf-8")

    def overview(self, value: dict) -> dict:
        """策略文件 → 概览脚本的输出 → 管理代理校验过的那份（面板、投影服务读的就是它）。"""
        self.paths.awg_access.write_text(json.dumps(value), encoding="utf-8")
        payload = json.dumps(build_overview(self.paths, False))
        executor = Mock(return_value=subprocess.CompletedProcess([], 0, stdout=payload, stderr=""))
        runner = ScriptRunner(str(self.root / "server-kit-manager.sh"), audit_path=str(self.root / "audit.jsonl"),
                              executor=executor)
        return runner.network_overview()

    def test_panel_and_device_view_match_the_forward_chain(self) -> None:
        peers = parse_peers(self.paths.awg_active)
        for label, value in POLICIES.items():
            rules = forward_rules(normalize_policy(json.loads(json.dumps(value))), peers, "awg0")
            overview = self.overview(value)
            views = {name: related(overview, None, name, address, NOW, build_topology) for name, address in PEERS.items()}
            for source, source_ip in PEERS.items():
                panel = {relation["node"]["name"]: relation["forward"]
                         for relation in build_topology(overview, f"awg:{source}")["relations"]}
                outbound = {item["name"]: item for item in views[source]["outbound"]}
                for target, target_ip in PEERS.items():
                    if target == source:
                        continue
                    inbound = {item["name"]: item for item in views[target]["inbound"]}
                    for protocol, port in SAMPLES:
                        with self.subTest(policy=label, pair=f"{source}->{target}", protocol=protocol, port=port):
                            actual = new_flow_allowed(rules, source_ip, target_ip, protocol, port)
                            shown = [
                                ("面板", claims(panel[target]["status"], panel[target]["scopes"], protocol, port)),
                                *((f"设备视图 {side}", claims(item["access"], [s["text"] for s in item["scopes"]],
                                                            protocol, port) if item else False)
                                  for side, item in (("outbound", outbound.get(target)), ("inbound", inbound.get(source)))),
                            ]
                            for where, claim in shown:
                                self.assertEqual(claim, actual, where)

    def test_disabled_source_is_shown_blocked_like_the_guard(self) -> None:
        """X13：停用的节点不在启用登记里，forward 链第一条兜底丢掉它进来的包；面板、设备视图标「节点已禁用」，不说
        它能访问谁（范围只作保留配置显示，和停用的受限节点一样）。反过来到它的那一边不归 forward 链（它的 peer 不在
        awg0 里），不比。"""
        old = "10.20.0.15"
        self.paths.awg_disabled.write_text(f"old\t{old}\n", encoding="utf-8")
        peers = parse_peers(self.paths.awg_active)
        self.assertNotIn(old, peers.values())
        for label, value in POLICIES.items():
            rules = forward_rules(normalize_policy(json.loads(json.dumps(value))), peers, "awg0")
            overview = self.overview(value)
            panel = {relation["node"]["name"]: relation["forward"]
                     for relation in build_topology(overview, "awg:old")["relations"]}
            for target, target_ip in PEERS.items():
                with self.subTest(policy=label, target=target):
                    self.assertEqual(panel[target]["status"], "inactive")
                    for protocol, port in SAMPLES:
                        self.assertFalse(new_flow_allowed(rules, old, target_ip, protocol, port))
                        self.assertFalse(claims(panel[target]["status"], panel[target]["scopes"], protocol, port))

    def test_block_on_unrestricted_pair_reads_as_partial_with_plain_words(self) -> None:
        overview = self.overview(POLICIES["不受限，拦截开"])
        relations = {relation["node"]["name"]: relation for relation in build_topology(overview, "awg:desk")["relations"]}
        nas = relations["nas"]["forward"]
        self.assertEqual((nas["status"], nas["label"], nas["scopes"]), ("partial", "临时端口除外", ["全部协议 · 1-49151"]))
        self.assertIn("全部协议，除 49152–65535 的临时端口", nas["summary"])
        # 到 VPS 走 input 链，拦截不管
        self.assertEqual(relations["VPS"]["forward"]["scopes"], ["全部协议 · 全部端口"])
        view = related(overview, None, "desk", PEERS["desk"], NOW, build_topology)
        item = next(item for item in view["outbound"] if item["name"] == "nas")
        self.assertEqual((item["access"], item["scopes"]),
                         ("partial", [{"protocol": "all", "ports": [[1, 49151]], "text": "全部协议 · 1-49151"}]))
        vps = next(item for item in view["outbound"] if item["name"] == "VPS")
        self.assertEqual(vps["access"], "full")

    def test_block_off_keeps_the_old_full_wording(self) -> None:
        overview = self.overview(POLICIES["不受限，拦截关"])
        nas = next(relation for relation in build_topology(overview, "awg:desk")["relations"]
                   if relation["node"]["name"] == "nas")
        self.assertEqual((nas["forward"]["status"], nas["forward"]["label"], nas["forward"]["scopes"], nas["label"]),
                         ("allowed", "全范围授权", ["全部协议 · 全部端口"], "双向全范围授权"))

    def test_overview_without_the_switch_reads_as_off(self) -> None:
        """X11 以前的概览没有这一项：照拦截关显示（X11 以前的样子），不判成格式不对、不丢 VPS 地址。"""
        overview = self.overview(POLICIES["不受限，拦截开"])
        overview["topology_context"] = {"hub_address": "10.20.0.1", "vless_networks": {}}
        model = build_topology(overview, "awg:desk")
        self.assertEqual(model["nodes"][0]["address"], "10.20.0.1")
        nas = next(relation for relation in model["relations"] if relation["node"]["name"] == "nas")
        self.assertEqual(nas["forward"]["status"], "allowed")


if __name__ == "__main__":
    unittest.main()
