#!/usr/bin/env python3
"""X17 第一段（主线 11-19 加）：受限 VLESS 客户端（server-kit-vless:*）也不许经 VPS 去回环、VPS 自己的地址和别的私网。

原来每个客户端只有：它的放行 → 挡 AWG 网段 → 其余走它自己的 freedom。所以它能连 127.0.0.1 上的服务、VPS 公网地址上的
面板和 SSH、AWG 网段以外的私网。现在：
- 最前一条挡回环几段和 VPS 自己的地址（在 AWG 网段里的不算：10.20.0.1:22、9080 这类放行要照通）；
- 它自己的放行照旧在中间；
- 兜底从 AWG 网段扩成 AWG 网段加和 MID 同一份目的地（geoip:private、回环几段、VPS 自己的地址）。
面板的拓扑（server_kit_topology_facts）照这个形状认出客户端能到的网段。
"""

from __future__ import annotations

import json
import os
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

from lib.server_kit_topology_facts import collect_topology_context
from lib.vless_access import render_config

REPOSITORY = Path(__file__).resolve().parent.parent
EMAIL = "server-kit-vless:phone"
TAG = "server-kit-vless-phone"
# 写死，不从被测模块引
LOCAL = ["0.0.0.0/8", "127.0.0.0/8", "::/128", "::1/128"]
PRIVATE = ["10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16", "100.64.0.0/10", "169.254.0.0/16", "fc00::/7", "fe80::/10"]
GUARDED = ["geoip:private", *PRIVATE, *LOCAL]
SELF = ["10.20.0.1/32", "203.0.113.7/32", "2001:db8:1::7/128"]   # 10.20.0.1 在 AWG 网段里
OUTSIDE = ["203.0.113.7/32", "2001:db8:1::7/128"]
CLIENT = {
    "uuid": "22222222-2222-4222-8222-222222222222", "email": EMAIL, "enabled": True,
    "allow": [
        {"target": "all", "ip": "10.20.0.0/24", "network": "all", "ports": []},
        {"target": "vps", "ip": "10.20.0.1", "network": "tcp", "ports": [22, 9080]},
    ],
}
RESTRICTED = {
    "uuid": "33333333-3333-4333-8333-333333333333", "email": "server-kit-vless:tablet", "enabled": True,
    "allow": [{"target": "vps", "ip": "10.20.0.1", "network": "tcp", "ports": [22, 9080]}],
}


def base_config() -> dict:
    return {
        "inbounds": [{"tag": "vless-public", "port": 443, "protocol": "vless",
                      "settings": {"clients": [{"id": "11111111-1111-4111-8111-111111111111"}]}}],
        "outbounds": [{"tag": "direct", "protocol": "freedom"}, {"tag": "block", "protocol": "blackhole"}],
        "routing": {"rules": []},
    }


def own_rules(config: dict, email: str) -> list[dict]:
    return [rule for rule in config["routing"]["rules"] if email in rule.get("user", [])]


class RestrictedVlessGuardTests(unittest.TestCase):
    def render(self, clients: dict, self_addresses=SELF) -> dict:
        return render_config(base_config(), {"version": 1, "clients": clients}, "vless-public", "10.20.0.0/24",
                             self_addresses=self_addresses)

    def test_rules_block_local_and_vps_first_allow_then_guard_everything_private(self) -> None:
        rendered = self.render({"tablet": RESTRICTED})
        email, tag = "server-kit-vless:tablet", "server-kit-vless-tablet"
        self.assertEqual(own_rules(rendered, email), [
            {"type": "field", "user": [email], "ip": [*LOCAL, *OUTSIDE], "outboundTag": "block"},
            {"type": "field", "user": [email], "ip": ["10.20.0.1/32"], "outboundTag": "server-kit-vless-allow:tablet",
             "network": "tcp", "port": "22,9080"},
            {"type": "field", "user": [email], "ip": ["10.20.0.0/24", *GUARDED, *OUTSIDE], "outboundTag": "block"},
            {"type": "field", "user": [email], "ip": ["0.0.0.0/0", "::/0"], "outboundTag": tag},
        ])
        self.assertEqual(rendered["routing"]["domainStrategy"], "IPIfNonMatch")

    def test_every_rule_naming_the_client_has_an_ip_condition(self) -> None:
        """GCP 11-19：兜底没有 ip 条件时，IPIfNonMatch 下按名字连（localhost、指向 VPS 或没放行设备的域名）在域名阶段
        就匹配上兜底、直接放走，IP 挡法根本不比。每条都带 ip，按名字连的才会解析成 IP 再从头比。"""
        rendered = self.render({"tablet": RESTRICTED, "phone": CLIENT})
        for email in ("server-kit-vless:tablet", EMAIL):
            rules = own_rules(rendered, email)
            self.assertTrue(rules)
            for rule in rules:
                self.assertTrue(rule.get("ip"), f"{email} 有一条没有 ip 条件：{rule}")
        self.assertEqual(rendered["routing"]["domainStrategy"], "IPIfNonMatch")

    def test_without_self_addresses_the_fixed_ranges_still_apply(self) -> None:
        rendered = self.render({"tablet": RESTRICTED}, self_addresses=())
        rules = own_rules(rendered, "server-kit-vless:tablet")
        self.assertEqual(rules[0]["ip"], LOCAL)
        self.assertEqual(rules[-2]["ip"], ["10.20.0.0/24", *GUARDED])

    def test_rendering_again_changes_nothing(self) -> None:
        policy = {"version": 1, "clients": {"tablet": RESTRICTED, "phone": CLIENT}}
        first = render_config(base_config(), policy, "vless-public", "10.20.0.0/24", self_addresses=SELF)
        again = render_config(first, policy, "vless-public", "10.20.0.0/24", self_addresses=SELF)
        self.assertEqual(again, first)

    def test_topology_still_reads_the_network(self) -> None:
        for self_addresses in (SELF, ()):
            with self.subTest(self_addresses=self_addresses), tempfile.TemporaryDirectory() as directory:
                rendered = self.render({"phone": CLIENT}, self_addresses=self_addresses)
                path = Path(directory) / "config.json"
                path.write_text(json.dumps(rendered), encoding="utf-8")
                context = collect_topology_context(None, path, {"phone": CLIENT})
                self.assertEqual(context["vless_networks"], {"phone": "10.20.0.0/24"})

    def test_topology_rejects_a_guard_that_lost_its_extra_ranges(self) -> None:
        rendered = self.render({"phone": CLIENT})
        for rule in own_rules(rendered, EMAIL):
            if rule["outboundTag"] == "block" and rule["ip"][0] == "10.20.0.0/24":
                rule["ip"] = ["10.20.0.0/24"]   # X17 以前的形状：只挡 AWG 网段
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "config.json"
            path.write_text(json.dumps(rendered), encoding="utf-8")
            self.assertEqual(collect_topology_context(None, path, {"phone": CLIENT})["vless_networks"], {})

    def test_cli_render_reads_interfaces_and_state_files(self) -> None:
        ip_json = json.dumps([{"ifname": "eth0", "addr_info": [
            {"family": "inet", "local": "203.0.113.7", "scope": "global"}]},
            {"ifname": "awg0", "addr_info": [{"family": "inet", "local": "10.20.0.1", "scope": "global"}]}])
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            fake_bin = root / "bin"
            fake_bin.mkdir()
            (fake_bin / "ip").write_text(f"#!/bin/sh\ncat <<'EOF'\n{ip_json}\nEOF\n", encoding="utf-8")
            (fake_bin / "ip").chmod(0o755)
            config = root / "xray.json"
            config.write_text(json.dumps(base_config()), encoding="utf-8")
            active = root / "vless-access.json"
            active.write_text(json.dumps({"version": 1, "clients": {"tablet": RESTRICTED}}), encoding="utf-8")
            awg = root / "manager.conf"
            awg.write_text('AWG_PUBLIC_IP="198.51.100.20"\nAWG_SUBNET_CIDR="10.20.0.0/24"\n', encoding="utf-8")
            peers = root / "peers.tsv"
            peers.write_text("vps\t10.20.0.1\n", encoding="utf-8")
            output = root / "out.json"
            completed = subprocess.run(
                [sys.executable, str(REPOSITORY / "lib/vless_access.py"), "--active", str(active),
                 "--pending", str(root / "pending.json"), "--peer-db", str(peers), "--awg-state", str(awg),
                 "--xray-public-state", str(root / "missing"), "--node-domains", str(root / "none.json"),
                 "render", "--config", str(config), "--output", str(output), "--active-only"],
                check=False, capture_output=True, text=True,
                env={**os.environ, "PATH": f"{fake_bin}:{os.environ['PATH']}"},
            )
            self.assertEqual(completed.returncode, 0, completed.stderr)
            rules = own_rules(json.loads(output.read_text(encoding="utf-8")), "server-kit-vless:tablet")
            self.assertEqual(rules[0]["ip"], [*LOCAL, "198.51.100.20/32", "203.0.113.7/32"])
            self.assertEqual(rules[-2]["ip"], ["10.20.0.0/24", *GUARDED, "198.51.100.20/32", "203.0.113.7/32"])


if __name__ == "__main__":
    unittest.main()
