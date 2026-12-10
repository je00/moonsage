#!/usr/bin/env python3
"""验证 VLESS 客户端隔离策略的生成结果。"""

from __future__ import annotations

import argparse
import contextlib
import importlib.util
import io
import json
import tempfile
import unittest
from pathlib import Path

from lib import xray_dial_guard as dial_guard
from lib.server_kit_xray_stats import STATS_RULE, render_xray_stats, stats_enabled


REPO_DIR = Path(__file__).resolve().parent.parent
MODULE_PATH = REPO_DIR / "lib" / "vless_access.py"
SPEC = importlib.util.spec_from_file_location("vless_access", MODULE_PATH)
assert SPEC and SPEC.loader
vless_access = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(vless_access)


class VlessAccessTests(unittest.TestCase):
    def setUp(self) -> None:
        self.temporary = tempfile.TemporaryDirectory()
        self.root = Path(self.temporary.name)
        self.peer_db = self.root / "peers.tsv"
        self.awg_state = self.root / "manager.conf"
        self.peer_db.write_text("office-pc\t10.20.0.101\napie-p15v\t10.20.0.201\n", encoding="utf-8")
        self.awg_state.write_text("AWG_SERVER_IP=10.20.0.1\n", encoding="utf-8")

    def tearDown(self) -> None:
        self.temporary.cleanup()

    def test_resolve_target(self) -> None:
        self.assertEqual(
            vless_access.resolve_target("all", self.peer_db, self.awg_state),
            ("all", "10.20.0.0/24"),
        )
        self.assertEqual(
            vless_access.resolve_target("vps", self.peer_db, self.awg_state),
            ("vps", "10.20.0.1"),
        )
        self.assertEqual(
            vless_access.resolve_target("apie-p15v", self.peer_db, self.awg_state),
            ("apie-p15v", "10.20.0.201"),
        )
        with self.assertRaises(vless_access.PolicyError):
            vless_access.resolve_target("missing", self.peer_db, self.awg_state)

    def test_permission_edit_preserves_stats_guard_before_all_user_routes(self) -> None:
        config = render_xray_stats({
            "inbounds": [{"tag": "vless-public", "protocol": "vless", "port": 443,
                          "settings": {"clients": []}}],
            "outbounds": [{"tag": "direct", "protocol": "freedom"}],
            "routing": {"domainStrategy": "IPIfNonMatch", "rules": []},
        })
        policy = {"version": 1, "clients": {"phone": {
            "uuid": "11111111-1111-4111-8111-111111111111", "enabled": True,
            "email": "server-kit-vless:phone",
            "allow": [{"target": "all", "network": "all", "ports": []}],
        }}}
        rendered = vless_access.render_config(config, policy, "vless-public", "10.20.0.0/24")
        self.assertEqual(rendered["routing"]["rules"][0], STATS_RULE)
        self.assertTrue(stats_enabled(rendered))
        self.assertEqual(rendered["routing"]["domainStrategy"], "IPIfNonMatch")
        self.assertEqual(rendered, vless_access.render_config(rendered, policy, "vless-public", "10.20.0.0/24"))
        self.assertEqual(rendered["api"]["services"], ["StatsService"])

    def test_allow_target_reports_protocol_and_ports(self) -> None:
        active = self.root / "active.json"
        pending = self.root / "pending.json"
        active.write_text(json.dumps({
            "version": 1,
            "clients": {"home-iphone": {"uuid": "11111111-1111-4111-8111-111111111111", "enabled": True, "allow": []}},
        }), encoding="utf-8")
        args = argparse.Namespace(
            name="home-iphone", target="vps", ports="22,443", network="tcp",
            active=active, pending=pending, peer_db=self.peer_db, awg_state=self.awg_state,
        )
        output = io.StringIO()
        with contextlib.redirect_stdout(output):
            vless_access.allow_target(args)
        self.assertIn("TCP 22,443", output.getvalue())

    def test_permissions_append_and_exact_delete_preserves_other_rules(self) -> None:
        active = self.root / "active.json"
        pending = self.root / "pending.json"
        active.write_text(json.dumps({
            "version": 1,
            "clients": {"home-iphone": {
                "uuid": "11111111-1111-4111-8111-111111111111",
                "enabled": True,
                "allow": [{
                    "target": "office-pc", "ip": "10.20.0.101",
                    "ports": [22], "network": "tcp",
                }],
            }},
        }), encoding="utf-8")
        vless_access.allow_target(argparse.Namespace(
            name="home-iphone", target="office-pc", ports="53", network="udp",
            active=active, pending=pending, peer_db=self.peer_db, awg_state=self.awg_state,
        ))
        policy = json.loads(pending.read_text(encoding="utf-8"))
        self.assertEqual(len(policy["clients"]["home-iphone"]["allow"]), 2)

        vless_access.deny_target(argparse.Namespace(
            name="home-iphone", target="office-pc", ports="22", network="tcp",
            active=active, pending=pending,
        ))
        remaining = json.loads(pending.read_text(encoding="utf-8"))["clients"]["home-iphone"]["allow"]
        self.assertEqual(remaining, [{
            "target": "office-pc", "ip": "10.20.0.101",
            "ports": [53], "network": "udp",
        }])

    def test_range_round_trip_render_and_delete(self) -> None:
        active, pending = self.root / "active.json", self.root / "pending.json"
        active.write_text(json.dumps({"version": 1, "clients": {"phone": {
            "uuid": "11111111-1111-4111-8111-111111111111", "enabled": True,
            "email": "server-kit-vless:phone", "allow": [],
        }}}))
        args = argparse.Namespace(name="phone", target="vps", ports="22,60001-60003,60003-60005", network="udp",
                                  active=active, pending=pending, peer_db=self.peer_db, awg_state=self.awg_state)
        with contextlib.redirect_stdout(io.StringIO()):
            vless_access.allow_target(args)
        policy = json.loads(pending.read_text())
        self.assertEqual(policy["clients"]["phone"]["allow"][0]["ports"], [22, *range(60001, 60006)])
        config = {"inbounds": [{"tag": "vless-public", "protocol": "vless", "settings": {"clients": []}}],
                  "outbounds": [{"tag": "direct", "protocol": "freedom"}, {"tag": "block", "protocol": "blackhole"}],
                  "routing": {"rules": []}}
        rendered = vless_access.render_config(config, policy, "vless-public", "10.20.0.0/24")
        rule = rendered["routing"]["rules"][1]   # [0] 是 X17 的回环挡法
        self.assertEqual(rule["port"], "22,60001-60005")
        self.assertEqual(rule["network"], "udp")
        args.ports = "60001-60005,22"
        with self.assertRaises(vless_access.PolicyError):
            vless_access.allow_target(args)
        with contextlib.redirect_stdout(io.StringIO()):
            vless_access.deny_target(args)
        self.assertEqual(json.loads(pending.read_text())["clients"]["phone"]["allow"], [])

    def test_legacy_stash_compatibility_is_per_client_policy(self) -> None:
        active = self.root / "active.json"
        pending = self.root / "pending.json"
        active.write_text(json.dumps({
            "version": 1,
            "clients": {
                "home-iphone6": {
                    "uuid": "11111111-1111-4111-8111-111111111111",
                    "email": "server-kit-vless:home-iphone6",
                    "enabled": True,
                    "allow": [],
                },
                "home-iphone": {
                    "uuid": "22222222-2222-4222-8222-222222222222",
                    "email": "server-kit-vless:home-iphone",
                    "enabled": True,
                    "allow": [],
                },
            },
        }), encoding="utf-8")
        args = argparse.Namespace(
            command="client-compat-enable", name="home-iphone6",
            active=active, pending=pending,
        )

        vless_access.client_set_compatibility(args)

        policy = json.loads(pending.read_text(encoding="utf-8"))
        self.assertTrue(policy["clients"]["home-iphone6"]["legacy_stash"])
        self.assertNotIn("legacy_stash", policy["clients"]["home-iphone"])
        lines = vless_access.policy_lines(policy)
        self.assertIn("  订阅语法：旧版 Stash 兼容", lines)

    def test_allow_all_renders_one_full_awg_network_rule(self) -> None:
        config = {
            "inbounds": [{
                "tag": "vless-public", "protocol": "vless",
                "settings": {"clients": []},
            }],
            "outbounds": [
                {"tag": "direct", "protocol": "freedom"},
                {"tag": "block", "protocol": "blackhole"},
            ],
            "routing": {"rules": []},
        }
        policy = {
            "version": 1,
            "clients": {
                "home-iphone": {
                    "uuid": "22222222-2222-4222-8222-222222222222",
                    "email": "server-kit-vless:home-iphone",
                    "enabled": True,
                    "allow": [{
                        "target": "all", "ip": "10.20.0.0/24",
                        "ports": [], "network": "all",
                    }],
                },
            },
        }

        rendered = vless_access.render_config(
            config, policy, "vless-public", "10.20.0.0/24"
        )
        rule = rendered["routing"]["rules"][1]   # [0] 是 X17 的回环挡法
        self.assertEqual(rule["ip"], ["10.20.0.0/24"])
        self.assertNotIn("network", rule)
        self.assertNotIn("port", rule)
        # X20：放行进单独的放行出站（拨号时 nft 只放它点名的），公网兜底进 server-kit-vless-<名字>
        self.assertEqual(rule["outboundTag"], "server-kit-vless-allow:home-iphone")

    def test_target_and_port_ranges_are_independent(self) -> None:
        config = {
            "inbounds": [{
                "tag": "vless-public", "protocol": "vless",
                "settings": {"clients": []},
            }],
            "outbounds": [
                {"tag": "direct", "protocol": "freedom"},
                {"tag": "block", "protocol": "blackhole"},
            ],
            "routing": {"rules": []},
        }
        policy = {
            "version": 1,
            "clients": {
                "home-iphone": {
                    "uuid": "22222222-2222-4222-8222-222222222222",
                    "email": "server-kit-vless:home-iphone",
                    "enabled": True,
                    "allow": [
                        {"target": "all", "ip": "10.20.0.0/24", "ports": [22], "network": "tcp"},
                        {"target": "apie-p15v", "ip": "10.20.0.201", "ports": [], "network": "all"},
                    ],
                },
            },
        }

        rules = vless_access.render_config(
            config, policy, "vless-public", "10.20.0.0/24"
        )["routing"]["rules"]
        all_nodes = next(rule for rule in rules if rule.get("ip") == ["10.20.0.0/24"] and rule.get("outboundTag") != "block")
        self.assertEqual(all_nodes["network"], "tcp")
        self.assertEqual(all_nodes["port"], "22")
        one_node = next(rule for rule in rules if rule.get("ip") == ["10.20.0.201/32"])
        self.assertNotIn("network", one_node)
        self.assertNotIn("port", one_node)

    def test_render_preserves_unmanaged_client_and_enforces_allowlist(self) -> None:
        config = {
            "inbounds": [
                {
                    "tag": "vless-public",
                    "protocol": "vless",
                    "settings": {"clients": [{
                        "id": "11111111-1111-4111-8111-111111111111",
                        "email": "existing-user",
                        "flow": "xtls-rprx-vision",
                    }]},
                },
                # 退役的 2053 救援入站在切到公网前门前还留在服务器上：重写时删掉，不再给它同步客户端
                {
                    "tag": "vless-public-rescue",
                    "protocol": "vless",
                    "settings": {"clients": []},
                },
            ],
            "outbounds": [
                {"tag": "direct", "protocol": "freedom"},
                {"tag": "block", "protocol": "blackhole"},
            ],
            "routing": {"rules": [{
                "type": "field",
                "ip": ["geoip:private"],
                "outboundTag": "block",
            }]},
        }
        policy = {
            "version": 1,
            "clients": {
                "home-iphone": {
                    "uuid": "22222222-2222-4222-8222-222222222222",
                    "email": "server-kit-vless:home-iphone",
                    "enabled": True,
                    "allow": [
                        {"target": "vps", "ip": "10.20.0.1", "ports": [22], "network": "tcp"},
                        {"target": "apie-p15v", "ip": "10.20.0.201", "ports": [22, 443], "network": "tcp"},
                    ],
                }
            },
        }

        rendered = vless_access.render_config(config, policy, "vless-public", "10.20.0.0/24")
        inbound_clients = rendered["inbounds"][0]["settings"]["clients"]
        self.assertEqual([item["email"] for item in inbound_clients], [
            "existing-user",
            "server-kit-vless:home-iphone",
        ])
        self.assertEqual(inbound_clients[1]["flow"], "xtls-rprx-vision")
        self.assertEqual([item["tag"] for item in rendered["inbounds"]], ["vless-public"])

        managed_outbound = next(
            item for item in rendered["outbounds"]
            if item.get("tag") == "server-kit-vless-home-iphone"
        )
        self.assertEqual(managed_outbound["settings"], {"domainStrategy": "UseIP"})

        rules = rendered["routing"]["rules"]
        # X17：最前挡回环，放行在中间，兜底挡 AWG 网段加 geoip:private 和回环几段
        self.assertEqual(rules[0], {
            "type": "field",
            "user": ["server-kit-vless:home-iphone"],
            "ip": ["0.0.0.0/8", "127.0.0.0/8", "::/128", "::1/128"],
            "outboundTag": "block",
        })
        self.assertEqual(rules[1]["user"], ["server-kit-vless:home-iphone"])
        self.assertEqual(rules[1]["outboundTag"], "server-kit-vless-allow:home-iphone")
        self.assertEqual(rules[1]["ip"], ["10.20.0.201/32"])
        self.assertEqual(rules[1]["port"], "22,443")
        self.assertEqual(rules[2]["ip"], ["10.20.0.1/32"])
        self.assertEqual(rules[2]["port"], "22")
        self.assertEqual(rules[3], {
            "type": "field",
            "user": ["server-kit-vless:home-iphone"],
            "ip": ["10.20.0.0/24", "geoip:private", "10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16", "100.64.0.0/10", "169.254.0.0/16", "fc00::/7", "fe80::/10",
                   *["0.0.0.0/8", "127.0.0.0/8", "::/128", "::1/128"]],
            "outboundTag": "block",
        })
        self.assertEqual(rules[4], {
            "type": "field",
            "user": ["server-kit-vless:home-iphone"],
            "ip": ["0.0.0.0/0", "::/0"],
            "outboundTag": "server-kit-vless-home-iphone",
        })
        self.assertEqual(rules[5]["ip"], ["geoip:private"])

    def test_render_uses_server_side_dns_for_internal_node_domains(self) -> None:
        config = {
            "dns": {
                "hosts": {
                    "public.example.com": "203.0.113.10",
                    "stale.internal.example": "10.20.0.99",
                },
                "servers": ["localhost"],
            },
            "inbounds": [{
                "tag": "vless-public", "protocol": "vless",
                "settings": {"clients": []},
            }],
            "outbounds": [
                {"tag": "direct", "protocol": "freedom"},
                {"tag": "block", "protocol": "blackhole"},
            ],
            "routing": {"rules": []},
        }
        policy = {
            "version": 1,
            "clients": {
                "home-iphone": {
                    "uuid": "22222222-2222-4222-8222-222222222222",
                    "email": "server-kit-vless:home-iphone",
                    "enabled": True,
                    "allow": [{
                        "target": "home-nas", "ip": "10.20.0.73",
                        "ports": [443], "network": "tcp",
                    }],
                },
            },
        }

        rendered = vless_access.render_config(
            config, policy, "vless-public", "10.20.0.0/24",
            {"nas.internal.example": "10.20.0.73", "git.example.com": "10.20.0.73"},
        )

        self.assertEqual(rendered["dns"]["hosts"], {
            "public.example.com": "203.0.113.10",
            "nas.internal.example": "10.20.0.73",
            "git.example.com": "10.20.0.73",
        })
        self.assertEqual(rendered["dns"]["servers"], ["localhost"])
        self.assertEqual(rendered["routing"]["domainStrategy"], "IPIfNonMatch")

    def test_load_internal_domain_hosts_converts_allowed_wildcards(self) -> None:
        domains = self.root / "node-domains.json"
        domains.write_text(json.dumps({
            "version": 1,
            "nodes": {
                "office-pc": ["*.internal.example", "git.example.com"],
                "removed-node": ["removed.example.com"],
            },
            "addresses": {
                "192.168.0.103": ["nas.example.com"],
            },
        }), encoding="utf-8")

        self.assertEqual(
            vless_access.load_internal_domain_hosts(domains, self.peer_db),
            {
                "domain:internal.example": "10.20.0.101",
                "git.example.com": "10.20.0.101",
                "nas.example.com": "192.168.0.103",
            },
        )

    def test_revoked_vps_permission_is_blocked_before_client_fallback(self) -> None:
        config = {
            "inbounds": [{
                "tag": "vless-public",
                "protocol": "vless",
                "settings": {"clients": []},
            }],
            "outbounds": [
                {"tag": "direct", "protocol": "freedom"},
                {"tag": "block", "protocol": "blackhole"},
            ],
            "routing": {"rules": []},
        }
        policy = {
            "version": 1,
            "clients": {
                "home-iphone": {
                    "uuid": "22222222-2222-4222-8222-222222222222",
                    "email": "server-kit-vless:home-iphone",
                    "enabled": True,
                    "allow": [{
                        "target": "apie-p15v",
                        "ip": "10.20.0.201",
                        "ports": [22],
                        "network": "tcp",
                    }],
                }
            },
        }

        rendered = vless_access.render_config(
            config, policy, "vless-public", "10.20.0.0/24"
        )
        rules = rendered["routing"]["rules"]
        self.assertFalse(any(
            rule.get("ip") == ["10.20.0.1/32"] and rule.get("outboundTag") != "block"
            for rule in rules
        ))
        self.assertEqual(rules[2]["ip"][0], "10.20.0.0/24")   # [0] 回环挡法、[1] 它的放行、[2] 兜底
        self.assertEqual(rules[2]["outboundTag"], "block")
        self.assertEqual(rules[3]["ip"], ["0.0.0.0/0", "::/0"])   # 兜底带 ip（X17）

    def test_render_replaces_stale_managed_entries(self) -> None:
        config = {
            "inbounds": [{
                "tag": "vless-public",
                "protocol": "vless",
                "settings": {"clients": [{
                    "id": "33333333-3333-4333-8333-333333333333",
                    "email": "server-kit-vless:old-client",
                }]},
            }],
            "outbounds": [{
                "tag": "server-kit-vless-old-client",
                "protocol": "freedom",
            }],
            "routing": {"rules": [{
                "type": "field",
                "user": ["server-kit-vless:old-client"],
                "outboundTag": "server-kit-vless-old-client",
            }]},
        }
        rendered = vless_access.render_config(config, vless_access.empty_policy(), "vless-public", "10.20.0.0/24")
        self.assertEqual(rendered["inbounds"][0]["settings"]["clients"], [])
        self.assertEqual(rendered["outbounds"], [])
        self.assertEqual(rendered["routing"]["rules"], [])



def _client(name: str, uuid: str, enabled: bool = True, allow: list | None = None) -> dict:
    return {"uuid": uuid, "email": f"server-kit-vless:{name}", "enabled": enabled, "legacy_stash": False,
            "allow": allow if allow is not None else []}


class RemovedClientTests(unittest.TestCase):
    """X19：删一个受限 VLESS 客户端，xray 配置里一点不留它的；apply 靠 changes 知道删了谁（记进待收拾清单）。"""

    BASE = {
        "inbounds": [{"tag": "vless-public", "protocol": "vless", "settings": {"clients": [{
            "id": "11111111-1111-4111-8111-111111111111", "email": "generic", "flow": "xtls-rprx-vision"}]}}],
        "outbounds": [{"tag": "direct", "protocol": "freedom"}, {"tag": "block", "protocol": "blackhole"}],
        "routing": {"rules": [{"type": "field", "ip": ["geoip:private"], "outboundTag": "block"}]},
    }

    def policy(self, *names: str) -> dict:
        clients = {
            "gone-phone": _client("gone-phone", "22222222-2222-4222-8222-222222222222", allow=[
                {"target": "office-pc", "ip": "10.20.0.101", "ports": [22], "network": "tcp"}]),
            "kept-phone": _client("kept-phone", "33333333-3333-4333-8333-333333333333", allow=[
                {"target": "apie-p15v", "ip": "10.20.0.201", "ports": [443], "network": "tcp"}]),
        }
        return {"version": 1, "clients": {name: clients[name] for name in names}}

    def test_removed_client_leaves_no_rule_outbound_or_dial_chain(self) -> None:
        before = vless_access.render_config(self.BASE, self.policy("gone-phone", "kept-phone"), "vless-public",
                                            "10.20.0.0/24", self_addresses=("203.0.113.7",))
        after = vless_access.render_config(before, self.policy("kept-phone"), "vless-public", "10.20.0.0/24",
                                           self_addresses=("203.0.113.7",))
        text = json.dumps(after)
        self.assertNotIn("gone-phone", text)   # 改前留着两条 user 是它的挡法规则
        # 别人的规则、出站一字不变（拨号挡法的号随排序变，比的是去掉号的形状）
        kept = lambda config: [rule for rule in config["routing"]["rules"]
                               if "server-kit-vless:kept-phone" in rule.get("user", [])]
        self.assertEqual(kept(after), kept(before))
        unmarked = lambda config: [dial_guard.without_mark(item) for item in config["outbounds"]
                                   if "kept-phone" in item.get("tag", "")]
        self.assertEqual(unmarked(after), unmarked(before))
        self.assertEqual([item["email"] for item in after["inbounds"][0]["settings"]["clients"]],
                         ["generic", "server-kit-vless:kept-phone"])
        # 拨号挡法的表：只剩一条放行链，放的是剩下那台的 10.20.0.201:443
        table = dial_guard.render_table(after, "0" * 64)
        self.assertEqual(table.count("chain allow_"), 1)
        self.assertIn("ip daddr 10.20.0.201 tcp dport 443 accept", table)
        self.assertNotIn("10.20.0.101", table)
        # 不是我们的规则（没有 user、user 不是 server-kit-vless: 开头的）照留
        self.assertIn({"type": "field", "ip": ["geoip:private"], "outboundTag": "block"}, after["routing"]["rules"])

    def test_foreign_user_rules_are_kept(self) -> None:
        config = json.loads(json.dumps(self.BASE))
        foreign = {"type": "field", "user": ["someone-else"], "ip": ["10.9.9.9/32"], "outboundTag": "block"}
        config["routing"]["rules"].append(foreign)
        rendered = vless_access.render_config(config, self.policy("kept-phone"), "vless-public", "10.20.0.0/24")
        self.assertIn(foreign, rendered["routing"]["rules"])

    def test_mid_relay_and_legacy_guard_rules_are_kept(self) -> None:
        """审查补：按 server-kit-vless: 前缀清自己的规则，不碰 MID、转发身份、通用身份那几家的（它们由 relay-refresh 管）。"""
        config = json.loads(json.dumps(self.BASE))
        others = [
            {"type": "field", "user": ["server-kit-mid:kept-phone"], "ip": ["10.0.0.0/8"], "outboundTag": "server-kit-mid-block"},
            {"type": "field", "user": ["server-kit-relay-vless:kept-phone:111111111111"],
             "outboundTag": "server-kit-relay-exit-111111111111"},
            {"type": "field", "user": ["server-kit-mid-legacy"], "ip": ["geoip:private"], "outboundTag": "block"},
        ]
        config["routing"]["rules"] = others + config["routing"]["rules"]
        for names in (("gone-phone", "kept-phone"), ("kept-phone",), ()):
            rendered = vless_access.render_config(config, self.policy(*names), "vless-public", "10.20.0.0/24")
            for rule in others:
                self.assertIn(rule, rendered["routing"]["rules"], names)

    def test_changes_lists_removed_disabled_and_enabled_clients(self) -> None:
        active = self.policy("gone-phone", "kept-phone")
        pending = self.policy("kept-phone")
        pending["clients"]["kept-phone"]["enabled"] = False
        self.assertEqual(vless_access.membership_changes(active, pending),
                         [("removed", "gone-phone"), ("disabled", "kept-phone")])
        self.assertEqual(vless_access.membership_changes(pending, active),
                         [("enabled", "kept-phone")])
        # 停用的删掉也算删了；只改放行、兼容不算
        parked = self.policy("gone-phone")
        parked["clients"]["gone-phone"]["enabled"] = False
        self.assertEqual(vless_access.membership_changes(parked, self.policy()), [("removed", "gone-phone")])
        edited = self.policy("kept-phone")
        edited["clients"]["kept-phone"]["allow"] = []
        edited["clients"]["kept-phone"]["legacy_stash"] = True
        self.assertEqual(vless_access.membership_changes(self.policy("kept-phone"), edited), [])

    def test_changes_command_reads_active_and_pending(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            active, pending = root / "active.json", root / "pending.json"
            active.write_text(json.dumps(self.policy("gone-phone", "kept-phone")), encoding="utf-8")
            arguments = ["--active", str(active), "--pending", str(pending), "--peer-db", str(root / "peers.tsv"),
                         "--awg-state", str(root / "manager.conf"), "changes"]
            output = io.StringIO()
            with contextlib.redirect_stdout(output):   # 没有候选：什么都没变
                parsed = vless_access.build_parser().parse_args(arguments)
                parsed.function(parsed)
            self.assertEqual(output.getvalue(), "")
            pending.write_text(json.dumps(self.policy("kept-phone")), encoding="utf-8")
            output = io.StringIO()
            with contextlib.redirect_stdout(output):
                parsed = vless_access.build_parser().parse_args(arguments)
                parsed.function(parsed)
            self.assertEqual(output.getvalue(), "removed\tgone-phone\n")


class CommitSnapshotTests(unittest.TestCase):
    """X19 审查低 6：commit --snapshot 提交的是快照；候选和快照一字不差才删候选，被改过就留着、提示再 apply。"""

    def run_commit(self, root: Path) -> str:
        arguments = ["--active", str(root / "active.json"), "--pending", str(root / "pending.json"),
                     "--peer-db", str(root / "peers.tsv"), "--awg-state", str(root / "manager.conf"),
                     "commit", "--snapshot", str(root / "snapshot.json")]
        errors = io.StringIO()
        with contextlib.redirect_stderr(errors):
            parsed = vless_access.build_parser().parse_args(arguments)
            parsed.function(parsed)
        return errors.getvalue()

    def test_unchanged_pending_is_committed_and_removed(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            snapshot = json.dumps({"version": 1, "clients": {"a": _client("a", "22222222-2222-4222-8222-222222222222")}})
            (root / "pending.json").write_text(snapshot, encoding="utf-8")
            (root / "snapshot.json").write_text(snapshot, encoding="utf-8")
            self.assertEqual(self.run_commit(root), "")
            self.assertFalse((root / "pending.json").exists())
            self.assertEqual(json.loads((root / "active.json").read_text(encoding="utf-8")), json.loads(snapshot))

    def test_pending_changed_after_snapshot_is_kept(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            clients = {"a": _client("a", "22222222-2222-4222-8222-222222222222"),
                       "b": _client("b", "33333333-3333-4333-8333-333333333333")}
            (root / "snapshot.json").write_text(json.dumps({"version": 1, "clients": clients}), encoding="utf-8")
            later = json.dumps({"version": 1, "clients": {"a": clients["a"]}})
            (root / "pending.json").write_text(later, encoding="utf-8")
            self.assertIn("被改过", self.run_commit(root))
            self.assertEqual((root / "pending.json").read_text(encoding="utf-8"), later)
            self.assertEqual(set(json.loads((root / "active.json").read_text(encoding="utf-8"))["clients"]), {"a", "b"})


if __name__ == "__main__":
    unittest.main()
