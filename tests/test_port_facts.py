#!/usr/bin/env python3
"""验证端口事实 module 的采集、投影和安全边界。"""

from __future__ import annotations

import json
import re
import tempfile
import unittest
from pathlib import Path

from lib.server_kit_port_facts import (
    PortFacts,
    PortFactsError,
    PortFactSources,
    compact_ports,
)


class MemoryObservationAdapter:
    """测试使用的主机观察 adapter。"""

    def __init__(self, sockets: list[dict[str, object]]) -> None:
        self._sockets = sockets

    def sockets(self) -> list[dict[str, object]]:
        return list(self._sockets)

    def unit_states(self, units):
        return {unit: {"enabled": True, "active": True} for unit in units}


class PortFactsTests(unittest.TestCase):
    def setUp(self) -> None:
        self.temporary = tempfile.TemporaryDirectory()
        self.addCleanup(self.temporary.cleanup)
        root = Path(self.temporary.name)
        self.sources = PortFactSources(
            security=root / "security.json",
            awg=root / "awg.conf",
            mosh=root / "mosh.conf",
            management=root / "management.conf",
            xray=root / "xray.json",
            clash_service=root / "clash.json",
            wstunnel=root / "wstunnel.json",
            frontdoor=root / "frontdoor.json",
        )
        self.sources.security.write_text(json.dumps({"ssh": {
            "public_address": "203.0.113.10", "public_port": 62222,
            "public_bind_address": "0.0.0.0",
            "amneziawg_address": "10.20.0.1", "amneziawg_port": 22,
        }}), encoding="utf-8")
        self.sources.awg.write_text(
            "AWG_IFACE=awg0\nAWG_SERVER_IP=10.20.0.1\n"
            "AWG_SUBNET_CIDR=10.20.0.0/24\nAWG_PRIMARY_PORT=443\n"
            "AWG_BACKUP_PORT1=1848\nAWG_BACKUP_PORT2=\n",
            encoding="utf-8",
        )
        self.sources.mosh.write_text(
            "MOSH_ENABLED=yes\nMOSH_BIND_IP=10.20.0.1\nMOSH_INTERFACE=awg0\n"
            "MOSH_SUBNET_CIDR=10.20.0.0/24\nMOSH_PORT_START=60001\nMOSH_PORT_END=60010\n",
            encoding="utf-8",
        )
        self.sources.management.write_text(
            "MANAGEMENT_ENABLED=yes\nMANAGEMENT_AWG_IP=10.20.0.1\nMANAGEMENT_PORT=9080\n",
            encoding="utf-8",
        )
        self.sources.xray.write_text(json.dumps({"inbounds": [{
            "listen": "0.0.0.0", "port": 443, "protocol": "vless",
            "streamSettings": {"network": "tcp", "realitySettings": {"target": "www.cloudflare.com:443"}},
        }]}), encoding="utf-8")
        self.sources.clash_service.write_text(json.dumps({"port": 52541}), encoding="utf-8")

    def collect(self, *extra: dict[str, object]) -> PortFacts:
        sockets = [*extra,
            {"protocol": "tcp", "address": "0.0.0.0", "port": 62222, "process": "sshd"},
            {"protocol": "tcp", "address": "10.20.0.1", "port": 22, "process": "sshd"},
            {"protocol": "tcp", "address": "0.0.0.0", "port": 443, "process": "xray"},
            {"protocol": "tcp", "address": "0.0.0.0", "port": 52541, "process": "python3"},
            {"protocol": "udp", "address": "0.0.0.0", "port": 443, "process": "awg"},
            {"protocol": "tcp", "address": "10.20.0.1", "port": 9080, "process": "gunicorn"},
            {"protocol": "tcp", "address": "0.0.0.0", "port": 14525, "process": "other"},
        ]
        return PortFacts.collect(self.sources, MemoryObservationAdapter(sockets))

    def test_collects_once_and_projects_consistent_service_and_firewall_views(self) -> None:
        facts = self.collect()
        self.assertEqual(facts.service_summaries()["server-kit-mosh"], "UDP 60001-60010 · AWG 内网 · 按需")
        rows = facts.firewall_rows()
        self.assertIn(("内网入口", "AWG", "UDP", "60001-60010"), rows)
        self.assertEqual(facts.unmanaged[0]["port"], 14525)

    def test_leftover_tcp_split_config_no_longer_changes_facts(self) -> None:
        """TCP 中转已下线：线上删完规则后 /etc/server-kit/tcp-split.json 可能还留着，端口事实和防火墙计划都不能因此变。"""
        render = lambda facts: facts.render_nft("eth0", "203.0.113.10", "awg0", "10.20.0.1", "10.20.0.0/24")
        baseline = self.collect()
        leftover = Path(self.temporary.name) / "tcp-split.json"
        for content in (
            json.dumps({"schema_version": 1, "rules": []}),
            json.dumps({"schema_version": 1, "rules": [
                {"id": "git-ssh", "name": "Git SSH", "enabled": True, "listen_port": 2222}]}),
            "{broken",
        ):
            with self.subTest(content=content):
                leftover.write_text(content, encoding="utf-8")
                facts = self.collect()
                self.assertEqual(
                    {key: value for key, value in facts.document.items() if key != "generated_at"},
                    {key: value for key, value in baseline.document.items() if key != "generated_at"},
                )
                self.assertEqual(render(facts), render(baseline))
        self.assertFalse(any(str(item["id"]).startswith("tcp-split") for item in baseline.listeners))
        self.assertIn("set awg_tcp_ports {\n        type inet_service\n        elements = { 22, 9080 }", render(baseline))

    def test_leftover_msgrelay_listener_is_unmanaged_and_not_opened(self) -> None:
        """消息收发器已下线（ADR 0011）：线上停服务前 8446 上可能还有旧进程在听，只算未登记的监听，重建主防火墙时不放行。"""
        socket = {"protocol": "tcp", "address": "0.0.0.0", "port": 8446, "process": "python3"}
        render = lambda facts: facts.render_nft("eth0", "203.0.113.10", "awg0", "10.20.0.1", "10.20.0.0/24")
        facts = self.collect(socket)
        self.assertIn(8446, {item["port"] for item in facts.unmanaged})
        self.assertNotIn(8446, {item["port"] for item in facts.listeners})
        self.assertNotIn("8446", render(facts))

    def test_custom_firewall_listener_stays_out_of_the_base_rules(self) -> None:
        """firewall: custom 的监听由组件自己以带归属的自定义端口放行，按清单重建主防火墙时不写进基础规则（否则自定义端口关不掉）。"""
        import copy
        render = lambda facts: facts.render_nft("eth0", "203.0.113.10", "awg0", "10.20.0.1", "10.20.0.0/24")
        facts = self.collect()
        self.assertIn("52541", render(facts))
        document = copy.deepcopy(facts.document)
        next(item for item in document["listeners"] if item["port"] == 52541)["firewall"] = "custom"
        self.assertNotIn("52541", render(PortFacts(document)))

    def test_wstunnel_listener_is_known_and_opened_only_after_public_release(self) -> None:
        wstunnel = {"protocol": "tcp", "address": "0.0.0.0", "port": 8444, "process": "wstunnel"}
        render = lambda facts: facts.render_nft("eth0", "203.0.113.10", "awg0", "10.20.0.1", "10.20.0.0/24")
        self.assertIn(8444, {item["port"] for item in self.collect(wstunnel).unmanaged})

        config = {"schema_version": 1, "enabled": True, "listen_port": 8444, "tls_enabled": False,
                  "firewall_open": True, "channels": []}
        self.sources.wstunnel.write_text(json.dumps(config), encoding="utf-8")
        facts = self.collect(wstunnel)
        listener = {item["id"]: item for item in facts.listeners}["wstunnel"]
        self.assertEqual((listener["exposure"], listener["service"]), ("public", "server-kit-wstunnel.service"))
        self.assertTrue(listener["listening"])
        self.assertNotIn(8444, {item["port"] for item in facts.unmanaged})
        self.assertIn(", 8444", render(facts))
        self.assertFalse(facts.audit_lines()[1] and any("8444" in line for line in facts.audit_lines()[0]))

        self.sources.wstunnel.write_text(json.dumps({**config, "firewall_open": False}), encoding="utf-8")
        facts = self.collect(wstunnel)
        self.assertNotIn(8444, {item["port"] for item in facts.unmanaged})
        self.assertNotIn("8444", render(facts))

        for broken in ({**config, "enabled": False}, {**config, "listen_port": "8444"}):
            self.sources.wstunnel.write_text(json.dumps(broken), encoding="utf-8")
            self.assertNotIn("wstunnel", {item["id"] for item in self.collect(wstunnel).listeners})
        self.sources.wstunnel.write_text("{broken", encoding="utf-8")
        self.assertNotIn("wstunnel", {item["id"] for item in self.collect(wstunnel).listeners})

    def test_client_report_port_is_opened_on_awg_only_while_its_service_listens(self) -> None:
        """线路上报口（设计 7.2）：跟管理网站听同一个内网地址；端口事实只放有服务在听的口，所以没起来时不放行。"""
        render = lambda facts: facts.render_nft("eth0", "203.0.113.10", "awg0", "10.20.0.1", "10.20.0.0/24")
        awg_ports = lambda facts: re.search(r"set awg_tcp_ports \{[^}]*?(?:elements = \{ ([^}]*) \})?\s*\}", render(facts)).group(1)
        report = {"protocol": "tcp", "address": "10.20.0.1", "port": 9081, "process": "python3"}

        facts = self.collect()
        listener = {item["id"]: item for item in facts.listeners}["client-report"]
        self.assertEqual(
            (listener["service"], listener["exposure"], listener["bind_addresses"], listener["port"], listener["listening"]),
            ("server-kit-client-report.service", "amneziawg", ["10.20.0.1"], 9081, False))
        self.assertEqual(awg_ports(facts), "22, 9080")
        self.assertIn("异常：client-report 服务运行但未监听 tcp/9081", facts.audit_lines()[0])   # 在跑却没在听，审计要报

        facts = self.collect(report)
        self.assertEqual(awg_ports(facts), "22, 9080, 9081")
        self.assertNotIn(9081, {item["port"] for item in facts.unmanaged})
        self.assertIn(("内网入口", "AWG", "TCP", "22/9080-9081"), facts.firewall_rows())
        # 公网那一侧从不放它
        self.assertNotIn("9081", re.search(r"set public_tcp_ports \{[^}]*\}", render(facts)).group(0))

        # 装了但没启用、或停着：哪怕端口还被别的进程占着也不放
        import copy
        for state in ({"enabled": False}, {"service_active": False}):
            document = copy.deepcopy(facts.document)
            next(item for item in document["listeners"] if item["id"] == "client-report").update(state)
            self.assertEqual(awg_ports(PortFacts(document)), "22, 9080", state)

        # 管理网站没装在 AWG 内网地址上时没有这个口
        self.sources.management.write_text("MANAGEMENT_ENABLED=no\n", encoding="utf-8")
        self.assertNotIn("client-report", {item["id"] for item in self.collect(report).listeners})

    def test_optional_second_backup_is_not_required(self) -> None:
        facts = self.collect()
        self.assertNotIn("amneziawg-backup2", {item["id"] for item in facts.listeners})
        rules = facts.render_nft(
            "eth0", "203.0.113.10", "awg0", "10.20.0.1", "10.20.0.0/24"
        )
        self.assertIn("1848", rules)
        self.assertNotIn("8443", rules)

    def test_only_through_the_frontdoor_leaves_443_as_the_only_public_tcp_port_besides_ssh(self) -> None:
        sockets = (
            {"protocol": "tcp", "address": "0.0.0.0", "port": 8443, "process": "python3"},
            {"protocol": "tcp", "address": "127.0.0.1", "port": 8444, "process": "wstunnel"},
            {"protocol": "tcp", "address": "127.0.0.1", "port": 9443, "process": "nginx"},
        )
        render = lambda facts: facts.render_nft("eth0", "203.0.113.10", "awg0", "10.20.0.1", "10.20.0.0/24")
        public_tcp = lambda rules: re.search(r"set public_tcp_ports \{[^}]*elements = \{ ([^}]*) \}", rules).group(1)
        self.sources.wstunnel.write_text(json.dumps({"enabled": True, "listen_port": 8444, "listen_host": "127.0.0.1",
                                                     "firewall_open": True}), encoding="utf-8")
        self.sources.frontdoor.write_text(json.dumps({"enabled": True, "fqdn": "door.example.net"}), encoding="utf-8")
        before = render(self.collect(*sockets))
        self.assertIn("52541", public_tcp(before))
        # 普通文件服务已下线：还没停掉的旧进程在 8443 上听着，也只算未登记的监听，不对公网放行
        self.assertNotIn("8443", public_tcp(before))
        # 只听本机的 wstunnel 就算 firewall_open 还是真，也不对公网放行
        self.assertNotIn("8444", public_tcp(before))

        self.sources.frontdoor.write_text(json.dumps({"enabled": True, "fqdn": "door.example.net", "exclusive": True}),
                                          encoding="utf-8")
        facts = self.collect(*sockets)
        self.assertEqual(public_tcp(render(facts)), "443, 62222")
        listeners = {item["id"]: item for item in facts.listeners}
        self.assertEqual(listeners["clash-subscription"]["firewall"], "closed")
        self.assertNotIn("file-service", listeners)
        self.assertEqual((listeners["frontdoor"]["exposure"], listeners["frontdoor"]["listening"]), ("loopback", True))
        # 订阅服务仍是必要的公网服务（只是经前门进来），规则照样生成得出来
        self.assertTrue(listeners["clash-subscription"]["listening"])

    def test_passthrough_moves_the_frontdoor_site_to_another_loopback_port(self) -> None:
        sockets = (
            {"protocol": "tcp", "address": "127.0.0.1", "port": 9443, "process": "nginx"},
            {"protocol": "tcp", "address": "127.0.0.1", "port": 9444, "process": "nginx"},
        )
        self.sources.frontdoor.write_text(json.dumps({"enabled": True, "fqdn": "door.example.net"}), encoding="utf-8")
        self.assertNotIn("frontdoor-site", {item["id"] for item in self.collect(*sockets[:1]).listeners})
        self.sources.frontdoor.write_text(json.dumps({
            "enabled": True, "fqdn": "door.example.net",
            "passthrough": [{"sni": "hub.example.net", "upstream": "10.20.0.74:8444"}]}), encoding="utf-8")
        facts = self.collect(*sockets)
        listeners = {item["id"]: item for item in facts.listeners}
        self.assertEqual((listeners["frontdoor-site"]["port"], listeners["frontdoor-site"]["exposure"],
                          listeners["frontdoor-site"]["firewall"]), (9444, "loopback", "closed"))
        self.assertTrue(listeners["frontdoor-site"]["listening"])
        self.assertNotIn(9444, {item["port"] for item in facts.unmanaged})
        self.assertIn("按域名直通：hub.example.net → 10.20.0.74:8444", listeners["frontdoor"]["purpose"])

    def test_configured_public_ssh_port_is_in_firewall_projection(self) -> None:
        config = json.loads(self.sources.security.read_text(encoding="utf-8"))
        config["ssh"]["public_port"] = 32117
        self.sources.security.write_text(json.dumps(config), encoding="utf-8")
        facts = self.collect({"protocol": "tcp", "address": "0.0.0.0", "port": 32117, "process": "sshd"})
        self.assertIn(32117, facts.firewall_sets()[("public", "TCP")])

    def test_public_rules_follow_interface_and_ports_without_pinning_public_ipv4(self) -> None:
        rules = self.collect().render_nft(
            "eth0", "203.0.113.10", "awg0", "10.20.0.1", "10.20.0.0/24"
        )
        self.assertIn('iifname "eth0" tcp dport @public_tcp_ports', rules)
        self.assertIn('iifname "eth0" udp dport @public_udp_ports', rules)
        self.assertNotIn('meta nfproto ipv6 iifname "eth0"', rules)
        self.assertNotIn("ip daddr 203.0.113.10", rules)

    def test_shadowsocks_xray_inbound_manages_tcp_and_udp(self) -> None:
        self.sources.xray.write_text(json.dumps({"inbounds": [{
            "tag": "server-kit-relay",
            "listen": "0.0.0.0",
            "port": 2083,
            "protocol": "shadowsocks",
            "settings": {"network": "tcp,udp"},
        }]}), encoding="utf-8")
        sockets = [
            {"protocol": "tcp", "address": "0.0.0.0", "port": 2083, "process": "xray"},
            {"protocol": "udp", "address": "0.0.0.0", "port": 2083, "process": "xray"},
        ]
        facts = PortFacts.collect(self.sources, MemoryObservationAdapter(sockets))
        relay = {item["id"]: item for item in facts.listeners if item["port"] == 2083}
        self.assertEqual(set(relay), {"xray-0-tcp", "xray-0-udp"})
        self.assertTrue(all(item["listening"] for item in relay.values()))
        sets = facts.firewall_sets()
        self.assertIn(2083, sets[("public", "TCP")])
        self.assertIn(2083, sets[("public", "UDP")])

    def test_legacy_document_is_normalized_but_unknown_schema_is_rejected(self) -> None:
        legacy = PortFacts({
            "policy": {"unmanaged_firewall_action": "deny_by_default"},
            "listeners": [{
                "protocol": "tcp", "port": 22, "exposure": "amneziawg",
                "enabled": True, "service_active": True, "listening": True,
            }],
            "observed_unmanaged": [],
        })
        self.assertEqual(legacy.document["schema_version"], 1)
        with self.assertRaises(PortFactsError):
            PortFacts({"schema_version": 9})

    def test_write_leaves_file_alone_when_only_the_timestamp_would_change(self) -> None:
        # ports.json 是被反复重写的缓存：端口事实没变时文件要逐字节不动，发布时的受保护文件比对才不会误判。
        target = Path(self.temporary.name) / "ports.json"
        first = self.collect()
        first.write(target)
        before = target.read_bytes()
        again = self.collect()
        again.document["generated_at"] = "2099-01-01T00:00:00+00:00"
        again.write(target)
        self.assertEqual(target.read_bytes(), before)
        changed = self.collect({"protocol": "tcp", "address": "0.0.0.0", "port": 14526, "process": "other2"})
        changed.write(target)
        self.assertNotEqual(target.read_bytes(), before)
        self.assertIn(14526, [item["port"] for item in json.loads(target.read_text(encoding="utf-8"))["observed_unmanaged"]])

    def test_write_to_a_temp_file_copies_the_previous_bytes_when_facts_are_unchanged(self) -> None:
        # refresh-ports 写临时文件再 install 过去：临时文件要和上一版逐字节一样，install 回去哈希才不变。
        current = Path(self.temporary.name) / "ports.json"
        self.collect().write(current)
        before = current.read_bytes()
        temp = Path(self.temporary.name) / ".ports.tmp"
        again = self.collect()
        again.document["generated_at"] = "2099-01-01T00:00:00+00:00"
        again.write(temp, previous=current)
        self.assertEqual(temp.read_bytes(), before)
        self.collect({"protocol": "tcp", "address": "0.0.0.0", "port": 14527, "process": "x"}).write(temp, previous=current)
        self.assertNotEqual(temp.read_bytes(), before)

    def test_write_replaces_unreadable_or_missing_file(self) -> None:
        target = Path(self.temporary.name) / "ports.json"
        target.write_text("{not json", encoding="utf-8")
        self.collect().write(target)
        self.assertEqual(json.loads(target.read_text(encoding="utf-8"))["schema_version"], 1)
        target.unlink()
        self.collect().write(target)
        self.assertTrue(target.is_file())

    def test_port_range_compaction_is_stable(self) -> None:
        self.assertEqual(compact_ports({60003, 60001, 60002, 62222}), "60001-60003/62222")


if __name__ == "__main__":
    unittest.main()
