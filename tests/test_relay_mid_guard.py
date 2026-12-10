#!/usr/bin/env python3
"""X17 第一段：共用 MID 身份（vless-public 里没 email 的通用客户端）不许经 VPS 进私网、本机和 VPS 自己的公网地址。

生产 11-19 只读核过：通用客户端落到第一个出站 direct，xray 以 nobody 跑，nft 只管 awg0 转发，本机发出的不管，
所以拿着它的（删掉的设备、受限节点）能连 AWG 网段任何端口、127.0.0.1 上的服务、10.20.0.1 上的面板和 SSH。
"""

from __future__ import annotations

import json
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from lib.server_kit_mid_identity import GUARDED_TARGETS, MID_LEGACY_EMAIL
from lib.server_kit_relay import (
    BLOCK_OUTBOUND_TAG,
    OUTBOUND_TAG,
    VLESS_EMAIL_PREFIX,
    enable_vless,
    initialize,
    main as relay_cli,
    render_xray,
)
from lib.server_kit_public_endpoint import addresses_from_ip_json, vps_self_addresses
from lib.vless_access import render_config as render_vless_access


LEGACY_ID = "11111111-1111-4111-8111-111111111111"
SELF = ["203.0.113.7/32", "2001:db8:1::7/128"]
# 写死，不从被测模块引：少了哪一段这里要红
# 私网各段也写死（审查低：不全靠 geoip.dat 里有没有）
EXPECTED_TARGETS = ("geoip:private", "10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16", "100.64.0.0/10", "169.254.0.0/16", "fc00::/7", "fe80::/10",
                    "0.0.0.0/8", "127.0.0.0/8", "::/128", "::1/128")


def guard_rules(config: dict, user: str, block_tag: str = BLOCK_OUTBOUND_TAG) -> list[dict]:
    return [rule for rule in config["routing"]["rules"]
            if user in rule.get("user", []) and rule.get("outboundTag") == block_tag]


class GuardFixture(unittest.TestCase):
    """一台 VPS 的最小现状（不带题；X17 第二段每台 MID 的题 tests/test_mid_identity.py 也用它）：一台 AWG 设备、
    一个出口、入站里只有通用客户端，路由里一条不按 user 的规则（挡法要排在它前面）。"""

    def setUp(self) -> None:
        self.temporary = tempfile.TemporaryDirectory()
        self.addCleanup(self.temporary.cleanup)
        self.root = Path(self.temporary.name)
        self.config = self.root / "server-relay.json"
        self.inputs = self.root / "clash-inputs.json"
        self.xray = self.root / "xray.json"
        self.peers = self.root / "peers.tsv"
        self.policy = self.root / "vless-access.json"
        self.inputs.write_text(json.dumps({
            "version": 4, "airports": [], "default_exit_id": "111111111111", "awg_exit_selections": {},
            "exits": [{"id": "111111111111", "name": "Primary", "proxy": {
                "name": "EXIT.Primary", "type": "socks5", "server": "primary.example.com", "port": 45001,
            }}],
        }), encoding="utf-8")
        self.peers.write_text("office-pc\t10.20.0.101\n", encoding="utf-8")
        self.policy.write_text(json.dumps({"version": 1, "clients": {}}), encoding="utf-8")
        self.write_xray([{"id": LEGACY_ID, "level": 0, "flow": "xtls-rprx-vision"}])

    def write_xray(self, clients: list[dict], rules: list[dict] | None = None) -> None:
        self.xray.write_text(json.dumps({
            "inbounds": [{"tag": "vless-public", "port": 443, "protocol": "vless",
                          "settings": {"clients": clients, "decryption": "none"}}],
            "outbounds": [{"tag": "direct", "protocol": "freedom"}, {"tag": "block", "protocol": "blackhole"}],
            # 生产上没有不按 user 的规则；这里放一条，核挡法排在它前面
            "routing": {"rules": rules if rules is not None else [
                {"type": "field", "ip": ["198.51.100.0/24"], "outboundTag": "direct"},
            ]},
        }), encoding="utf-8")

    def render(self) -> dict:
        return render_xray(self.config, self.inputs, self.xray, self.peers, self.policy, self_addresses=SELF)

    def clients(self, config: dict) -> list[dict]:
        return next(item for item in config["inbounds"] if item.get("tag") == "vless-public")["settings"]["clients"]

    def assert_guard_first(self, config: dict, user: str, block_tag: str = BLOCK_OUTBOUND_TAG) -> None:
        rules = config["routing"]["rules"]
        guards = guard_rules(config, user, block_tag)
        self.assertEqual(len(guards), 1, f"{user} 的挡法要有、只有一条")
        guard = guards[0]
        self.assertEqual(tuple(GUARDED_TARGETS), EXPECTED_TARGETS)
        for target in (*EXPECTED_TARGETS, *SELF):
            self.assertIn(target, guard["ip"])
        # 挡法排在任何不按 user 的规则、任何会把这个用户送去别的出站的规则之前
        position = rules.index(guard)
        for index, rule in enumerate(rules):
            if rule is guard:
                continue
            if "inboundTag" in rule:   # 只管别的入站（统计口、Shadowsocks 中转）的规则碰不到这个用户
                continue
            if "user" not in rule or user in rule.get("user", []):
                self.assertLess(position, index, f"挡法要排在 {rule} 前面")
        self.assertEqual(config["routing"].get("domainStrategy"), "IPIfNonMatch")
        self.assertIn({"tag": block_tag, "protocol": "blackhole", "settings": {}}, config["outbounds"])


class MidLegacyGuardTests(GuardFixture):

    def test_legacy_client_is_tagged_and_guarded_without_changing_its_identity(self) -> None:
        initialize(self.config, 2083)
        enable_vless(self.config)
        rendered = self.render()
        legacy = [item for item in self.clients(rendered) if item.get("email") == MID_LEGACY_EMAIL]
        self.assertEqual(legacy, [{"id": LEGACY_ID, "level": 0, "flow": "xtls-rprx-vision", "email": MID_LEGACY_EMAIL}])
        # 通用客户端还排第一：订阅骨架（render_clash_skeleton）、read_public_inbound 都取它
        self.assertEqual(self.clients(rendered)[0]["id"], LEGACY_ID)
        self.assert_guard_first(rendered, MID_LEGACY_EMAIL)

    def test_public_inbound_sniffing_is_turned_off(self) -> None:
        """审查中 1（主线 11-19 定关掉）：嗅探 routeOnly 开着时，按名字连 A、Host 或 SNI 写公网域名 B，路由按 B 比、
        拨号按 A 连，挡法就绕过去了。规则里没有按域名、协议匹配的，嗅探出来的东西没人用；relay-refresh 时去掉它。"""
        initialize(self.config, 2083)
        enable_vless(self.config)
        value = json.loads(self.xray.read_text(encoding="utf-8"))
        value["inbounds"][0]["sniffing"] = {"enabled": True, "destOverride": ["http", "tls", "quic"], "routeOnly": True}
        self.xray.write_text(json.dumps(value), encoding="utf-8")
        rendered = self.render()
        inbound = next(item for item in rendered["inbounds"] if item.get("tag") == "vless-public")
        self.assertNotIn("sniffing", inbound)
        self.xray.write_text(json.dumps(rendered), encoding="utf-8")
        self.assertEqual(self.render(), rendered)
        # 转发关着也去掉
        relay = json.loads(self.config.read_text(encoding="utf-8"))
        relay["enabled"] = False
        self.config.write_text(json.dumps(relay), encoding="utf-8")
        self.xray.write_text(json.dumps(value), encoding="utf-8")
        inbound = next(item for item in self.render()["inbounds"] if item.get("tag") == "vless-public")
        self.assertNotIn("sniffing", inbound)

    def test_relay_identities_also_cannot_reach_the_vps_itself(self) -> None:
        initialize(self.config, 2083)
        enable_vless(self.config)
        rendered = self.render()
        relay_email = f"{VLESS_EMAIL_PREFIX}office-pc:111111111111"
        self.assert_guard_first(rendered, relay_email)
        exit_route = next(rule for rule in rendered["routing"]["rules"]
                          if rule.get("outboundTag") == f"{OUTBOUND_TAG}-111111111111")
        self.assertIn(relay_email, exit_route["user"])

    def test_guard_is_written_even_when_server_relay_is_off(self) -> None:
        initialize(self.config, 2083)   # vless_enabled 关着
        rendered = self.render()
        self.assert_guard_first(rendered, MID_LEGACY_EMAIL)
        value = json.loads(self.config.read_text(encoding="utf-8"))
        value["enabled"] = False
        self.config.write_text(json.dumps(value), encoding="utf-8")
        rendered = self.render()
        self.assert_guard_first(rendered, MID_LEGACY_EMAIL)
        self.assertFalse(any(str(item.get("email", "")).startswith(VLESS_EMAIL_PREFIX)
                             for item in self.clients(rendered)))
        # X17 第二段：有身份密钥时每台的 MID 和它的挡法照写，不看 enabled、vless_enabled
        enable_vless(self.config)
        for changes in ({"vless_enabled": False}, {"enabled": False}):
            value = json.loads(self.config.read_text(encoding="utf-8"))
            value.update(changes)
            self.config.write_text(json.dumps(value), encoding="utf-8")
            rendered = self.render()
            self.assert_guard_first(rendered, "server-kit-mid:office-pc", "server-kit-mid-block")

    def test_rendering_again_changes_nothing(self) -> None:
        initialize(self.config, 2083)
        enable_vless(self.config)
        first = self.render()
        self.xray.write_text(json.dumps(first), encoding="utf-8")
        self.assertEqual(self.render(), first)

    def test_more_than_one_unnamed_client_each_get_their_own_guarded_email(self) -> None:
        other = "33333333-3333-4333-8333-333333333333"
        self.write_xray([{"id": LEGACY_ID, "flow": "xtls-rprx-vision"}, {"id": other, "email": ""},
                         {"id": "44444444-4444-4444-8444-444444444444", "email": "server-kit-vless:phone"}])
        initialize(self.config, 2083)
        rendered = self.render()
        emails = {item["id"]: item.get("email") for item in self.clients(rendered)}
        self.assertEqual(emails[LEGACY_ID], MID_LEGACY_EMAIL)
        self.assertEqual(emails[other], f"{MID_LEGACY_EMAIL}-2")
        self.assertEqual(emails["44444444-4444-4444-8444-444444444444"], "server-kit-vless:phone")
        self.assert_guard_first(rendered, f"{MID_LEGACY_EMAIL}-2")
        self.assertEqual(set(guard_rules(rendered, MID_LEGACY_EMAIL)[0]["user"]),
                         {MID_LEGACY_EMAIL, f"{MID_LEGACY_EMAIL}-2"})

    def test_vless_access_apply_keeps_the_tag_and_the_guard_in_front(self) -> None:
        initialize(self.config, 2083)
        enable_vless(self.config)
        rendered = self.render()
        applied = render_vless_access(rendered, {"version": 1, "clients": {"phone": {
            "uuid": "22222222-2222-4222-8222-222222222222", "email": "server-kit-vless:phone",
            "enabled": True, "allow": [],
        }}}, "vless-public", "10.20.0.0/24")
        self.assertEqual(self.clients(applied)[0], {**self.clients(rendered)[0]})
        self.assert_guard_first(applied, MID_LEGACY_EMAIL)

    def test_stale_guard_rules_are_replaced_not_stacked(self) -> None:
        initialize(self.config, 2083)
        stale = {"type": "field", "user": [MID_LEGACY_EMAIL], "ip": ["geoip:private"], "outboundTag": BLOCK_OUTBOUND_TAG}
        # 任何点名这个 email 的规则都是这里管的：送它去 direct 的旧规则留着就会抢在挡法前面
        leak = {"type": "field", "user": [MID_LEGACY_EMAIL, "someone"], "ip": ["10.20.0.0/24"], "outboundTag": "direct"}
        self.write_xray([{"id": LEGACY_ID, "email": MID_LEGACY_EMAIL}], rules=[stale, leak])
        rendered = self.render()
        self.assertEqual(len(guard_rules(rendered, MID_LEGACY_EMAIL)), 1)
        self.assertIn(SELF[0], guard_rules(rendered, MID_LEGACY_EMAIL)[0]["ip"])
        named = [rule for rule in rendered["routing"]["rules"] if MID_LEGACY_EMAIL in rule.get("user", [])]
        self.assertEqual(named, guard_rules(rendered, MID_LEGACY_EMAIL))


class SelfAddressTests(unittest.TestCase):
    IP_JSON = json.dumps([
        {"ifname": "lo", "addr_info": [{"family": "inet", "local": "127.0.0.1", "scope": "host"},
                                       {"family": "inet6", "local": "::1", "scope": "host"}]},
        {"ifname": "eth0", "addr_info": [
            {"family": "inet", "local": "203.0.113.7", "scope": "global"},
            {"family": "inet6", "local": "2001:db8:1::7", "scope": "global"},
            {"family": "inet6", "local": "2001:db8:1::abcd", "scope": "global", "temporary": True},
            {"family": "inet6", "local": "fe80::1", "scope": "link"},
        ]},
        {"ifname": "awg0", "addr_info": [{"family": "inet", "local": "10.20.0.1", "scope": "global"}]},
    ])

    def test_interface_addresses_keep_stable_global_scope_ones(self) -> None:
        # 私网的也收（不全靠 geoip.dat）；本机、链路本地、IPv6 临时地址（会轮换，收了每次刷新都重启 xray）不收
        self.assertEqual(addresses_from_ip_json(self.IP_JSON),
                         ["10.20.0.1/32", "203.0.113.7/32", "2001:db8:1::7/128"])

    def test_bad_ip_output_yields_nothing(self) -> None:
        for text in ("", "not json", "{}", '[{"addr_info": "x"}]', '[{"addr_info": [{"local": "x"}]}]'):
            self.assertEqual(addresses_from_ip_json(text), [])

    def test_state_files_add_the_entry_addresses_behind_nat(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            awg = root / "manager.conf"
            public = root / "vless-manager-public"
            awg.write_text('AWG_PUBLIC_IP="198.51.100.20"\nAWG_SUBNET_CIDR="10.20.0.0/24"\n', encoding="utf-8")
            public.write_text('VLESS_PUBLIC_CLIENT_ADDRESS="198.51.100.21"\nVLESS_PUBLIC_PORT="443"\n', encoding="utf-8")
            addresses, warnings = vps_self_addresses(awg, public, ip_reader=lambda: self.IP_JSON)
            self.assertEqual(addresses, ["10.20.0.1/32", "198.51.100.20/32", "198.51.100.21/32",
                                         "203.0.113.7/32", "2001:db8:1::7/128"])
            self.assertEqual(warnings, [])
            # 读不到网卡照样有状态文件里的（记警告）；缺的文件、不是 IP 的跳过
            awg.write_text('AWG_PUBLIC_IP="10.0.0.5"\n', encoding="utf-8")
            public.write_text('VLESS_PUBLIC_CLIENT_ADDRESS="vps.example.com"\n', encoding="utf-8")
            addresses, warnings = vps_self_addresses(awg, public, ip_reader=lambda: None)
            self.assertEqual(addresses, ["10.0.0.5/32"])
            self.assertTrue(warnings)
            addresses, warnings = vps_self_addresses(root / "missing", root / "missing", ip_reader=lambda: "[]")
            self.assertEqual((addresses, warnings), ([], []))

    def test_cli_reads_interfaces_and_state_files(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            config = root / "server-relay.json"
            initialize(config, 2083)
            inputs = root / "inputs.json"
            inputs.write_text(json.dumps({"version": 4, "airports": [], "default_exit_id": "111111111111",
                                          "exits": [{"id": "111111111111", "name": "Primary", "proxy": {
                                              "type": "socks5", "server": "exit.example.net", "port": 1080}}]}),
                              encoding="utf-8")
            xray = root / "xray.json"
            xray.write_text(json.dumps({"inbounds": [{"tag": "vless-public", "protocol": "vless",
                                                      "settings": {"clients": [{"id": LEGACY_ID}]}}],
                                        "outbounds": [], "routing": {"rules": []}}), encoding="utf-8")
            awg = root / "manager.conf"
            awg.write_text('AWG_PUBLIC_IP="198.51.100.20"\n', encoding="utf-8")
            public = root / "vless-manager-public"
            public.write_text('VLESS_PUBLIC_CLIENT_ADDRESS="198.51.100.21"\n', encoding="utf-8")
            output = root / "out.json"
            argv = ["server_kit_relay.py", "render-xray", "--config", str(config), "--clash-inputs", str(inputs),
                    "--xray", str(xray), "--output", str(output), "--peer-db", str(root / "none.tsv"),
                    "--vless-policy", str(root / "none.json"), "--awg-state", str(awg), "--xray-public-state", str(public)]
            ip_command = ["ip", "-j", "address", "show"]
            ip_result = subprocess.CompletedProcess(ip_command, 0, stdout=self.IP_JSON, stderr="")
            # 假 ip 再启动 cat 会受 PATH 和进程调度影响，也可能撞上读网卡的超时。
            with (
                patch.object(sys, "argv", argv),
                patch("lib.server_kit_public_endpoint.subprocess.run", return_value=ip_result) as run_ip,
            ):
                self.assertEqual(relay_cli(), 0)
            run_ip.assert_called_once()
            self.assertEqual(run_ip.call_args.args[0], ip_command)
            rendered = json.loads(output.read_text(encoding="utf-8"))
            guard = guard_rules(rendered, MID_LEGACY_EMAIL)[0]
            for target in ("198.51.100.20/32", "198.51.100.21/32", *SELF, *GUARDED_TARGETS):
                self.assertIn(target, guard["ip"])


if __name__ == "__main__":
    unittest.main()
