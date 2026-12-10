#!/usr/bin/env python3
"""验证服务端中转配置、Xray 投影和订阅节点。"""

from __future__ import annotations

import json
import tempfile
import unittest
from pathlib import Path

from lib.server_kit_relay import (
    BLOCK_OUTBOUND_TAG,
    INBOUND_TAG,
    OUTBOUND_TAG,
    VLESS_EMAIL_PREFIX,
    disable_shadowsocks,
    enable_vless,
    forget_identity,
    initialize,
    mid_client_uuid,
    new_identity,
    relay_client_uuid,
    render_xray,
    subscription_node,
    vless_subscription_nodes,
)
from lib.server_kit_relay_config import RelayError, load_config
from lib.server_kit_relay_dns import configure_dns, effective_dns_exit_ids, render_exit_dns_workers
from lib.vless_access import render_config as render_vless_access


class ServerRelayTests(unittest.TestCase):
    def setUp(self) -> None:
        self.temporary = tempfile.TemporaryDirectory()
        self.addCleanup(self.temporary.cleanup)
        self.root = Path(self.temporary.name)
        self.config = self.root / "server-relay.json"
        self.inputs = self.root / "clash-inputs.json"
        self.xray = self.root / "xray.json"
        self.inputs.write_text(json.dumps({
            "version": 4,
            "airports": [],
            "default_exit_id": "111111111111",
            "awg_exit_selections": {
                "office-pc": ["111111111111", "222222222222"],
                "home-phone": ["222222222222"],
            },
            "exits": [{"id": "111111111111", "name": "Primary", "proxy": {
                "name": "EXIT.Primary",
                "type": "socks5",
                "server": "primary.example.com",
                "port": 45001,
                "username": "relay-user",
                "password": "relay-pass",
                "dialer-proxy": "MID",
            }}, {"id": "222222222222", "name": "Backup", "proxy": {
                "name": "EXIT.Backup", "type": "socks5", "server": "backup.example.com",
                "port": 45002, "dialer-proxy": "MID",
            }}],
        }), encoding="utf-8")
        self.xray.write_text(json.dumps({
            "inbounds": [{"tag": "vless-public", "port": 443, "protocol": "vless"}],
            "outbounds": [{"tag": "direct", "protocol": "freedom"}],
            "routing": {"rules": [{"type": "field", "ip": ["geoip:private"], "outboundTag": "direct"}]},
        }), encoding="utf-8")

    def test_initializes_secret_without_overwriting_existing_port(self) -> None:
        value = initialize(self.config, 2083)
        self.assertGreaterEqual(len(value["password"]), 24)
        self.assertEqual(self.config.stat().st_mode & 0o777, 0o600)
        self.assertEqual(initialize(self.config, 2083)["password"], value["password"])
        with self.assertRaises(RelayError):
            initialize(self.config, 2087)

    def enable_consistent_dns(self, ids=None) -> None:
        initialize(self.config, 2083)
        enable_vless(self.config)
        inputs = json.loads(self.inputs.read_text())
        for index, item in enumerate(inputs["exits"]):
            item["proxy"]["server"] = "proxy.example.test"
            item["proxy"]["port"] = 8001 + index
        self.inputs.write_text(json.dumps(inputs))
        configure_dns(self.config, self.inputs, ids or ["111111111111", "222222222222"])

    def test_consistent_dns_isolates_exit_transport_and_cache_without_bootstrap_cycle(self) -> None:
        self.enable_consistent_dns()
        workers = render_exit_dns_workers(self.config, self.inputs)
        self.assertEqual(set(workers), {"111111111111", "222222222222"})
        local_ports = set()
        for index, worker in enumerate(workers.values()):
            inbound = worker["inbounds"][0]
            self.assertEqual(inbound["listen"], "127.0.0.1")
            self.assertEqual(inbound["settings"]["auth"], "password")
            self.assertFalse(inbound["sniffing"]["enabled"])
            local_ports.add(inbound["port"])
            dns = worker["dns"]
            self.assertEqual(dns["queryStrategy"], "UseIPv4")
            self.assertNotIn("localhost", dns["servers"])
            self.assertTrue(all(server["address"].startswith(("https://1.0.0.1/", "https://8.8.8.8/")) for server in dns["servers"]))
            self.assertTrue(all(server["domains"] == ["regexp:.*"] for server in dns["servers"]))
            self.assertTrue(dns["enableParallelQuery"])
            outbounds = {item["tag"]: item for item in worker["outbounds"]}
            raw = outbounds["dns-transport"]
            data = outbounds["resolved-exit"]
            self.assertEqual(raw["targetStrategy"], "AsIs")
            self.assertEqual(data["targetStrategy"], "ForceIPv4")
            self.assertEqual(raw["settings"], data["settings"])
            self.assertEqual(raw["settings"]["servers"][0]["port"], 8001 + index)
            self.assertEqual(raw["streamSettings"]["sockopt"], {"domainStrategy": "AsIs"})
            self.assertNotIn("proxySettings", raw)
            self.assertEqual(worker["outbounds"][0]["protocol"], "blackhole")
            routing = worker["routing"]
            self.assertEqual(routing["domainStrategy"], "IPOnDemand")
            self.assertEqual(routing["rules"][0]["outboundTag"], "dns-transport")
            self.assertEqual(routing["rules"][0]["inboundTag"], [dns["tag"]])
            self.assertEqual(routing["rules"][0]["port"], "443")
            self.assertEqual(routing["rules"][1]["outboundTag"], "block")
            self.assertEqual(routing["rules"][2]["ip"], ["geoip:private"])
        self.assertEqual(len(local_ports), 2)

    def test_dns_mode_protects_all_main_exits_and_keeps_private_dns(self) -> None:
        self.enable_consistent_dns(["111111111111"])
        peers = self.root / "peers.tsv"
        peers.write_text("")
        policy = self.root / "access.json"
        policy.write_text(json.dumps({"clients": {"client": {"enabled": True}}}))
        base = json.loads(self.xray.read_text())
        base["dns"] = {"hosts": {"git.example.com": "10.20.0.73"}, "servers": ["localhost"]}
        self.xray.write_text(json.dumps(base))
        config = render_xray(self.config, self.inputs, self.xray, peers, policy)
        self.assertEqual(config["dns"], base["dns"])
        primary = next(o for o in config["outbounds"] if o.get("tag") == f"{OUTBOUND_TAG}-111111111111")
        backup = next(o for o in config["outbounds"] if o.get("tag") == f"{OUTBOUND_TAG}-222222222222")
        self.assertEqual(primary["settings"]["servers"][0]["address"], "127.0.0.1")
        self.assertEqual(backup["settings"]["servers"][0]["address"], "127.0.0.1")
        worker = render_exit_dns_workers(self.config, self.inputs)["111111111111"]
        self.assertEqual(primary["settings"]["servers"][0]["port"], worker["inbounds"][0]["port"])
        self.assertEqual(primary["settings"]["servers"][0]["users"][0]["pass"], worker["inbounds"][0]["settings"]["accounts"][0]["pass"])
        self.xray.write_text(json.dumps(config))
        self.assertEqual(config, render_xray(self.config, self.inputs, self.xray, peers, policy))
        configure_dns(self.config, self.inputs, [])
        self.assertEqual(set(render_exit_dns_workers(self.config, self.inputs)), {"111111111111", "222222222222"})
        restored = render_xray(self.config, self.inputs, self.xray, peers, policy)
        self.assertEqual(config, restored)

    def test_vless_automatically_protects_all_exits_without_configure_dns(self) -> None:
        initialize(self.config, 2083)
        enable_vless(self.config)
        workers = render_exit_dns_workers(self.config, self.inputs)
        self.assertEqual(set(workers), {"111111111111", "222222222222"})
        for legacy_selection in ([], ["111111111111"], ["ffffffffffff"]):
            with self.subTest(legacy_selection=legacy_selection):
                relay = json.loads(self.config.read_text())
                relay["dns_consistent_exit_ids"] = legacy_selection
                self.config.write_text(json.dumps(relay))
                self.assertEqual(render_exit_dns_workers(self.config, self.inputs), workers)

    def test_shared_policy_accepts_raw_and_normalized_records_and_validates_ids(self) -> None:
        initialize(self.config, 2083)
        relay = enable_vless(self.config)
        records = json.loads(self.inputs.read_text())["exits"]
        expected = {"111111111111", "222222222222"}
        self.assertEqual(effective_dns_exit_ids(relay, records), expected)
        self.assertEqual(effective_dns_exit_ids(relay, [{"id": item["id"]} for item in records]), expected)
        self.assertEqual(effective_dns_exit_ids(None, records), set())
        for invalid_records in ([records[0], records[0]], [{"id": "invalid"}], [None]):
            with self.subTest(records=invalid_records), self.assertRaises(RelayError):
                effective_dns_exit_ids(relay, invalid_records)

    def test_ss_bootstrap_stays_transitional_but_stale_enabled_policy_fails_closed(self) -> None:
        initialize(self.config, 2083)
        self.assertEqual(render_exit_dns_workers(self.config, self.inputs), {})
        before = self.config.read_bytes()
        with self.assertRaises(RelayError):
            configure_dns(self.config, self.inputs, [])
        self.assertEqual(self.config.read_bytes(), before)
        relay = json.loads(before)
        relay["dns_consistent_exit_ids"] = ["111111111111"]
        self.config.write_text(json.dumps(relay))
        with self.assertRaises(RelayError):
            render_exit_dns_workers(self.config, self.inputs)

    def test_added_and_edited_exits_automatically_update_only_their_worker(self) -> None:
        self.enable_consistent_dns(["111111111111"])
        relay_before = self.config.read_bytes()
        before = render_exit_dns_workers(self.config, self.inputs)
        inputs = json.loads(self.inputs.read_text())
        inputs["exits"].append({
            "id": "333333333333", "name": "Added", "proxy": {
                "type": "socks5", "server": "added.example.com", "port": 1080,
                "username": "new-user", "password": "new-password",
            },
        })
        self.inputs.write_text(json.dumps(inputs))
        added = render_exit_dns_workers(self.config, self.inputs)
        self.assertEqual(set(added), {"111111111111", "222222222222", "333333333333"})
        for exit_id, worker in before.items():
            self.assertEqual(added[exit_id], worker)
        inputs["exits"][-1]["proxy"].update(server="edited.example.com", port=1081, password="edited")
        self.inputs.write_text(json.dumps(inputs))
        edited = render_exit_dns_workers(self.config, self.inputs)
        for exit_id, worker in before.items():
            self.assertEqual(edited[exit_id], worker)
        self.assertEqual(added["333333333333"]["inbounds"], edited["333333333333"]["inbounds"])
        for outbound in edited["333333333333"]["outbounds"]:
            if outbound["protocol"] == "socks":
                gateway = outbound["settings"]["servers"][0]
                self.assertEqual((gateway["address"], gateway["port"]), ("edited.example.com", 1081))
                self.assertEqual(gateway["users"][0]["pass"], "edited")
        self.assertEqual(self.config.read_bytes(), relay_before)

    def test_automatic_policy_rejects_private_gateways_and_unsupported_exits(self) -> None:
        initialize(self.config, 2083)
        enable_vless(self.config)
        inputs = json.loads(self.inputs.read_text())
        for address in ("127.0.0.1", "10.20.0.1", "::1", "localhost", "localhost."):
            with self.subTest(address=address):
                inputs["exits"][1]["proxy"]["server"] = address
                self.inputs.write_text(json.dumps(inputs))
                with self.assertRaises(RelayError):
                    render_exit_dns_workers(self.config, self.inputs)
        inputs["exits"][1]["proxy"].update(type="http", server="gateway.example.com")
        self.inputs.write_text(json.dumps(inputs))
        with self.assertRaises(RelayError):
            render_exit_dns_workers(self.config, self.inputs)

    def test_worker_port_collision_fails_closed_before_saving_policy(self) -> None:
        initialize(self.config, 2083)
        enable_vless(self.config)
        inputs = json.loads(self.inputs.read_text())
        inputs["exits"][1]["id"] = f'{int("111111111111", 16) + 30000:012x}'
        self.inputs.write_text(json.dumps(inputs))
        before = self.config.read_bytes()
        with self.assertRaisesRegex(RelayError, "端口发生冲突"):
            configure_dns(self.config, self.inputs, [])
        self.assertEqual(self.config.read_bytes(), before)

    def test_dns_mode_rejects_unknown_ids_and_local_upstream_without_changing_fact(self) -> None:
        self.enable_consistent_dns()
        before = self.config.read_bytes()
        for selection in (["ffffffffffff"], ["111111111111", "111111111111"]):
            with self.subTest(selection=selection), self.assertRaises(RelayError):
                configure_dns(self.config, self.inputs, selection)
        self.assertEqual(before, self.config.read_bytes())
        inputs = json.loads(self.inputs.read_text())
        inputs["exits"][0]["proxy"]["server"] = "127.0.0.1"
        self.inputs.write_text(json.dumps(inputs))
        with self.assertRaises(RelayError):
            configure_dns(self.config, self.inputs, ["111111111111"])
        self.assertEqual(before, self.config.read_bytes())

    def test_deleted_exit_removes_worker_without_affecting_remaining_exit(self) -> None:
        self.enable_consistent_dns()
        before = render_exit_dns_workers(self.config, self.inputs)
        inputs = json.loads(self.inputs.read_text())
        inputs["exits"].pop()
        self.inputs.write_text(json.dumps(inputs))
        after = render_exit_dns_workers(self.config, self.inputs)
        self.assertEqual(after, {"111111111111": before["111111111111"]})

    def test_renders_managed_inbound_outbound_and_first_routing_rule(self) -> None:
        initialize(self.config, 2083)
        rendered = render_xray(self.config, self.inputs, self.xray)
        inbound = next(item for item in rendered["inbounds"] if item["tag"] == INBOUND_TAG)
        self.assertEqual(inbound["protocol"], "shadowsocks")
        self.assertEqual(inbound["settings"]["network"], "tcp,udp")
        self.assertEqual(inbound["settings"]["method"], "chacha20-poly1305")
        outbound = next(item for item in rendered["outbounds"] if item["tag"] == f"{OUTBOUND_TAG}-111111111111")
        server = outbound["settings"]["servers"][0]
        self.assertEqual((server["address"], server["port"]), ("primary.example.com", 45001))
        self.assertEqual(server["users"][0]["user"], "relay-user")
        self.assertEqual(rendered["routing"]["rules"][0], {
            "type": "field", "inboundTag": [INBOUND_TAG], "ip": ["geoip:private"],
            "outboundTag": BLOCK_OUTBOUND_TAG,
        })
        self.assertEqual(rendered["routing"]["rules"][1], {
            "type": "field", "inboundTag": [INBOUND_TAG], "outboundTag": f"{OUTBOUND_TAG}-111111111111",
        })
        self.assertEqual(len([item for item in render_xray(self.config, self.inputs, self.xray)["inbounds"] if item.get("tag") == INBOUND_TAG]), 1)

    def test_subscription_uses_legacy_stash_cipher_and_hostname_server(self) -> None:
        initialize(self.config, 2083)
        node = subscription_node(self.config, "vpn.example.com")
        assert node is not None
        self.assertEqual(node["type"], "ss")
        self.assertEqual(node["cipher"], "chacha20-ietf-poly1305")
        self.assertTrue(node["udp"])
        self.assertEqual(node["server"], "vpn.example.com")

    def test_disabling_shadowsocks_removes_inbound_and_subscription_node(self) -> None:
        initialize(self.config, 2083)
        disable_shadowsocks(self.config)
        rendered = render_xray(self.config, self.inputs, self.xray)
        self.assertNotIn(INBOUND_TAG, {item.get("tag") for item in rendered["inbounds"]})
        self.assertIsNone(subscription_node(self.config, "198.51.100.10"))

    def test_rejects_non_socks_exit(self) -> None:
        initialize(self.config, 2083)
        self.inputs.write_text('{"exit_proxy":{"type":"vless"}}', encoding="utf-8")
        with self.assertRaises(RelayError):
            render_xray(self.config, self.inputs, self.xray)

    def test_existing_names_keep_their_identity_golden(self) -> None:
        """X16 金样本：没有盐的名字算出来的 UUID 和 X16 以前（main 的 relay_client_uuid）逐个一样，
        别的名字有了盐也不影响它们：上线不用让设备重新取订阅。"""
        relay = {"identity_secret": "x16-golden-secret-" + "0123456789abcdef" * 2}
        golden = [
            ("home-nas", "000000000001", "4fe96a43-7c64-46f8-8ff7-b5d7c6285a27"),
            ("home-nas", "", "af09e4a1-beaa-4941-8d8a-256a0780b13c"),
            ("phone", "a1b2c3d4e5f6", "77074b50-0d13-47d9-9af6-06555906d0dc"),
            ("apie-p15v", "000000000001", "90a83d6f-f9d1-46e6-9c90-45878e7ab691"),
            ("bot-grok", "a1b2c3d4e5f6", "983a995b-f9cf-4b7d-9665-db747cf35fca"),
        ]
        salted = {**relay, "identity_salts": {"other": "f" * 32}}
        for name, exit_id, expected in golden:
            with self.subTest(name=name, exit_id=exit_id):
                self.assertEqual(relay_client_uuid(relay, name, exit_id), expected)
                self.assertEqual(relay_client_uuid(salted, name, exit_id), expected)

    def test_same_name_new_device_gets_a_new_identity_and_the_old_one_leaves_xray(self) -> None:
        """X16：删掉 office-pc 再导入一台同名的：新建时给它新盐，Xray 里只有新 UUID，旧设备留着的订阅里那个
        UUID 不在了；别的设备的 UUID 不变。收拾时删盐。"""
        initialize(self.config, 2083)
        enable_vless(self.config)
        peers = self.root / "peers.tsv"
        peers.write_text("office-pc\t10.20.0.101\nhome-nas\t10.20.0.73\n", encoding="utf-8")
        policy = self.root / "vless-access.json"
        policy.write_text(json.dumps({"version": 1, "clients": {}}), encoding="utf-8")

        def identities() -> set[str]:
            rendered = render_xray(self.config, self.inputs, self.xray, peers, policy)
            return {client["id"] for inbound in rendered["inbounds"] if inbound.get("protocol") == "vless"
                    for client in inbound["settings"]["clients"]
                    if str(client.get("email", "")).startswith(VLESS_EMAIL_PREFIX)}

        before = identities()
        old_desk = relay_client_uuid(load_config(self.config), "office-pc", "111111111111")
        nas = relay_client_uuid(load_config(self.config), "home-nas", "111111111111")
        self.assertTrue({old_desk, nas} <= before)
        self.assertTrue(new_identity(self.config, "office-pc"))
        after = identities()
        new_desk = relay_client_uuid(load_config(self.config), "office-pc", "111111111111")
        self.assertNotEqual(new_desk, old_desk)
        self.assertNotIn(old_desk, after)
        self.assertIn(new_desk, after)
        self.assertIn(nas, after)
        # 订阅里发的就是 Xray 里的那个
        template = {"name": "ENDPOINT.MID.443", "type": "vless", "server": "203.0.113.10", "port": 443, "uuid": "x"}
        nodes = vless_subscription_nodes(self.config, "office-pc", template, [{"id": "111111111111", "name": "Primary"}])
        self.assertEqual([node["uuid"] for node in nodes], [new_desk])
        # 再新建一次又换一个；收拾时删盐；没配服务端转发时什么都不做
        self.assertTrue(new_identity(self.config, "office-pc"))
        self.assertNotEqual(relay_client_uuid(load_config(self.config), "office-pc", "111111111111"), new_desk)
        self.assertTrue(forget_identity(self.config, "office-pc"))
        self.assertNotIn("identity_salts", json.loads(self.config.read_text(encoding="utf-8")))
        self.assertFalse(forget_identity(self.config, "office-pc"))
        self.assertFalse(new_identity(self.root / "absent.json", "office-pc"))
        self.assertFalse((self.root / "absent.json").exists())

    def test_removed_or_disabled_vless_client_leaves_xray_and_others_stay(self) -> None:
        """X19：VLESS 客户端从现行策略里删了（或停用了），relay-refresh 渲染出来的 xray 里没有它的 MID 身份和每个出口
        的转发身份；别的 UUID 一字不变。删 VLESS 收拾、停用后的 relay-refresh 靠的就是这个。"""
        initialize(self.config, 2083)
        enable_vless(self.config)
        peers = self.root / "peers.tsv"
        peers.write_text("office-pc\t10.20.0.101\n", encoding="utf-8")
        policy = self.root / "vless-access.json"
        clients = {name: {"uuid": f"{index}3333333-3333-4333-8333-333333333333", "email": f"server-kit-vless:{name}",
                          "enabled": True, "allow": []} for index, name in enumerate(("gone-phone", "kept-phone"))}

        def identities(**changes: object) -> set[str]:
            current = {name: {**client, **({} if name != "gone-phone" else changes)} for name, client in clients.items()}
            if changes.get("removed"):
                current.pop("gone-phone")
            policy.write_text(json.dumps({"version": 1, "clients": current}), encoding="utf-8")
            rendered = render_xray(self.config, self.inputs, self.xray, peers, policy)
            return {client["id"] for inbound in rendered["inbounds"] if inbound.get("protocol") == "vless"
                    for client in inbound["settings"]["clients"]}

        relay = load_config(self.config)
        gone = {mid_client_uuid(relay, "gone-phone"), relay_client_uuid(relay, "gone-phone", "111111111111")}   # 默认出口
        before = identities()
        self.assertTrue(gone <= before)
        for changes in ({"removed": True}, {"enabled": False}):
            with self.subTest(changes=changes):
                after = identities(**changes)
                self.assertEqual(after, before - gone)

    def test_other_writes_keep_the_salts(self) -> None:
        """别的写 server-relay.json 的操作（启用 VLESS、停 Shadowsocks、出口一致 DNS）都经 load_config，盐不丢。"""
        initialize(self.config, 2083)
        enable_vless(self.config)
        new_identity(self.config, "office-pc")
        salts = load_config(self.config)["identity_salts"]
        enable_vless(self.config)
        disable_shadowsocks(self.config)
        configure_dns(self.config, self.inputs, [])
        self.assertEqual(load_config(self.config)["identity_salts"], salts)
        self.assertEqual(json.loads(self.config.read_text(encoding="utf-8"))["identity_salts"], salts)

    def test_identity_salt_that_cannot_be_written_or_read_fails_loudly(self) -> None:
        """盐写不进去（目录只读）、配置里的盐看不懂：报错，不退回只按名字算。"""
        import os
        import subprocess
        import sys
        initialize(self.config, 2083)
        enable_vless(self.config)
        os.chmod(self.root, 0o500)
        try:
            if os.access(self.root, os.W_OK):
                self.skipTest("root 跑的：只读目录照样写得进")
            completed = subprocess.run(
                [sys.executable, str(Path(__file__).resolve().parents[1] / "lib/server_kit_relay.py"),
                 "new-identity", "--config", str(self.config), "--name", "office-pc"],
                capture_output=True, text=True)
            self.assertNotEqual(completed.returncode, 0)
        finally:
            os.chmod(self.root, 0o700)
        value = json.loads(self.config.read_text(encoding="utf-8"))
        self.assertNotIn("identity_salts", value)
        value["identity_salts"] = {"office-pc": "short"}
        self.config.write_text(json.dumps(value), encoding="utf-8")
        with self.assertRaisesRegex(RelayError, "身份盐"):
            load_config(self.config)

    def test_vless_relay_uses_stable_per_subscription_identities_on_all_public_inbounds(self) -> None:
        initialize(self.config, 2083)
        relay = enable_vless(self.config)
        self.assertEqual(relay_client_uuid(relay, "home-phone"), relay_client_uuid(relay, "home-phone"))
        self.assertNotEqual(relay_client_uuid(relay, "home-phone"), relay_client_uuid(relay, "office-pc"))
        self.xray.write_text(json.dumps({
            "inbounds": [
                {"tag": "vless-public", "port": 443, "protocol": "vless", "settings": {
                    "clients": [{"id": "11111111-1111-4111-8111-111111111111", "flow": "xtls-rprx-vision"}],
                }},
                # 退役的 2053 救援入站在切到公网前门前还留在服务器上：重写时删掉，不再给它同步转发身份
                {"tag": "vless-public-rescue", "port": 2053, "protocol": "vless", "settings": {"clients": []}},
            ],
            "outbounds": [{"tag": "direct", "protocol": "freedom"}],
            "routing": {"domainStrategy": "IPIfNonMatch", "rules": []},
        }), encoding="utf-8")
        peers = self.root / "peers.tsv"
        peers.write_text("office-pc\t10.20.0.101\n", encoding="utf-8")
        policy = self.root / "vless-access.json"
        policy.write_text(json.dumps({"version": 1, "clients": {
            "home-phone": {"enabled": True}, "disabled": {"enabled": False},
        }}), encoding="utf-8")
        rendered = render_xray(self.config, self.inputs, self.xray, peers, policy)
        self.assertNotIn("vless-public-rescue", {item.get("tag") for item in rendered["inbounds"]})
        expected_emails = {
            f"{VLESS_EMAIL_PREFIX}office-pc:111111111111",
            f"{VLESS_EMAIL_PREFIX}office-pc:222222222222",
            f"{VLESS_EMAIL_PREFIX}home-phone:222222222222",
        }
        for inbound in (item for item in rendered["inbounds"] if item.get("protocol") == "vless"):
            emails = {item.get("email") for item in inbound["settings"]["clients"]}
            self.assertTrue(expected_emails <= emails)
        private_guard = next(rule for rule in rendered["routing"]["rules"]
                             if rule.get("outboundTag") == BLOCK_OUTBOUND_TAG
                             and "geoip:private" in rule.get("ip", [])
                             and any(str(user).startswith(VLESS_EMAIL_PREFIX) for user in rule.get("user", [])))
        self.assertEqual(set(private_guard["user"]), expected_emails)
        route_tags = {
            rule.get("outboundTag") for rule in rendered["routing"]["rules"]
            if any(str(user).startswith(VLESS_EMAIL_PREFIX) for user in rule.get("user", []))
            and "ip" not in rule
        }
        self.assertEqual(route_tags, {
            f"{OUTBOUND_TAG}-111111111111", f"{OUTBOUND_TAG}-222222222222",
        })
        access_rendered = render_vless_access(
            rendered,
            {"version": 1, "clients": {
                "home-phone": {
                    "uuid": "22222222-2222-4222-8222-222222222222",
                    "email": "server-kit-vless:home-phone",
                    "enabled": True,
                    "allow": [],
                },
            }},
            "vless-public",
            "10.20.0.0/24",
        )
        retained_emails = {
            item.get("email")
            for item in access_rendered["inbounds"][0]["settings"]["clients"]
        }
        self.assertTrue(expected_emails <= retained_emails)
        routed_users = {
            user for rule in access_rendered["routing"]["rules"]
            if str(rule.get("outboundTag", "")).startswith(f"{OUTBOUND_TAG}-")
            for user in rule.get("user", [])
        }
        self.assertEqual(routed_users, expected_emails)

        nodes = vless_subscription_nodes(self.config, "home-phone", {
            "name": "template", "type": "vless", "server": "198.51.100.10", "port": 443,
        }, [{"id": "111111111111", "name": "Primary"}, {"id": "222222222222", "name": "Backup"}])
        self.assertEqual([item["name"] for item in nodes], [
            "SERVER.RELAY.VLESS.Primary", "SERVER.RELAY.VLESS.Backup",
        ])
        self.assertNotEqual(nodes[0]["uuid"], nodes[1]["uuid"])


class RelayConfigReadTests(unittest.TestCase):
    """101：读中转配置那几条检查。94 拆文件前后都有 4 个变异活着（worker 端口公式、身份密钥长度、缺默认出口、
    盐的名字），这里一条一条钉住。夹具借 ServerRelayTests 的（不继承：继承会把那边的题再跑一遍）。"""

    setUp = ServerRelayTests.setUp
    enable_consistent_dns = ServerRelayTests.enable_consistent_dns

    def write_config(self, **changes) -> None:
        """好的配置上改几个键写回去；底子只初始化一次（坏配置在场时 initialize 自己就读不过）。"""
        if not hasattr(self, "base"):
            initialize(self.config, 2083)
            self.base = json.loads(self.config.read_text(encoding="utf-8"))
        value = {**self.base, **changes}
        self.config.write_text(json.dumps(value), encoding="utf-8")

    def test_exit_dns_worker_ports_follow_the_fixed_formula(self) -> None:
        """worker 本机端口 = 20000 + 出口 ID（十六进制）% 30000。换了公式，上线后每个 worker 换端口，
        跟着 xray 里引它的地址一起变，等于没说就重排了全部出口 DNS。"""
        self.enable_consistent_dns()
        workers = render_exit_dns_workers(self.config, self.inputs)
        ports = {exit_id: worker["inbounds"][0]["port"] for exit_id, worker in workers.items()}
        self.assertEqual(ports, {"111111111111": 27377, "222222222222": 34754})

    def test_vless_identity_secret_needs_at_least_32_characters(self) -> None:
        self.write_config(vless_enabled=True, identity_secret="s" * 31)
        with self.assertRaisesRegex(RelayError, "身份密钥无效"):
            load_config(self.config)
        self.write_config(vless_enabled=True, identity_secret="s" * 32)
        self.assertEqual(load_config(self.config)["identity_secret"], "s" * 32)
        # VLESS 没开时不要求身份密钥（只开 Shadowsocks 的安装没有它）
        self.write_config(vless_enabled=False, identity_secret="")
        self.assertEqual(load_config(self.config)["identity_secret"], "")

    def test_missing_default_exit_is_refused(self) -> None:
        initialize(self.config, 2083)
        inputs = json.loads(self.inputs.read_text())
        inputs["default_exit_id"] = "333333333333"
        self.inputs.write_text(json.dumps(inputs))
        with self.assertRaisesRegex(RelayError, "缺少有效的默认出口"):
            render_xray(self.config, self.inputs, self.xray)
        inputs["default_exit_id"] = "111111111111"
        self.inputs.write_text(json.dumps(inputs))
        render_xray(self.config, self.inputs, self.xray)

    def test_identity_salt_names_must_be_node_names(self) -> None:
        """盐按设备名记；名字不像节点名（空格、开头是符号、太长）的整份配置拒读，不悄悄丢掉那条盐。"""
        salt = "0123456789abcdef" * 2
        for name in ("bad name", "-desk", "a" * 65, ""):
            with self.subTest(name=name):
                self.write_config(identity_salts={name: salt})
                with self.assertRaisesRegex(RelayError, "身份盐无效"):
                    load_config(self.config)
        self.write_config(identity_salts={"office-pc": salt})
        self.assertEqual(load_config(self.config)["identity_salts"], {"office-pc": salt})


if __name__ == "__main__":
    unittest.main()
