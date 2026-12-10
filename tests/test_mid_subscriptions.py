#!/usr/bin/env python3
"""X17 第二段：整份生成订阅（真跑 lib/clash_bundle.py，夹具是 tests/test_client_profile.py 的 run_bundle：AWG 设备
带档案、一次性档案，VLESS 客户端 phone），每份的 ENDPOINT.MID.443 是这台自己的 MID 身份；发出去的文件里都没有共用
UUID，每份都过发布前核对。没有身份密钥的机器照旧用共用的，生成时打一行警告。"""

from __future__ import annotations

import json
import tempfile
import time
import unittest
from pathlib import Path

from lib.server_kit_mid_identity import verify_subscriptions
from lib.server_kit_relay import enable_vless, initialize, mid_client_uuid, relay_client_uuid, render_xray
from lib.server_kit_relay_config import load_config
from tests import test_client_profile as profile_tests

try:
    from ruamel.yaml import YAML
except ModuleNotFoundError:
    YAML = None

SHARED = "generic"   # run_bundle 的骨架里 ENDPOINT.MID.443 的 uuid


@unittest.skipUnless(YAML is not None, "本机没有 ruamel.yaml，跳过整份生成")
class MidSubscriptionTests(unittest.TestCase):
    run_bundle = profile_tests.PublicationTests.run_bundle

    def setUp(self) -> None:
        temporary = tempfile.TemporaryDirectory()
        self.addCleanup(temporary.cleanup)
        self.root = Path(temporary.name)
        # 照生产：转发开着、有一个出口（转发节点拿订阅里的 MID 节点当模板建，再换转发 UUID）、office-pc 有盐
        self.relay = self.root / "server-relay.json"
        initialize(self.relay, 2083)
        enable_vless(self.relay)
        value = json.loads(self.relay.read_text(encoding="utf-8"))
        value.update(shadowsocks_enabled=False, identity_salts={"office-pc": "0123456789abcdef" * 2})
        self.relay.write_text(json.dumps(value), encoding="utf-8")
        self.inputs = self.root / "exits.json"
        self.inputs.write_text(json.dumps({"version": 4, "airports": [], "default_exit_id": "111111111111",
                                           "awg_exit_selections": {}, "exits": [{"id": "111111111111", "name": "Primary",
                                           "proxy": {"type": "socks5", "server": "exit.example.com", "port": 1080}}]}))
        # 一个普通 VLESS 客户端、一个旧版 Stash 兼容的（兼容那条路单独处理 MID 节点）
        self.vless = {name: {"uuid": f"2222222{index}-2222-4222-8222-222222222222", "enabled": True, "allow": [],
                             **({"legacy_stash": True} if name == "iphone6" else {})}
                      for index, name in enumerate(("phone", "iphone6"))}

    def mid_uuids(self) -> dict[str, str]:
        result = {}
        for path in sorted((self.root / "staging").glob("clash-*.yaml")):
            nodes = [item for item in YAML(typ="safe").load(path.read_text(encoding="utf-8"))["proxies"]
                     if item.get("name") == "ENDPOINT.MID.443"]
            self.assertEqual(len(nodes), 1, path.name)
            result[path.name[len("clash-"):-len(".yaml")]] = nodes[0]["uuid"]
        return result

    def test_each_subscription_carries_its_own_mid_and_nothing_carries_the_shared_one(self) -> None:
        tokens = {"office-pc": {"token": "a" * 64, "expires_epoch": int(time.time()) + 3600}}
        completed = self.run_bundle(self.root, tokens=tokens, vless_clients=self.vless,
                                    extra=("--server-relay", str(self.relay), "--proxy-inputs", str(self.inputs)))
        self.assertEqual(completed.returncode, 0, completed.stderr)
        relay = load_config(self.relay)
        uuids = self.mid_uuids()
        self.assertEqual(set(uuids), {"home-nas", "office-pc", "phone", "iphone6"})   # old-box 停发
        self.assertEqual(uuids, {name: mid_client_uuid(relay, name) for name in uuids})
        self.assertEqual(len(set(uuids.values())), 4)
        for name in uuids:   # 转发节点在，拿的是转发身份、不是 MID
            proxies = YAML(typ="safe").load((self.root / "staging" / f"clash-{name}.yaml").read_text())["proxies"]
            relays = [item["uuid"] for item in proxies if str(item.get("name", "")).startswith("SERVER.RELAY.VLESS.")]
            self.assertEqual(relays, [relay_client_uuid(relay, name, "111111111111")], name)
        files = sorted(path for path in (self.root / "staging").iterdir() if path.is_file())
        self.assertIn("moonsage-enroll+office-pc.json", [path.name for path in files])   # 档案、一次性档案都查
        for path in [*files, self.root / "service.json"]:
            self.assertNotIn(SHARED, path.read_text(encoding="utf-8"), path.name)
        # 和 relay-refresh 用同一份 server-relay.json 渲染的 xray 配置对得上：发布前核对过
        xray = self.root / "xray.json"
        xray.write_text(json.dumps({"inbounds": [{"tag": "vless-public", "protocol": "vless", "settings": {
            "clients": [{"id": "11111111-1111-4111-8111-111111111111", "flow": "xtls-rprx-vision"}]}}],
            "outbounds": [{"tag": "direct", "protocol": "freedom"}], "routing": {"rules": []}}), encoding="utf-8")
        rendered = render_xray(self.relay, self.inputs, xray, self.root / "awg.tsv", self.root / "policy.json")
        self.assertEqual(verify_subscriptions(self.root / "staging", rendered), [])

    def test_without_identity_secret_the_shared_mid_stays_and_a_warning_is_printed(self) -> None:
        completed = self.run_bundle(self.root)   # run_bundle 缺省给一个不存在的 server-relay.json
        self.assertEqual(completed.returncode, 0, completed.stderr)
        self.assertEqual(set(self.mid_uuids().values()), {SHARED})
        self.assertEqual(completed.stderr.count("MID 用共用身份"), 1, completed.stderr)

    def test_retired_shared_mid_without_identity_secret_is_not_published(self) -> None:
        """审查一低 4：退役以后又没了身份密钥（server-relay.json 删了、密钥清空），骨架里的 MID 是退役值，不发出去。"""
        summary = self.root / "retired-summary.json"
        summary.write_text(json.dumps({"mid_legacy_retired": True, "vless_template": {
            "name": "ENDPOINT.MID.443", "type": "vless", "server": "203.0.113.10", "port": 443, "uuid": SHARED}}))
        completed = self.run_bundle(self.root, extra=("--vless-summary", str(summary)))
        self.assertNotEqual(completed.returncode, 0)
        self.assertIn("已经退役", completed.stderr)
        self.assertEqual(list((self.root / "staging").glob("clash-*.yaml")), [])
        completed = self.run_bundle(self.root, extra=("--vless-summary", str(summary), "--server-relay", str(self.relay)))
        self.assertEqual(completed.returncode, 0, completed.stderr)
        self.assertNotIn(SHARED, set(self.mid_uuids().values()))


if __name__ == "__main__":
    unittest.main()
