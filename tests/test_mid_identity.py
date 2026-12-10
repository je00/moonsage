#!/usr/bin/env python3
"""X17 第二段：每台设备一个 MID 身份（ENDPOINT.MID.443 的 VLESS UUID）。

第一段（x17a，tests/test_relay_mid_guard.py）给共用的通用客户端打上 server-kit-mid-legacy、挡私网和 VPS 自己的地址。
这一段：
- 每个订阅名字（启用的 AWG 设备、启用的 VLESS 客户端）一个 MID 身份，email `server-kit-mid:<名字>`，UUID 由
  server-relay.json 的 identity_secret 加这台的盐算，只由 relay-refresh（server_kit_relay.render_xray）写进 xray；
- 订阅里 ENDPOINT.MID.443 换成这台自己的，发布前核对它在 xray 现配置里；
- 过渡：xray 同时认共用的；第二步 mid-legacy-retire 把共用的 UUID 换成哪都不发的值（主线另挑时间跑）。
夹具用 X17a 那份（路由里有一条不按 user 的规则，挡法要排在它前面）。
"""

from __future__ import annotations

import hashlib
import hmac
import json
import re
import subprocess
import sys
import unittest
import uuid
from pathlib import Path

from lib.server_kit_mid_identity import MID_BLOCK_TAG, MID_EMAIL_PREFIX, MID_LEGACY_EMAIL, verify_subscriptions
from lib.server_kit_relay import (
    BLOCK_OUTBOUND_TAG,
    OUTBOUND_TAG,
    enable_vless,
    forget_identity,
    initialize,
    mid_client_uuid,
    mid_subscription_uuid,
    new_identity,
    relay_client_uuid,
    retire_mid_legacy,
)
from lib.server_kit_relay_config import RelayError, load_config
from lib.server_kit_xray_stats import MANAGED_EMAIL
from tests import test_relay_mid_guard as x17a

try:
    from ruamel.yaml import YAML
except ModuleNotFoundError:
    YAML = None


REPOSITORY = Path(__file__).resolve().parent.parent
LEGACY_ID = x17a.LEGACY_ID


def derived(secret: str, message: str) -> str:
    """算法写死在题里（不从被测模块引）：HMAC-SHA256(identity_secret, message) 取前 16 字节，标成第 4 版 UUID。"""
    value = bytearray(hmac.new(secret.encode("utf-8"), message.encode("utf-8"), hashlib.sha256).digest()[:16])
    value[6] = (value[6] & 0x0F) | 0x40
    value[8] = (value[8] & 0x3F) | 0x80
    return str(uuid.UUID(bytes=bytes(value)))


def expected_mid(secret: str, name: str, salt: str = "") -> str:
    """MID：「server-kit-mid:<名字>[#<盐>]」。前缀和转发身份（server-kit-relay-vless:…:<出口>）不同，两者不会相等。"""
    return derived(secret, f"server-kit-mid:{name}#{salt}" if salt else f"server-kit-mid:{name}")


def mid_clients(config: dict) -> dict[str, dict]:
    clients = next(item for item in config["inbounds"] if item.get("tag") == "vless-public")["settings"]["clients"]
    return {client["email"][len(MID_EMAIL_PREFIX):]: client for client in clients
            if str(client.get("email", "")).startswith(MID_EMAIL_PREFIX)}


class Fixture(x17a.GuardFixture):
    """X17a 的夹具再加：第二台 AWG 设备、一个启用一个停用的 VLESS 客户端、第二个出口；转发开着（有身份密钥）。"""

    def setUp(self) -> None:
        super().setUp()
        self.peers.write_text("office-pc\t10.20.0.101\nlaptop\t10.20.0.102\n", encoding="utf-8")
        self.policy.write_text(json.dumps({"version": 1, "clients": {
            "iphone": {"uuid": "22222222-2222-4222-8222-222222222222", "email": "server-kit-vless:iphone",
                       "enabled": True, "allow": []},
            "old-phone": {"uuid": "33333333-3333-4333-8333-333333333333", "email": "server-kit-vless:old-phone",
                          "enabled": False, "allow": []},
        }}), encoding="utf-8")
        inputs = json.loads(self.inputs.read_text(encoding="utf-8"))
        inputs["exits"].append({"id": "222222222222", "name": "Backup", "proxy": {
            "name": "EXIT.Backup", "type": "socks5", "server": "backup.example.com", "port": 45002}})
        inputs["awg_exit_selections"] = {"laptop": ["111111111111", "222222222222"]}
        self.inputs.write_text(json.dumps(inputs), encoding="utf-8")
        initialize(self.config, 2083)
        enable_vless(self.config)

    def relay(self) -> dict:
        value = load_config(self.config)
        assert value is not None
        return value

    def set_relay(self, **changes: object) -> None:
        value = json.loads(self.config.read_text(encoding="utf-8"))
        value.update(changes)
        self.config.write_text(json.dumps(value), encoding="utf-8")

    def render_and_install(self) -> dict:
        rendered = self.render()
        self.xray.write_text(json.dumps(rendered), encoding="utf-8")
        return rendered


class PerDeviceMidTests(Fixture):
    def test_every_subscription_name_gets_its_own_mid_client(self) -> None:
        rendered = self.render()
        relay = self.relay()
        mids = mid_clients(rendered)
        # 启用的 AWG 设备、启用的 VLESS 客户端各一个；停用的 VLESS 客户端没有
        self.assertEqual(set(mids), {"office-pc", "laptop", "iphone"})
        for name, client in mids.items():
            self.assertEqual(client["id"], expected_mid(relay["identity_secret"], name))
            self.assertEqual(client["id"], mid_client_uuid(relay, name))
            # 和通用客户端一样带 vision；不带别的字段（拓扑的身份核对只认 id、email、flow）
            self.assertEqual(client, {"id": client["id"], "email": f"{MID_EMAIL_PREFIX}{name}",
                                      "flow": "xtls-rprx-vision"})
        self.assertEqual(len({client["id"] for client in mids.values()}), 3)
        # 通用客户端照旧排第一、UUID 不动（read_public_inbound、订阅骨架都取它）
        self.assertEqual(self.clients(rendered)[0], {"id": LEGACY_ID, "level": 0, "flow": "xtls-rprx-vision",
                                                     "email": MID_LEGACY_EMAIL})

    def test_mid_identity_is_not_a_relay_identity_and_ignores_exits(self) -> None:
        relay = self.relay()
        for name in ("office-pc", "laptop", "iphone"):
            for exit_id in ("111111111111", "222222222222"):
                self.assertNotEqual(mid_client_uuid(relay, name), relay_client_uuid(relay, name, exit_id))
        before = mid_clients(self.render())["laptop"]["id"]
        value = json.loads(self.inputs.read_text(encoding="utf-8"))
        value["awg_exit_selections"]["laptop"] = ["222222222222"]
        self.inputs.write_text(json.dumps(value), encoding="utf-8")
        self.assertEqual(mid_clients(self.render())["laptop"]["id"], before)

    def test_new_salt_changes_only_that_device_and_forget_restores_name_only(self) -> None:
        relay = self.relay()
        before = mid_clients(self.render())
        self.assertTrue(new_identity(self.config, "laptop"))   # 同名重新导入、新建（X16 换盐）
        salt = self.relay()["identity_salts"]["laptop"]
        after = mid_clients(self.render())
        self.assertEqual(after["laptop"]["id"], expected_mid(relay["identity_secret"], "laptop", salt))
        self.assertNotEqual(after["laptop"]["id"], before["laptop"]["id"])
        self.assertEqual((after["office-pc"], after["iphone"]), (before["office-pc"], before["iphone"]))
        self.assertTrue(forget_identity(self.config, "laptop"))
        self.assertEqual(mid_clients(self.render())["laptop"]["id"], before["laptop"]["id"])

    def test_removed_device_loses_its_mid_and_others_keep_theirs(self) -> None:
        before = mid_clients(self.render_and_install())
        self.peers.write_text("office-pc\t10.20.0.101\n", encoding="utf-8")   # 删设备（或停用：挪进 peers.disabled.tsv）
        after = self.render_and_install()
        self.assertEqual(set(mid_clients(after)), {"office-pc", "iphone"})
        self.assertEqual(mid_clients(after)["office-pc"], before["office-pc"])
        self.assertNotIn(before["laptop"]["id"], json.dumps(after))
        # 启用回来：盐没动，还是同一个 UUID，设备手里的订阅照用
        self.peers.write_text("office-pc\t10.20.0.101\nlaptop\t10.20.0.102\n", encoding="utf-8")
        self.assertEqual(mid_clients(self.render())["laptop"], before["laptop"])

    def test_without_identity_secret_subscriptions_keep_the_shared_mid(self) -> None:
        self.config.unlink()
        initialize(self.config, 2083)   # 只开过 Shadowsocks 中转：没有身份密钥
        self.assertEqual(mid_clients(self.render()), {})
        self.assertIsNone(mid_subscription_uuid(self.relay(), "office-pc"))
        self.assertIsNone(mid_subscription_uuid(None, "office-pc"))   # 没有 server-relay.json
        enable_vless(self.config)
        self.assertEqual(mid_subscription_uuid(self.relay(), "office-pc"), mid_client_uuid(self.relay(), "office-pc"))

    def test_mid_guard_is_its_own_rule_in_front_of_everything(self) -> None:
        rendered = self.render()
        emails = [f"{MID_EMAIL_PREFIX}{name}" for name in mid_clients(rendered)]
        for email in emails:   # 排在那条不按 user 的规则、任何点它名的规则前面，目的地含 VPS 自己的地址
            self.assert_guard_first(rendered, email, MID_BLOCK_TAG)
        guard = x17a.guard_rules(rendered, emails[0], MID_BLOCK_TAG)[0]
        self.assertEqual(sorted(guard["user"]), sorted(emails))
        # 退回旧代码时旧 relay-refresh 按出站标签（server-kit-relay-exit*、server-kit-relay-block）、按用户（转发身份、
        # 通用身份）删规则和出站：这条和它的黑洞两样都不沾，才留得住、照挡（origin/main 的旧模块真渲染核过）
        self.assertNotIn(MID_BLOCK_TAG, {OUTBOUND_TAG, BLOCK_OUTBOUND_TAG})
        self.assertFalse(MID_BLOCK_TAG.startswith(f"{OUTBOUND_TAG}-"))
        # MID 身份照通用客户端走第一个出站 direct：挡法以外没有规则点它们的名
        named = [rule for rule in rendered["routing"]["rules"] if set(rule.get("user", [])) & set(emails)]
        self.assertEqual(named, [guard])
        self.assertEqual(rendered["outbounds"][0]["tag"], "direct")

    def test_names_differing_only_in_case_are_refused(self) -> None:
        """审查一低 8：xray 按小写给 VLESS email 判重（26.3.27 validator.go），server-kit-mid:Laptop 和 laptop 同在一个
        入站时入站起不来。新建时在 new-identity 那一处拒（AWG 导入、VLESS 新建都经它），渲染时也查出来、报清楚。"""
        pending = self.root / "vless-access.pending.json"   # VLESS 新建写的候选策略（还没 apply）也算（审查二低 5）
        pending.write_text(json.dumps({"version": 1, "clients": {"Tablet": {"enabled": True}}}), encoding="utf-8")
        command = [sys.executable, str(REPOSITORY / "lib" / "server_kit_relay.py"), "new-identity",
                   "--config", str(self.config), "--name", "Laptop", "--peers", str(self.peers),
                   "--peers", str(self.root / "peers.disabled.tsv"), "--vless-policy", str(self.policy),
                   "--vless-policy", str(pending)]
        before = self.config.read_bytes()
        for name in ("Laptop", "IPHONE", "tablet"):   # 和 AWG 设备、VLESS 客户端、候选里的只差大小写
            result = subprocess.run([*command[:6], name, *command[7:]], capture_output=True, text=True)
            self.assertNotEqual(result.returncode, 0)
            # 管理脚本只转安全诊断：这一行让面板说「换个名字」
            self.assertEqual(result.stderr.splitlines()[0], "SERVER_KIT_DIAGNOSTIC:name_case_conflict", result.stderr)
            self.assertIn("只差大小写", result.stderr)
        self.assertEqual(self.config.read_bytes(), before)
        self.assertEqual(subprocess.run([*command[:6], "laptop2", *command[7:]]).returncode, 0)
        self.peers.write_text("office-pc\t10.20.0.101\nlaptop\t10.20.0.102\nLaptop\t10.20.0.73\n", encoding="utf-8")
        with self.assertRaisesRegex(RelayError, "Laptop、laptop"):
            self.render()
        # 两处新建都把登记交给 new-identity 核
        for script, policies in (("amneziawg-setup.sh", 1), ("debian_vless_manager.sh", 2)):   # VLESS 那处带候选策略
            call = re.search(r"new-identity --config[^|]*", (REPOSITORY / script).read_text(encoding="utf-8")).group(0)
            self.assertEqual((call.count("--peers"), call.count("--vless-policy")), (2, policies), script)

    def test_manager_forwards_only_the_case_conflict_diagnostic(self) -> None:
        """审查二低 5：manager 藏起底层输出，只把 name_case_conflict 转出去（AWG 导入、批准，VLESS 新建两处）。"""
        output = self.root / "node-output.txt"
        source = (REPOSITORY / "server-kit-manager.sh").read_text(encoding="utf-8")   # 只取这几个函数：本机 bash 3.2
        functions = "".join(f"{name}() {{\n" + source.split(f"\n{name}() {{\n", 1)[1].split("\n}\n", 1)[0] + "\n}\n"
                            for name in ("fail", "safe_diagnostic", "forward_name_case_conflict", "awg_node_failure"))
        for text, forwarded in (("SERVER_KIT_DIAGNOSTIC:name_case_conflict\n名字 Laptop 和已有的 laptop 只差大小写\n", True),
                                ("SERVER_KIT_DIAGNOSTIC:name_case_conflict_x\nother\n", False)):
            output.write_text(text, encoding="utf-8")
            script = functions + 'awg_node_failure "$1" "AmneziaWG 公钥导入失败；底层输出已隐藏"'
            result = subprocess.run(["bash", "-c", script, "x", str(output)], capture_output=True, text=True)
            self.assertNotEqual(result.returncode, 0)
            self.assertEqual("SERVER_KIT_DIAGNOSTIC:name_case_conflict" in result.stderr.splitlines(), forwarded)
            self.assertEqual("换个名字" in result.stderr, forwarded)
            self.assertNotIn("Laptop", result.stderr)   # 底层原话不转
            self.assertFalse(output.exists())
        text = (REPOSITORY / "server-kit-manager.sh").read_text(encoding="utf-8")
        vless_failure = text[text.index('bash "${VLESS_MANAGER}" apply >>"${output}" 2>&1; then'):][:300]
        self.assertIn('forward_name_case_conflict "${output}"', vless_failure)

    def test_stats_count_mid_and_legacy_users(self) -> None:
        for email in ("server-kit-mid:office-pc", "server-kit-mid:a.b_c-d", MID_LEGACY_EMAIL, f"{MID_LEGACY_EMAIL}-2"):
            self.assertIsNotNone(MANAGED_EMAIL.fullmatch(email), email)
        for email in ("server-kit-mid:", "server-kit-mid:-bad", "server-kit-mid-legacy-0", "server-kit-midx:a"):
            self.assertIsNone(MANAGED_EMAIL.fullmatch(email), email)

    def test_only_server_kit_relay_writes_mid_clients(self) -> None:
        """一个概念一处：`server-kit-mid:` 的写法只在 server_kit_mid_identity（名字）、server_kit_relay（写进 xray）、
        统计的正则里；别的模块、脚本只认前缀，不拼这个 email。"""
        allowed = {"lib/server_kit_mid_identity.py", "lib/server_kit_relay.py", "lib/server_kit_xray_stats.py"}
        offenders = [path.relative_to(REPOSITORY).as_posix()
                     for path in [*REPOSITORY.glob("lib/*.py"), *REPOSITORY.glob("*.sh"), *REPOSITORY.glob("web/**/*.py")]
                     if path.relative_to(REPOSITORY).as_posix() not in allowed
                     and re.search(r"server-kit-mid:", path.read_text(encoding="utf-8", errors="replace"))]
        self.assertEqual(offenders, [])


class RetireLegacyTests(Fixture):
    def retire(self) -> tuple[dict, bool]:
        return retire_mid_legacy(self.config, self.xray)

    def test_retire_changes_only_the_legacy_uuid_and_is_idempotent(self) -> None:
        installed = self.render_and_install()
        retired, changed = self.retire()
        self.assertTrue(changed)
        legacy = self.clients(retired)[0]
        # 退役值由身份密钥算（审查一中 2）：拿不到密钥的人算不出来；换一把密钥就换一个值
        secret = self.relay()["identity_secret"]
        self.assertEqual(legacy["id"], derived(secret, f"server-kit-mid-legacy-retired:{MID_LEGACY_EMAIL}"))
        self.assertEqual({key: value for key, value in legacy.items() if key != "id"},
                         {"level": 0, "flow": "xtls-rprx-vision", "email": MID_LEGACY_EMAIL})
        self.assertEqual(self.clients(retired)[1:], self.clients(installed)[1:])   # 别的一样不动
        self.assertEqual(retired["routing"], installed["routing"])
        self.xray.write_text(json.dumps(retired), encoding="utf-8")
        again, changed = self.retire()
        self.assertFalse(changed)
        self.assertEqual(again, retired)
        self.assertEqual(self.clients(self.render())[0]["id"], legacy["id"])   # relay-refresh 不会把它改回去
        self.set_relay(identity_secret="x" * 43)
        self.assertNotEqual(self.clients(self.retire()[0])[0]["id"], legacy["id"])

    def test_retire_needs_identity_secret_and_tagged_legacy(self) -> None:
        with self.assertRaises(RelayError):   # 没跑过 relay-refresh：通用客户端还没打标
            self.retire()
        self.render_and_install()
        self.set_relay(identity_secret="", vless_enabled=False)
        with self.assertRaises(RelayError):   # 没有每台的身份可换：退了全体 MID 断
            self.retire()


def mid_subscription(identifier: str) -> str:
    return ("proxies:\n  - name: ENDPOINT.MID.443\n    type: vless\n    server: vpn.example.com\n    port: 443\n"
            f"    uuid: {identifier}\nproxy-groups:\n  - name: MID\n    type: select\n    proxies: [ENDPOINT.MID.443]\n")


@unittest.skipUnless(YAML is not None, "本机没有 ruamel.yaml")
class VerifySubscriptionsTests(Fixture):
    def setUp(self) -> None:
        super().setUp()
        self.installed = self.render_and_install()
        self.bundle = self.root / "staging"
        self.bundle.mkdir()

    def write(self, name: str, identifier: str) -> None:
        (self.bundle / f"clash-{name}.yaml").write_text(mid_subscription(identifier), encoding="utf-8")

    def test_each_subscription_mid_must_be_its_own_identity_in_xray(self) -> None:
        relay = self.relay()
        for name in ("office-pc", "laptop", "iphone"):
            self.write(name, mid_client_uuid(relay, name))
        self.assertEqual(verify_subscriptions(self.bundle, self.installed), [])
        # 别人的身份、共用的身份（xray 里有这台自己的时候）、xray 里没有的，都不发
        for identifier in (mid_client_uuid(relay, "office-pc"), LEGACY_ID, "44444444-4444-4444-8444-444444444444"):
            with self.subTest(identifier=identifier):
                self.write("laptop", identifier)
                problems = verify_subscriptions(self.bundle, self.installed)
                self.assertEqual(len(problems), 1, problems)
                self.assertIn("clash-laptop.yaml", problems[0])
        (self.bundle / "clash-laptop.yaml").write_text("proxies: []\n", encoding="utf-8")   # 没有 MID 节点
        self.assertEqual(len(verify_subscriptions(self.bundle, self.installed)), 1)

    def test_shared_mid_is_fine_where_xray_has_no_own_identity(self) -> None:
        """没有身份密钥的机器：xray 里没有 server-kit-mid:<名字>，订阅照旧用通用 UUID。"""
        self.write("office-pc", LEGACY_ID)
        clients = self.clients(self.installed)
        clients[:] = [client for client in clients if not client.get("email", "").startswith(MID_EMAIL_PREFIX)]
        self.assertEqual(verify_subscriptions(self.bundle, self.installed), [])

    def test_command_line_exit_code(self) -> None:
        self.write("office-pc", "44444444-4444-4444-8444-444444444444")
        command = [sys.executable, str(REPOSITORY / "lib" / "server_kit_mid_identity.py"), "verify-subscriptions",
                   "--bundle-dir", str(self.bundle), "--xray", str(self.xray)]
        result = subprocess.run(command, capture_output=True, text=True)
        self.assertNotEqual(result.returncode, 0)
        self.assertIn("clash-office-pc.yaml", result.stderr)
        self.write("office-pc", mid_client_uuid(self.relay(), "office-pc"))
        self.assertEqual(subprocess.run(command, capture_output=True, text=True).returncode, 0)
        result = subprocess.run([*command[:-1], str(self.root / "missing.json")], capture_output=True, text=True)
        self.assertNotEqual(result.returncode, 0, "有订阅却读不到 xray 配置要拦住发布")


if __name__ == "__main__":
    unittest.main()
