#!/usr/bin/env python3
"""X20：xray 拨号那一刻用主机 nft 挡本机和私网（方案页 docs/x20-xray-dial-guard-方案.md，主线 11-19 定）。

X17 第一段只在 xray 路由层挡。GCP 实测和独立审查查出三种绕得过的：DNS 来回换答案、UDP 同会话后发的包、路由时
解析失败落到第一个出站 direct。这里核：
- 打 mark：freedom 出站都打「挡私网」的 G，受限 VLESS 的放行出站各打自己的号，别的种类不打；
- nft 表从配置推：G 挡本机（fib local）和私网，放行出站只放它的路由规则点名的（地址、协议、端口），其余一律拒绝；
- load、status 的行为：开关关着删表，装失败删表、记审计、照样退出 0；
- 恢复备份以后两个渲染器把没 mark 的旧配置补上 mark（refresh_xray_guards_after_restore 跑的就是这两个）。
"""

from __future__ import annotations

import json
import re
import tempfile
import unittest
from pathlib import Path

from lib.server_kit_relay import enable_vless, initialize, render_xray
from lib.vless_access import render_config
from lib.xray_dial_guard import apply_dial_marks, render_table, unmarked_freedom

REPOSITORY = Path(__file__).resolve().parent.parent
# 写死，不从被测模块引
GUARD = 0x5a200001
ALLOW = 0x5a201000
AWG = "10.20.0.0/24"
SELF = ["10.20.0.1/32", "203.0.113.7/32"]
TABLET = {
    "uuid": "33333333-3333-4333-8333-333333333333", "email": "server-kit-vless:tablet", "enabled": True,
    "allow": [{"target": "vps", "ip": "10.20.0.1", "network": "tcp", "ports": [22, 9080]}],
}
PHONE = {
    "uuid": "22222222-2222-4222-8222-222222222222", "email": "server-kit-vless:phone", "enabled": True,
    "allow": [
        {"target": "all", "ip": AWG, "network": "all", "ports": []},
        {"target": "nas", "ip": "10.20.0.5", "network": "udp", "ports": [53]},
        {"target": "pi", "ip": "10.20.0.6", "network": "tcp,udp", "ports": [8000, 8001, 8002]},
    ],
}
PUBLIC_ONLY = {"uuid": "44444444-4444-4444-8444-444444444444", "email": "server-kit-vless:kiosk", "enabled": True,
               "allow": []}


def base_config() -> dict:
    return {
        "inbounds": [{"tag": "vless-public", "port": 443, "protocol": "vless",
                      "settings": {"clients": [{"id": "11111111-1111-4111-8111-111111111111"}]}}],
        "outbounds": [
            {"tag": "direct", "protocol": "freedom"},
            {"tag": "block", "protocol": "blackhole"},
            {"tag": "server-kit-relay-exit-111111111111", "protocol": "socks",
             "settings": {"servers": [{"address": "10.20.0.73", "port": 1080}]}},
            {"tag": "hand-written", "protocol": "freedom", "settings": {"domainStrategy": "UseIP"},
             "streamSettings": {"sockopt": {"tcpFastOpen": True}}},
        ],
        "routing": {"rules": []},
    }


def rendered(clients: dict) -> dict:
    return render_config(base_config(), {"version": 1, "clients": clients}, "vless-public", AWG, self_addresses=SELF)


def marks(config: dict) -> dict[str, int | None]:
    return {item["tag"]: item.get("streamSettings", {}).get("sockopt", {}).get("mark") for item in config["outbounds"]}


class DialMarkTests(unittest.TestCase):
    def test_every_freedom_gets_the_guard_mark_and_allow_outbounds_their_own(self) -> None:
        config = rendered({"tablet": TABLET, "phone": PHONE, "kiosk": PUBLIC_ONLY})
        self.assertEqual(marks(config), {
            "direct": GUARD, "block": None, "server-kit-relay-exit-111111111111": None, "hand-written": GUARD,
            "server-kit-vless-allow:phone": ALLOW, "server-kit-vless-phone": GUARD,
            "server-kit-vless-allow:tablet": ALLOW + 1, "server-kit-vless-tablet": GUARD,
            "server-kit-vless-kiosk": GUARD,
        })
        # 手写的 sockopt 别的字段照留
        hand = next(item for item in config["outbounds"] if item["tag"] == "hand-written")
        self.assertTrue(hand["streamSettings"]["sockopt"]["tcpFastOpen"])
        self.assertEqual(unmarked_freedom(config), [])

    def test_allow_rules_go_to_the_allow_outbound_and_the_public_catch_all_to_the_guarded_one(self) -> None:
        config = rendered({"tablet": TABLET})
        own = [rule for rule in config["routing"]["rules"] if "server-kit-vless:tablet" in rule.get("user", [])]
        self.assertEqual([rule["outboundTag"] for rule in own],
                         ["block", "server-kit-vless-allow:tablet", "block", "server-kit-vless-tablet"])
        self.assertEqual(own[-1]["ip"], ["0.0.0.0/0", "::/0"])

    def test_disabled_and_removed_clients_leave_no_outbound(self) -> None:
        config = rendered({"tablet": {**TABLET, "enabled": False}, "phone": PHONE})
        tags = [item["tag"] for item in config["outbounds"]]
        self.assertNotIn("server-kit-vless-allow:tablet", tags)
        self.assertNotIn("server-kit-vless-tablet", tags)
        again = render_config(config, {"version": 1, "clients": {}}, "vless-public", AWG, self_addresses=SELF)
        self.assertFalse([tag for tag in marks(again) if tag.startswith("server-kit-vless")])

    def test_marking_is_idempotent_and_renderers_alternate_without_changes(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            relay, inputs, xray, policy, peers = (root / name for name in (
                "relay.json", "inputs.json", "xray.json", "policy.json", "peers.tsv"))
            initialize(relay, 2083)
            enable_vless(relay)
            inputs.write_text(json.dumps({
                "version": 4, "airports": [], "default_exit_id": "111111111111", "awg_exit_selections": {},
                "exits": [{"id": "111111111111", "name": "Primary", "proxy": {
                    "name": "EXIT.Primary", "type": "socks5", "server": "exit.example.net", "port": 1080}}]}))
            peers.write_text("pi\t10.20.0.6\n")
            policy.write_text(json.dumps({"version": 1, "clients": {"phone": PHONE}}))
            xray.write_text(json.dumps(rendered({"phone": PHONE})))
            first = render_xray(relay, inputs, xray, peers, policy, self_addresses=SELF)
            xray.write_text(json.dumps(first))
            self.assertEqual(render_xray(relay, inputs, xray, peers, policy, self_addresses=SELF), first)
            vless = render_config(first, {"version": 1, "clients": {"phone": PHONE}}, "vless-public", AWG,
                                  self_addresses=SELF)
            self.assertEqual(render_config(vless, {"version": 1, "clients": {"phone": PHONE}}, "vless-public", AWG,
                                           self_addresses=SELF), vless)
            # 两家交替跑，规则先后 main 上本来就会换（X17a 审查记过）；mark 不跟着变
            xray.write_text(json.dumps(vless))
            second = render_xray(relay, inputs, xray, peers, policy, self_addresses=SELF)
            self.assertEqual(marks(second), marks(first))
            self.assertEqual(apply_dial_marks(json.loads(json.dumps(second))), second)

    def test_too_many_allow_outbounds_is_refused(self) -> None:
        config = {"outbounds": [{"tag": f"server-kit-vless-allow:c{index}", "protocol": "freedom"}
                                for index in range(4097)]}
        with self.assertRaises(ValueError):
            apply_dial_marks(config)


class RestoredBackupTests(unittest.TestCase):
    """恢复一份 X20 以前的备份：direct 和受限出站都没 mark。refresh_xray_guards_after_restore 跑 refresh-domains
    （vless_access）和 relay-refresh（relay），两个都要把 mark 补上；转发关着的那条早退路径也要。"""

    def test_both_renderers_mark_an_unmarked_restored_config(self) -> None:
        restored = rendered({"phone": PHONE})
        for outbound in restored["outbounds"]:
            outbound.pop("streamSettings", None)
        self.assertIn("direct", unmarked_freedom(restored))
        refreshed = render_config(restored, {"version": 1, "clients": {"phone": PHONE}}, "vless-public", AWG,
                                  self_addresses=SELF)
        self.assertEqual(unmarked_freedom(refreshed), [])
        for enabled in (False, True):
            with self.subTest(relay_enabled=enabled), tempfile.TemporaryDirectory() as temporary:
                root = Path(temporary)
                relay, xray = root / "relay.json", root / "xray.json"
                initialize(relay, 2083)
                if enabled:
                    enable_vless(relay)
                else:   # 转发关着：render_xray 走早退那条
                    relay.write_text(json.dumps({**json.loads(relay.read_text()), "enabled": False}))
                (root / "inputs.json").write_text(json.dumps({
                    "version": 4, "airports": [], "default_exit_id": "111111111111", "awg_exit_selections": {},
                    "exits": [{"id": "111111111111", "name": "Primary", "proxy": {
                        "name": "EXIT.Primary", "type": "socks5", "server": "exit.example.net", "port": 1080}}]}))
                (root / "peers.tsv").write_text("")
                (root / "policy.json").write_text(json.dumps({"version": 1, "clients": {}}))
                xray.write_text(json.dumps(restored))
                result = render_xray(relay, root / "inputs.json", xray, root / "peers.tsv", root / "policy.json",
                                     self_addresses=SELF)
                self.assertEqual(unmarked_freedom(result), [])
                self.assertEqual(marks(result)["direct"], GUARD)


EXPECTED_TABLE = """table inet server_kit_xray_guard {
\tchain output {
\t\ttype filter hook output priority filter; policy accept;
\t\tmeta mark & 0xffff0000 != 0x5a200000 accept comment "config sha256:DIGEST"
\t\tmeta mark vmap { 0x5a200001 : goto guard, 0x5a201000 : goto allow_0, 0x5a201001 : goto allow_1 }
\t\tgoto deny
\t}
\tchain guard {
\t\tfib daddr type local goto deny
\t\tip daddr { 0.0.0.0/8, 10.0.0.0/8, 100.64.0.0/10, 127.0.0.0/8, 169.254.0.0/16, 172.16.0.0/12, 192.0.0.0/24, 192.168.0.0/16, 198.18.0.0/15, 203.0.113.7, 224.0.0.0/3 } goto deny
\t\tip6 daddr { ::/127, 64:ff9b::/96, fc00::/7, fe80::/10, ff00::/8 } goto deny
\t\taccept
\t}
\tchain allow_0 {
\t\tip daddr 10.20.0.0/24 accept
\t\tip daddr 10.20.0.5 udp dport 53 accept
\t\tip daddr 10.20.0.6 meta l4proto { tcp, udp } th dport 8000-8002 accept
\t\tgoto deny
\t}
\tchain allow_1 {
\t\tip daddr 10.20.0.1 tcp dport { 22, 9080 } accept
\t\tgoto deny
\t}
\tchain deny {
\t\tmeta l4proto tcp reject with tcp reset
\t\tdrop
\t}
}
"""


class TableTests(unittest.TestCase):
    def test_table_is_derived_from_the_config(self) -> None:
        config = rendered({"tablet": TABLET, "phone": PHONE, "kiosk": PUBLIC_ONLY})
        self.assertEqual(render_table(config, "DIGEST"), EXPECTED_TABLE)

    def test_every_sub_chain_ends_with_a_verdict_and_nothing_trusts_conntrack(self) -> None:
        """E 段第一轮：子链用 jump 返回原链，落到兜底的拒绝上，公网也挡了。用 goto，子链以明确的裁决结束。
        不放 ct state：装表前建好的连接、UDP 后发的包当场要管。"""
        table = render_table(rendered({"tablet": TABLET, "phone": PHONE}), "DIGEST")
        self.assertNotIn("jump", table)
        self.assertNotIn("ct state", table)
        for chain in re.findall(r"\tchain (\w+) \{\n(.*?)\n\t\}", table, re.S):
            name, body = chain
            last = body.strip().splitlines()[-1].strip()
            with self.subTest(chain=name):
                self.assertIn(last, {"goto deny", "accept", "drop"})

    def test_allow_chain_skips_what_it_cannot_express_as_addresses(self) -> None:
        config = {"outbounds": [{"tag": "server-kit-vless-allow:x", "protocol": "freedom"}],
                  "routing": {"rules": [
                      {"type": "field", "user": ["server-kit-vless:x"], "ip": ["geoip:private", "10.20.0.7/32",
                                                                              "fd00::1/128"],
                       "outboundTag": "server-kit-vless-allow:x"},
                      {"type": "field", "user": ["server-kit-vless:x"], "domain": ["example.com"],
                       "outboundTag": "server-kit-vless-allow:x"}]}}
        apply_dial_marks(config)
        table = render_table(config, "DIGEST")
        self.assertIn("\t\tip daddr 10.20.0.7 accept\n\t\tip6 daddr fd00::1 accept\n\t\tgoto deny\n", table)
        self.assertNotIn("geoip", table)
        self.assertNotIn("example.com", table)


class SelfAddressAndRuleTests(unittest.TestCase):
    """公网地址即使不在任何网卡上，也应从 Xray 的防回环规则纳入拒绝集合。只认带 geoip:private、指向黑洞的规则（renderer 出的挡法都这样），
    手写的别的拒绝规则不算。"""

    def guard_line(self, table: str) -> str:
        return next(line for line in table.splitlines() if line.startswith("\t\tip daddr"))

    def test_addresses_listed_by_the_relay_guard_are_denied_even_when_not_on_any_interface(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            relay, xray = root / "relay.json", root / "xray.json"
            initialize(relay, 2083)
            (root / "inputs.json").write_text(json.dumps({
                "version": 4, "airports": [], "default_exit_id": "111111111111", "awg_exit_selections": {},
                "exits": [{"id": "111111111111", "name": "Primary", "proxy": {
                    "name": "EXIT.Primary", "type": "socks5", "server": "exit.example.net", "port": 1080}}]}))
            (root / "peers.tsv").write_text("")
            (root / "policy.json").write_text(json.dumps({"version": 1, "clients": {}}))
            config = base_config()
            config["routing"]["rules"] = [   # 手写的别的拒绝规则：不带 geoip:private，不收
                {"type": "field", "user": ["someone"], "ip": ["8.8.8.8/32"], "outboundTag": "block"}]
            xray.write_text(json.dumps(config))
            result = render_xray(relay, root / "inputs.json", xray, root / "peers.tsv", root / "policy.json",
                                 self_addresses=["198.51.100.20/32", "2001:db8:20::1/128", "10.20.0.1/32"])
        table = render_table(result, "DIGEST")
        line = self.guard_line(table)
        self.assertIn("198.51.100.20", line)
        self.assertNotIn("8.8.8.8", table)
        self.assertNotIn("10.20.0.1", line)   # 已经在 10.0.0.0/8 里，合并掉
        self.assertIn("2001:db8:20::1", next(item for item in table.splitlines() if item.startswith("\t\tip6 daddr")))

    def test_port_only_rules_cover_both_protocols_and_bad_rules_are_skipped(self) -> None:
        tag = "server-kit-vless-allow:x"
        rules = [{"type": "field", "user": ["server-kit-vless:x"], "ip": ["10.20.0.7/32"], "port": port,
                  "outboundTag": tag} for port in ("8080", "ssh", "70000", "90-80", "22")]
        config = apply_dial_marks({"outbounds": [{"tag": tag, "protocol": "freedom"}], "routing": {"rules": rules}})
        skipped: list[str] = []
        table = render_table(config, "DIGEST", skipped)
        self.assertIn("\t\tip daddr 10.20.0.7 meta l4proto { tcp, udp } th dport 8080 accept\n"
                      "\t\tip daddr 10.20.0.7 meta l4proto { tcp, udp } th dport 22 accept\n\t\tgoto deny\n", table)
        self.assertEqual(len(skipped), 3)
        for bad in ("ssh", "70000", "90-80"):
            self.assertNotIn(bad, table)

    def test_protocol_direct_counts_as_freedom(self) -> None:
        config = apply_dial_marks({"outbounds": [{"tag": "hand", "protocol": "direct"},
                                                 {"tag": "resolver", "protocol": "dns"}]})
        self.assertEqual(marks(config), {"hand": GUARD, "resolver": None})
        self.assertEqual(unmarked_freedom({"outbounds": [{"tag": "hand", "protocol": "direct"}]}), ["hand"])


class StructureTests(unittest.TestCase):
    """一个概念一处：xray 配置里的 mark 只由 xray_dial_guard 写；表名只出现在它和 debian_vless_manager.sh。"""

    def test_only_the_dial_guard_writes_marks_or_names_the_table(self) -> None:
        offenders = []
        for path in [*REPOSITORY.glob("lib/*.py"), *REPOSITORY.glob("*.sh"), REPOSITORY / "server-kit"]:
            text = path.read_text(encoding="utf-8")
            # 写进字典的两种写法：x["mark"] = …、{…, "mark": …}
            if path.name != "xray_dial_guard.py" and re.search(r"""["']mark["']\]\s*=|[{,]\s*["']mark["']\s*:""", text):
                offenders.append(f"{path.name} 写 mark")
            if path.name not in {"xray_dial_guard.py", "debian_vless_manager.sh"} and "server_kit_xray_guard" in text:
                offenders.append(f"{path.name} 提到表名")
        self.assertEqual(offenders, [])


if __name__ == "__main__":
    unittest.main()
