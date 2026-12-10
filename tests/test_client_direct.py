#!/usr/bin/env python3
"""直连名单口（Z13a，设计 7.7；方案接口一、D6、D11、D12、验收 A1 末行、A3–A5）。

投影服务（root）读登记、访问策略、公钥、首次握手状态、STUN 配置，给每台登记节点算好名单写进取数文件；
上报口（专用用户）照对端地址挑出来源那一份，回 GET /client/v1/direct。
- 算不出来（输入读不了、坏了）时那一节是 null，名单口回 503：客户端照租期留着手上的（I11），不当成撤。
- 只回客户端核得过的名单（client/internal/direct 的 Parse）：读不懂的 200 在客户端那头等于撤。
"""

from __future__ import annotations

import base64
import contextlib
import http.client
import io
import json
import os
import tempfile
import threading
import unittest
from dataclasses import replace
from pathlib import Path
from unittest.mock import patch

from direct_cases import EXPECTED, NODES, peers_tsv, policy as case_policy
from lib.server_kit_client_direct import DEFAULT_STUN, MAX_PEERS, MAX_STUN, DirectError, Sources, build
from lib.server_kit_client_facts import SCHEMA as FACTS_SCHEMA, Facts, FactsReader, parse_registry, write_facts
from lib.server_kit_client_peers import Projector
from lib.server_kit_client_report import (
    DIRECT_LEASE_SECONDS, DIRECT_PATH, DIRECT_POLL_SECONDS, DIRECT_RATE_BURST, DIRECT_RATE_REFILL_SECONDS,
    RateLimiter, ReportServer,
)

NOW = 1_800_000_000
MANAGER_CONF = "AWG_IFACE=awg0\nAWG_SUBNET_CIDR=10.20.0.0/24\nAWG_SERVER_IP=10.20.0.1\n"


def key(seed: int) -> str:
    return base64.b64encode(bytes([seed % 251 + 1]) * 31 + bytes([seed // 251 + 1])).decode()


def psk(seed: int) -> str:
    return base64.b64encode(bytes([255 - seed % 200]) * 32).decode()


class Files:
    """VPS 上那几份 root 的文件，放在临时目录里。"""

    def __init__(self, root: Path) -> None:
        self.root = root
        self.peers = root / "peers.tsv"
        self.sources = Sources(access=root / "awg-access.json", credentials=root / "peer-credentials.tsv",
                               enrollments=root / "enrollments.json", awg_state=root / "manager.conf",
                               config=root / "client-direct.json")
        self.sources.awg_state.write_text(MANAGER_CONF, encoding="utf-8")

    def nodes(self, nodes: dict[str, str]) -> None:
        self.peers.write_text("".join(f"{name}\t{address}\n" for name, address in nodes.items()), encoding="utf-8")
        self.credentials({name: key(index) for index, name in enumerate(nodes)})

    def credentials(self, keys: dict[str, str]) -> None:
        rows = [f"{name}\t{value}\t{psk(index)}\tclient\n" for index, (name, value) in enumerate(keys.items())]
        self.sources.credentials.write_text("".join(rows), encoding="utf-8")

    def policy(self, value: dict) -> None:
        self.sources.access.write_text(json.dumps(value), encoding="utf-8")

    def pending(self, *names: str) -> None:
        items = {name: {"public_key": key(900), "created_epoch": NOW, "expires_epoch": NOW + 300} for name in names}
        self.sources.enrollments.write_text(json.dumps({"schema_version": 1, "items": items, "history": []}),
                                            encoding="utf-8")

    def build(self) -> dict:
        text = self.peers.read_text(encoding="utf-8")
        return build(text, parse_registry(text), self.sources)


def lists(direct: dict) -> dict[str, list[str]]:
    return {name: [peer["name"] for peer in peers] for name, peers in direct["nodes"].items()}


def pairs(direct: dict) -> set[frozenset[str]]:
    listed = lists(direct)
    return {frozenset((a, b)) for a, names in listed.items() for b in names if a in listed.get(b, [])}


class DirectListTests(unittest.TestCase):
    def setUp(self) -> None:
        directory = tempfile.TemporaryDirectory()
        self.addCleanup(directory.cleanup)
        self.files = Files(Path(directory.name))
        self.files.nodes(NODES)

    def test_lists_follow_the_table_and_are_symmetric(self) -> None:
        for block in (False, True):
            with self.subTest(block=block):
                self.files.policy(case_policy(block))
                direct = self.files.build()
                self.assertEqual(set(direct["nodes"]), set(NODES))   # 每台登记节点一份，名单空的也在
                self.assertEqual(pairs(direct), set(EXPECTED[block]))
                listed = lists(direct)
                self.assertTrue(all(name in listed[peer] for name, peers in listed.items() for peer in peers))

    def test_each_entry_is_name_address_and_key_sorted_by_name(self) -> None:
        """A3：名字、地址、44 字 base64 的公钥；按名字排，不含自己。"""
        self.files.policy({"version": 1, "clients": {}})
        direct = self.files.build()
        self.assertEqual(set(direct), {"stun", "stun_error", "nodes"})
        entries = direct["nodes"]["ua"]
        self.assertEqual([entry["name"] for entry in entries], sorted(n for n in NODES if n != "ua")[:MAX_PEERS])
        keys = {name: key(index) for index, name in enumerate(NODES)}
        for entry in entries:
            with self.subTest(peer=entry["name"]):
                self.assertEqual(set(entry), {"name", "address", "public_key"})
                self.assertEqual((entry["address"], entry["public_key"]), (NODES[entry["name"]], keys[entry["name"]]))
                self.assertEqual(len(base64.b64decode(entry["public_key"], validate=True)), 32)

    def test_at_most_sixteen_first_by_name(self) -> None:
        """D12：每台最多 16 个，按名字排、截断（名字大小写不分先后，同名不同写法按原样）。"""
        names = [f"n{index:02d}" for index in range(20)] + ["Alpha"]
        self.files.nodes({name: f"10.20.0.{10 + index}" for index, name in enumerate(names)})
        self.files.policy({"version": 1, "clients": {}})
        listed = lists(self.files.build())
        self.assertEqual(listed["n05"], (["Alpha"] + [n for n in names[:-1] if n != "n05"])[:MAX_PEERS])
        self.assertTrue(all(len(peers) == MAX_PEERS for peers in listed.values()))

    def test_disabled_pending_vps_and_self_are_never_listed(self) -> None:
        """A1 末行：停用的不在登记里；等首次握手的两头都不算（它自己拿到空名单）；VPS、自己不在名单里。"""
        self.files.nodes({"a": "10.20.0.2", "b": "10.20.0.3", "new": "10.20.0.4", "c": "10.20.0.5"})
        self.files.policy({"version": 1, "clients": {}})
        self.files.pending("new")
        (self.files.root / "peers.disabled.tsv").write_text("off\t10.20.0.6\n", encoding="utf-8")
        listed = lists(self.files.build())
        self.assertEqual(listed, {"a": ["b", "c"], "b": ["a", "c"], "new": [], "c": ["a", "b"]})

    def test_nodes_without_a_usable_key_are_left_out(self) -> None:
        """没有凭据、公钥不是 32 字节、全是 0、两台同一把公钥：这几台不进任何名单（客户端见了会整份拒）。"""
        nodes = {name: f"10.20.0.{index + 2}" for index, name in enumerate(("a", "b", "nokey", "short", "zero", "t1", "t2"))}
        self.files.nodes(nodes)
        self.files.credentials({"a": key(1), "b": key(2), "short": base64.b64encode(bytes(range(1, 32))).decode(),   # 44 字、形状对，解出来 31 字节
                               
                                "zero": base64.b64encode(bytes(32)).decode(), "t1": key(7), "t2": key(7)})
        self.files.policy({"version": 1, "clients": {}})
        listed = lists(self.files.build())
        self.assertEqual(listed["a"], ["b"])
        for name in ("nokey", "short", "zero", "t1", "t2"):
            self.assertEqual(listed[name], [])

    def test_keys_are_compared_and_served_in_canonical_base64(self) -> None:
        """同一把钥匙有不规范的写法（最后一个字符多带了填充位）：不规范的当核不过，规范的那台照给（审查低 1）。"""
        canonical = key(5)
        alias = canonical[:42] + chr(ord(canonical[42]) + 1) + "="
        self.assertEqual(base64.b64decode(alias), base64.b64decode(canonical))
        self.files.nodes({"a": "10.20.0.2", "t1": "10.20.0.3", "t2": "10.20.0.4"})
        self.files.credentials({"a": key(1), "t1": canonical, "t2": alias})
        self.files.policy({"version": 1, "clients": {}})
        direct = self.files.build()
        self.assertEqual(lists(direct), {"a": ["t1"], "t1": ["a"], "t2": []})
        self.assertEqual(direct["nodes"]["a"][0]["public_key"], canonical)

    def test_a_duplicated_credential_row_drops_that_node_only(self) -> None:
        self.files.nodes({"a": "10.20.0.2", "b": "10.20.0.3", "c": "10.20.0.4"})
        self.files.sources.credentials.write_text(
            f"a\t{key(1)}\t{psk(1)}\tclient\nb\t{key(2)}\t{psk(2)}\tclient\nb\t{key(3)}\t{psk(3)}\tclient\n"
            f"c\t{key(4)}\t{psk(4)}\tclient\nbroken row\n", encoding="utf-8")
        self.files.policy({"version": 1, "clients": {}})
        self.assertEqual(lists(self.files.build()), {"a": ["c"], "b": [], "c": ["a"]})

    def test_addresses_the_client_would_refuse_are_left_out(self) -> None:
        """名单里的地址要在 AWG 网段里，不是网段地址、广播地址、VPS（客户端 Parse 照这几条核）。"""
        self.files.nodes({"a": "10.20.0.2", "b": "10.20.0.3", "vps": "10.20.0.1", "bcast": "10.20.0.255",
                          "net": "10.20.0.0", "out": "10.21.0.3"})
        self.files.policy({"version": 1, "clients": {}})
        listed = lists(self.files.build())
        self.assertEqual(listed["a"], ["b"])
        self.assertEqual({name for name, peers in listed.items() if not peers}, {"vps", "bcast", "net", "out"})

    def test_missing_files(self) -> None:
        """没有首次握手状态 = 没人在等；没有 STUN 配置 = 默认几台。
        没有访问策略、没有凭据文件都算不出来（503）：render_nft 把「策略不在」当全通，可内核里装着的规则还是上次的，
        名单每 2 秒重读文件，文件被删、被回滚盖掉就会放开，是多给的方向（审查中 1、低 2）。"""
        self.files.nodes({"a": "10.20.0.2", "b": "10.20.0.3"})
        self.files.policy({"version": 1, "clients": {}})
        direct = self.files.build()
        self.assertEqual((lists(direct), direct["stun"], direct["stun_error"]), ({"a": ["b"], "b": ["a"]}, list(DEFAULT_STUN), None))
        for path in (self.files.sources.access, self.files.sources.credentials):
            with self.subTest(path=path.name):
                saved = path.read_bytes()
                path.unlink()
                with self.assertRaises(DirectError):
                    self.files.build()
                path.write_bytes(saved)

    @unittest.skipIf(os.geteuid() == 0, "root 读得了 000 的文件")
    def test_policy_that_cannot_be_read_is_not_treated_as_missing(self) -> None:
        """策略文件没权限读、所在目录进不去（exists() 那种会当「不在」的）都算不出来，不当空策略。"""
        self.files.nodes({"a": "10.20.0.2", "b": "10.20.0.3"})
        self.files.policy({"version": 1, "clients": {}})
        access = self.files.sources.access
        access.chmod(0)
        self.addCleanup(access.chmod, 0o600)
        with self.assertRaises(DirectError):
            self.files.build()
        access.chmod(0o600)
        hidden = self.files.root / "hidden"
        hidden.mkdir()
        (hidden / "awg-access.json").write_text(access.read_text(encoding="utf-8"), encoding="utf-8")
        hidden.chmod(0)
        self.addCleanup(hidden.chmod, 0o700)
        sources = replace(self.files.sources, access=hidden / "awg-access.json")
        text = self.files.peers.read_text(encoding="utf-8")
        with self.assertRaises(DirectError):
            build(text, parse_registry(text), sources)

    def test_inputs_that_cannot_be_read_mean_no_list(self) -> None:
        """读不了、看不懂就算不出来：抛 DirectError（取数文件那一节是 null，名单口 503），不给一份空的（空的等于撤）。"""
        self.files.nodes({"a": "10.20.0.2", "b": "10.20.0.3"})
        self.files.policy({"version": 1, "clients": {}})
        self.assertEqual(lists(self.files.build()), {"a": ["b"], "b": ["a"]})   # 不坏的时候算得出来，下面每一种只坏一样
        sources = self.files.sources
        breakages = (
            (sources.access, "{"), (sources.access, "[]"), (sources.access, '{"version": 2, "clients": {}}'),
            (sources.access, '{"version": 1, "clients": {"a": {"mode": "open"}}}'),
            (sources.access, '{"version": 1, "clients": {}, "peer_ephemeral_block": "yes"}'),
            (sources.enrollments, "{"), (sources.enrollments, '{"schema_version": 1, "items": {"a": {}}}'),
            (sources.awg_state, "AWG_IFACE=awg0\n"), (sources.awg_state, "AWG_SUBNET_CIDR=10.20.0.0/24\nAWG_SERVER_IP=x\n"),
        )
        for path, text in breakages:
            with self.subTest(path=path.name, text=text):
                saved = path.read_text(encoding="utf-8") if path.exists() else None
                path.write_text(text, encoding="utf-8")
                with self.assertRaises(DirectError):
                    self.files.build()
                if saved is None:
                    path.unlink()
                else:
                    path.write_text(saved, encoding="utf-8")
        sources.awg_state.unlink()
        with self.assertRaises(DirectError):
            self.files.build()
        sources.awg_state.write_text(MANAGER_CONF, encoding="utf-8")
        sources.credentials.unlink()
        sources.credentials.mkdir()   # 读的时候出 OSError
        with self.assertRaises(DirectError):
            self.files.build()

    def test_stun_list_defaults_and_what_an_override_may_hold(self) -> None:
        """D6：默认是 Z12 实测答了的几台（写死 IP，不查 DNS）；配置能换，只认 IPv4 字面量、端口 1–65535、最多 8 个、
        不是私网和回环（客户端照这几条核）。文档网段（实验台用 203.0.113.x 当 STUN）照收。
        配置写坏了不连累名单（审查中 2）：名单照给，stun 是空表（不悄悄退回默认），stun_error 写着原因。"""
        self.files.nodes({"a": "10.20.0.2", "b": "10.20.0.3"})
        self.files.policy({"version": 1, "clients": {}})
        self.assertEqual(DEFAULT_STUN, ("111.206.174.2:3478", "111.206.174.3:3478", "106.12.251.193:3478"))
        config = self.files.sources.config
        good = ["203.0.113.1:3478", "203.0.113.2:3479", "100.64.0.9:3478", "8.8.8.8:19302"]
        config.write_text(json.dumps({"stun": good}), encoding="utf-8")
        self.assertEqual(self.files.build()["stun"], good)
        config.write_text(json.dumps({"stun": []}), encoding="utf-8")
        self.assertEqual(self.files.build()["stun"], [])
        bad_lists = (["stun.miwifi.com:3478"], ["[2001:db8::1]:3478"], ["2001:db8::1"], ["111.206.174.2"],
                     ["111.206.174.2:0"], ["111.206.174.2:65536"], ["192.168.0.1:3478"], ["10.1.2.3:3478"],
                     ["172.16.0.1:3478"], ["127.0.0.1:3478"], ["169.254.1.1:3478"], ["0.0.0.0:3478"],
                     ["224.0.0.1:3478"], ["255.255.255.255:3478"], ["111.206.174.2:3478"] * 2, [5],
                     [f"1.1.1.{n}:3478" for n in range(1, MAX_STUN + 2)], ["01.2.3.4:3478"], [" 1.2.3.4:3478"])
        bad_texts = [json.dumps({"stun": bad}) for bad in bad_lists]
        bad_texts += ["{", '{"stun": "111.206.174.2:3478"}', json.dumps({"stun": good[:1], "other": 1}), "{}"]
        for text in bad_texts:
            with self.subTest(text=text):
                config.write_text(text, encoding="utf-8")
                direct = self.files.build()
                self.assertEqual((direct["stun"], lists(direct)), ([], {"a": ["b"], "b": ["a"]}))
                self.assertIn(str(config), direct["stun_error"])


class Clock:
    def __init__(self, now: float) -> None:
        self.now = now

    def __call__(self) -> float:
        return self.now


class ProjectorDirectTests(unittest.TestCase):
    """投影服务两秒一轮重读登记那条线上一起算名单：不等管理代理，改了权限、停用、换钥匙、切拦截，下一轮就是新的（A5）。"""

    def setUp(self) -> None:
        directory = tempfile.TemporaryDirectory()
        self.addCleanup(directory.cleanup)
        self.files = Files(Path(directory.name))
        self.files.nodes({"a": "10.20.0.2", "b": "10.20.0.3", "c": "10.20.0.4"})
        self.files.policy({"version": 1, "clients": {}})
        self.out = self.files.root / "facts.json"
        self.wall = Clock(float(NOW))
        self.projector = Projector(self.out, peers=self.files.peers, home_lan=self.files.root / "home-lan.json",
                                   agent=self.files.root / "no-such.sock", clock=self.wall, direct=self.files.sources)
        quiet = contextlib.redirect_stderr(io.StringIO())
        self.log = quiet.__enter__()
        self.addCleanup(quiet.__exit__, None, None, None)

    def published(self) -> dict:
        self.wall.now += 2
        self.projector.refresh_files()   # 只读本机文件那条线，不问管理代理
        return json.loads(self.out.read_text(encoding="utf-8"))

    def test_changes_show_up_on_the_next_two_second_round(self) -> None:
        self.assertEqual(lists(self.published()["direct"]), {"a": ["b", "c"], "b": ["a", "c"], "c": ["a", "b"]})
        steps = (
            ("收权限", lambda: self.files.policy({"version": 1, "clients": {"c": {"mode": "restricted", "allow": []}}}),
             {"a": ["b"], "b": ["a"], "c": []}),
            ("停用", lambda: self.files.peers.write_text("a\t10.20.0.2\nc\t10.20.0.4\n", encoding="utf-8"),
             {"a": [], "c": []}),
            ("放回、放开", lambda: (self.files.peers.write_text("a\t10.20.0.2\nb\t10.20.0.3\nc\t10.20.0.4\n", encoding="utf-8"),
                                 self.files.policy({"version": 1, "clients": {}})),
             {"a": ["b", "c"], "b": ["a", "c"], "c": ["a", "b"]}),
            ("切临时端口拦截", lambda: self.files.policy({"version": 1, "clients": {}, "peer_ephemeral_block": True}),
             {"a": [], "b": [], "c": []}),
        )
        for why, change, expected in steps:
            with self.subTest(why=why):
                change()
                self.assertEqual(lists(self.published()["direct"]), expected)
        self.files.policy({"version": 1, "clients": {}})
        self.files.credentials({"a": key(1), "b": key(42), "c": key(3)})   # 换钥匙
        peers = self.published()["direct"]["nodes"]["a"]
        self.assertEqual([(p["name"], p["public_key"]) for p in peers], [("b", key(42)), ("c", key(3))])

    def test_cannot_compute_is_null_and_logged_once_each_way(self) -> None:
        self.files.sources.access.write_text("{", encoding="utf-8")
        for _ in range(3):
            document = self.published()
            self.assertIsNone(document["direct"])
            self.assertEqual(document["registry"], {"10.20.0.2": "a", "10.20.0.3": "b", "10.20.0.4": "c"})
        self.files.policy({"version": 1, "clients": {}})
        self.assertIsNotNone(self.published()["direct"])
        lines = [line for line in self.log.getvalue().splitlines() if "直连名单" in line]
        self.assertEqual(len(lines), 2, lines)
        # 登记读不了：名单也没有（上报口那时整口 503 registry）
        self.files.peers.write_text("bad name\t10.20.0.2\n", encoding="utf-8")
        self.assertEqual((self.published()["registry"], self.published()["direct"]), (None, None))

    def test_an_unexpected_error_never_holds_up_the_registry(self) -> None:
        """名单这一节出了没料到的错（例：首次握手状态是个数组、访问策略不是 UTF-8）：只这一节是 null，登记照样每轮发布，
        线路上报、报网关、设备视图都不受连累（不然 30 秒后整口 503 registry）。"""
        for path, data in ((self.files.sources.enrollments, b"[]"), (self.files.sources.access, b"\xff\xfe{}")):
            with self.subTest(path=path.name):
                saved = path.read_bytes() if path.exists() else None
                path.write_bytes(data)
                document = self.published()
                self.assertEqual((document["registry_at"], document["direct"]), (int(self.wall.now), None))
                self.assertEqual(document["registry"], {"10.20.0.2": "a", "10.20.0.3": "b", "10.20.0.4": "c"})
                if saved is None:
                    path.unlink()
                else:
                    path.write_bytes(saved)
                self.assertIsNotNone(self.published()["direct"])

    def test_broken_stun_config_keeps_the_list_and_says_so(self) -> None:
        self.files.sources.config.write_text('{"stun": ["192.168.0.1:3478"]}', encoding="utf-8")
        for _ in range(2):
            direct = self.published()["direct"]
            self.assertEqual((direct["stun"], lists(direct)["a"]), ([], ["b", "c"]))
            self.assertIn("192.168.0.1", direct["stun_error"])
        self.files.sources.config.unlink()
        direct = self.published()["direct"]
        self.assertEqual((direct["stun"], direct["stun_error"]), (list(DEFAULT_STUN), None))
        lines = [line for line in self.log.getvalue().splitlines() if "STUN" in line]
        self.assertEqual(len(lines), 2, lines)   # 坏了、好了各一行

    def test_psk_never_leaves_and_keys_are_only_in_the_direct_section(self) -> None:
        """取数文件给上报口读：公钥只出现在名单那一节（名单里的对端），PSK、私钥一样都不出去。"""
        document = self.published()
        text = self.out.read_text(encoding="utf-8")
        for index in range(3):
            self.assertNotIn(psk(index), text)
        rest = {k: v for k, v in document.items() if k != "direct"}
        self.assertNotRegex(json.dumps(rest), r"[A-Za-z0-9+/]{43}=")
        self.assertNotIn("preshared", text.lower())
        self.assertNotIn("private", text.lower())


def serve_facts(test: unittest.TestCase, document: dict, **options: object) -> ReportServer:
    directory = tempfile.TemporaryDirectory()
    test.addCleanup(directory.cleanup)
    root = Path(directory.name)
    write_facts(root / "facts.json", document)
    server = ReportServer(("127.0.0.1", 0), facts=root / "facts.json", state=root / "reports.json",
                          clock=lambda: float(NOW + 7), **options)
    thread = threading.Thread(target=server.serve_forever, kwargs={"poll_interval": 0.02}, daemon=True)
    thread.start()
    test.addCleanup(thread.join, 5)
    test.addCleanup(server.server_close)
    test.addCleanup(server.shutdown)
    return server


def get(server: ReportServer, method: str = "GET", headers: dict | None = None) -> tuple[int, dict, dict]:
    # wait: 本机回环几毫秒就回；5 秒只防服务卡死时测试挂住
    connection = http.client.HTTPConnection("127.0.0.1", server.server_address[1], timeout=5)
    connection.request(method, DIRECT_PATH, headers=headers or {})
    response = connection.getresponse()
    raw = response.read()
    connection.close()
    return response.status, json.loads(raw) if raw else {}, dict(response.getheaders())


class EndpointTests(unittest.TestCase):
    """真 http.server 读投影服务写的文件：对端 127.0.0.1 登记成哪台，就只拿得到哪台的名单。"""

    def projected(self, source: str) -> dict:
        """投影服务照实算一份：AWG 网段设成 127.0.0.0/24，测试的对端 127.0.0.1 就是登记里的 source。"""
        directory = tempfile.TemporaryDirectory()
        self.addCleanup(directory.cleanup)
        files = Files(Path(directory.name))
        files.sources.awg_state.write_text("AWG_SUBNET_CIDR=127.0.0.0/24\nAWG_SERVER_IP=127.0.0.254\n", encoding="utf-8")
        others = [name for name in ("desk", "nas", "pi") if name != source]
        files.nodes({source: "127.0.0.1", others[0]: "127.0.0.2", others[1]: "127.0.0.3"})
        files.policy({"version": 1, "clients": {"pi": {"mode": "restricted", "allow": []}}})
        projector = Projector(files.root / "facts.json", peers=files.peers, home_lan=files.root / "home-lan.json",
                              agent=files.root / "no-such.sock", clock=lambda: float(NOW), direct=files.sources)
        with contextlib.redirect_stderr(io.StringIO()):
            projector.refresh_files()
        return json.loads((files.root / "facts.json").read_text(encoding="utf-8"))

    def test_source_gets_its_own_list_in_the_interface_shape(self) -> None:
        status, body, _ = get(serve_facts(self, self.projected("desk")))
        self.assertEqual(status, 200)
        self.assertEqual(list(body), ["schema", "node", "address", "now", "lease", "poll", "stun", "peers"])
        self.assertEqual({k: body[k] for k in ("schema", "node", "address", "now", "lease", "poll", "stun")},
                         {"schema": 1, "node": "desk", "address": "127.0.0.1", "now": NOW + 7,   # 回应时 VPS 的钟
                          "lease": DIRECT_LEASE_SECONDS, "poll": DIRECT_POLL_SECONDS, "stun": list(DEFAULT_STUN)})
        self.assertEqual((DIRECT_LEASE_SECONDS, DIRECT_POLL_SECONDS), (3600, 15))
        self.assertEqual(body["peers"], [{"name": "nas", "address": "127.0.0.2", "public_key": key(1)}])
        status, body, _ = get(serve_facts(self, self.projected("pi")))
        self.assertEqual((status, body["node"], body["peers"]), (200, "pi", []))
        status, body, _ = get(serve_facts(self, self.projected("nas")))
        self.assertEqual((body["node"], [p["name"] for p in body["peers"]]), ("nas", ["desk"]))

    def test_refusals_follow_7_5(self) -> None:
        server = serve_facts(self, self.projected("desk"))
        self.assertEqual(get(server, headers={"Origin": "http://10.20.0.1"})[:2], (403, {"error": "browser_request"}))
        self.assertEqual(get(server, headers={"Host": "evil.example:9081"})[:2], (403, {"error": "browser_request"}))
        status, _, headers = get(server, "POST")
        self.assertEqual((status, headers["Allow"]), (405, "GET"))
        stranger = self.projected("desk")
        stranger["registry"] = {"10.20.0.2": "desk"}
        self.assertEqual(get(serve_facts(self, stranger))[:2], (403, {"error": "unknown_source"}))
        # 登记里有、名单那一节里却没有这台（文件不一致）：拒，不给别人的
        missing = self.projected("desk")
        del missing["direct"]["nodes"]["desk"]
        self.assertEqual(get(serve_facts(self, missing))[:2], (403, {"error": "unknown_source"}))

    def test_rate_limit_is_its_own_bucket_six_then_one_every_five_seconds(self) -> None:
        clock = Clock(1000.0)
        server = serve_facts(self, self.projected("desk"),
                             direct_limiter=RateLimiter(DIRECT_RATE_BURST, DIRECT_RATE_REFILL_SECONDS, clock))
        self.assertEqual([get(server)[0] for _ in range(6)], [200] * 6)
        status, body, headers = get(server)
        self.assertEqual((status, body, headers["Retry-After"]), (429, {"error": "too_many_requests"}, "5"))
        clock.now += 5
        self.assertEqual(get(server)[0], 200)
        default = serve_facts(self, self.projected("desk"))
        self.assertEqual((default.direct_limiter.burst, default.direct_limiter.refill_seconds), (6, 5.0))
        self.assertIsNot(default.direct_limiter, default.peers_limiter)

    def test_no_list_is_503_never_an_empty_200(self) -> None:
        """名单口回 503 时客户端照租期留着手上的；空名单是撤。算不出来、取数文件是旧格式（没有这一节）都回 503。"""
        document = self.projected("desk")
        document["direct"] = None
        self.assertEqual(get(serve_facts(self, document))[:2], (503, {"error": "direct"}))
        del document["direct"]   # 发布时上报口先起来、投影服务还没重写文件
        self.assertEqual(get(serve_facts(self, document))[:2], (503, {"error": "direct"}))
        stale = self.projected("desk")
        stale["registry_at"] = NOW - 60
        self.assertEqual(get(serve_facts(self, stale))[:2], (503, {"error": "registry"}))
        for broken in ({"stun": "x", "nodes": {}}, {"stun": [], "nodes": {"desk": [{"name": "nas"}]}}, [], {"nodes": {}}):
            with self.subTest(broken=broken):
                document["direct"] = broken
                self.assertEqual(get(serve_facts(self, document))[:2], (503, {"error": "direct"}))

    def test_unexpected_handler_error_is_503_internal(self) -> None:
        server = serve_facts(self, self.projected("desk"))
        broken = Facts(registry={"127.0.0.1": "desk"}, home_lan=None, views=None, direct={"stun": [], "nodes": 5})
        with contextlib.redirect_stderr(io.StringIO()), patch.object(server.facts, "current", return_value=broken):
            self.assertEqual(get(server)[:2], (503, {"error": "internal"}))


class FactsReaderDirectTests(unittest.TestCase):
    def test_direct_section_is_passed_through_only_when_well_formed(self) -> None:
        directory = tempfile.TemporaryDirectory()
        self.addCleanup(directory.cleanup)
        path = Path(directory.name) / "facts.json"
        reader = FactsReader(path, lambda: float(NOW))
        base = {"schema": FACTS_SCHEMA, "registry_at": NOW, "registry": {"10.20.0.2": "a"}, "home_lan": None,
                "views_at": NOW, "views": None}
        good = {"stun": ["111.206.174.2:3478"], "nodes": {"a": [{"name": "b", "address": "10.20.0.3", "public_key": key(1)}]}}
        write_facts(path, {**base, "direct": good})
        self.assertEqual(reader.current().direct, good)
        for broken in (None, [], {"stun": []}, {"stun": [1], "nodes": {}}, {"stun": [], "nodes": []},
                       {"stun": [], "nodes": {"a": [{"name": "b", "address": "10.20.0.3"}]}},
                       {"stun": [], "nodes": {"a": [{"name": "b", "address": "10.20.0.3", "public_key": 5}]}},
                       {"stun": [], "nodes": {"a": {"name": "b"}}}, {"stun": [], "stun_error": 5, "nodes": {}}):
            with self.subTest(broken=broken):
                write_facts(path, {**base, "direct": broken})
                facts = reader.current()
                self.assertEqual((dict(facts.registry), facts.direct), ({"10.20.0.2": "a"}, None))
        write_facts(path, base)
        self.assertIsNone(reader.current().direct)


if __name__ == "__main__":
    unittest.main()
