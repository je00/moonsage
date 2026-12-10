#!/usr/bin/env python3
"""在家直连（设计 6.7、7.1、7.6）：面板登记家里网络，解析成档案的 home 段；第一次在家时经 9081 报网关 MAC，待确认。

MAC 一律用文档保留段 00:00:5e:00:53:xx，域名用 example.net：真实的路由器 MAC 和家里地址不进仓库。
"""

from __future__ import annotations

import base64
import copy
import http.client
import io
import json
import os
import tempfile
import threading
import unittest
from contextlib import redirect_stderr, redirect_stdout
from pathlib import Path
from unittest import mock

from control_plane import home_lan_tasks
from control_plane.core import ControlPlane
from control_plane.errors import TaskExecutionError
from control_plane.runner import ScriptRunner
from control_plane.task_crypto import TaskPayloadCipher
from control_plane.tasks import ChangeTaskEngine, TaskEngineError
from lib import server_kit_home_lan as home
from lib.server_kit_client_facts import SCHEMA as FACTS_SCHEMA, write_facts
from lib.server_kit_client_profile import HOME_GATEWAY_PATH, ProfileError, build_profile, validate_profile
from lib.server_kit_client_report import HOME_RATE_BURST, REPORT_PATH, RateLimiter, ReportServer

NOW = 1_800_000_000
MAC = "00:00:5e:00:53:01"
NEW_MAC = "00:00:5e:00:53:2a"


def config(**network: object) -> dict:
    return {
        "version": 1,
        "network": {"name": "家里", "cidr": "192.168.0.0/24", "gateway": "192.168.0.1", "gateway_mac": MAC,
                    "anchor": {"name": "git.example.net", "port": 443}, **network},
        "addresses": {"home-nas": "192.168.0.101", "mac-studio": "192.168.0.105"},
        "names": {"hub.example.net": "mac-studio"},
        "dismissed": {},
    }


CONTEXT = home.Context(
    {"home-nas": "10.20.0.73", "mac-studio": "10.20.0.111", "laptop": "10.20.0.105"},
    {"home-nas": ["git.example.net", "nas.example.net", "*.apps.example.net"]},
    {"10.20.0.50": ["printer.example.net"]},
    "10.20.0.0/24",
)


class ValueTests(unittest.TestCase):
    def test_mac_is_padded_lowercased_and_colon_separated(self) -> None:
        """macOS 的 arp 会省掉每段开头的 0（00 显示成 0、0a 显示成 a）：补成两位再比。"""
        for raw in ("0:0:5e:0:53:1", "00-00-5E-00-53-01", "00005e005301", " 00:00:5E:00:53:01 "):
            with self.subTest(raw=raw):
                self.assertEqual(home.normalize_mac(raw), MAC)
        self.assertEqual(home.normalize_mac("0:0:5e:0:53:2a"), NEW_MAC)
        for raw in ("ff:ff:ff:ff:ff:ff", "01:00:5e:00:00:01", "0:0:0:0:0:0", "00:00:5e:00:53", "00:00-5e:00:53:01",
                    "000:00:5e:00:53:01", "gg:00:5e:00:53:01", 5, None):
            with self.subTest(raw=raw), self.assertRaises(home.HomeLanError):
                home.normalize_mac(raw)

    def test_config_is_normalized_and_self_consistent(self) -> None:
        raw = config(gateway_mac="0:0:5e:0:53:1", cidr=" 192.168.0.0/24 ")
        raw["names"] = {"HUB.example.net.": "mac-studio"}
        clean = home.normalize_config(raw)
        self.assertEqual((clean["network"]["gateway_mac"], clean["network"]["cidr"], clean["names"]),
                         (MAC, "192.168.0.0/24", {"hub.example.net": "mac-studio"}))
        self.assertEqual(home.normalize_config(config(gateway_mac=""))["network"]["gateway_mac"], "")
        self.assertEqual(home.normalize_config(home.EMPTY), home.EMPTY)
        bad = {
            "公网网段": lambda c: c["network"].update(cidr="8.8.8.0/24"),
            "主机位不是 0": lambda c: c["network"].update(cidr="192.168.0.1/24"),
            "网段太大": lambda c: c["network"].update(cidr="10.0.0.0/8"),
            "网关不在网段": lambda c: c["network"].update(gateway="192.168.1.1"),
            "网关是网段首地址": lambda c: c["network"].update(gateway="192.168.0.0"),
            "家里地址不在网段": lambda c: c["addresses"].update({"home-nas": "192.168.1.101"}),
            "家里地址等于网关": lambda c: c["addresses"].update({"home-nas": "192.168.0.1"}),
            "两台同一地址": lambda c: c["addresses"].update({"mac-studio": "192.168.0.101"}),
            "名字指向没有家里地址的节点": lambda c: c["names"].update({"hub.example.net": "laptop"}),
            "通配符名字": lambda c: c["names"].update({"*.example.net": "mac-studio"}),
            "锚点是通配符": lambda c: c["network"].update(anchor={"name": "*.example.net", "port": 443}),
            "锚点端口": lambda c: c["network"].update(anchor={"name": "git.example.net", "port": 0}),
            "网络名有控制字符": lambda c: c["network"].update(name="家\n里"),
            "多一个键": lambda c: c.update(extra=1),
            "没网络却有地址": lambda c: c.update(network=None),
        }
        for label, breaks in bad.items():
            with self.subTest(label=label), self.assertRaises(home.HomeLanError):
                broken = copy.deepcopy(config())
                breaks(broken)
                home.normalize_config(broken)


class ResolveTests(unittest.TestCase):
    def test_node_domains_follow_the_home_address_and_extra_names_are_added(self) -> None:
        network, warnings = home.resolve(home.normalize_config(config()), CONTEXT)
        self.assertEqual(warnings, [])
        self.assertEqual(network, {
            "name": "家里", "cidr": "192.168.0.0/24", "gateway": "192.168.0.1", "gateway_mac": MAC,
            "anchor": {"host": "git.example.net", "address": "192.168.0.101", "port": 443},
            # 通配符 *.apps.example.net 不跟着切：hosts 写不了
            "names": {"git.example.net": "192.168.0.101", "hub.example.net": "192.168.0.105",
                      "nas.example.net": "192.168.0.101"},
        })
        self.assertIsNone(home.resolve(home.normalize_config(config(gateway_mac="")), CONTEXT)[0]["gateway_mac"])
        # 域名管理里登记成「自定义 IP 10.20.0.73 → 名字」的，和登记给节点 home-nas 一样跟着切
        context = home.Context(CONTEXT.nodes, {}, {"10.20.0.73": ["git.example.net"], "10.20.0.50": ["printer.example.net"]})
        self.assertEqual(home.resolve(home.normalize_config(config()), context)[0]["names"],
                         {"git.example.net": "192.168.0.101", "hub.example.net": "192.168.0.105"})
        self.assertEqual(home.resolve(home.EMPTY, CONTEXT), (None, []))

    def test_entries_that_no_longer_match_are_skipped_and_explained(self) -> None:
        clean = home.normalize_config(config())
        # mac-studio 停用了（订阅也不带停用节点的域名）；hub 后来进了域名管理的表
        context = home.Context({"home-nas": "10.20.0.73"}, CONTEXT.node_domains, CONTEXT.address_domains)
        network, warnings = home.resolve(clean, context)
        self.assertNotIn("hub.example.net", network["names"])
        self.assertIn("mac-studio", warnings[0])
        context = home.Context(CONTEXT.nodes, CONTEXT.node_domains, {"10.20.0.50": ["hub.example.net"]})
        network, warnings = home.resolve(clean, context)
        self.assertNotIn("hub.example.net", network["names"])
        self.assertIn("域名管理", warnings[0])
        # 登记到的正好是 mac-studio 的 AWG 地址：就是 mac-studio 的内网域名，照样跟着它的家里地址
        context = home.Context(CONTEXT.nodes, CONTEXT.node_domains, {"10.20.0.111": ["hub.example.net"]})
        self.assertEqual(home.resolve(clean, context)[0]["names"]["hub.example.net"], "192.168.0.105")
        # 锚点的名字没了：整段不发，客户端当不在家（照样走 AWG）
        context = home.Context(CONTEXT.nodes, {"home-nas": ["nas.example.net"]}, {})
        self.assertEqual(home.resolve(clean, context)[0], None)

    def test_saving_checks_against_what_exists_now(self) -> None:
        clean = home.normalize_config(config())
        home.check_context(clean, CONTEXT, CONTEXT.nodes)
        cases = {
            "和 AWG 网段重叠": (config(cidr="10.20.0.0/16", gateway="10.20.1.1"), CONTEXT),
            "节点不在": (config(), home.Context({"home-nas": "10.20.0.73"}, CONTEXT.node_domains)),
            "名字已在域名管理": (dict(config(), names={"printer.example.net": "mac-studio"}), CONTEXT),
            "锚点落不到": (config(anchor={"name": "other.example.net", "port": 443}), CONTEXT),
        }
        for label, (raw, context) in cases.items():
            with self.subTest(label=label), self.assertRaises(home.HomeLanError):
                normalized = home.normalize_config({**raw, "addresses": {**raw["addresses"]}})
                home.check_context(normalized, context, context.nodes)


class ProfileTests(unittest.TestCase):
    def build(self, **extra: object) -> dict:
        context = {
            "schema_version": 1, "network": "10.20.0.0/24", "server_ip": "10.20.0.1", "mtu": 1280,
            "server_public_key": base64.b64encode(os.urandom(32)).decode(),
            "endpoints": [{"profile": "main", "host": "www.example.net", "port": 443}],
            "obfuscation": {"Jc": 4, "Jmin": 40, "Jmax": 70, "S1": 0, "S2": 0, "S3": 0, "S4": 0,
                            "H1": "1", "H2": "2", "H3": "3", "H4": "4", "I1": ""},
        }
        base = "https://www.example.net/" + "b" * 64
        return build_profile(node="laptop", address="10.20.0.105", context=context, tcp=None,
                             subscription_url=base + "/clash-laptop.yaml", profile_url=base + "/moonsage-laptop.json",
                             vps_ipv4="", **extra)

    def test_home_section_only_when_registered(self) -> None:
        self.assertNotIn("home", self.build())
        self.assertNotIn("home", self.build(home=None))
        network, _ = home.resolve(home.normalize_config(config()), CONTEXT)
        profile = self.build(home=network)
        self.assertEqual(profile["home"], {"networks": [network], "register": "http://10.20.0.1:9081" + HOME_GATEWAY_PATH})
        self.assertEqual(HOME_GATEWAY_PATH, "/client/v1/home/gateway")
        # 网关 MAC 还没登记时也下发：客户端靠它在这个网关下问「这是家里吗」，但不判在家
        unregistered, _ = home.resolve(home.normalize_config(config(gateway_mac="")), CONTEXT)
        self.assertIsNone(self.build(home=unregistered)["home"]["networks"][0]["gateway_mac"])

    def test_whitelist_checks_the_home_section_layer_by_layer(self) -> None:
        network, _ = home.resolve(home.normalize_config(config()), CONTEXT)
        good = self.build(home=network)
        mutations = (
            lambda h: h.update(extra=1),
            lambda h: h.update(register="http://10.20.0.1:9081/client/v1/report"),
            lambda h: h["networks"].append(copy.deepcopy(h["networks"][0])),
            lambda h: h["networks"][0].update(note="x"),
            lambda h: h["networks"][0].update(gateway_mac="0:0:5e:0:53:1"),
            lambda h: h["networks"][0].update(gateway="192.168.1.1"),
            lambda h: h["networks"][0].update(cidr="192.168.0.1/24"),
            lambda h: h["networks"][0]["names"].update({"*.example.net": "192.168.0.9"}),
            lambda h: h["networks"][0]["names"].update({"x.example.net": "10.20.0.9"}),
            lambda h: h["networks"][0]["anchor"].update(address="192.168.0.105"),
            lambda h: h["networks"][0]["anchor"].update(port="443"),
            lambda h: h["networks"][0].update(names={}),
        )
        for index, mutate in enumerate(mutations):
            with self.subTest(index=index):
                broken = copy.deepcopy(good)
                mutate(broken["home"])
                with self.assertRaises(ProfileError):
                    validate_profile(broken)


class GatewayServerTests(unittest.TestCase):
    """POST /client/v1/home/gateway：身份同样只认 AWG 来源地址，存成待确认，面板确认才生效。

    上报口不读 /etc/server-kit/home-lan.json（X7 起它碰不到 /etc）：登记的名字、网关、MAC 由投影服务写进取数文件。
    """

    def setUp(self) -> None:
        directory = tempfile.TemporaryDirectory()
        self.addCleanup(directory.cleanup)
        self.root = Path(directory.name)
        self.facts = self.root / "facts.json"
        self.publish()
        self.monotonic = [0.0]
        self.server = ReportServer(("127.0.0.1", 0), facts=self.facts, state=self.root / "reports.json",
                                   clock=lambda: float(NOW),
                                   home_limiter=RateLimiter(HOME_RATE_BURST, 60.0, clock=lambda: self.monotonic[0]))
        # 关停时 shutdown 要等 serve_forever 下一轮轮询；默认 0.5 秒，每个用例白等
        thread = threading.Thread(target=self.server.serve_forever, kwargs={"poll_interval": 0.02}, daemon=True)
        thread.start()
        self.addCleanup(thread.join, 5)
        self.addCleanup(self.server.server_close)
        self.addCleanup(self.server.shutdown)
        self.pending = self.root / "home-gateways.json"

    def publish(self, registry: dict | None = None, home_lan: object = "registered") -> None:
        """投影服务那头：登记读得了时给名字、网关、MAC 三项；没登记 {"network": null}；读不了 null。"""
        if home_lan == "registered":
            network = config()["network"]
            home_lan = {"network": {key: network[key] for key in ("name", "gateway", "gateway_mac")}}
        write_facts(self.facts, {"schema": FACTS_SCHEMA, "registry_at": NOW, "registry": registry or {"127.0.0.1": "laptop"},
                                 "home_lan": home_lan, "views_at": NOW, "views": {}})

    def post(self, body: object, path: str = HOME_GATEWAY_PATH) -> tuple[int, dict]:
        # wait: 本机回环上几毫秒就回；5 秒只防服务卡死时测试挂住
        connection = http.client.HTTPConnection("127.0.0.1", self.server.server_address[1], timeout=5)
        connection.request("POST", path, body=json.dumps(body).encode(), headers={"Content-Type": "application/json"})
        response = connection.getresponse()
        raw = response.read()
        connection.close()
        return response.status, json.loads(raw) if raw else {}

    def report(self, **changes: object) -> dict:
        return {"network": "家里", "gateway": "192.168.0.1", "gateway_mac": "0:0:5e:0:53:2a",
                "anchor_verified": True, **changes}

    def test_new_mac_waits_for_the_panel_and_known_mac_is_already_registered(self) -> None:
        with redirect_stderr(io.StringIO()) as log:
            self.assertEqual(self.post(self.report()), (202, {"state": "pending"}))
        self.assertIn("等面板确认", log.getvalue())
        self.assertNotIn(NEW_MAC, log.getvalue())
        stored = json.loads(self.pending.read_text())
        self.assertEqual(stored["nodes"], {"laptop": {"address": "127.0.0.1", "received_at": NOW, "network": "家里",
                                                      "gateway": "192.168.0.1", "gateway_mac": NEW_MAC}})
        self.assertEqual(self.pending.stat().st_mode & 0o777, 0o600)
        # 报的就是登记的那个：回 200，撤掉这台挂着的那份
        self.assertEqual(self.post(self.report(gateway_mac=MAC)), (200, {"state": "registered"}))
        self.assertEqual(json.loads(self.pending.read_text())["nodes"], {})

    def test_report_must_match_the_registered_network_and_be_anchor_checked(self) -> None:
        self.server.home_limiter = RateLimiter(100, 60.0)   # 这里只看校验；不合格的也扣份额，见下一条
        for field, changes in (("network", {"network": "咖啡馆"}), ("gateway", {"gateway": "192.168.0.254"}),
                               ("gateway_mac", {"gateway_mac": "ff:ff:ff:ff:ff:ff"}),
                               ("anchor_verified", {"anchor_verified": False}),
                               ("anchor_verified", {"anchor_verified": "yes"})):
            with self.subTest(field=field):
                self.assertEqual(self.post(self.report(**changes)), (400, {"error": "invalid", "field": field}))
        self.publish(home_lan={"network": None})   # 没登记家里网络
        self.assertEqual(self.post(self.report()), (400, {"error": "invalid", "field": "network"}))
        self.publish(home_lan=None)   # 登记读不了
        with redirect_stderr(io.StringIO()):
            self.assertEqual(self.post(self.report()), (503, {"error": "home_lan"}))
        self.assertFalse(self.pending.exists())

    def test_identity_is_the_awg_source_address_and_has_its_own_rate_bucket(self) -> None:
        self.publish({"10.20.0.9": "other"})
        self.assertEqual(self.post(self.report()), (403, {"error": "unknown_source"}))
        self.publish()
        with redirect_stderr(io.StringIO()):
            for _ in range(HOME_RATE_BURST):
                self.assertEqual(self.post(self.report())[0], 202)
            self.assertEqual(self.post(self.report())[0], 429)
            self.assertEqual(self.post({"version": "0.3.0"}, REPORT_PATH)[0], 204)   # 线路上报不受影响
            self.monotonic[0] += 60
            self.assertEqual(self.post(self.report())[0], 202)


class HomeFiles(unittest.TestCase):
    """一套临时的登记、待确认、节点清单和域名表；本身没有用例。"""

    def setUp(self) -> None:
        directory = tempfile.TemporaryDirectory()
        self.addCleanup(directory.cleanup)
        root = Path(directory.name)
        (root / "peers.tsv").write_text("home-nas\t10.20.0.73\nmac-studio\t10.20.0.111\nlaptop\t10.20.0.105\n")
        (root / "peers.disabled.tsv").write_text("old\t10.20.0.120\n")
        (root / "node-domains.json").write_text(json.dumps({"version": 1, "nodes": {
            "home-nas": ["git.example.net", "*.apps.example.net"]}, "addresses": {}}))
        (root / "manager.conf").write_text("AWG_SUBNET_CIDR=10.20.0.0/24\n")
        self.paths = home.Paths(root / "home-lan.json", root / "home-gateways.json", root / "peers.tsv",
                                root / "peers.disabled.tsv", root / "node-domains.json", root / "manager.conf")

    def pend(self, **entry: object) -> None:
        value = {"address": "10.20.0.105", "received_at": NOW - 10, "network": "家里", "gateway": "192.168.0.1",
                 "gateway_mac": NEW_MAC, **entry}
        home.atomic_write_json(self.paths.pending, {"schema": 1, "nodes": {"laptop": value}})


class PanelSideTests(HomeFiles):
    """管理代理只读待确认，确认、忽略都只改登记文件（整份换，带 revision）。"""

    def test_status_lists_nodes_names_and_pending_reports(self) -> None:
        empty = home.status(self.paths, NOW)
        self.assertEqual((empty["config"], empty["resolved"], empty["pending"], empty["awg_network"]),
                         (home.EMPTY, None, [], "10.20.0.0/24"))
        self.assertEqual([node["name"] for node in empty["nodes"]], ["home-nas", "laptop", "mac-studio", "old"])
        self.assertEqual((empty["nodes"][0]["domains"], empty["nodes"][0]["wildcards"]),
                         (["git.example.net"], ["*.apps.example.net"]))
        result = home.set_config(self.paths, {"revision": empty["revision"], "config": config()})
        self.assertTrue(result["profile_changed"])
        self.assertEqual(self.paths.config.stat().st_mode & 0o777, 0o600)
        self.pend()
        current = home.status(self.paths, NOW)
        self.assertEqual(current["resolved"]["names"], {"git.example.net": "192.168.0.101",
                                                        "hub.example.net": "192.168.0.105"})
        self.assertEqual(current["pending"], [{"node": "laptop", "address": "10.20.0.105", "received_at": NOW - 10,
                                               "network": "家里", "gateway": "192.168.0.1",
                                               "gateway_mac": NEW_MAC, "previous_mac": MAC}])

    def test_pending_only_shows_what_still_needs_a_decision(self) -> None:
        clean = home.normalize_config(config())
        cases = {
            "已经是登记的 MAC": {"gateway_mac": MAC},
            "网关后来改了": {"gateway": "192.168.0.254"},
            "超过一个月": {"received_at": NOW - home.PENDING_MAX_AGE - 1},
            "地址对不上现登记": {"address": "10.20.0.99"},
            "格式不对": {"gateway_mac": "0:0:5e:0:53:1"},
        }
        for label, entry in cases.items():
            with self.subTest(label=label):
                self.pend(**entry)
                pending = home.read_pending(self.paths.pending, {"laptop": "10.20.0.105"}, NOW)
                self.assertEqual(home.pending_view(clean, pending, NOW), [])
        self.pend()
        pending = home.read_pending(self.paths.pending, {"laptop": "10.20.0.105"}, NOW)
        self.assertEqual(len(home.pending_view(clean, pending, NOW)), 1)
        dismissed = dict(clean, dismissed={"laptop": NOW - 10})   # 忽略：这个时刻以前报的不看了
        self.assertEqual(home.pending_view(dismissed, pending, NOW), [])

    def test_root_does_not_follow_a_symlink_or_wait_on_a_fifo(self) -> None:
        """待确认文件在上报口的状态目录里，X7 起归它的专用用户；读它的是 root：符号链接、FIFO 都当没有，不卡住管理代理。"""
        self.pend()
        real = self.paths.pending.with_name("real.json")
        self.paths.pending.rename(real)
        self.paths.pending.symlink_to(real)
        self.assertEqual(home.read_pending(self.paths.pending, {"laptop": "10.20.0.105"}, NOW), {})
        self.paths.pending.unlink()
        os.mkfifo(self.paths.pending)
        result: list[dict] = []
        worker = threading.Thread(target=lambda: result.append(
            home.read_pending(self.paths.pending, {"laptop": "10.20.0.105"}, NOW)), daemon=True)
        worker.start()
        worker.join(5)   # wait: 不卡就立刻回；卡住是在等 FIFO 的写端
        self.assertEqual(result, [{}])

    def test_set_needs_the_current_revision_and_reports_profile_changes(self) -> None:
        with self.assertRaises(home.StaleError):
            home.set_config(self.paths, {"revision": "0" * 64, "config": config()})
        first = home.set_config(self.paths, {"revision": home.revision(home.EMPTY), "config": config()})
        # 只改「忽略」不影响档案：shell 那头就不刷新订阅
        second = home.set_config(self.paths, {"revision": first["revision"],
                                              "config": dict(config(), dismissed={"laptop": NOW})})
        self.assertFalse(second["profile_changed"])
        with self.assertRaises(home.HomeLanError):
            home.set_config(self.paths, {"revision": second["revision"], "config": dict(config(), addresses={
                "home-nas": "192.168.0.101", "mac-studio": "192.168.0.105", "ghost": "192.168.0.9"})})

    def test_command_line_reports_errors_with_a_code_and_deletes_nodes(self) -> None:
        arguments = ["--config", str(self.paths.config), "--pending", str(self.paths.pending),
                     "--active", str(self.paths.active), "--disabled", str(self.paths.disabled),
                     "--node-domains", str(self.paths.node_domains), "--awg-state", str(self.paths.awg_state)]
        with mock.patch("sys.stdin", io.StringIO(json.dumps({"revision": "0" * 64, "config": config()}))), \
                redirect_stderr(io.StringIO()) as error:
            self.assertEqual(home.main(["set", *arguments]), 1)
        self.assertTrue(error.getvalue().startswith("HOME_LAN_ERROR:facts_changed:"))
        with mock.patch("sys.stdin", io.StringIO(json.dumps({"revision": home.revision(home.EMPTY),
                                                             "config": config()}))), redirect_stdout(io.StringIO()):
            self.assertEqual(home.main(["set", *arguments]), 0)
        self.assertEqual(home.main(["delete-node", "--config", str(self.paths.config), "--name", "mac-studio"]), 0)
        after = home.load_config(self.paths.config)
        self.assertEqual((after["addresses"], after["names"]), ({"home-nas": "192.168.0.101"}, {}))



class ChangeTaskTests(HomeFiles):
    """管理代理：四种操作都换成整份登记加 revision；确认 MAC 绑定预览时看到的那份上报。"""

    def setUp(self) -> None:
        super().setUp()
        writes = mock.patch.dict(os.environ, {"SERVER_KIT_NETWORK_WRITES": "1"})
        writes.start()
        self.addCleanup(writes.stop)

    def runner(self):
        paths = self.paths
        return type("Runner", (), {"home_lan_status": lambda _self: home.status(paths, NOW)})()

    def prepare(self, **arguments: object):
        status = home.status(self.paths, NOW)
        return home_lan_tasks.prepare(self.runner(), {"revision": status["revision"], **arguments}, "owner")

    def save(self) -> None:
        raw = config()
        task = self.prepare(operation="save", network=raw["network"], addresses=raw["addresses"], names=raw["names"])
        home.set_config(self.paths, {"revision": task.params["revision"], "config": task.params["config"]})

    def test_save_previews_the_names_and_refuses_stale_or_unchanged(self) -> None:
        raw = config()
        task = self.prepare(operation="save", network=raw["network"], addresses=raw["addresses"], names=raw["names"])
        self.assertEqual(task.canonical_action, "network.home_lan.save")
        self.assertEqual(task.params["config"], home.normalize_config(config()))
        self.assertIn("hub.example.net → 192.168.0.105", task.preview["facts"]["在家时改解析"])
        with self.assertRaises(TaskEngineError) as caught:
            self.prepare(operation="save", network=raw["network"], addresses=raw["addresses"],
                         names={"git.example.net": "mac-studio"}, revision="0" * 64)
        self.assertEqual(caught.exception.code, "facts_changed")
        for names, code in (({"git.example.net": "mac-studio"}, "invalid_params"), ({}, "invalid_params")):
            with self.subTest(names=names), self.assertRaises(TaskEngineError) as caught:
                self.prepare(operation="save", network=dict(raw["network"], anchor={"name": "x.example.net", "port": 443}),
                             addresses=raw["addresses"], names=names)
            self.assertEqual(caught.exception.code, code)
        with mock.patch.dict(os.environ, {"SERVER_KIT_NETWORK_WRITES": "0"}), self.assertRaises(TaskEngineError):
            status = home.status(self.paths, NOW)
            home_lan_tasks.prepare(self.runner(), {"operation": "clear", "revision": status["revision"]}, "owner")

    def test_confirming_a_mac_is_bound_to_the_report_seen_in_the_preview(self) -> None:
        self.save()
        self.pend()
        task = self.prepare(operation="confirm_gateway", node="laptop", gateway_mac=NEW_MAC, received_at=NOW - 10)
        self.assertEqual(task.params["config"]["network"]["gateway_mac"], NEW_MAC)
        self.assertEqual(task.params["config"]["dismissed"], {"laptop": NOW - 10})
        self.assertEqual(task.preview["facts"]["登记的 MAC"], f"{MAC} → {NEW_MAC}")
        same = home_lan_tasks.inspect(self.runner(), task.params)
        self.assertEqual((same["fact_digest"], same["applied"]), (task.fact_digest, False))
        # 预览后那台又报了一个别的 MAC：执行前的核对对不上，任务作废
        self.pend(gateway_mac="00:00:5e:00:53:63", received_at=NOW - 5)
        self.assertNotEqual(home_lan_tasks.inspect(self.runner(), task.params)["fact_digest"], task.fact_digest)
        with self.assertRaises(TaskEngineError) as caught:
            self.prepare(operation="confirm_gateway", node="laptop", gateway_mac=NEW_MAC, received_at=NOW - 10)
        self.assertEqual(caught.exception.code, "facts_changed")
        dismiss = self.prepare(operation="dismiss_gateway", node="laptop", received_at=NOW - 5)
        self.assertEqual((dismiss.params["config"]["network"]["gateway_mac"], dismiss.params["config"]["dismissed"]),
                         (MAC, {"laptop": NOW - 5}))
        self.assertIn("不变", dismiss.preview["facts"]["客户端档案"])
        cleared = self.prepare(operation="clear")
        self.assertEqual(cleared.params["config"], home.EMPTY)

    def test_runner_passes_root_reasons_through(self) -> None:
        completed = mock.Mock(returncode=1, stdout="", stderr="错误：x\nHOME_LAN_ERROR:facts_changed:已经被别处改过\n")
        with tempfile.TemporaryDirectory() as directory:
            runner = ScriptRunner("/opt/server-kit-manager.sh", audit_path=f"{directory}/audit.jsonl",
                                  executor=mock.Mock(return_value=completed))
            with self.assertRaises(TaskExecutionError) as caught:
                runner.change_home_lan("a" * 64, home.EMPTY, "owner")
            self.assertEqual((caught.exception.code, str(caught.exception)), ("facts_changed", "已经被别处改过"))
            completed.configure_mock(returncode=0, stdout=json.dumps(
                {"revision": "b" * 64, "profile_changed": True, "subscriptions_refreshed": True}))
            self.assertTrue(runner.change_home_lan("a" * 64, home.EMPTY, "owner")["subscriptions_refreshed"])
            sent = runner._executor.call_args
            self.assertEqual(sent.args[0][1:], ["network", "home-lan", "set", "--json"])
            self.assertEqual(json.loads(sent.kwargs["input"]), {"revision": "a" * 64, "config": home.EMPTY})



class AgentPathTests(HomeFiles):
    """真 ControlPlane 加真任务引擎：网页发 task.preview，落库（加密），task.confirm，执行前核对事实，再执行。

    各层单测都绕过了 core 的分派和参数落库这一段；这里从协议入口走到 runner。
    """

    def setUp(self) -> None:
        super().setUp()
        writes = mock.patch.dict(os.environ, {"SERVER_KIT_NETWORK_WRITES": "1"})
        writes.start()
        self.addCleanup(writes.stop)
        directory = tempfile.TemporaryDirectory()
        self.addCleanup(directory.cleanup)
        self.changes: list[tuple] = []
        test = self

        class Runner:
            def home_lan_status(self) -> dict:
                return home.status(test.paths, NOW)

            def change_home_lan(self, revision: str, config: dict, actor: str) -> dict:
                test.changes.append((revision, config, actor))
                return home.set_config(test.paths, {"revision": revision, "config": config})

        self.plane = ControlPlane(Runner(), {1001})
        ids = iter(f"task-{index:032x}" for index in range(1, 20))
        self.engine = ChangeTaskEngine(
            Path(directory.name) / "tasks.sqlite3", self.plane.prepare_task_action, self.plane.execute_task_action,
            self.plane.inspect_task_action, TaskPayloadCipher(Path(directory.name) / "task-payload.key"),
            start_worker=False, id_factory=lambda: next(ids),
        )
        self.plane.attach_task_engine(self.engine)

    def call(self, protocol_action: str, /, **params: object) -> dict:
        response = self.plane.handle({"version": 1, "request_id": "t-1", "action": protocol_action, "params": params}, 1001)
        self.assertTrue(response.get("ok"), response)
        return response["result"]

    def run_task(self, arguments: dict) -> dict:
        task = self.call("task.preview", action="network.home_lan.change", arguments=arguments, actor="owner")
        self.call("task.confirm", task_id=task["id"], actor="owner")
        self.assertTrue(self.engine.process_one())
        return self.call("task.get", task_id=task["id"])

    def test_save_goes_from_the_protocol_to_root_with_the_previewed_revision(self) -> None:
        status = self.call("network.home_lan.status")
        raw = config()
        detail = self.run_task({"operation": "save", "revision": status["revision"], "network": raw["network"],
                                "addresses": raw["addresses"], "names": raw["names"]})
        self.assertEqual((detail["state"], detail["action"]), ("succeeded", "network.home_lan.save"))
        self.assertEqual(self.changes, [(status["revision"], home.normalize_config(config()), "owner")])
        self.assertEqual(home.load_config(self.paths.config), home.normalize_config(config()))

    def test_confirming_a_mac_is_invalidated_when_the_node_reported_another_after_the_preview(self) -> None:
        home.set_config(self.paths, {"revision": home.revision(home.EMPTY), "config": config()})
        self.pend()
        revision = self.call("network.home_lan.status")["revision"]
        task = self.call("task.preview", action="network.home_lan.change", actor="owner", arguments={
            "operation": "confirm_gateway", "revision": revision, "node": "laptop",
            "gateway_mac": NEW_MAC, "received_at": NOW - 10})
        self.pend(gateway_mac="00:00:5e:00:53:63", received_at=NOW - 5)
        self.call("task.confirm", task_id=task["id"], actor="owner")
        self.assertTrue(self.engine.process_one())
        self.assertEqual(self.call("task.get", task_id=task["id"])["state"], "invalidated")
        self.assertEqual(self.changes, [])
        # 没有新上报时照常执行，MAC 写进登记
        self.pend()
        detail = self.run_task({"operation": "confirm_gateway", "revision": revision, "node": "laptop",
                                "gateway_mac": NEW_MAC, "received_at": NOW - 10})
        self.assertEqual(detail["state"], "succeeded")
        self.assertEqual(home.load_config(self.paths.config)["network"]["gateway_mac"], NEW_MAC)


if __name__ == "__main__":
    unittest.main()
