#!/usr/bin/env python3
"""设备视图（设计 6.6、7.5）：只给来源设备自己相关的授权和在线状态，和面板连接视图同源。

X7 起取数和投影在 root 那头的投影服务里（lib/server_kit_client_peers.py），写成取数文件；
上报口只读那份文件（lib/server_kit_client_facts.py），不再连管理代理。
"""

from __future__ import annotations

import contextlib
import copy
import http.client
import io
import json
import math
import os
import shutil
import socket
import subprocess
import tempfile
import threading
import time
import unittest
from pathlib import Path
from unittest.mock import patch

from lib import server_kit_client_peers as peers
from lib.server_kit_client_direct import Sources
from lib.server_kit_client_facts import Facts
from lib.server_kit_client_peers import (
    OVERVIEW_MAX_AGE, OVERVIEW_SECONDS, PROFILES_MAX_AGE, TELEMETRY_MAX_AGE, TELEMETRY_SECONDS, AgentUnavailable,
    Projector, agent_request, parse_scope, profile_digests, related,
)
from lib.server_kit_client_report import PEERS_PATH, RateLimiter, ReportServer

build_topology = peers._build_topology()   # 面板用的那一个

NOW = 1_800_000_000


def node(name, kind="awg", address="", mode="restricted", perms=(), domains=()):
    return {"name": name, "kind": kind, "address": address or "—", "state": "已启用", "access_mode": mode,
            "permissions": list(perms), "domains": list(domains)}


def perm(target, ip, ports=(22,), network="tcp"):
    return {"target": target, "ip": ip, "network": network, "ports": list(ports)}


# desk 能访问 nas 的 22、3389 和 8000-8010、VPS 的 9080；nas 不限；other 只能访问 nas 的 445；phone（VLESS）能访问 desk 的 22。
OVERVIEW = {
    "schema_version": 1, "topology_context": {"hub_address": "10.20.0.1", "vless_networks": {}},
    "host_records": [{"address": "10.20.0.12", "domains": ["git.example.test"]}],
    "nodes": [
        node("desk", address="10.20.0.10", perms=[perm("nas", "10.20.0.12", [22, 3389]),
                                                  perm("nas", "10.20.0.12", range(8000, 8011)),
                                                  perm("vps", "10.20.0.1", [9080])]),
        node("nas", address="10.20.0.12", mode="unrestricted", domains=["nas.example.test"]),
        node("other", address="10.20.0.13", perms=[perm("nas", "10.20.0.12", [445])]),
        node("lab", address="10.20.0.14"),
        node("phone", kind="vless", perms=[perm("desk", "10.20.0.10")]),
    ],
}
TELEMETRY = {"nodes": [
    {"id": "awg:nas", "state": "active", "last_seen_at": NOW - 12, "rate_status": "ok"},
    {"id": "awg:other", "state": "idle", "last_seen_at": NOW - 7200, "rate_status": "ok"},
    {"id": "vless:phone", "state": "idle", "last_seen_at": None, "rate_status": "ok"},
]}


def at_loopback(source: str) -> dict:
    """测试服务的对端是 127.0.0.1：把来源节点在概览里的地址也换成它。"""
    overview = copy.deepcopy(OVERVIEW)
    next(item for item in overview["nodes"] if item["name"] == source)["address"] = "127.0.0.1"
    return {"host.read": {"view": overview}, "network.telemetry": TELEMETRY}


def names(view, group):
    return [(item["name"], item["relation"], item["access"], [scope["text"] for scope in item["scopes"]])
            for item in view[group]]


class ProjectionTests(unittest.TestCase):
    def test_only_the_source_devices_two_groups_with_panel_wording(self) -> None:
        view = related(OVERVIEW, TELEMETRY, "desk", "10.20.0.10", NOW)
        self.assertEqual(names(view, "outbound"), [
            ("VPS", "one_way", "partial", ["TCP · 9080"]),
            ("nas", "mutual", "partial", ["TCP · 22, 3389, 8000-8010"]),
        ])
        self.assertEqual(names(view, "inbound"), [
            ("nas", "mutual", "full", ["全部协议 · 全部端口"]), ("phone", "one_way", "partial", ["TCP · 22"]),
        ])
        nas = view["outbound"][1]
        self.assertEqual((nas["kind"], nas["address"], nas["domains"]), ("awg", "10.20.0.12", ["git.example.test", "nas.example.test"]))
        self.assertEqual(nas["scopes"][0]["ports"], [[22, 22], [3389, 3389], [8000, 8010]])
        # 采样器看到流量时档位是 active：按握手时刻换回三档；VLESS 只说有没有流量；VPS 是中心
        self.assertEqual(nas["online"], {"state": "recent", "last_handshake": NOW - 12})
        self.assertEqual(view["inbound"][1]["online"], {"state": "quiet"})
        self.assertEqual(view["outbound"][0]["online"], {"state": "hub"})
        # 别的设备之间的授权（other → nas 的 445）、速率、公钥都不在里面
        text = json.dumps(view, ensure_ascii=False)
        for leaked in ("other", "445", "rate", "fingerprint", "bps", "exit"):
            self.assertNotIn(leaked, text)

    def test_matches_the_panels_two_lists_for_every_source(self) -> None:
        """面板「我可访问 / 可访问我」= relations 里 forward / reverse 是 allowed、partial 的（topology.js）。"""
        for item in OVERVIEW["nodes"]:
            if item["kind"] != "awg":
                continue
            panel = build_topology(OVERVIEW, f"awg:{item['name']}")
            view = related(OVERVIEW, None, item["name"], item["address"], NOW)
            for direction, group in (("forward", "outbound"), ("reverse", "inbound")):
                with self.subTest(source=item["name"], group=group):
                    expected = sorted((r["node"]["name"], r[direction]["scopes"]) for r in panel["relations"]
                                      if r[direction]["status"] in {"allowed", "partial"})
                    self.assertEqual(sorted((d["name"], [s["text"] for s in d["scopes"]]) for d in view[group]), expected)
        lab = related(OVERVIEW, None, "lab", "10.20.0.14", NOW)
        self.assertEqual([d["name"] for d in lab["outbound"]], [])
        self.assertEqual([d["name"] for d in lab["inbound"]], ["nas"])   # 只有不限的 nas 能访问它

    def test_unrecognised_source_is_refused_instead_of_falling_back_to_another_node(self) -> None:
        # build_topology 选不中会退到管理入口那台或第一台；这里必须拒
        self.assertIsNone(related(OVERVIEW, None, "ghost", "10.20.0.99", NOW))
        self.assertIsNone(related(OVERVIEW, None, "desk", "10.20.0.12", NOW))
        self.assertIsNone(related({"nodes": []}, None, "desk", "10.20.0.10", NOW))

    def test_online_without_telemetry_and_for_never_or_unknown_rows(self) -> None:
        view = related(OVERVIEW, None, "desk", "10.20.0.10", NOW)
        self.assertFalse(view["online_available"])
        self.assertEqual(view["outbound"][1]["online"], {"state": "unknown", "last_handshake": None})
        rows = {"nodes": [{"id": "awg:nas", "state": "never", "last_seen_at": None, "rate_status": "warming_up"},
                          {"id": "vless:phone", "state": "unsupported", "rate_status": "unavailable"}]}
        view = related(OVERVIEW, rows, "desk", "10.20.0.10", NOW)
        self.assertEqual((view["outbound"][1]["online"]["state"], view["inbound"][1]["online"]), ("never", {"state": "unknown"}))

    def test_scope_strings_round_trip_or_are_marked_unknown(self) -> None:
        self.assertEqual(parse_scope("UDP · 53, 60000-60010")["ports"], [[53, 53], [60000, 60010]])
        self.assertEqual(parse_scope("TCP · 1-65535")["ports"], [[1, 65535]])
        # X11：全部协议带端口段（临时端口拦截开着时不受限的一对）
        self.assertEqual(parse_scope("全部协议 · 1-49151"),
                         {"protocol": "all", "ports": [[1, 49151]], "text": "全部协议 · 1-49151"})
        self.assertEqual(parse_scope("全部协议 · 全部端口"), {"protocol": "all", "ports": [], "text": "全部协议 · 全部端口"})
        for text in ("TCP · 22,3389", "TCP · 3389, 22", "ICMP · 1", "TCP · ", "TCP", None, "全部协议",
                     "全部协议 · ", "全部协议 · 1-49151,60000", "全部端口 · 1-49151"):
            with self.subTest(text=text):
                self.assertEqual(parse_scope(text)["protocol"], "unknown")


class FakeAgent:
    """管理代理的替身：真 Unix 套接字，一问一答各一行 JSON。"""

    def __init__(self, test: unittest.TestCase, answers: dict) -> None:
        directory = tempfile.mkdtemp(dir="/tmp")   # Unix 套接字路径不能太长
        test.addCleanup(lambda: (os.path.exists(self.path) and os.unlink(self.path), os.rmdir(directory)))
        self.path = Path(directory) / "s"
        self.answers, self.seen = answers, []
        self.listener = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        self.listener.bind(str(self.path))
        self.listener.listen()
        test.addCleanup(self.listener.close)
        threading.Thread(target=self.serve, daemon=True).start()

    def serve(self) -> None:
        while True:
            try:
                connection, _ = self.listener.accept()
            except OSError:
                return
            with connection:
                request = json.loads(connection.makefile("rb").readline())
                self.seen.append((request["action"], request["params"]))
                answer = self.answers.get(request["action"])
                reply = {"request_id": request["request_id"], **(answer if isinstance(answer, dict) and "ok" in answer
                                                                  else {"ok": True, "result": answer})}
                connection.sendall(json.dumps(reply).encode() + b"\n")


HOME_LAN = {"version": 1, "network": {"name": "家里", "cidr": "192.168.0.0/24", "gateway": "192.168.0.1",
                                       "gateway_mac": "00:00:5e:00:53:01", "anchor": {"name": "git.example.net", "port": 443}},
            "addresses": {}, "names": {}, "dismissed": {}}


class Clock:
    def __init__(self, now: float) -> None:
        self.now = now

    def __call__(self) -> float:
        return self.now


def sources(root: Path) -> Sources:
    """直连名单的输入都指到临时目录（不读这台机器的 /etc）；没有 manager.conf，名单那一节是 null。"""
    return Sources(access=root / "awg-access.json", credentials=root / "peer-credentials.tsv",
                   enrollments=root / "enrollments.json", awg_state=root / "manager.conf", config=root / "client-direct.json")


class ProjectorTests(unittest.TestCase):
    """投影服务：root、零能力、没有网络；读登记和家里网络，经管理代理取概览和在线，写成上报口读的那份文件。"""

    def setUp(self) -> None:
        directory = tempfile.TemporaryDirectory()
        self.addCleanup(directory.cleanup)
        self.root = Path(directory.name)
        self.peers = self.root / "peers.tsv"
        self.peers.write_text("desk\t10.20.0.10\nother\t10.20.0.13\nghost\t10.20.0.99\n", encoding="utf-8")
        self.home_lan = self.root / "home-lan.json"
        self.home_lan.write_text(json.dumps(HOME_LAN), encoding="utf-8")
        self.out = self.root / "facts.json"
        self.wall, self.monotonic = Clock(float(NOW)), Clock(1000.0)
        quiet = contextlib.redirect_stderr(io.StringIO())
        self.log = quiet.__enter__()
        self.addCleanup(quiet.__exit__, None, None, None)

    def projector(self, agent: Path) -> Projector:
        return Projector(self.out, peers=self.peers, home_lan=self.home_lan, agent=agent,
                         clock=self.wall, monotonic=self.monotonic, direct=sources(self.root),
                         clash_config=self.root / "clash-config.json")

    def published(self, projector: Projector) -> dict:
        projector.publish()
        return json.loads(self.out.read_text(encoding="utf-8"))

    def test_publishes_registry_home_network_and_every_registered_nodes_view(self) -> None:
        agent = FakeAgent(self, {"host.read": {"view": OVERVIEW}, "network.telemetry": TELEMETRY})
        projector = self.projector(agent.path)
        projector.refresh_files()
        projector.refresh_agent()
        document = self.published(projector)
        self.assertEqual(document["registry"], {"10.20.0.10": "desk", "10.20.0.13": "other", "10.20.0.99": "ghost"})
        # 核网关只要这三项；登记里的家里地址、锚点不给上报口
        self.assertEqual(document["home_lan"], {"network": {"name": "家里", "gateway": "192.168.0.1",
                                                           "gateway_mac": "00:00:5e:00:53:01"}})
        self.assertEqual((document["registry_at"], document["views_at"]), (NOW, NOW))
        # 和面板同源：就是 Z10 那份投影，一台一份；概览里认不出的那台是 null（上报口回 403）
        self.assertEqual(document["views"]["desk"], related(OVERVIEW, TELEMETRY, "desk", "10.20.0.10", NOW))
        self.assertEqual(document["views"]["other"], related(OVERVIEW, TELEMETRY, "other", "10.20.0.13", NOW))
        self.assertIsNone(document["views"]["ghost"])
        self.assertEqual(agent.seen, [("host.read", {"intent": "network", "service_id": ""}), ("network.telemetry", {})])

    def test_publishes_only_these_facts_never_keys_psk_or_endpoints(self) -> None:
        """取数文件只放登记、家里网络三项、每台的设备视图（主线 11-17），Z13a 起加直连名单（名单里对端的公钥只在那一节，
        tests/test_client_direct.py 钉着）：上游哪天多给了公钥、PSK、端点，也漏不进别的几节。"""
        key = "QmFkS2V5QmFkS2V5QmFkS2V5QmFkS2V5QmFkS2V5QmE="
        overview = copy.deepcopy(OVERVIEW)
        for item in overview["nodes"]:
            item.update(public_key=key, preshared_key=key, endpoint="203.0.113.7:51820", public_key_fingerprint="0123456789abcdef")
        telemetry = copy.deepcopy(TELEMETRY)
        for row in telemetry["nodes"]:
            row.update(endpoint="203.0.113.7:51820", path="udp", upload_bps=12.5, client={"version": "0.3.0"})
        projector = self.projector(FakeAgent(self, {"host.read": {"view": overview}, "network.telemetry": telemetry}).path)
        projector.refresh_files()
        projector.refresh_agent()
        document = self.published(projector)
        self.assertEqual(set(document), {"schema", "registry_at", "registry", "home_lan", "views_at", "views", "direct",
                                         "profiles"})
        self.assertEqual(set(document["home_lan"]["network"]), {"name", "gateway", "gateway_mac"})
        for name, view in document["views"].items():
            if view is None:
                continue
            self.assertEqual(set(view), {"schema", "node", "address", "now", "online_available", "outbound", "inbound"})
            for device in view["outbound"] + view["inbound"]:
                with self.subTest(source=name, device=device["name"]):
                    self.assertEqual(set(device), {"name", "kind", "address", "relation", "domains", "online", "access", "scopes"})
        text = json.dumps({name: value for name, value in document.items() if name != "direct"}, ensure_ascii=False)
        self.assertNotRegex(text, r"[A-Za-z0-9+/]{43}=")
        for leaked in ("endpoint", "public_key", "preshared", "psk", "fingerprint", "203.0.113.7", "bps", "client", "anchor", "cidr"):
            self.assertNotIn(leaked, text.lower())

    def test_one_nodes_projection_error_only_drops_that_node(self) -> None:
        """某一台的数据不合预期、投影抛错：只那台给 null（上报口回 403），别的照常更新，记一行不刷屏（审查 11-17）。"""
        projector = self.projector(FakeAgent(self, {"host.read": {"view": OVERVIEW}, "network.telemetry": TELEMETRY}).path)
        projector.refresh_files()
        real = peers.related

        def flaky(overview, telemetry, name, *args):
            if name == "other":
                raise KeyError("relations")
            return real(overview, telemetry, name, *args)

        with patch.object(peers, "related", flaky):
            for _ in range(2):
                projector.refresh_agent()
                self.monotonic.now += TELEMETRY_SECONDS
        document = self.published(projector)
        self.assertIsNone(document["views"]["other"])
        self.assertEqual(document["views"]["desk"]["node"], "desk")
        self.assertEqual(self.log.getvalue().count("other 投影出错"), 1)
        projector.refresh_agent()
        self.assertEqual(self.published(projector)["views"]["other"]["node"], "other")
        self.assertIn("other 又投影得出来了", self.log.getvalue())

    def test_leftover_temporary_files_are_cleaned_at_start(self) -> None:
        projector = self.projector(self.root / "no-such.sock")
        projector.refresh_files()
        projector.publish()
        (self.root / ".facts.abc123").write_text("{", encoding="utf-8")
        projector.clean_leftovers()
        self.assertFalse((self.root / ".facts.abc123").exists())
        self.assertTrue(self.out.exists())

    def test_asks_the_agent_on_its_own_cadence_not_per_request(self) -> None:
        agent = FakeAgent(self, {"host.read": {"view": OVERVIEW}, "network.telemetry": TELEMETRY})
        projector = self.projector(agent.path)
        projector.refresh_files()
        steps = math.ceil(OVERVIEW_SECONDS / TELEMETRY_SECONDS) + 1   # 最后一步刚过概览的间隔、不到两倍
        for step in range(steps):
            if step:
                self.monotonic.now += TELEMETRY_SECONDS
            projector.refresh_agent()
        actions = [action for action, _ in agent.seen]
        self.assertEqual((actions.count("host.read"), actions.count("network.telemetry")), (2, steps))
        projector.refresh_agent()   # 没到点：不问
        self.assertEqual(len(agent.seen), len(actions))

    def test_agent_trouble_keeps_the_last_good_reading_for_a_while(self) -> None:
        answers = {"host.read": {"view": OVERVIEW}, "network.telemetry": TELEMETRY}
        projector = self.projector(FakeAgent(self, answers).path)
        projector.refresh_files()
        projector.refresh_agent()
        answers.update({"host.read": {"ok": False, "error": {"code": "busy"}},
                        "network.telemetry": {"ok": False, "error": {"code": "busy"}}})
        self.monotonic.now += TELEMETRY_MAX_AGE + 1
        projector.refresh_agent()
        document = self.published(projector)
        # 在线状态沿用 15 秒，过了就是读不到（授权照给）
        self.assertFalse(document["views"]["desk"]["online_available"])
        self.assertEqual([d["name"] for d in document["views"]["desk"]["outbound"]], ["VPS", "nas"])
        self.monotonic.now += OVERVIEW_MAX_AGE
        projector.refresh_agent()
        self.assertIsNone(self.published(projector)["views"])   # 概览沿用 60 秒，过了回 503 agent
        self.assertEqual(self.published(projector)["registry"]["10.20.0.10"], "desk")   # 认身份不受影响
        self.assertEqual(self.log.getvalue().count("取不到概览"), 1)   # 变坏那一下记一行，不每次刷

    def test_without_the_agent_the_registry_is_still_published(self) -> None:
        """管理代理挂了、忙着：Z6 的线路上报、Z11 的网关上报照收，只有设备视图回 503。"""
        projector = self.projector(self.root / "no-such.sock")
        projector.refresh_files()
        projector.refresh_agent()
        document = self.published(projector)
        self.assertEqual((document["registry"]["10.20.0.10"], document["views"]), ("desk", None))
        self.assertEqual(document["home_lan"]["network"]["name"], "家里")

    def test_unreadable_registry_or_home_network_is_published_as_null(self) -> None:
        projector = self.projector(self.root / "no-such.sock")
        self.peers.write_text("-bad\t10.20.0.10\n", encoding="utf-8")
        self.home_lan.write_text("{", encoding="utf-8")
        projector.refresh_files()
        document = self.published(projector)
        self.assertEqual((document["registry"], document["home_lan"]), (None, None))
        self.home_lan.unlink()   # 没登记家里网络：不是读不了
        self.peers.write_text("desk\t10.20.0.10\n", encoding="utf-8")
        self.wall.now += 1
        projector.refresh_files()
        document = self.published(projector)
        self.assertEqual((document["registry"], document["home_lan"]), ({"10.20.0.10": "desk"}, {"network": None}))
        self.assertEqual(document["registry_at"], NOW + 1)


# 已发布的订阅配置（lib/clash_bundle.py 写的 /etc/secure-file-service/clash-config.json）：每条下载条目顶层的 sha256 是订阅的，
# profile.sha256 才是档案的；令牌也是 64 位十六进制。几样都用不同的值，取数文件里只许出现档案那几个。
DESK_PROFILE, OTHER_PROFILE = "a1" * 32, "b2" * 32
SECRETS = {
    "desk_token": "c3" * 32, "other_token": "d4" * 32, "bare_token": "e5" * 32, "phone_token": "f6" * 32,
    "once_token": "0a" * 32, "desk_subscription": "1b" * 32, "other_subscription": "2c" * 32,
    "bare_subscription": "3d" * 32, "phone_subscription": "4e" * 32, "phone_profile": "5f" * 32,
    "payload": "/var/lib/secure-file-service/clash-payload", "cert": "/etc/secure-file-service/fullchain.pem",
}


def download(name: str, kind: str, token: str, subscription: str, profile: str | None = None) -> dict:
    entry = {"peer_name": name, "node_kind": kind, "token": token, "download_name": f"{name}.yaml",
             "payload_path": f"{SECRETS['payload']}/{name}.yaml", "content_type": "text/yaml; charset=utf-8",
             "sha256": subscription, "file_size": 1234}
    if profile is not None:
        entry["profile"] = {"download_name": f"moonsage-{name}.json", "payload_path": f"{SECRETS['payload']}/moonsage-{name}.json",
                            "content_type": "application/json", "sha256": profile, "file_size": 2345}
    return entry


def clash_config(*extra: dict) -> dict:
    return {
        "mode": "clash", "port": 8443, "server_address": "www.example.net",
        "downloads": [
            download("desk", "amneziawg", SECRETS["desk_token"], SECRETS["desk_subscription"], DESK_PROFILE),
            download("other", "amneziawg", SECRETS["other_token"], SECRETS["other_subscription"], OTHER_PROFILE),
            download("bare", "amneziawg", SECRETS["bare_token"], SECRETS["bare_subscription"]),   # 档案生成失败：只发了订阅
            # VLESS 节点没有档案；哪天有人往里挂了一份也不认（上报口只对 AWG 地址开）
            download("phone", "vless", SECRETS["phone_token"], SECRETS["phone_subscription"], SECRETS["phone_profile"]),
            *extra,
        ],
        "one_time": [{"peer_name": "desk", "token": SECRETS["once_token"], "download_name": "moonsage-profile.json",
                      "payload_path": f"{SECRETS['payload']}/once-desk.json", "content_type": "application/json",
                      "expires_epoch": NOW + 600}],
        "one_time_state_dir": "/var/lib/secure-file-service/one-time", "cert_path": SECRETS["cert"],
        "key_path": "/etc/secure-file-service/privkey.pem",
    }


def gnu_install() -> str | None:
    """生产（Debian）的 install 是 GNU coreutils 的：换已有文件是先删、再建、再写，不是原子的（设计 7.7「边界」）。"""
    path = shutil.which("install")
    if path is None:
        return None
    # wait: 只问版本，几毫秒；10 秒只防卡住
    result = subprocess.run([path, "--version"], capture_output=True, text=True, timeout=10, check=False)
    return path if "GNU coreutils" in result.stdout else None


GNU_INSTALL = gnu_install()


def install_640(source: Path, target: Path) -> None:
    """照发布脚本换订阅配置：install -m 640。有 GNU install（检查机、生产）就真用它；macOS 的 install 现在是临时文件加改名，
    换法和生产不一样，就照 coreutils 的做法在这里做一遍：先删、再建、再分块写。"""
    if GNU_INSTALL is not None:
        # wait: install 换一次几毫秒；10 秒只防卡住
        subprocess.run([GNU_INSTALL, "-m", "640", str(source), str(target)], check=True, timeout=10)
        return
    data = source.read_bytes()
    try:
        target.unlink()
    except FileNotFoundError:
        pass
    descriptor = os.open(target, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
    try:
        for start in range(0, len(data), 128 * 1024):   # coreutils 一次写 128 KiB
            os.write(descriptor, data[start:start + 128 * 1024])
        os.fchmod(descriptor, 0o640)
    finally:
        os.close(descriptor)


class ProfilesTests(unittest.TestCase):
    """91 档案变了让设备马上取（设计 7.1「上报回应带摘要」、7.7「边界」）：投影服务读已发布的订阅配置，只取 {节点: 档案 sha256}
    写进取数文件的 profiles。

    发布换这份配置用的是 install -m 640，不是原子换（设计 7.7「边界」）：一轮读不到、读到半份照用上一份，最多 PROFILES_MAX_AGE 秒。
    """

    def setUp(self) -> None:
        directory = tempfile.TemporaryDirectory()
        self.addCleanup(directory.cleanup)
        self.root = Path(directory.name)
        (self.root / "peers.tsv").write_text("desk\t10.20.0.10\nother\t10.20.0.13\n", encoding="utf-8")
        self.config = self.root / "clash-config.json"
        self.out = self.root / "facts.json"
        self.wall, self.monotonic = Clock(float(NOW)), Clock(1000.0)
        quiet = contextlib.redirect_stderr(io.StringIO())
        self.log = quiet.__enter__()
        self.addCleanup(quiet.__exit__, None, None, None)

    def projector(self) -> Projector:
        return Projector(self.out, peers=self.root / "peers.tsv", home_lan=self.root / "home-lan.json",
                         agent=self.root / "no-such.sock", clock=self.wall, monotonic=self.monotonic,
                         direct=sources(self.root), clash_config=self.config)

    def write(self, config: object) -> None:
        self.config.write_text(json.dumps(config, indent=2), encoding="utf-8")

    def round(self, projector: Projector, seconds: float = 2.0) -> dict:
        self.monotonic.now += seconds
        self.wall.now += seconds
        projector.refresh_files()
        return json.loads(self.out.read_text(encoding="utf-8"))

    def test_only_awg_entries_with_a_profile_give_their_profile_digest(self) -> None:
        self.write(clash_config())
        document = self.round(self.projector())
        self.assertEqual(document["profiles"], {"desk": DESK_PROFILE, "other": OTHER_PROFILE})
        self.assertEqual(profile_digests(clash_config()), {"desk": DESK_PROFILE, "other": OTHER_PROFILE})

    def test_no_token_payload_path_or_subscription_digest_reaches_the_facts_file(self) -> None:
        self.write(clash_config())
        self.round(self.projector())
        text = self.out.read_text(encoding="utf-8")
        for what, secret in SECRETS.items():
            with self.subTest(what=what):
                self.assertNotIn(secret, text)
        for word in ("token", "payload", "download_name", "one_time", "cert", "8443", "www.example.net"):
            self.assertNotIn(word, text)

    def test_bad_entries_are_left_out_without_dropping_the_others(self) -> None:
        upper = download("upper", "amneziawg", "6a" * 32, "7b" * 32, "C3" * 32)   # 只认小写（hashlib 写的就是小写）
        short = download("short", "amneziawg", "8c" * 32, "9d" * 32, "ab" * 31)
        badname = download("-bad", "amneziawg", "ae" * 32, "bf" * 32, "cd" * 32)
        twice = download("desk", "amneziawg", "ce" * 32, "df" * 32, "ef" * 32)     # 同名两条：宁可不给，不给错的
        odd = download("odd", "amneziawg", "fa" * 32, "fb" * 32, "fc" * 32)
        odd["profile"] = "fc" * 32
        nokind = download("nokind", "amneziawg", "fd" * 32, "fe" * 32, "ff" * 32)
        del nokind["node_kind"]
        self.assertEqual(profile_digests(clash_config(upper, short, badname, twice, odd, nokind, "junk")),
                         {"other": OTHER_PROFILE})

    def test_no_profiles_at_all_is_an_empty_section_not_null(self) -> None:
        config = clash_config()
        config["downloads"] = [item for item in config["downloads"] if "profile" not in item]
        self.write(config)
        self.assertEqual(self.round(self.projector())["profiles"], {})

    def test_wrong_shape_counts_as_unreadable(self) -> None:
        for bad in ([], {"mode": "clash"}, {"downloads": {}}, {"downloads": "x"}, "x", None):
            with self.subTest(bad=bad), self.assertRaises(ValueError):
                profile_digests(bad)

    def test_missing_at_start_is_null(self) -> None:
        """订阅服务没装（GCP 测试机就是）：从没读到过，profiles 是 null，取数文件的其他节照旧。"""
        document = self.round(self.projector())
        self.assertIsNone(document["profiles"])
        self.assertEqual(document["registry"], {"10.20.0.10": "desk", "10.20.0.13": "other"})

    def test_missing_or_half_written_keeps_the_last_reading_for_a_while(self) -> None:
        self.write(clash_config())
        projector = self.projector()
        self.round(projector)
        whole = self.config.read_bytes()
        for broken in ("missing", "half", "empty", "shape"):
            with self.subTest(broken=broken):
                if broken == "missing":
                    self.config.unlink()
                else:
                    self.config.write_bytes({"half": whole[: len(whole) // 2], "empty": b"",
                                             "shape": b'{"downloads": 5}'}[broken])
                held = 0.0
                while held + 2 <= PROFILES_MAX_AGE:
                    held += 2
                    self.assertEqual(self.round(projector)["profiles"]["desk"], DESK_PROFILE, f"读不到 {held} 秒")
                self.assertIsNone(self.round(projector, PROFILES_MAX_AGE - held + 1)["profiles"])
                self.config.write_bytes(whole)
                self.assertEqual(self.round(projector)["profiles"]["desk"], DESK_PROFILE)
        # 每种各三行，不每轮刷：变坏（照用上一份）、过了 30 秒改写 null（审查低 3）、恢复
        lines = [line for line in self.log.getvalue().splitlines() if "订阅配置" in line]
        self.assertEqual(len(lines), 12, lines)
        for start in range(0, 12, 3):
            self.assertIn("先照用上一份", lines[start])
            self.assertIn("已超过 30 秒", lines[start + 1])
            self.assertIn("又读得了", lines[start + 2])

    def test_an_unchanged_file_stays_good_past_the_hold_time(self) -> None:
        """文件一直没变、一直读得到：不能因为「第一次读到是 30 秒前」就在下一次读不到时马上写 null。"""
        self.write(clash_config())
        projector = self.projector()
        for _ in range(int(PROFILES_MAX_AGE) * 2):
            document = self.round(projector, 1.0)
        self.assertEqual(document["profiles"]["desk"], DESK_PROFILE)
        self.config.unlink()   # 稳了一分钟后发布换配置的那一下：照用上一份
        self.assertEqual(self.round(projector)["profiles"]["desk"], DESK_PROFILE)

    def test_a_new_publication_is_picked_up_in_the_next_round(self) -> None:
        """摘要换了长度不变；同一个 inode、修改时刻同一格（粗的文件系统时钟）也要认出是新的。"""
        self.write(clash_config())
        projector = self.projector()
        self.round(projector)
        before = self.config.stat()
        changed = clash_config()
        changed["downloads"][0]["profile"]["sha256"] = "9e" * 32
        self.write(changed)
        os.utime(self.config, ns=(before.st_atime_ns, before.st_mtime_ns))
        self.assertEqual(self.config.stat().st_size, before.st_size)
        self.assertEqual(self.round(projector)["profiles"]["desk"], "9e" * 32)

    def test_a_broken_config_never_takes_the_registry_down(self) -> None:
        projector = self.projector()
        with patch.object(peers, "profile_digests", side_effect=RecursionError("deep")):
            self.write(clash_config())
            document = self.round(projector)
        self.assertEqual((document["registry"]["10.20.0.10"], document["profiles"]), ("desk", None))
        self.config.write_bytes(b"[" * 100_000 + b"]" * 100_000)
        self.assertEqual(self.round(projector)["registry"]["10.20.0.10"], "desk")
        self.config.write_bytes(b" " * (peers.MAX_CLASH_CONFIG_BYTES + 1))
        self.assertEqual(self.round(projector)["registry"]["10.20.0.10"], "desk")

    def test_reads_the_published_config_by_default(self) -> None:
        self.assertEqual(peers.DEFAULT_CLASH_CONFIG, Path("/etc/secure-file-service/clash-config.json"))
        self.assertEqual(Projector(self.out).clash_config, peers.DEFAULT_CLASH_CONFIG)

    def test_profiles_never_go_null_while_install_replaces_the_config(self) -> None:
        """一边照发布脚本那样用 install -m 640 反复换配置，一边投影服务一轮轮读：profiles 一次 null 都不出、
        值只会是新旧两份之一。对照：同一段时间里直接读那份文件，确实碰上过读不到、半份（不然这题什么都没证明）。"""
        sources_ = [self.root / "a.json", self.root / "b.json"]
        padding = "x" * 400_000   # 文件大一点，换的那一下长一点，读的人碰得上
        for path, digest in zip(sources_, (DESK_PROFILE, "9e" * 32)):
            config = clash_config()
            config["downloads"][0]["profile"]["sha256"] = digest
            config["padding"] = padding
            path.write_text(json.dumps(config), encoding="utf-8")
        self.config.write_bytes(sources_[0].read_bytes())
        projector = Projector(self.out, peers=self.root / "peers.tsv", home_lan=self.root / "home-lan.json",
                              agent=self.root / "no-such.sock", direct=sources(self.root), clash_config=self.config)
        projector.refresh_files()
        stop = threading.Event()

        def replace() -> None:
            turn = 0
            while not stop.is_set():
                install_640(sources_[turn % 2], self.config)
                turn += 1

        worker = threading.Thread(target=replace, daemon=True)
        worker.start()
        seen, misses, rounds = set(), 0, 0
        deadline = time.monotonic() + 20
        try:
            while time.monotonic() < deadline and (rounds < 300 or misses < 3):
                try:
                    json.loads(self.config.read_bytes())
                except (OSError, ValueError):
                    misses += 1
                projector.refresh_files()
                profiles = json.loads(self.out.read_text(encoding="utf-8"))["profiles"]
                self.assertIsNotNone(profiles, f"第 {rounds} 轮 profiles 成了 null")
                seen.add(profiles["desk"])
                rounds += 1
        finally:
            stop.set()
            worker.join(15)
        self.assertGreater(misses, 0, "直接读一次都没碰上换到一半：这题没测到东西")
        self.assertLessEqual(seen, {DESK_PROFILE, "9e" * 32})


class EndpointTests(unittest.TestCase):
    """真 http.server 读投影服务写出来的文件：对端 127.0.0.1 登记成哪台，就只拿得到哪台的。"""

    def serve(self, source: str, answers: dict | None, overview_source: str | None = None) -> ReportServer:
        directory = tempfile.TemporaryDirectory()
        self.addCleanup(directory.cleanup)
        root = Path(directory.name)
        (root / "peers.tsv").write_text(f"{source}\t127.0.0.1\n", encoding="utf-8")
        self.agent = FakeAgent(self, answers) if answers is not None else None
        projector = Projector(root / "facts.json", peers=root / "peers.tsv", home_lan=root / "home-lan.json",
                              agent=self.agent.path if self.agent else root / "no-such.sock", clock=lambda: float(NOW),
                              direct=sources(root), clash_config=root / "clash-config.json")
        with contextlib.redirect_stderr(io.StringIO()):
            projector.refresh_files()
            projector.refresh_agent()
        projector.publish()
        server = ReportServer(("127.0.0.1", 0), facts=root / "facts.json", state=root / "reports.json",
                              clock=lambda: float(NOW + 7), peers_limiter=RateLimiter(2, 60.0))
        thread = threading.Thread(target=server.serve_forever, kwargs={"poll_interval": 0.02}, daemon=True)
        thread.start()
        self.addCleanup(thread.join, 5)
        self.addCleanup(server.server_close)
        self.addCleanup(server.shutdown)
        return server

    def get(self, server: ReportServer, method: str = "GET", headers: dict | None = None) -> tuple[int, dict]:
        # wait: 本机回环几毫秒就回；5 秒只防服务卡死时测试挂住
        connection = http.client.HTTPConnection("127.0.0.1", server.server_address[1], timeout=5)
        connection.request(method, PEERS_PATH, headers=headers or {})
        response = connection.getresponse()
        raw = response.read()
        connection.close()
        return response.status, json.loads(raw) if raw else {}

    def test_another_source_address_gets_only_its_own_devices(self) -> None:
        status, body = self.get(self.serve("desk", at_loopback("desk")))
        self.assertEqual((status, body["node"], [d["name"] for d in body["outbound"]]), (200, "desk", ["VPS", "nas"]))
        self.assertEqual(list(body)[:4], ["schema", "node", "address", "now"])
        self.assertEqual(body["now"], NOW + 7)   # 回应时 VPS 的钟，不是投影那一刻
        status, body = self.get(self.serve("other", at_loopback("other")))
        self.assertEqual((status, body["node"]), (200, "other"))
        self.assertEqual(names(body, "outbound"), [("nas", "mutual", "partial", ["TCP · 445"])])
        self.assertNotIn("desk", json.dumps(body))
        # 登记了、但概览里地址对不上（登记刚换过）：拒，不退到别的节点
        self.assertEqual(self.get(self.serve("nas", at_loopback("desk"))), (403, {"error": "unknown_source"}))

    def test_no_overview_is_503_agent(self) -> None:
        self.assertEqual(self.get(self.serve("desk", None)), (503, {"error": "agent"}))

    def test_browser_requests_other_methods_and_rate_limit_never_touch_the_agent(self) -> None:
        server = self.serve("desk", at_loopback("desk"))
        asked = len(self.agent.seen)
        self.assertEqual(self.get(server, headers={"Origin": "http://10.20.0.1"}), (403, {"error": "browser_request"}))
        self.assertEqual(self.get(server, "POST")[0], 405)
        self.assertEqual([self.get(server)[0] for _ in range(3)], [200, 200, 429])
        self.assertEqual(len(self.agent.seen), asked)   # 上报口不问管理代理，只读文件

    def test_unexpected_handler_error_is_503_not_a_dropped_connection(self) -> None:
        server = self.serve("desk", at_loopback("desk"))
        broken = Facts(registry={"127.0.0.1": "desk"}, home_lan=None, views={"desk": 5})
        with contextlib.redirect_stderr(io.StringIO()), patch.object(server.facts, "current", return_value=broken):
            self.assertEqual(self.get(server), (503, {"error": "internal"}))


if __name__ == "__main__":
    unittest.main()
