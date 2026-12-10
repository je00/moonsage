#!/usr/bin/env python3
"""线路上报口（设计 7.2）：只收登记节点从自己的 AWG 地址发来的、程序发的上报；每个节点只存最新一份。"""

from __future__ import annotations

import contextlib
import http.client
import io
import json
import os
import socket
import tempfile
import threading
import unittest
from unittest.mock import patch
from datetime import datetime, timezone
from pathlib import Path

from lib.server_kit_client_facts import SCHEMA as FACTS_SCHEMA, STALE_SECONDS, write_facts
from lib.server_kit_client_profile import HOME_GATEWAY_PATH, REPORT_PATH, REPORT_PORT
from lib import server_kit_client_facts as client_facts
from lib.server_kit_client_report import (
    MAX_BODY_BYTES, RATE_BURST, RATE_REFILL_SECONDS, ROUTES, Node, RateLimiter, ReportError, ReportServer, ReportStore,
    normalize_report, read_reports,
)
from lib.server_kit_home_lan import PendingGateways
from lib.server_kit_node_cleanup import forget_home_gateway

NOW = 1_800_000_000
# 照 Z3 的 ctl.Status 发（client/internal/ctl/ctl.go），外加平台和探测往返；多出来的字段服务端不存
STATUS = {
    "version": "0.3.0", "node": "desk", "started": "2026-11-16T20:00:00.5+08:00", "exec": "relay", "path": "tcp",
    "phase": "tcp", "pin": "auto", "probe_mode": "ping", "probe_target": "10.20.0.1", "udp_entry": "main",
    "tcp_available": True, "down": False, "down_since": "0001-01-01T00:00:00Z",
    "last_switch": "2026-11-16T21:03:04.123456789+08:00", "last_switch_why": "UDP 连续 3 次探测没回",
    "switches_24h": 3, "interface": "awg0", "endpoint": "127.0.0.1:51821",
    "platform": "darwin-arm64", "probe_rtt_ms": 38.25,
}


class ReportContentTests(unittest.TestCase):
    def test_status_shaped_report_keeps_only_known_fields(self) -> None:
        report = normalize_report(STATUS)
        self.assertEqual(report, {
            "version": "0.3.0", "platform": "darwin-arm64", "path": "tcp", "switches_24h": 3,
            "last_switch": int(datetime(2026, 11, 16, 13, 3, 4, tzinfo=timezone.utc).timestamp()),
            "last_switch_why": "UDP 连续 3 次探测没回", "probe_rtt_ms": 38.2,
        })

    def test_go_times_zero_value_nanoseconds_and_zones(self) -> None:
        """Go 的 time.Time：零值表示没有；平时 RFC 3339，带最多 9 位小数和 Z 或本地时区偏移。"""
        moment = int(datetime(2026, 11, 16, 13, 3, 4, tzinfo=timezone.utc).timestamp())
        for value, expected in (
            ("0001-01-01T00:00:00Z", None), ("", None), (None, None),
            ("2026-11-16T13:03:04Z", moment), ("2026-11-16T13:03:04.999999999Z", moment),
            ("2026-11-16T21:03:04.1+08:00", moment), ("2026-11-16T08:03:04-05:00", moment),
            ("1970-01-01T00:00:00Z", None), ("2200-01-01T00:00:00Z", None),   # 钟没对：当没有，不整份拒
        ):
            with self.subTest(value=value):
                self.assertEqual(normalize_report({"version": "dev", "last_switch": value})["last_switch"], expected)
        for value in ("2026-11-16 13:03:04Z", "2026-11-16T13:03:04", "2026-13-40T00:00:00Z", 1_700_000_000, "x" * 41):
            with self.subTest(value=value), self.assertRaises(ReportError) as caught:
                normalize_report({"version": "dev", "last_switch": value})
            self.assertEqual(caught.exception.field, "last_switch")

    def test_reason_is_kept_as_text_but_cleaned_and_bounded(self) -> None:
        """原因原样显示，服务端不列举有哪几种；只把控制、格式字符（含双向控制、零宽）换成空格，太长截断。"""
        clean = lambda why: normalize_report({"version": "dev", "last_switch_why": why})["last_switch_why"]
        self.assertEqual(clean("随便什么新原因"), "随便什么新原因")
        self.assertEqual(clean("read udp: i/o timeout\n重拉\tawg0"), "read udp: i/o timeout 重拉 awg0")
        self.assertEqual(clean("a‮b​c\x00d e"), "a b c d e")
        self.assertIsNone(clean("  \n "))
        self.assertIsNone(clean(None))
        long = clean("长" * 500)
        self.assertEqual((len(long), long[-1]), (200, "…"))
        with self.assertRaises(ReportError):
            normalize_report({"version": "dev", "last_switch_why": 5})

    def test_each_known_field_is_checked(self) -> None:
        good = {"version": "dev"}
        self.assertEqual(normalize_report(good), {
            "version": "dev", "platform": None, "path": None, "switches_24h": None,
            "last_switch": None, "last_switch_why": None, "probe_rtt_ms": None})
        for field, bad in (
            ("version", None), ("version", ""), ("version", "有中文"), ("version", "a b"), ("version", "v" * 65),
            ("platform", "Darwin-ARM64"), ("platform", "linux"), ("platform", 5),
            ("path", "quic"), ("path", "TCP"),
            ("switches_24h", True), ("switches_24h", -1), ("switches_24h", 1.5), ("switches_24h", 100_001),
            ("probe_rtt_ms", True), ("probe_rtt_ms", -1), ("probe_rtt_ms", float("nan")), ("probe_rtt_ms", 60_001), ("probe_rtt_ms", "38"),
        ):
            with self.subTest(field=field, bad=bad), self.assertRaises(ReportError) as caught:
                normalize_report({**good, field: bad})
            self.assertEqual(caught.exception.field, field)
        self.assertEqual(normalize_report({**good, "path": "", "platform": ""})["path"], None)
        with self.assertRaises(ReportError):
            normalize_report(["version", "dev"])


class FakeClock:
    def __init__(self) -> None:
        self.now = 1000.0

    def __call__(self) -> float:
        return self.now


MISSING = object()


def facts(path: Path, registry: dict | None, *, registry_at: int = NOW, profiles: object = MISSING) -> None:
    """投影服务写的那份取数文件（lib/server_kit_client_peers.py）；这里只放登记，要的话再放档案摘要（91）。"""
    document = {"schema": FACTS_SCHEMA, "registry_at": registry_at, "registry": registry,
                "home_lan": {"network": None}, "views_at": registry_at, "views": {}}
    if profiles is not MISSING:
        document["profiles"] = profiles
    write_facts(path, document)


class ServerCase(unittest.TestCase):
    """真套接字、真 http.server：对端是 127.0.0.1，登记里把它当成节点 desk。"""

    def setUp(self) -> None:
        directory = tempfile.TemporaryDirectory()
        self.addCleanup(directory.cleanup)
        self.root = Path(directory.name)
        self.facts = self.root / "facts.json"
        facts(self.facts, {"127.0.0.1": "desk", "10.20.0.3": "phone"})
        self.state = self.root / "reports.json"
        self.monotonic = FakeClock()
        self.server = self.start()

    def start(self, state: Path | None = None) -> ReportServer:
        server = ReportServer(("127.0.0.1", 0), facts=self.facts, state=state or self.state,
                              clock=lambda: float(NOW), limiter=RateLimiter(clock=self.monotonic))
        # 关停时 shutdown 要等 serve_forever 下一轮轮询；默认 0.5 秒，每个用例白等
        thread = threading.Thread(target=server.serve_forever, kwargs={"poll_interval": 0.02}, daemon=True)
        thread.start()
        self.addCleanup(thread.join, 5)
        self.addCleanup(server.server_close)
        self.addCleanup(server.shutdown)
        return server

    def request(self, body: object = None, *, method: str = "POST", path: str = REPORT_PATH,
                headers: dict[str, str] | None = None, server: ReportServer | None = None) -> tuple[int, dict, dict]:
        server = server or self.server
        # wait: 本机回环上几毫秒就回；5 秒只防服务卡死时测试挂住
        connection = http.client.HTTPConnection("127.0.0.1", server.server_address[1], timeout=5)
        payload = body if isinstance(body, bytes) or body is None else json.dumps(body).encode("utf-8")
        connection.request(method, path, body=payload, headers={"Content-Type": "application/json", **(headers or {})})
        response = connection.getresponse()
        raw = response.read()
        connection.close()
        return response.status, json.loads(raw) if raw else {}, dict(response.getheaders())

    def raw(self, data: bytes) -> bytes:
        # wait: 同上，服务回完就关连接，正常不会等到
        with socket.create_connection(("127.0.0.1", self.server.server_address[1]), timeout=5) as connection:
            connection.sendall(data)
            chunks = []
            while chunk := connection.recv(65536):
                chunks.append(chunk)
        return b"".join(chunks)

    def stored(self) -> dict:
        return json.loads(self.state.read_text(encoding="utf-8"))["nodes"]



class ServerTests(ServerCase):
    def test_report_from_a_registered_address_is_stored_with_the_vps_receive_time(self) -> None:
        status, body, headers = self.request(STATUS)
        self.assertEqual((status, body), (204, {}))
        self.assertEqual(headers["Connection"], "close")
        self.assertEqual(self.stored(), {"desk": {"address": "127.0.0.1", "received_at": NOW, "report": normalize_report(STATUS)}})
        self.assertEqual(self.state.stat().st_mode & 0o777, 0o600)
        # 每个节点只存最新一份
        self.assertEqual(self.request({**STATUS, "path": "udp", "switches_24h": 4})[0], 204)
        self.assertEqual((self.stored()["desk"]["report"]["path"], self.stored()["desk"]["report"]["switches_24h"]), ("udp", 4))
        self.assertEqual(list(self.stored()), ["desk"])

    def test_unregistered_source_is_refused_and_nothing_is_stored(self) -> None:
        # 名字不合格、一个地址两个名字这些在投影服务解析登记时就筛掉了（tests/test_client_facts.py）
        for registry in ({"10.20.0.3": "phone"}, {}):
            with self.subTest(registry=registry):
                facts(self.facts, registry)
                self.assertEqual(self.request(STATUS)[:2], (403, {"error": "unknown_source"}))
        self.assertFalse(self.state.exists())

    def test_unreadable_or_stale_registry_is_503_and_logged_once_not_unknown_source(self) -> None:
        """登记读不了、投影服务停了（文件过期）时谁都收不下，和「来源没登记」分开回、只在变坏和恢复时各记一行。"""
        with contextlib.redirect_stderr(io.StringIO()) as log:
            for _ in range(2):
                facts(self.facts, None)
                self.assertEqual(self.request(STATUS)[:2], (503, {"error": "registry"}))
            facts(self.facts, {"127.0.0.1": "desk"}, registry_at=NOW - int(STALE_SECONDS) - 1)
            self.assertEqual(self.request(STATUS)[:2], (503, {"error": "registry"}))
            self.facts.unlink()
            self.assertEqual(self.request(STATUS)[:2], (503, {"error": "registry"}))
            facts(self.facts, {"127.0.0.1": "desk"})
            self.assertEqual(self.request(STATUS)[0], 204)
        lines = log.getvalue().splitlines()
        self.assertEqual(len(lines), 2, lines)
        self.assertIn("暂停收上报", lines[0])
        self.assertIn("恢复收上报", lines[1])

    def test_browser_requests_are_refused(self) -> None:
        """设备上的网页够得着这个口：带 Origin 的、Host 不是本口地址的、不是 JSON 的都不收，免得被冒充上报。"""
        self.assertEqual(self.request(STATUS, headers={"Origin": "http://evil.example"})[:2], (403, {"error": "browser_request"}))
        self.assertEqual(self.request(STATUS, headers={"Host": "evil.example:9081"})[:2], (403, {"error": "browser_request"}))
        for kind in ("text/plain", "application/x-www-form-urlencoded", "multipart/form-data; boundary=x"):
            with self.subTest(kind=kind):
                self.assertEqual(self.request(STATUS, headers={"Content-Type": kind})[0], 415)
        self.assertEqual(self.request(STATUS, headers={"Content-Type": "application/json; charset=utf-8"})[0], 204)

    def test_routes_and_methods(self) -> None:
        status, _, headers = self.request(STATUS, path="/client/v1/peers")   # Z10 的设备视图只读（tests/test_client_peers.py）
        self.assertEqual((status, headers["Allow"]), (405, "GET"))
        self.assertEqual(self.request(STATUS, path=REPORT_PATH + "?x=1")[0], 404)
        self.assertEqual(self.request(STATUS, path="/")[0], 404)
        status, _, headers = self.request(method="GET")
        self.assertEqual((status, headers["Allow"]), (405, "POST"))
        self.assertEqual(self.request(method="PUT", body=STATUS)[0], 405)
        status, _, headers = self.request(STATUS, path="/client/v1/direct")   # Z13a 直连名单只读（tests/test_client_direct.py）
        self.assertEqual((status, headers["Allow"]), (405, "GET"))
        # Z11 报网关 MAC、Z10 设备视图、Z13a 直连名单
        self.assertEqual(set(ROUTES), {REPORT_PATH, HOME_GATEWAY_PATH, "/client/v1/peers", "/client/v1/direct"})
        self.assertEqual((REPORT_PORT, REPORT_PATH), (9081, "/client/v1/report"))

    def test_body_limits_and_malformed_bodies(self) -> None:
        self.assertEqual(self.request(b"x" * (MAX_BODY_BYTES + 1))[:2], (413, {"error": "too_large", "max_bytes": MAX_BODY_BYTES}))
        self.assertEqual(self.request(b"{nope")[:2], (400, {"error": "json"}))
        self.assertEqual(self.request(b'{"version": NaN}')[:2], (400, {"error": "json"}))
        self.assertEqual(self.request(b"\xff\xfe")[:2], (400, {"error": "json"}))
        self.assertEqual(self.request(b"[" * 4000 + b"]" * 4000)[0], 400)   # 深嵌套不能把服务弄挂
        self.assertEqual(self.request({**STATUS, "path": "quic"})[:2], (400, {"error": "invalid", "field": "path"}))
        host = f"127.0.0.1:{self.server.server_address[1]}"
        base = f"POST {REPORT_PATH} HTTP/1.1\r\nHost: {host}\r\nContent-Type: application/json\r\n"
        self.assertIn(b" 411 ", self.raw((base + "\r\n").encode()))
        self.assertIn(b" 411 ", self.raw((base + "Transfer-Encoding: chunked\r\n\r\n2\r\n{}\r\n0\r\n\r\n").encode()))
        self.assertIn(b" 400 ", self.raw((base + "Content-Length: 2\r\nContent-Length: 3\r\n\r\n{}").encode()))
        self.assertIn(b" 400 ", self.raw((base + "Content-Length: -1\r\n\r\n").encode()))
        self.assertIn(b" 400 ", self.raw(b"NOT HTTP\r\n\r\n"))
        self.assertFalse(self.state.exists())

    def test_rate_limit_allows_a_burst_then_one_every_few_seconds(self) -> None:
        """刚定时报完又切换也要能马上报：先给一串，之后每 6 秒补一份；超了回 429 和 Retry-After。"""
        for _ in range(RATE_BURST):
            self.assertEqual(self.request(STATUS)[0], 204)
        status, body, headers = self.request(STATUS)
        self.assertEqual((status, body, headers["Retry-After"]), (429, {"error": "too_many_requests"}, str(int(RATE_REFILL_SECONDS))))
        self.monotonic.now += RATE_REFILL_SECONDS
        self.assertEqual(self.request(STATUS)[0], 204)
        self.assertEqual(self.request(STATUS)[0], 429)

    def test_unregistered_nodes_are_dropped_from_the_store(self) -> None:
        self.assertEqual(self.request(STATUS)[0], 204)
        document = json.loads(self.state.read_text(encoding="utf-8"))
        document["nodes"]["gone"] = {**document["nodes"]["desk"], "address": "10.20.0.9"}
        document["nodes"]["phone"] = {**document["nodes"]["desk"], "address": "10.20.0.3"}
        self.state.write_text(json.dumps(document), encoding="utf-8")
        # 不用重启：每次上报都从盘上重读（X17），存着的都在，不在登记里的这次丢掉
        self.assertEqual(self.request(STATUS)[0], 204)
        self.assertEqual(set(self.stored()), {"desk", "phone"})

    def test_storage_failure_is_reported_not_hidden(self) -> None:
        broken = self.start(self.root / "missing-directory" / "reports.json")
        with contextlib.redirect_stderr(io.StringIO()) as log:
            self.assertEqual(self.request(STATUS, server=broken)[:2], (503, {"error": "storage"}))
        self.assertIn("存不进", log.getvalue())


DESK_PROFILE, PHONE_PROFILE = "a1" * 32, "b2" * 32


class ProfileHeaderTests(ServerCase):
    """91（设计 7.1「上报回应带摘要」）：上报口回 204 时带 X-MoonSage-Profile: <发上报的这台自己的档案 sha256>；不改状态码、不加正文。"""

    def setUp(self) -> None:
        super().setUp()
        self.profiles = {"desk": DESK_PROFILE, "phone": PHONE_PROFILE}
        facts(self.facts, {"127.0.0.1": "desk", "10.20.0.3": "phone"}, profiles=self.profiles)

    def header(self, reply: tuple[int, dict, dict]) -> str | None:
        return {name.lower(): value for name, value in reply[2].items()}.get("x-moonsage-profile")

    def test_registered_source_gets_its_own_digest_on_204(self) -> None:
        reply = self.request(STATUS)
        self.assertEqual((reply[0], reply[1], self.header(reply)), (204, {}, DESK_PROFILE))
        self.assertNotIn("Content-Length", reply[2])   # 204 照旧没有正文
        self.assertNotIn(PHONE_PROFILE, json.dumps(reply[2]))
        self.assertEqual(self.stored()["desk"]["report"], normalize_report(STATUS))   # 照旧存下

    def test_no_header_without_a_digest_for_this_node(self) -> None:
        for profiles in (None, {}, {"phone": PHONE_PROFILE}, MISSING):
            with self.subTest(profiles=profiles):
                facts(self.facts, {"127.0.0.1": "desk", "10.20.0.3": "phone"}, profiles=profiles)
                self.monotonic.now += RATE_REFILL_SECONDS
                reply = self.request(STATUS)
                self.assertEqual((reply[0], self.header(reply)), (204, None))

    def test_other_answers_never_carry_it(self) -> None:
        self.assertIsNone(self.header(self.request(STATUS, headers={"Origin": "http://evil.example"})))   # 403
        self.assertIsNone(self.header(self.request({**STATUS, "path": "quic"})))                          # 400
        self.assertIsNone(self.header(self.request(STATUS, headers={"Content-Type": "text/plain"})))       # 415
        self.assertIsNone(self.header(self.request(method="GET")))                                          # 405
        for _ in range(RATE_BURST):
            self.request(STATUS)
        reply = self.request(STATUS)
        self.assertEqual((reply[0], self.header(reply)), (429, None))
        broken = self.start(self.root / "missing-directory" / "reports.json")
        with contextlib.redirect_stderr(io.StringIO()):
            reply = self.request(STATUS, server=broken)
            self.assertEqual((reply[0], self.header(reply)), (503, None))
            facts(self.facts, None, profiles=self.profiles)
            reply = self.request(STATUS)
            self.assertEqual((reply[0], self.header(reply)), (503, None))
        facts(self.facts, {"10.20.0.3": "phone"}, profiles=self.profiles)   # 这台没登记：403，也不给别人的
        reply = self.request(STATUS)
        self.assertEqual((reply[0], self.header(reply)), (403, None))
        self.assertNotIn(PHONE_PROFILE, json.dumps(reply))

    def test_only_the_report_route_carries_it(self) -> None:
        reply = self.request(STATUS, path=HOME_GATEWAY_PATH)
        self.assertIsNone(self.header(reply))


class ReadReportsTests(unittest.TestCase):
    def setUp(self) -> None:
        directory = tempfile.TemporaryDirectory()
        self.addCleanup(directory.cleanup)
        self.path = Path(directory.name) / "reports.json"
        self.entry = {"address": "10.20.0.2", "received_at": NOW - 30, "report": normalize_report(STATUS)}

    def write(self, nodes: dict) -> None:
        self.path.write_text(json.dumps({"schema": 1, "nodes": nodes}), encoding="utf-8")

    def test_name_and_address_must_match_the_current_registry(self) -> None:
        """节点删了、地址给了新设备：旧上报不能出现在新设备的卡片上。"""
        self.write({"desk": self.entry, "old": {**self.entry, "address": "10.20.0.3"}})
        result = read_reports(self.path, {"desk": "10.20.0.2", "phone": "10.20.0.3", "dup": None}, NOW)
        self.assertEqual(result, {"desk": {**normalize_report(STATUS), "received_at": NOW - 30}})
        self.assertEqual(read_reports(self.path, {"desk": "10.20.0.9"}, NOW), {})
        self.assertEqual(read_reports(self.path, {"desk": None}, NOW), {})

    def test_a_tampered_entry_drops_only_that_node(self) -> None:
        bad = (
            {**self.entry, "received_at": NOW + 60},
            {**self.entry, "received_at": True},
            {**self.entry, "report": {**self.entry["report"], "last_switch_why": "a‮b"}},
            {**self.entry, "report": {**self.entry["report"], "endpoint": "203.0.113.7:51820"}},
            {**self.entry, "report": {**self.entry["report"], "path": "quic"}},
            {**self.entry, "report": {**self.entry["report"], "probe_rtt_ms": 38}},
            {**self.entry, "report": "x"},
        )
        for entry in bad:
            with self.subTest(entry=entry):
                self.write({"desk": self.entry, "phone": {**entry, "address": "10.20.0.3"}})
                self.assertEqual(set(read_reports(self.path, {"desk": "10.20.0.2", "phone": "10.20.0.3"}, NOW)), {"desk"})

    def test_root_does_not_follow_a_symlink_or_wait_on_a_fifo(self) -> None:
        """降权后状态目录归上报口的专用用户，读它的是 root 的管理代理：被攻破的上报口放符号链接、FIFO 都当没有。"""
        elsewhere = self.path.with_name("elsewhere.json")
        elsewhere.write_text(json.dumps({"schema": 1, "nodes": {"desk": self.entry}}), encoding="utf-8")
        self.path.symlink_to(elsewhere)
        self.assertEqual(read_reports(self.path, {"desk": "10.20.0.2"}, NOW), {})
        self.path.unlink()
        os.mkfifo(self.path)
        result: list[dict] = []
        worker = threading.Thread(target=lambda: result.append(read_reports(self.path, {"desk": "10.20.0.2"}, NOW)), daemon=True)
        worker.start()
        worker.join(5)   # wait: 不卡就立刻回；卡住是在等 FIFO 的写端
        self.assertEqual(result, [{}])

    def test_missing_or_unreadable_file_means_no_reports(self) -> None:
        self.assertEqual(read_reports(self.path, {"desk": "10.20.0.2"}, NOW), {})
        for text in ("{", "[]", json.dumps({"schema": 2, "nodes": {}}), json.dumps({"schema": 1, "nodes": []}), "[" * 5000):
            with self.subTest(text=text[:20]):
                self.path.write_text(text, encoding="utf-8")
                self.assertEqual(read_reports(self.path, {"desk": "10.20.0.2"}, NOW), {})


class ReportStateLockTests(unittest.TestCase):
    """X17（X16 查到）：上报口开服务时读一次 reports.json、之后只信内存，删设备收拾（root）在盘上撤掉的那条，下一次别的
    设备上报就写回来；同名同地址的新设备在面板上会看到旧设备那份。改成每次在锁里从盘上重读；上报口和收拾都对状态目录
    加 flock，等不到有上限（上报口回 503，收拾算这台没清成、留在清单里重试）。"""

    def setUp(self) -> None:
        directory = tempfile.TemporaryDirectory()
        self.addCleanup(directory.cleanup)
        self.root = Path(directory.name)
        self.path = self.root / "reports.json"
        self.registered = {"10.20.0.2": "desk", "10.20.0.3": "phone"}
        self.report = normalize_report(STATUS)

    def nodes(self) -> dict:
        return json.loads(self.path.read_text(encoding="utf-8"))["nodes"]

    def test_entry_removed_on_disk_is_not_written_back_by_the_next_report(self) -> None:
        store = ReportStore(self.path, clock=lambda: float(NOW))
        store.put(Node("desk", "10.20.0.2"), self.report, NOW, self.registered)
        self.assertEqual(set(self.nodes()), {"desk"})
        forget_home_gateway(self.path, "desk")   # 删设备收拾撤掉它（同一个撤法）
        # 同名同地址的新 desk 登记了，还没报；phone 报
        store.put(Node("phone", "10.20.0.3"), self.report, NOW, self.registered)
        self.assertEqual(set(self.nodes()), {"phone"})
        self.assertEqual(read_reports(self.path, {"desk": "10.20.0.2", "phone": "10.20.0.3"}, NOW).keys(), {"phone"})

    def test_server_answers_503_while_the_lock_is_held(self) -> None:
        facts_path = self.root / "facts.json"
        facts(facts_path, {"127.0.0.1": "desk"})
        server = ReportServer(("127.0.0.1", 0), facts=facts_path, state=self.path, clock=lambda: float(NOW))
        server.store.lock_seconds = 0.05
        thread = threading.Thread(target=server.serve_forever, kwargs={"poll_interval": 0.02}, daemon=True)
        thread.start()
        self.addCleanup(thread.join, 5)
        self.addCleanup(server.server_close)
        self.addCleanup(server.shutdown)

        def post() -> int:
            # wait: 本机回环上几毫秒就回；5 秒只防服务卡死时测试挂住
            connection = http.client.HTTPConnection("127.0.0.1", server.server_address[1], timeout=5)
            connection.request("POST", REPORT_PATH, body=json.dumps(STATUS).encode(),
                               headers={"Content-Type": "application/json"})
            status = connection.getresponse().status
            connection.close()
            return status

        with client_facts.state_dir_lock(self.root):
            self.assertEqual(post(), 503)
        self.assertFalse(self.path.exists())
        self.assertEqual(post(), 204)

    def test_unreadable_store_fails_the_report_instead_of_dropping_the_others(self) -> None:
        """审查一低 7：读盘出错（EMFILE 之类，写还写得进）时不写回只有这一台的一份，照失败、上报口回 503。"""
        store = ReportStore(self.path, clock=lambda: float(NOW))
        store.put(Node("phone", "10.20.0.3"), self.report, NOW, self.registered)
        before = self.path.read_bytes()
        with patch.object(Path, "open", side_effect=OSError(24, "Too many open files")):
            with self.assertRaises(OSError):
                store.put(Node("desk", "10.20.0.2"), self.report, NOW, self.registered)
        self.assertEqual(self.path.read_bytes(), before)
        # 待确认网关同理（审查二低 3）：读不了时 put 照失败，别台的不丢
        gateways = PendingGateways(self.root / "home-gateways.json", clock=lambda: float(NOW))
        gateway = {"network": "家里", "gateway": "192.168.0.1", "gateway_mac": "00:00:5e:00:53:01"}
        gateways.put("phone", "10.20.0.3", gateway, NOW, self.registered)
        before = gateways.path.read_bytes()
        with patch("lib.server_kit_home_lan.read_report_state", side_effect=OSError(24, "Too many open files")):
            with self.assertRaises(OSError):
                gateways.put("desk", "10.20.0.2", gateway, NOW, self.registered)
        self.assertEqual(gateways.path.read_bytes(), before)

    def test_report_side_follows_its_own_symlinked_state_dir_and_shares_roots_lock(self) -> None:
        """GCP 实测（X17）：DynamicUser 的状态目录是指向 private/ 的符号链接；上报口锁自己的目录要跟链接（不然一报就
        503），root 照旧按真目录不跟链接拿锁，两头锁到同一个目录。"""
        real = self.root / "private" / "state"
        real.mkdir(parents=True)
        link = self.root / "state"
        link.symlink_to(real, target_is_directory=True)
        store = ReportStore(link / "reports.json", clock=lambda: float(NOW))
        store.lock_seconds = 0.05
        store.put(Node("desk", "10.20.0.2"), self.report, NOW, self.registered)
        self.assertEqual(set(json.loads((real / "reports.json").read_text(encoding="utf-8"))["nodes"]), {"desk"})
        gateways = PendingGateways(link / "home-gateways.json", clock=lambda: float(NOW))   # 待确认网关同理
        gateways.lock_seconds = 0.05
        gateway = {"network": "家里", "gateway": "192.168.0.1", "gateway_mac": "00:00:5e:00:53:01"}
        gateways.put("desk", "10.20.0.2", gateway, NOW, self.registered)
        self.assertTrue((real / "home-gateways.json").is_file())
        with client_facts.state_dir_lock(real):
            with self.assertRaises(OSError):
                store.put(Node("phone", "10.20.0.3"), self.report, NOW, self.registered)
            with self.assertRaises(OSError):
                gateways.put("phone", "10.20.0.3", gateway, NOW, self.registered)


if __name__ == "__main__":
    unittest.main()
