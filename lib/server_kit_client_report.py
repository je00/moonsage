#!/usr/bin/env python3
"""线路上报口（docs/client/客户端设计.md 7.2）：客户端经 AWG 隧道把线路状态报给 VPS。

听 VPS 的 AWG 内网地址 TCP 9081，收 POST /client/v1/report；第一次在家时客户端报的网关 MAC 走同一个口的
POST /client/v1/home/gateway（设计 6.7、7.6，存成待确认，登记和校验在 lib/server_kit_home_lan.py）。

- 身份只认 TCP 对端地址：WireGuard 已经验证了这个内网地址是哪台设备，主防火墙也只放 AWG 网卡进来、
  来源在 AWG 网段的包。对上 VPS 登记的节点才收，不另设密钥，不看请求头里的任何地址。
- 这个口对全部 AWG 设备开着，所以它以专用用户 server-kit-client-report 跑（X7）：不读 /etc 下 root 600 的配置，
  不连管理代理。认身份的登记、核网关的家里网络、设备视图都由 root 那头的投影服务写成一份取数文件，这里只读那一份
  （格式和过期规则在 lib/server_kit_client_facts.py，写的那头是 lib/server_kit_client_peers.py）。投影服务停了、
  文件过期了，谁报都不收（503 registry），不拿旧登记当真。
- 浏览器发来的一律拒：带 Origin 的、Host 不是本口地址的、不是 application/json 的。设备上的网页够得着这个口，
  不拦的话能冒充这台设备上报（以后 Z10 的只读接口还能被 DNS 重绑定读走）。
- 每个节点只存最新一份，整份存在服务自己的状态目录里（systemd StateDirectory）。管理代理的遥测采样用
  read_reports 读它，节点名和地址都要和现登记对得上才给面板（节点删了、地址给了新设备，旧上报不会出现在新设备上）。
  读的是 root、目录归专用用户：read_reports 不跟符号链接、不等 FIFO。
- 接口是一张「路径 → 方法 → 处理函数」的表（ROUTES），认身份、拦浏览器、限并发这一层共用；收 JSON 正文的接口再共用
  read_json_body（内容类型、长度、限频）。Z10 的只读 GET /client/v1/peers（设计 6.6、7.5）就是这样加的一行，
  只给来源设备自己相关的授权和在线状态：投影服务按节点算好，这里按对端地址挑出那一份。
  Z13a 的 GET /client/v1/direct（设计 7.7，直连名单）也一样：名单、STUN 由投影服务算好，这里挑出来源那一份。
- 线路上报收下了回 204 时，带上 X-MoonSage-Profile：来源这台已发布档案的 sha256（91，设计 7.1、7.2；投影服务从订阅配置取好的）。
  设备比了和本机那份不一样就去前门取，不用等 6 小时那次。只给它自己的那一份；没有它的、别的回应都不带。
- 名单变了，从这个地址往设备的 9082/udp 发一个「去取名单」的信号（Z13b，lib/server_kit_client_signal.py）：
  一条后台线每秒读同一份取数文件，不读别的。
"""

from __future__ import annotations

import argparse
import ipaddress
import json
import math
import os
import re
import socket
import socketserver
import sys
import tempfile
import threading
import time
import unicodedata
from dataclasses import dataclass
from datetime import datetime, timezone
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from typing import Any, Callable, Mapping

try:
    from .server_kit_client_facts import (
        DEFAULT_PATH as DEFAULT_FACTS, NAME_PATTERN, STATE_LOCK_SECONDS, FactsReader, read_report_state,
        state_dir_lock,
    )
    from .server_kit_client_profile import HOME_GATEWAY_PATH, REPORT_PATH, REPORT_PORT
    from . import server_kit_client_signal as direct_signal
    from .server_kit_home_lan import GatewayReportError, PendingGateways, normalize_gateway_report
except ImportError:
    from server_kit_client_facts import (
        DEFAULT_PATH as DEFAULT_FACTS, NAME_PATTERN, STATE_LOCK_SECONDS, FactsReader, read_report_state,
        state_dir_lock,
    )
    from server_kit_client_profile import HOME_GATEWAY_PATH, REPORT_PATH, REPORT_PORT
    import server_kit_client_signal as direct_signal
    from server_kit_home_lan import GatewayReportError, PendingGateways, normalize_gateway_report


SCHEMA = 1
DEFAULT_STATE = Path("/var/lib/server-kit-client-report/reports.json")
PEERS_PATH = "/client/v1/peers"
DIRECT_PATH = "/client/v1/direct"
PROFILE_HEADER = "X-MoonSage-Profile"   # 204 时带的档案摘要（91）

MAX_BODY_BYTES = 8 * 1024          # 整份 Status 加平台、往返时间也就一两 KB
REQUEST_TIMEOUT = 5                # 每次读写套接字最多等几秒（慢连接不占线程）
MAX_CONCURRENT_REQUESTS = 32       # 同时处理的连接；满了直接关新连接，让客户端下次再报
# 每个节点一只桶：最多连着收 10 份，之后每 6 秒补 1 份。客户端每 60 秒报一次、每次切换后立刻报一次，
# 刚定时报完又切换也不会被挡；只有一分钟里来回切十几次才会收到 429，按 Retry-After 再报。
RATE_BURST = 10
RATE_REFILL_SECONDS = 6.0
# 报网关 MAC 是用户点了「这是家里」才发一次，另用一只桶：连着 3 份，之后每分钟 1 份，不占线路上报的份额。
HOME_RATE_BURST = 3
HOME_RATE_REFILL_SECONDS = 60.0
# 设备视图（7.5）另一只桶：命令行、以后电脑版打开「设备」页签各取一次。连着 6 次，之后每 10 秒补 1 次。
PEERS_RATE_BURST = 6
PEERS_RATE_REFILL_SECONDS = 10.0
# 直连名单（7.7）再一只桶：客户端每 15 秒取一次、名单变了的信号来了再取一次（节流 2 秒）。连着 6 次，之后每 5 秒补 1 次。
DIRECT_RATE_BURST = 6
DIRECT_RATE_REFILL_SECONDS = 5.0
DIRECT_LEASE_SECONDS = 3600   # 名单的租期（方案 I11）：客户端从最后一次取到起算，到了没续上就撤
DIRECT_POLL_SECONDS = 15      # 建议多久取一次（方案 D4）
MAX_STATE_BYTES = 1024 * 1024
# 版本、平台是程序写的短标识：只许可见 ASCII，不合格整份不收（客户端开发时就会看到 400）。
VERSION_PATTERN = re.compile(r"[\x21-\x7e]{1,64}\Z")
PLATFORM_PATTERN = re.compile(r"[a-z0-9][a-z0-9_.-]{0,15}-[a-z0-9][a-z0-9_.-]{0,15}\Z")
PATHS = frozenset({"udp", "tcp"})
MAX_WHY_CHARS = 200
MAX_SWITCHES = 100_000
MAX_RTT_MS = 60_000.0
# Go 的 time.Time 编码成 RFC 3339：零值是 0001-01-01T00:00:00Z（Status 里表示「没有」），平时带最多 9 位小数和时区。
TIME_PATTERN = re.compile(
    r"(\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2})(?:\.(\d{1,9}))?(Z|[+-]\d{2}:\d{2})\Z"
)
FIELDS = ("version", "platform", "path", "switches_24h", "last_switch", "last_switch_why", "probe_rtt_ms")


class ReportError(ValueError):
    """上报内容的某个字段不合格；field 是字段名，原样回给客户端。"""

    def __init__(self, field: str) -> None:
        super().__init__(field)
        self.field = field


# ---- 上报内容 ----

def _clean_text(value: object, limit: int) -> str | None:
    """人看的一句话：控制字符、格式字符（含双向控制、零宽）换成空格，连续空白并成一个，超长截断。"""
    if value is None:
        return None
    if not isinstance(value, str):
        raise TypeError
    kept = []
    for char in value:
        category = unicodedata.category(char)
        kept.append(" " if category[0] == "C" or category in {"Zl", "Zp"} or char.isspace() else char)
    text = " ".join("".join(kept).split())
    if len(text) > limit:
        text = text[: limit - 1] + "…"
    return text or None


def _parse_time(value: object) -> int | None:
    """Go 的 RFC 3339 时刻 → Unix 秒。零值、空、2000 年以前或 2100 年以后（钟没对）都算没有。"""
    if value is None or value == "":
        return None
    if not isinstance(value, str) or len(value) > 40:
        raise TypeError
    match = TIME_PATTERN.fullmatch(value)
    if match is None:
        raise ValueError
    whole, _fraction, zone = match.groups()  # 只记到秒
    if not 2000 <= int(whole[:4]) < 2100:
        return None
    return int(datetime.fromisoformat(whole + ("+00:00" if zone == "Z" else zone)).timestamp())


def normalize_report(value: object) -> dict[str, Any]:
    """校验一份上报，返回要存的那份。

    认得的字段逐个核对，认不得的字段不存也不报错：客户端那半照 Z3 的 Status 发，以后多发几个字段，
    旧的服务端照收（设计 7.2）。
    """
    if not isinstance(value, dict):
        raise ReportError("body")
    version = value.get("version")
    if not isinstance(version, str) or not VERSION_PATTERN.fullmatch(version):
        raise ReportError("version")
    platform = value.get("platform")
    if platform in (None, ""):
        platform = None
    elif not isinstance(platform, str) or not PLATFORM_PATTERN.fullmatch(platform):
        raise ReportError("platform")
    path = value.get("path")
    if path in (None, ""):
        path = None
    elif path not in PATHS:
        raise ReportError("path")
    switches = value.get("switches_24h")
    if switches is not None and (type(switches) is not int or not 0 <= switches <= MAX_SWITCHES):
        raise ReportError("switches_24h")
    try:
        last_switch = _parse_time(value.get("last_switch"))
    except (TypeError, ValueError, OverflowError):
        raise ReportError("last_switch") from None
    try:
        why = _clean_text(value.get("last_switch_why"), MAX_WHY_CHARS)
    except TypeError:
        raise ReportError("last_switch_why") from None
    rtt = value.get("probe_rtt_ms")
    if rtt is not None:
        if type(rtt) not in (int, float) or not math.isfinite(rtt) or not 0 <= rtt <= MAX_RTT_MS:
            raise ReportError("probe_rtt_ms")
        rtt = round(float(rtt), 1)
    return {"version": version, "platform": platform, "path": path, "switches_24h": switches,
            "last_switch": last_switch, "last_switch_why": why, "probe_rtt_ms": rtt}


def _stored_report(value: object, now: float) -> dict[str, Any] | None:
    """读回存着的一份（已经是 normalize_report 的结果）；文件被改坏了就当没有，不连累别的节点。"""
    if not isinstance(value, dict):
        return None
    report = value.get("report")
    received_at = value.get("received_at")
    if not isinstance(report, dict) or set(report) != set(FIELDS):
        return None
    if type(received_at) is not int or not 0 < received_at <= now + 5:
        return None
    version, platform, path = report["version"], report["platform"], report["path"]
    switches, last_switch, why, rtt = (report["switches_24h"], report["last_switch"],
                                       report["last_switch_why"], report["probe_rtt_ms"])
    if (
        not isinstance(version, str) or not VERSION_PATTERN.fullmatch(version)
        or not (platform is None or isinstance(platform, str) and PLATFORM_PATTERN.fullmatch(platform))
        or not (path is None or path in PATHS)
        or not (switches is None or type(switches) is int and 0 <= switches <= MAX_SWITCHES)
        or not (last_switch is None or type(last_switch) is int and 0 < last_switch < 4_102_444_800)
        or not (why is None or isinstance(why, str) and 0 < len(why) <= MAX_WHY_CHARS
                and why == _clean_text(why, MAX_WHY_CHARS))
        or not (rtt is None or type(rtt) is float and math.isfinite(rtt) and 0 <= rtt <= MAX_RTT_MS)
    ):
        return None
    return {**{field: report[field] for field in FIELDS}, "received_at": received_at}


@dataclass(frozen=True)
class Node:
    name: str
    address: str


# ---- 每个节点最新一份 ----

class ReportStore:
    """整份存在一个 JSON 文件里，每次收到都整份重写（先写临时文件再改名，读的人看不到半份）。

    X17：不在内存里留一份。每次都在状态目录的锁里（state_dir_lock，删设备收拾也拿它）从盘上重读、改、写回：
    收拾撤掉的那条不会被下一次上报写回来，同名同地址的新设备在面板上看不到旧设备那份。"""

    def __init__(self, path: Path, clock: Callable[[], float] = time.time) -> None:
        self.path = path
        self.clock = clock
        self.lock_seconds = STATE_LOCK_SECONDS
        self._lock = threading.Lock()

    def _load(self) -> dict[str, dict[str, Any]]:
        """盘上现有的各台（读不懂、太大当没有，这次整份重写）。读盘出错（EMFILE 之类）往外抛：只写回这一台的话，
        别台的就丢了（审查一低 7），put 照失败、上报口回 503。"""
        try:
            with self.path.open("rb") as handle:
                raw = handle.read(MAX_STATE_BYTES + 1)
        except FileNotFoundError:
            return {}
        try:
            document = json.loads(raw) if len(raw) <= MAX_STATE_BYTES else None
        except ValueError:
            return {}
        if not isinstance(document, dict) or document.get("schema") != SCHEMA:
            return {}
        nodes = document.get("nodes")
        if not isinstance(nodes, dict):
            return {}
        now = self.clock()
        return {
            name: entry for name, entry in nodes.items()
            if isinstance(name, str) and NAME_PATTERN.fullmatch(name) and isinstance(entry, dict)
            and isinstance(entry.get("address"), str) and _stored_report(entry, now) is not None
        }

    def put(self, node: Node, report: dict[str, Any], received_at: int, registered: Mapping[str, str]) -> None:
        """存这个节点的最新一份；顺手丢掉已经不在登记里（或地址变了）的节点。写不进去、等不到锁时抛 OSError。"""
        with self._lock, state_dir_lock(self.path.parent, self.lock_seconds, follow_symlinks=True):
            nodes = {
                name: entry for name, entry in self._load().items()
                if name != node.name and registered.get(str(entry["address"])) == name
            }
            nodes[node.name] = {"address": node.address, "received_at": received_at, "report": report}
            self._write({"schema": SCHEMA, "nodes": dict(sorted(nodes.items()))})

    def _write(self, document: dict[str, Any]) -> None:
        data = (json.dumps(document, ensure_ascii=False, indent=2) + "\n").encode("utf-8")
        handle, temporary = tempfile.mkstemp(prefix=".reports.", dir=self.path.parent)
        try:
            with os.fdopen(handle, "wb") as stream:
                stream.write(data)
                stream.flush()
                os.fsync(stream.fileno())
            os.chmod(temporary, 0o600)
            os.replace(temporary, self.path)
        except BaseException:
            try:
                os.unlink(temporary)
            except OSError:
                pass
            raise


def read_reports(path: Path, registered: Mapping[str, str | None], now: float | None = None) -> dict[str, dict[str, Any]]:
    """给遥测采样用：节点名 → 最新一份（含 VPS 收到的时刻 received_at）。

    registered 是现登记的「节点名 → 内网地址」；名字和地址都对得上才给。读不到、看不懂就当都没有：
    这是附加信息，不能让节点卡片上别的实时数据跟着出错。
    """
    now = time.time() if now is None else now
    try:
        raw = read_report_state(path, MAX_STATE_BYTES)
        document = json.loads(raw) if len(raw) <= MAX_STATE_BYTES else None
    except (OSError, ValueError, RecursionError):
        return {}
    if not isinstance(document, dict) or document.get("schema") != SCHEMA or not isinstance(document.get("nodes"), dict):
        return {}
    result = {}
    for name, entry in document["nodes"].items():
        if not isinstance(entry, dict) or registered.get(name) is None or entry.get("address") != registered[name]:
            continue
        report = _stored_report(entry, now)
        if report is not None:
            result[name] = report
    return result


# ---- 限频 ----

class RateLimiter:
    """每个节点一只令牌桶；take 返回还要等几秒，0 表示放行（并扣掉一份）。"""

    def __init__(self, burst: int = RATE_BURST, refill_seconds: float = RATE_REFILL_SECONDS,
                 clock: Callable[[], float] = time.monotonic) -> None:
        self.burst = burst
        self.refill_seconds = refill_seconds
        self.clock = clock
        self._lock = threading.Lock()
        self._buckets: dict[str, tuple[float, float]] = {}

    def take(self, key: str) -> float:
        with self._lock:
            now = self.clock()
            tokens, since = self._buckets.get(key, (float(self.burst), now))
            tokens = min(float(self.burst), tokens + max(0.0, now - since) / self.refill_seconds)
            if tokens < 1:
                self._buckets[key] = (tokens, now)
                return (1 - tokens) * self.refill_seconds
            self._buckets[key] = (tokens - 1, now)
            return 0.0


# ---- 接口 ----

@dataclass(frozen=True)
class Reply:
    status: int
    body: dict[str, Any] | None = None
    headers: tuple[tuple[str, str], ...] = ()


def read_json_body(node: Node, request: "ReportHandler", limiter: "RateLimiter") -> object:
    """收 JSON 正文的接口共用：只收 application/json、要有长度、不超 8 KB；先按节点限频再读。

    返回解析出的值，或者要直接回给客户端的 Reply。
    """
    if request.headers.get_content_type() != "application/json":
        return Reply(415, {"error": "content_type"})
    length = request.body_length()
    if isinstance(length, Reply):
        return length
    wait = limiter.take(node.name)
    if wait:
        return Reply(429, {"error": "too_many_requests"}, (("Retry-After", str(max(1, math.ceil(wait)))),))
    body = request.rfile.read(length)
    if len(body) != length:
        return Reply(400, {"error": "body"})
    try:
        return json.loads(body.decode("utf-8"), parse_constant=_reject_constant)
    except (ValueError, UnicodeError, RecursionError):
        return Reply(400, {"error": "json"})


def handle_report(server: "ReportServer", node: Node, request: "ReportHandler") -> Reply:
    value = read_json_body(node, request, server.limiter)
    if isinstance(value, Reply):
        return value
    try:
        report = normalize_report(value)
    except ReportError as error:
        return Reply(400, {"error": "invalid", "field": error.field})
    facts = server.facts.current()   # 读正文这一会儿登记可能变了，再核一次
    if facts is None:
        return Reply(503, {"error": "registry"})
    if facts.registry.get(node.address) != node.name:
        return Reply(403, {"error": "unknown_source"})
    try:
        server.store.put(node, report, int(server.clock()), facts.registry)
    except OSError as error:
        print(f"线路上报：存不进 {server.store.path}：{error.strerror or error}", file=sys.stderr, flush=True)
        return Reply(503, {"error": "storage"})
    digest = (facts.profiles or {}).get(node.name)
    return Reply(204, None, ((PROFILE_HEADER, digest),) if digest is not None else ())


def handle_home_gateway(server: "ReportServer", node: Node, request: "ReportHandler") -> Reply:
    """第一次在家时客户端报网关 MAC（设计 6.7、7.6）：存成待确认，管理员在面板上点一下才写进登记。

    网络名、网关 IP 要对上现登记，客户端要核过锚点证书；报的 MAC 已经是登记的那个时回 200，不再挂待确认。
    """
    value = read_json_body(node, request, server.home_limiter)
    if isinstance(value, Reply):
        return value
    facts = server.facts.current()
    if facts is None:
        return Reply(503, {"error": "registry"})
    if facts.home_lan is None:   # 投影服务读不了登记，它那头记了日志
        return Reply(503, {"error": "home_lan"})
    try:
        gateway = normalize_gateway_report(value, facts.home_lan)
    except GatewayReportError as error:
        return Reply(400, {"error": "invalid", "field": error.field})
    if facts.registry.get(node.address) != node.name:
        return Reply(403, {"error": "unknown_source"})
    known = gateway["gateway_mac"] == facts.home_lan["network"]["gateway_mac"]
    try:
        server.gateways.put(node.name, node.address, None if known else gateway, int(server.clock()), facts.registry)
    except OSError as error:
        print(f"在家直连：存不进 {server.gateways.path}：{error.strerror or error}", file=sys.stderr, flush=True)
        return Reply(503, {"error": "storage"})
    if known:
        return Reply(200, {"state": "registered"})
    print(f"在家直连：节点 {node.name} 报了家里网络「{gateway['network']}」的网关 MAC，等面板确认",
          file=sys.stderr, flush=True)
    return Reply(202, {"state": "pending"})


def handle_peers(server: "ReportServer", node: Node, _request: "ReportHandler") -> Reply:
    """本机相关的设备（设计 6.6、7.5）：只读，身份照样只认对端地址；另一只桶限频。

    投影服务给每台登记节点算好了一份；概览取不到（或文件里的视图过期了）回 503 agent，和 Z10 一样。
    这台的那份是 null（概览里认不出）、或地址和此刻的登记对不上（登记刚换过），都拒，不给别人的。
    """
    wait = server.peers_limiter.take(node.name)
    if wait:
        return Reply(429, {"error": "too_many_requests"}, (("Retry-After", str(max(1, math.ceil(wait)))),))
    facts = server.facts.current()
    if facts is None:
        return Reply(503, {"error": "registry"})
    if facts.views is None:
        return Reply(503, {"error": "agent"})
    view = facts.views.get(node.name)
    if view is None or view.get("node") != node.name or view.get("address") != node.address:
        return Reply(403, {"error": "unknown_source"})
    return Reply(200, {**view, "now": int(server.clock())})   # 「多久前握手」按回应这一刻 VPS 的钟算


def handle_direct(server: "ReportServer", node: Node, _request: "ReportHandler") -> Reply:
    """直连名单（设计 7.7，方案接口一）：只读，身份照样只认对端地址；另一只桶限频。

    名单由投影服务每 2 秒和登记一起算好；算不出来、文件还是没有这一节的旧格式时回 503 direct：客户端不撤也不续
    （空名单才是撤），手上的留多久由客户端定。这台在登记里、名单那一节里却没有它（文件不一致），拒，不给别人的。
    """
    wait = server.direct_limiter.take(node.name)
    if wait:
        return Reply(429, {"error": "too_many_requests"}, (("Retry-After", str(max(1, math.ceil(wait)))),))
    facts = server.facts.current()
    if facts is None:
        return Reply(503, {"error": "registry"})
    if facts.direct is None:
        return Reply(503, {"error": "direct"})
    peers = facts.direct["nodes"].get(node.name)
    if peers is None or facts.registry.get(node.address) != node.name:
        return Reply(403, {"error": "unknown_source"})
    return Reply(200, {"schema": SCHEMA, "node": node.name, "address": node.address, "now": int(server.clock()),
                       "lease": DIRECT_LEASE_SECONDS, "poll": DIRECT_POLL_SECONDS,
                       "stun": facts.direct["stun"], "peers": peers})


def _reject_constant(_name: str) -> None:
    raise ValueError("NaN、Infinity 不是 JSON")


# 路径 → 方法 → 处理函数。处理函数拿到的节点已经按对端地址认出来了。
ROUTES: dict[str, dict[str, Callable[["ReportServer", Node, "ReportHandler"], Reply]]] = {
    REPORT_PATH: {"POST": handle_report},
    HOME_GATEWAY_PATH: {"POST": handle_home_gateway},
    PEERS_PATH: {"GET": handle_peers},
    DIRECT_PATH: {"GET": handle_direct},
}


class ReportHandler(BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"
    # 请求行看不懂时 http.server 按 HTTP/0.9 回（不带状态行）；这个口只给程序用，一律按 1.1 回错。
    default_request_version = "HTTP/1.1"
    timeout = REQUEST_TIMEOUT
    server: "ReportServer"

    def log_message(self, _format: str, *_args: Any) -> None:
        # 一分钟一份，记下来只是噪音；拒收的原因回给客户端，它自己记。
        return

    def send_error(self, code: int, message: str | None = None, explain: str | None = None) -> None:
        # 请求行、请求头看不懂时 http.server 走这里：照样只回一小段 JSON，不出 Python 的错误页。
        self.reply(Reply(code, {"error": "bad_request"}))

    def reply(self, reply: Reply) -> None:
        self.close_connection = True
        payload = b"" if reply.body is None else json.dumps(reply.body, ensure_ascii=False).encode("utf-8")
        try:
            self.send_response_only(reply.status)
            self.send_header("Date", self.date_time_string())
            self.send_header("Cache-Control", "no-store")
            self.send_header("Connection", "close")
            for name, value in reply.headers:
                self.send_header(name, value)
            if reply.status != 204:
                self.send_header("Content-Type", "application/json; charset=utf-8")
                self.send_header("Content-Length", str(len(payload)))
            self.end_headers()
            if self.command != "HEAD" and reply.status != 204:
                self.wfile.write(payload)
        except OSError:
            return

    def body_length(self) -> int | Reply:
        if self.headers.get("Transfer-Encoding") is not None:
            return Reply(411, {"error": "length_required"})
        values = self.headers.get_all("Content-Length") or []
        if not values:
            return Reply(411, {"error": "length_required"})
        if len(values) != 1 or not re.fullmatch(r"[0-9]{1,7}", values[0].strip()):
            return Reply(400, {"error": "content_length"})
        length = int(values[0])
        if length > MAX_BODY_BYTES:
            return Reply(413, {"error": "too_large", "max_bytes": MAX_BODY_BYTES})
        return length

    def dispatch(self) -> None:
        facts = self.server.facts.current()
        if facts is None:
            self.reply(Reply(503, {"error": "registry"}))
            return
        name = facts.registry.get(self.client_address[0])
        if name is None:
            self.reply(Reply(403, {"error": "unknown_source"}))
            return
        node = Node(name, self.client_address[0])
        if self.headers.get("Origin") is not None or self.headers.get("Host", "").strip().lower() not in self.server.hosts:
            self.reply(Reply(403, {"error": "browser_request"}))
            return
        methods = ROUTES.get(self.path)
        if methods is None:
            self.reply(Reply(404, {"error": "not_found"}))
            return
        route = methods.get(self.command)
        if route is None:
            self.reply(Reply(405, {"error": "method_not_allowed"}, (("Allow", ", ".join(sorted(methods))),)))
            return
        try:
            reply = route(self.server, node, self)
        except (OSError, TimeoutError):
            return   # 读请求时对方走了：回不了，也不用回
        except Exception as error:  # noqa: BLE001 - 处理函数没料到的（例：取数文件格式变了）回 503，不断连接
            print(f"上报口：{self.command} {self.path} 处理出错（{type(error).__name__}），回 503", file=sys.stderr, flush=True)
            reply = Reply(503, {"error": "internal"})
        self.reply(reply)

    do_GET = do_HEAD = do_POST = do_PUT = do_DELETE = do_PATCH = do_OPTIONS = dispatch


class ReportServer(ThreadingHTTPServer):
    daemon_threads = True
    allow_reuse_address = True
    request_queue_size = 16

    def __init__(self, address: tuple[str, int], *, facts: Path = DEFAULT_FACTS, state: Path = DEFAULT_STATE,
                 clock: Callable[[], float] = time.time, limiter: RateLimiter | None = None,
                 gateways: Path | None = None, home_limiter: RateLimiter | None = None,
                 peers_limiter: RateLimiter | None = None, direct_limiter: RateLimiter | None = None) -> None:
        # 登记、家里网络、设备视图都从投影服务写的取数文件来（只读）；自己只写状态目录。
        self.facts = FactsReader(facts, clock)
        self.store = ReportStore(state, clock)
        self.limiter = limiter or RateLimiter()
        self.clock = clock
        # 待确认的网关和上报放在同一个状态目录（systemd StateDirectory）。
        self.gateways = PendingGateways(gateways or state.parent / "home-gateways.json", clock)
        self.home_limiter = home_limiter or RateLimiter(HOME_RATE_BURST, HOME_RATE_REFILL_SECONDS)
        self.peers_limiter = peers_limiter or RateLimiter(PEERS_RATE_BURST, PEERS_RATE_REFILL_SECONDS)
        self.direct_limiter = direct_limiter or RateLimiter(DIRECT_RATE_BURST, DIRECT_RATE_REFILL_SECONDS)
        self.request_slots = threading.BoundedSemaphore(MAX_CONCURRENT_REQUESTS)
        super().__init__(address, ReportHandler)
        host, port = self.server_address[:2]
        # Host 只认客户端档案里 report 地址那种写法（http://<VPS 内网地址>:9081/…）。
        self.hosts = frozenset({f"{host}:{port}", str(host)})

    def server_bind(self) -> None:
        # HTTPServer.server_bind 会反查本机地址的域名；内网地址反查不到时白等，开机时拖慢启动。
        socketserver.TCPServer.server_bind(self)
        self.server_name, self.server_port = self.server_address[:2]

    def process_request(self, request: socket.socket, client_address: Any) -> None:
        # 慢连接、扔下不管的连接不能占满线程：满了就关新连接，客户端下次再报。
        if not self.request_slots.acquire(blocking=False):
            self.close_request(request)
            return
        try:
            super().process_request(request, client_address)
        except BaseException:
            self.request_slots.release()
            raise

    def process_request_thread(self, request: socket.socket, client_address: Any) -> None:
        try:
            super().process_request_thread(request, client_address)
        finally:
            self.request_slots.release()


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="MoonSage 线路上报口（设计 7.2）")
    commands = parser.add_subparsers(dest="command", required=True)
    serve = commands.add_parser("serve", help="听 VPS 内网地址，收客户端上报")
    serve.add_argument("--listen", required=True, help="VPS 的 AWG 内网地址")
    serve.add_argument("--port", type=int, default=REPORT_PORT)
    serve.add_argument("--facts", type=Path, default=DEFAULT_FACTS, help="投影服务写的取数文件（登记、家里网络、设备视图）")
    serve.add_argument("--state", type=Path, default=DEFAULT_STATE)
    serve.add_argument("--gateways", type=Path, help="待确认的家里网关（默认和 --state 同目录的 home-gateways.json）")
    args = parser.parse_args(argv)
    address = str(ipaddress.ip_address(args.listen))
    server = ReportServer((address, args.port), facts=args.facts, state=args.state, gateways=args.gateways)
    print(f"线路上报口在听 {address}:{args.port}{REPORT_PATH}", flush=True)
    direct_signal.start(server.facts.current, address)   # 名单变了的信号（Z13b）：源地址就是听的这个
    try:
        server.serve_forever()
    finally:
        server.server_close()
    return 0


if __name__ == "__main__":
    sys.exit(main())
