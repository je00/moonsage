#!/usr/bin/env python3
"""上报口的投影服务（设计 7.2、7.5、7.6；X7 上报口降权）：root 这头把上报口要的写成一份取数文件。

上报口以专用用户跑、对全部 AWG 设备开着，所以它碰不到 /etc 下 root 600 的配置，也连不上管理代理（管理代理认 uid 0 的
全部动作）。它要的由这个服务投影好，写进 /run/server-kit-client-facts/facts.json（格式见 lib/server_kit_client_facts.py）：
- 节点登记：每 2 秒看一次 peers.tsv（文件没变不重读），解析成「地址 → 节点名」；
- 家里网络：同时读 home-lan.json，只给名字、网关、网关 MAC 三项；
- 直连名单（Z13a，设计 7.7）：同一轮里再读访问策略、公钥登记、首次握手状态、manager.conf、直连配置，
  给每台登记节点算好名单（lib/server_kit_client_direct.py）。不经管理代理，改了权限下一轮（2 秒）就是新的；
  算不出来给 null（上报口回 503 direct），变坏、变好各记一行。
- 设备视图（7.5）：经管理代理取概览（host.read，intent network，面板连接视图读的那份，每 10 秒）和在线状态
  （network.telemetry，面板实时采样的同一个采样器，每 3 秒），用面板的 web/dashboard/topology.build_topology
  投影，每台登记节点一份，筛法同面板「我可访问 / 可访问我」（forward、reverse 是 allowed、partial 的）。
  取失败时沿用上次取到的：概览最多 60 秒（过了视图是 null，上报口回 503 agent），在线最多 15 秒（过了 online_available
  是 false，授权照给）。
- 档案摘要（91，设计 7.1、7.2）：同一轮里读已发布的订阅配置 /etc/secure-file-service/clash-config.json，只取每台 AWG 节点
  档案的 sha256（downloads[].profile.sha256），写进 profiles；上报口回 204 时带给发上报的那台，设备比了不一样就去取。
  令牌、payload_path、订阅的 sha256 一样都不取。发布换这份配置用的是 install（先删再写，不是原子的）：一轮读不到、
  读到半份、形状不对，照用上一份，最多 PROFILES_MAX_AGE 秒，过了写 null；起来时从没读到过（订阅服务没装）也是 null。
- 认身份和取概览是两条线：管理代理挂了、忙着，登记照常导出，线路上报、网关上报照收。

服务本身是 root（读 root 600 的文件、套接字认 uid 0），但零能力、没有网络（单元 server-kit-client-facts.service），
只写自己的运行目录；它的输入只有 root 的文件和管理代理的回答，上报口那头的东西一样都不读。
订阅配置在 root:secure-file 750 的目录里、640：单元是 root、零能力也读得到（生产核过，设计 7.2「服务端」）。

- build_topology 选不中会退到管理入口那台（或第一台）：这里一定核对选中的就是那台节点、地址也对得上，不对就给 null，
  免得把别人的关系发出去。
- 端口：投影只给面板措辞的范围串（「TCP · 22, 8000-8010」「全部协议 · 全部端口」）。用同一个模块的 parse_intervals 按段解回来，
  再用 format_intervals 拼一遍，和原串一字不差才认，认不出的标 unknown（客户端不探）。
- 「全部协议 · 1-49151」（X11，临时端口拦截开着时不受限的一对）解成 protocol all 带端口段：别的协议（ICMP 等）全放，
  TCP、UDP 只放这几段。protocol all 不带端口段的还是全部协议、全部端口。按段解不逐个展开。
"""

from __future__ import annotations

import argparse
import json
import os
import sys
import threading
import time
from pathlib import Path
from typing import Any, Callable

try:
    from .server_kit_client_direct import DirectError, Sources as DirectSources, build as build_direct
    from .server_kit_client_facts import (
        DEFAULT_PATH, DIGEST_PATTERN, NAME_PATTERN, SCHEMA as FACTS_SCHEMA, parse_registry, write_facts,
    )
    from .server_kit_home_lan import DEFAULT_CONFIG as DEFAULT_HOME_LAN, HomeLanError, load_config as load_home_lan
    from .server_kit_port_ranges import PortRangeError, format_intervals, parse_intervals
except ImportError:
    from server_kit_client_direct import DirectError, Sources as DirectSources, build as build_direct
    from server_kit_client_facts import (
        DEFAULT_PATH, DIGEST_PATTERN, NAME_PATTERN, SCHEMA as FACTS_SCHEMA, parse_registry, write_facts,
    )
    from server_kit_home_lan import DEFAULT_CONFIG as DEFAULT_HOME_LAN, HomeLanError, load_config as load_home_lan
    from server_kit_port_ranges import PortRangeError, format_intervals, parse_intervals

APP_DIR = Path(__file__).resolve().parent.parent
DEFAULT_PEERS = Path("/etc/amneziawg/peers.tsv")
DEFAULT_AGENT_SOCKET = Path("/run/server-kit/manager.sock")
DEFAULT_CLASH_CONFIG = Path("/etc/secure-file-service/clash-config.json")   # 发布装上去的那份（lib/clash_bundle.py 写）
SCHEMA = 1
MAX_PEERS_BYTES = 1024 * 1024
MAX_CLASH_CONFIG_BYTES = 8 * 1024 * 1024
PROFILES_MAX_AGE = 30.0    # 订阅配置读不到时上次读到的档案摘要还能用多久（发布换配置不是原子的，设计 7.7「边界」）
FILES_SECONDS = 2.0        # 登记、家里网络多久看一次（没变不重读）
TELEMETRY_SECONDS = 3.0    # 在线状态多久取一次；采样器两次隔 2 秒以上才算速率、10 秒内才接得上，3 秒正好一直是热的
OVERVIEW_SECONDS = 10.0    # 概览多久取一次：每次要跑一遍节点视图脚本，面板改了权限最多十来秒后设备视图是新的
TELEMETRY_MAX_AGE = 15.0   # 取失败时上次的在线状态还能用多久
OVERVIEW_MAX_AGE = 60.0    # 取失败时上次的概览还能用多久（管理代理一次只办一件事，长任务时会排着）
OVERVIEW_TIMEOUT = 20.0    # 同面板：冷的概览要跑一遍节点视图脚本
TELEMETRY_TIMEOUT = 5.0
GRANTED = frozenset({"allowed", "partial"})
FULL_SCOPE = "全部协议 · 全部端口"
SCOPE_LABELS = {"TCP": "tcp", "UDP": "udp", "全部协议": "all"}   # 范围串「<标签> · <端口段>」的标签 → protocol


class AgentUnavailable(RuntimeError):
    """管理代理连不上、拒了或回的看不懂；具体原因只进日志。"""


def _app_paths() -> None:
    """面板和管理平面的代码按 lib.*、control_plane.*、dashboard.* 导入，投影服务是从 lib/ 当脚本跑的，
    所以把仓库根和 web/ 加进搜索路径（加在最后，不盖住已有的）。"""
    for entry in (str(APP_DIR), str(APP_DIR / "web")):
        if entry not in sys.path:
            sys.path.append(entry)


def agent_request(path: Path, action: str, params: dict[str, Any], timeout: float) -> dict[str, Any]:
    """管理代理的一问一答，用面板同一个客户端（control_plane/client.py；第一次请求时才加载）。"""
    _app_paths()
    from control_plane.client import AgentClient, AgentError
    try:
        return AgentClient(str(path), timeout=timeout).request(action, params)
    except AgentError as error:
        raise AgentUnavailable(f"{action}：{error.code}") from None
    except (OSError, ValueError, UnicodeError, RecursionError, AttributeError) as error:
        raise AgentUnavailable(f"{action}：{type(error).__name__}") from None


def read_overview(agent: Path) -> dict[str, Any]:
    """面板连接视图读的那份概览；读不到、格式不对抛 AgentUnavailable。"""
    view = agent_request(agent, "host.read", {"intent": "network", "service_id": ""}, OVERVIEW_TIMEOUT).get("view")
    if not isinstance(view, dict) or not isinstance(view.get("nodes"), list):
        raise AgentUnavailable("host.read：概览格式不对")
    return view


def read_telemetry(agent: Path) -> dict[str, Any]:
    """面板实时采样；读不到抛 AgentUnavailable。"""
    return agent_request(agent, "network.telemetry", {}, TELEMETRY_TIMEOUT)


def _build_topology() -> Callable[..., dict[str, Any]]:
    """面板的投影函数（web/dashboard/topology.py）。"""
    _app_paths()
    from dashboard.topology import build_topology
    return build_topology


def parse_scope(text: object) -> dict[str, Any]:
    """面板的一条范围串 → 协议和端口段。认不出的给 unknown，原串留在 text 里照样能显示。"""
    if text == FULL_SCOPE:
        return {"protocol": "all", "ports": [], "text": text}
    if not isinstance(text, str):
        return {"protocol": "unknown", "ports": [], "text": ""}
    label, separator, spec = text.partition(" · ")
    try:
        ranges = parse_intervals(spec) if separator and label in SCOPE_LABELS else []
    except PortRangeError:
        ranges = []
    if not ranges or format_intervals(ranges, separator=", ") != spec:
        return {"protocol": "unknown", "ports": [], "text": text}
    return {"protocol": SCOPE_LABELS[label], "ports": [list(item) for item in ranges], "text": text}


def _online(kind: str, row: object, now: int) -> dict[str, Any]:
    """AWG：最近一次握手和 recent、idle、never 三档；VLESS：只说有没有流量；VPS 是中心，不看。"""
    if kind == "hub":
        return {"state": "hub"}
    if not isinstance(row, dict):
        return {"state": "unknown"} if kind == "vless" else {"state": "unknown", "last_handshake": None}
    state = row.get("state")
    if kind == "vless":
        if state == "active":
            return {"state": "traffic"}
        if state == "idle" and row.get("rate_status") == "ok":
            return {"state": "quiet"}
        return {"state": "unknown"}
    seen = row.get("last_seen_at")
    seen = seen if type(seen) is int and 0 < seen <= now + 5 else None
    if state == "active":   # 采样器看到这两秒有流量时把档位换成 active：隧道正通着，算 recent
        state = "recent"
    if state not in ("recent", "idle", "never"):
        return {"state": "unknown", "last_handshake": None}
    return {"state": state, "last_handshake": seen}


def _telemetry_rows(telemetry: dict[str, Any] | None) -> dict[str, dict[str, Any]]:
    rows = telemetry.get("nodes") if isinstance(telemetry, dict) else None
    if not isinstance(rows, list):
        return {}
    return {row["id"]: row for row in rows if isinstance(row, dict) and isinstance(row.get("id"), str)}


def related(overview: object, telemetry: dict[str, Any] | None, name: str, address: str, now: int,
            build_topology: Callable[..., dict[str, Any]] | None = None) -> dict[str, Any] | None:
    """来源节点的两组设备；概览里认不出这台（名字或地址对不上）时返回 None。"""
    build_topology = build_topology or _build_topology()
    topology = build_topology(overview, f"awg:{name}")
    selected = topology.get("selected") or {}
    if topology.get("selected_id") != f"awg:{name}" or selected.get("address") != address:
        return None
    raw_nodes = overview.get("nodes") if isinstance(overview, dict) else None
    raw_by_id = {f"{item.get('kind')}:{item.get('name')}": item
                 for item in (raw_nodes if isinstance(raw_nodes, list) else []) if isinstance(item, dict)}
    records = overview.get("host_records") if isinstance(overview, dict) else None
    by_address: dict[str, list[str]] = {}
    for record in records if isinstance(records, list) else []:
        if isinstance(record, dict) and isinstance(record.get("address"), str) and isinstance(record.get("domains"), list):
            by_address.setdefault(record["address"], []).extend(d for d in record["domains"] if isinstance(d, str))
    rows = _telemetry_rows(telemetry)
    result: dict[str, Any] = {"schema": SCHEMA, "node": name, "address": address, "now": now,
                              "online_available": telemetry is not None, "outbound": [], "inbound": []}
    for relation in topology.get("relations", []):
        target = relation["node"]
        forward = relation["forward"]["status"] in GRANTED
        reverse = relation["reverse"]["status"] in GRANTED
        if not (forward or reverse):
            continue
        kind = "vps" if target["kind"] == "hub" else target["kind"]
        own = raw_by_id.get(target["id"], {})
        domains = [d for d in own.get("domains", []) if isinstance(d, str)] if kind == "awg" else []
        domains = sorted(set(domains + by_address.get(target["address"], []))) if target["address"] else domains
        base = {"name": target["name"], "kind": kind, "address": target["address"] or None,
                "relation": "mutual" if forward and reverse else "one_way", "domains": domains,
                "online": _online(target["kind"], rows.get(target["id"]), now)}
        for granted, direction, group in ((forward, "forward", "outbound"), (reverse, "reverse", "inbound")):
            if granted:
                access = relation[direction]
                result[group].append({**base, "access": "full" if access["status"] == "allowed" else "partial",
                                      "scopes": [parse_scope(scope) for scope in access["scopes"]]})
    for group in ("outbound", "inbound"):
        result[group].sort(key=lambda item: (item["kind"] != "vps", item["name"].lower()))
    return result


def profile_digests(config: object) -> dict[str, str]:
    """已发布的订阅配置 → {节点名: 档案 sha256}。只要 AWG 条目里挂着的档案（lib/clash_bundle.py 的 publish_profile），
    VLESS、档案生成失败的、停了发布的都没有。名字或摘要不合规矩的那条不要；同一个名字出现两次都不要（宁可不给，不给错）。
    整份形状不对（不是对象、没有 downloads 列表）抛 ValueError：当这一轮没读到。"""
    downloads = config.get("downloads") if isinstance(config, dict) else None
    if not isinstance(downloads, list):
        raise ValueError("订阅配置里没有 downloads 列表")
    found: dict[str, str | None] = {}
    for item in downloads:
        if not isinstance(item, dict) or item.get("node_kind") != "amneziawg":
            continue
        name, profile = item.get("peer_name"), item.get("profile")
        digest = profile.get("sha256") if isinstance(profile, dict) else None
        if not isinstance(name, str) or not NAME_PATTERN.fullmatch(name):
            continue
        if name in found:
            found[name] = None
        elif isinstance(digest, str) and DIGEST_PATTERN.fullmatch(digest):
            found[name] = digest
        else:
            found[name] = None
    return {name: digest for name, digest in found.items() if digest is not None}


class Projector:
    """投影服务的状态：两条线各自刷新（登记和家里网络 / 管理代理那两样），每次刷新完整份重写取数文件。"""

    def __init__(self, out: Path, *, peers: Path = DEFAULT_PEERS, home_lan: Path = DEFAULT_HOME_LAN,
                 agent: Path = DEFAULT_AGENT_SOCKET, clock: Callable[[], float] = time.time,
                 monotonic: Callable[[], float] = time.monotonic, direct: DirectSources = DirectSources(),
                 clash_config: Path = DEFAULT_CLASH_CONFIG) -> None:
        self.out, self.peers, self.home_lan, self.agent, self.direct_sources = out, peers, home_lan, agent, direct
        self.clash_config = clash_config
        self.clock, self.monotonic = clock, monotonic
        self._lock = threading.Lock()          # 两条线共用下面这些
        self._write_lock = threading.Lock()    # 同一时间只有一个人在换文件
        self._peers_stamp: tuple[int, int, int] | None = None
        self._peers_text = ""
        self._registry: dict[str, str] | None = None
        self._direct: dict[str, Any] | None = None
        self._home_lan: dict[str, Any] | None = None
        self._registry_at = 0
        self._views: dict[str, Any] | None = None
        self._views_at = 0
        self._profiles: dict[str, str] | None = None
        self._clash_good_at: float | None = None   # 订阅配置最后一次读得到的时刻（单调钟）
        # 管理代理那两样（overview、telemetry）：上次取到的时刻和值；上次去取的时刻（失败也算，免得一直追着问）
        self._held: dict[str, tuple[float, dict[str, Any]]] = {}
        self._asked: dict[str, float] = {}
        self._failing: set[str] = set()

    # ---- 登记、家里网络（root 600 的文件，直接读） ----

    def _read_registry(self) -> dict[str, str] | None:
        try:
            info = self.peers.stat()
            stamp = (info.st_ino, info.st_size, info.st_mtime_ns)
            if stamp == self._peers_stamp:
                return self._registry
            if info.st_size > MAX_PEERS_BYTES:
                raise ValueError("peers.tsv 太大")
            text = self.peers.read_text(encoding="utf-8")
            registry = parse_registry(text)
            self._peers_stamp, self._peers_text = stamp, text
            return registry
        except (OSError, ValueError, UnicodeError) as error:
            self._peers_stamp = None
            self._note("registry", f"读不了节点登记 {self.peers}：{error}", True)
            return None

    def _read_home_lan(self) -> dict[str, Any] | None:
        try:
            network = load_home_lan(self.home_lan)["network"]
        except HomeLanError as error:
            self._note("home_lan", f"读不了家里网络登记 {self.home_lan}：{error}", True)
            return None
        if network is None:
            return {"network": None}
        return {"network": {key: network[key] for key in ("name", "gateway", "gateway_mac")}}

    def _read_direct(self, registry: dict[str, str] | None) -> dict[str, Any] | None:
        """直连名单；登记读不了时也没有（上报口那时整口 503 registry）。"""
        if registry is None:
            return None
        try:
            direct = build_direct(self._peers_text, registry, self.direct_sources)
        except DirectError as error:
            self._note("direct", f"直连名单：算不出来（{error}），名单口先回 503", True)
            return None
        except Exception as error:  # noqa: BLE001 - 名单这一节出了没料到的错，不能让登记跟着停发（整口 503 registry）
            self._note("direct", f"直连名单：算的时候出错（{type(error).__name__}），名单口先回 503", True)
            return None
        self._note("direct", "直连名单：又算得出来了", False)
        if direct["stun_error"] is not None:
            self._note("stun", f"直连名单：STUN 配置坏了（{direct['stun_error']}），名单照给、STUN 给空表", True)
        else:
            self._note("stun", "直连名单：STUN 配置又能用了", False)
        return direct

    def _load_clash_config(self) -> dict[str, str]:
        """读一次订阅配置；读不到、半份、形状不对都抛。

        每轮都整份重读（几十 KB）：不按「同一个文件、同样大小和修改时刻」跳过。install 先删再建，新文件常拿回同一个 inode，
        摘要换了长度不变，修改时刻在粗的文件系统时钟里可能落在同一格（Debian 上实测碰上过），跳过就会一直用旧的。"""
        flags = os.O_RDONLY | getattr(os, "O_CLOEXEC", 0) | getattr(os, "O_NONBLOCK", 0)
        with os.fdopen(os.open(self.clash_config, flags), "rb") as stream:
            data = stream.read(MAX_CLASH_CONFIG_BYTES + 1)
        if len(data) > MAX_CLASH_CONFIG_BYTES:
            raise ValueError("订阅配置太大")
        return profile_digests(json.loads(data))

    def _read_profiles(self) -> dict[str, str] | None:
        """档案摘要这一节（91）。读不到照用上一份，最多 PROFILES_MAX_AGE 秒；出了什么错都只影响这一节。"""
        now = self.monotonic()
        try:
            digests = self._load_clash_config()
        except Exception as error:  # noqa: BLE001 - 这一节出了什么错都不能让登记跟着停发（整口 503 registry）
            reason = error.strerror if isinstance(error, OSError) and error.strerror else type(error).__name__
            if self._clash_good_at is not None and 0 <= now - self._clash_good_at <= PROFILES_MAX_AGE:
                self._note("profiles", f"档案摘要：读不了订阅配置 {self.clash_config}（{reason}），"
                                       f"先照用上一份，最多 {PROFILES_MAX_AGE:.0f} 秒", True)
                return self._profiles
            self._note("profiles", f"档案摘要：读不了订阅配置 {self.clash_config}（{reason}），上报回应先不带摘要", True)
            if self._clash_good_at is not None:   # 照用的那一份过期了：上面那行早记过，这一下单独记一行
                self._note("profiles_null", f"档案摘要：订阅配置读不了已超过 {PROFILES_MAX_AGE:.0f} 秒，"
                                            "不再照用上一份，上报回应不带摘要", True)
            return None
        self._note("profiles", "档案摘要：订阅配置又读得了", False)
        self._failing.discard("profiles_null")   # 恢复只记上面那一行
        self._clash_good_at = now
        return digests

    def refresh_files(self) -> None:
        registry, home_lan = self._read_registry(), self._read_home_lan()
        if registry is not None:
            self._note("registry", "节点登记又读得了", False)
        if home_lan is not None:
            self._note("home_lan", "家里网络登记又读得了", False)
        direct = self._read_direct(registry)
        profiles = self._read_profiles()
        with self._lock:
            self._registry, self._home_lan, self._registry_at = registry, home_lan, int(self.clock())
            self._direct, self._profiles = direct, profiles
        self.publish()

    # ---- 管理代理那两样，投影成每台的设备视图 ----

    def _due(self, key: str, every: float, now: float) -> bool:
        last = self._asked.get(key)
        return last is None or not 0 <= now - last < every

    def _fetch(self, key: str, read: Callable[[Path], dict[str, Any]], now: float) -> None:
        self._asked[key] = now
        what = "概览" if key == "overview" else "在线状态"
        try:
            value = read(self.agent)
        except AgentUnavailable as error:
            self._note(key, f"设备视图：取不到{what}（{error}），先用上次的", True)
            return
        self._note(key, f"设备视图：又取得到{what}了", False)
        self._held[key] = (now, value)

    def _usable(self, key: str, now: float, max_age: float) -> dict[str, Any] | None:
        held = self._held.get(key)
        return held[1] if held is not None and 0 <= now - held[0] <= max_age else None

    def refresh_agent(self) -> None:
        now = self.monotonic()
        if not (self._due("telemetry", TELEMETRY_SECONDS, now) or self._due("overview", OVERVIEW_SECONDS, now)):
            return
        if self._due("overview", OVERVIEW_SECONDS, now):
            self._fetch("overview", read_overview, now)
        if self._due("telemetry", TELEMETRY_SECONDS, now):
            self._fetch("telemetry", read_telemetry, now)
        overview = self._usable("overview", now, OVERVIEW_MAX_AGE)
        telemetry = self._usable("telemetry", now, TELEMETRY_MAX_AGE)
        with self._lock:
            registry = self._registry
        wall = int(self.clock())
        views = None
        if overview is not None and registry is not None:
            build_topology = _build_topology()
            views = {name: self._project(overview, telemetry, name, address, wall, build_topology)
                     for address, name in sorted(registry.items(), key=lambda item: item[1])}
        with self._lock:
            self._views, self._views_at = views, wall
        self.publish()

    def _project(self, overview: dict[str, Any], telemetry: dict[str, Any] | None, name: str, address: str,
                 wall: int, build_topology: Callable[..., dict[str, Any]]) -> dict[str, Any] | None:
        """一台的视图。出错只影响这一台（给 null，上报口回 403），别的照常更新；变坏、变好各记一行。"""
        try:
            view = related(overview, telemetry, name, address, wall, build_topology)
        except Exception as error:  # noqa: BLE001 - 概览里某一台的数据不合预期，不能让整轮视图都停在旧的
            self._note(f"view:{name}", f"设备视图：{name} 投影出错（{type(error).__name__}），这台先不给", True)
            return None
        self._note(f"view:{name}", f"设备视图：{name} 又投影得出来了", False)
        return view

    # ---- 写 ----

    def document(self) -> dict[str, Any]:
        with self._lock:
            return {"schema": FACTS_SCHEMA, "registry_at": self._registry_at, "registry": self._registry,
                    "home_lan": self._home_lan, "views_at": self._views_at, "views": self._views,
                    "direct": self._direct, "profiles": self._profiles}

    def publish(self) -> None:
        with self._write_lock:
            write_facts(self.out, self.document())

    def _note(self, key: str, message: str, failing: bool) -> None:
        """只在变坏、变好的那一下各记一行，不每几秒刷一行。"""
        if failing == (key in self._failing):
            return
        (self._failing.add if failing else self._failing.discard)(key)
        print(message, file=sys.stderr, flush=True)

    def clean_leftovers(self) -> None:
        """上次被杀在写到一半时留下的临时文件（.facts.*）：起来时清掉，不在运行目录里越攒越多。"""
        for leftover in self.out.parent.glob(".facts.*"):
            try:
                leftover.unlink()
            except OSError:
                pass

    def run(self) -> None:
        """两条线：登记、家里网络、直连名单每 2 秒（只读本机文件，不会卡）；管理代理那两样按各自的节奏
        （可能排在代理的长任务后面）。"""
        def loop(step: Callable[[], None], every: float) -> None:
            while True:
                try:
                    step()
                except Exception as error:  # noqa: BLE001 - 投影出错不能让整个服务停：记一行，下一轮再来
                    print(f"投影服务：{step.__name__} 出错（{type(error).__name__}：{error}）", file=sys.stderr, flush=True)
                time.sleep(every)   # wait: 按节奏轮询，节奏见 FILES_SECONDS、TELEMETRY_SECONDS

        self.clean_leftovers()
        self.refresh_files()
        threading.Thread(target=loop, args=(self.refresh_agent, 1.0), name="agent", daemon=True).start()
        loop(self.refresh_files, FILES_SECONDS)


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="MoonSage 上报口的投影服务（X7）")
    commands = parser.add_subparsers(dest="command", required=True)
    publish = commands.add_parser("publish", help="一直跑：把登记、家里网络、设备视图写成上报口读的取数文件")
    publish.add_argument("--out", type=Path, default=DEFAULT_PATH)
    publish.add_argument("--peers", type=Path, default=DEFAULT_PEERS)
    publish.add_argument("--home-lan", type=Path, default=DEFAULT_HOME_LAN)
    publish.add_argument("--agent-socket", type=Path, default=DEFAULT_AGENT_SOCKET)
    publish.add_argument("--clash-config", type=Path, default=DEFAULT_CLASH_CONFIG)
    args = parser.parse_args(argv)
    projector = Projector(args.out, peers=args.peers, home_lan=args.home_lan, agent=args.agent_socket,
                          clash_config=args.clash_config)
    print(f"投影服务在写 {args.out}", flush=True)
    projector.run()
    return 0


if __name__ == "__main__":
    sys.exit(main())
