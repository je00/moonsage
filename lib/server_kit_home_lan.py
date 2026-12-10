#!/usr/bin/env python3
"""在家直连（docs/client/客户端设计.md 6.7、7.1、7.6）：面板登记家里网络，随客户端档案下发。

客户端判断在家要三样：家里网络（网段、网关、网关 MAC）、锚点（家里一台设备的名字、家里地址和端口，
连上去核证书）、在家时改解析的名字。这里管它们的登记格式和校验，把登记解析成档案 `home` 段里的一个网络，
也管客户端第一次在家时经隧道报上来的网关 MAC（待确认，管理员在面板上点一下才写进登记）。

- 登记存在 /etc/server-kit/home-lan.json（root 600），只由管理代理经变更任务改（命令 set，整份换）。
- 节点的内网域名在家时跟着节点的家里地址走，域名本身仍在「域名管理」的节点域名表里登记，这里不重复存；
  不在那张表里、出门走公网的名字（hub 这种）单独登记成「名字 → 节点」，只在家时改解析。
- 通配符域名不跟着切：hosts 写不了通配符，电脑版和 Linux 会不一致。
- 待确认的网关 MAC 由线路上报口（lib/server_kit_client_report.py）写在它自己的状态目录里，管理代理只读不写：
  确认或忽略都只改登记文件（确认写 MAC，忽略记下「这台节点这个时刻以前报的不看了」）。
"""

from __future__ import annotations

import argparse
import hashlib
import ipaddress
import json
import os
import re
import sys
import tempfile
import threading
import time
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Callable, Mapping

try:
    from .server_kit_client_facts import STATE_LOCK_SECONDS, read_report_state, state_dir_lock
    from .server_kit_node_domains import (
        NodeDomainError, load_address_state, load_peers, load_state as load_node_domains, normalize_domain,
    )
except ImportError:  # 作为独立脚本运行时，lib 目录位于 sys.path。
    from server_kit_client_facts import STATE_LOCK_SECONDS, read_report_state, state_dir_lock
    from server_kit_node_domains import (
        NodeDomainError, load_address_state, load_peers, load_state as load_node_domains, normalize_domain,
    )


VERSION = 1
DEFAULT_CONFIG = Path("/etc/server-kit/home-lan.json")
DEFAULT_PENDING = Path("/var/lib/server-kit-client-report/home-gateways.json")
NAME_PATTERN = re.compile(r"[A-Za-z0-9][A-Za-z0-9_.-]{0,63}\Z")
MAC_PATTERN = re.compile(r"[0-9a-f]{2}(?::[0-9a-f]{2}){5}\Z")
MAC_GROUPS = re.compile(r"[0-9A-Fa-f]{1,2}([:-])[0-9A-Fa-f]{1,2}(?:\1[0-9A-Fa-f]{1,2}){4}\Z")
MAX_NETWORK_NAME = 32
MAX_EXTRA_NAMES = 32
MAX_PROFILE_NAMES = 512
MAX_DISMISSED = 256
MAX_FILE_BYTES = 256 * 1024
# 待确认的上报放多久：一个月没人理就不显示了（客户端下次在家还会再报）。
PENDING_MAX_AGE = 30 * 24 * 3600
EMPTY: dict[str, Any] = {"version": VERSION, "network": None, "addresses": {}, "names": {}, "dismissed": {}}


class HomeLanError(ValueError):
    """登记内容不合格；消息可以原样给管理员看。"""


class StaleError(HomeLanError):
    """面板预览后登记被别处改了。"""


class GatewayReportError(ValueError):
    """客户端报的网关不合格；field 是字段名，原样回给客户端（同 7.2 的 400）。"""

    def __init__(self, field_name: str) -> None:
        super().__init__(field_name)
        self.field = field_name


# ---- 单个值 ----

def normalize_mac(value: object) -> str:
    """补齐成两位、小写、冒号分隔。认 macOS arp 省掉前导零的写法（3:a:5e:0:53:1）、连字符和不分隔的 12 位。"""
    if not isinstance(value, str):
        raise HomeLanError("网关 MAC 必须是文本。")
    text = value.strip()
    if re.fullmatch(r"[0-9A-Fa-f]{12}", text):
        octets = [text[index:index + 2] for index in range(0, 12, 2)]
    elif MAC_GROUPS.fullmatch(text):
        octets = re.split(r"[:-]", text)
    else:
        raise HomeLanError("网关 MAC 格式不对，应当像 00:00:5e:00:53:01。")
    octets = [octet.lower().zfill(2) for octet in octets]
    if int(octets[0], 16) & 1 or octets == ["00"] * 6:
        raise HomeLanError("网关 MAC 不能是组播、广播或全零地址。")
    return ":".join(octets)


def _network_name(value: object) -> str:
    if not isinstance(value, str):
        raise HomeLanError("网络名称必须是文本。")
    text = value.strip()
    if not 1 <= len(text) <= MAX_NETWORK_NAME or not text.isprintable():
        raise HomeLanError(f"网络名称要 1–{MAX_NETWORK_NAME} 个字，不能有控制字符。")
    return text


def _exact_domain(value: object, what: str) -> str:
    try:
        domain = normalize_domain(value)
    except NodeDomainError as error:
        raise HomeLanError(f"{what}：{error}") from error
    if domain.startswith("*."):
        raise HomeLanError(f"{what}不能用通配符：hosts 写不了通配符。")
    return domain


def _ipv4(value: object, what: str) -> ipaddress.IPv4Address:
    try:
        address = ipaddress.ip_address(value.strip() if isinstance(value, str) else "")
    except ValueError as error:
        raise HomeLanError(f"{what}不是有效的 IPv4 地址。") from error
    if not isinstance(address, ipaddress.IPv4Address):
        raise HomeLanError(f"{what}要用 IPv4 地址。")
    return address


def _host_in(network: ipaddress.IPv4Network, value: object, what: str) -> str:
    address = _ipv4(value, what)
    if address not in network or address in (network.network_address, network.broadcast_address):
        raise HomeLanError(f"{what} {address} 不在家里网段 {network} 里（或是网段首尾地址）。")
    return str(address)


def _network(value: object) -> dict[str, Any]:
    if not isinstance(value, dict) or set(value) != {"name", "cidr", "gateway", "gateway_mac", "anchor"}:
        raise HomeLanError("家里网络字段不对。")
    try:
        cidr = ipaddress.ip_network(str(value["cidr"]).strip(), strict=True)
    except ValueError as error:
        raise HomeLanError("家里网段格式不对，应当像 192.168.0.0/24（主机位要是 0）。") from error
    if not isinstance(cidr, ipaddress.IPv4Network) or not cidr.is_private or not 16 <= cidr.prefixlen <= 30:
        raise HomeLanError("家里网段要是 /16 到 /30 的 IPv4 私有网段。")
    mac = value["gateway_mac"]
    anchor = value["anchor"]
    if not isinstance(anchor, dict) or set(anchor) != {"name", "port"}:
        raise HomeLanError("锚点字段不对。")
    port = anchor["port"]
    if type(port) is not int or not 1 <= port <= 65535:
        raise HomeLanError("锚点端口要在 1–65535 之间。")
    return {
        "name": _network_name(value["name"]),
        "cidr": str(cidr),
        "gateway": _host_in(cidr, value["gateway"], "网关"),
        "gateway_mac": "" if mac in (None, "") else normalize_mac(mac),
        "anchor": {"name": _exact_domain(anchor["name"], "锚点名字"), "port": port},
    }


# ---- 整份登记 ----

def normalize_config(value: object) -> dict[str, Any]:
    """只看格式和自洽（地址在网段里、名字指向有家里地址的节点）；节点在不在、名字撞没撞要 check_context。"""
    if not isinstance(value, dict) or set(value) != set(EMPTY) or value.get("version") != VERSION:
        raise HomeLanError("在家直连登记的版本或字段不对。")
    raw_addresses, raw_names, raw_dismissed = value["addresses"], value["names"], value["dismissed"]
    if not all(isinstance(item, dict) for item in (raw_addresses, raw_names, raw_dismissed)):
        raise HomeLanError("在家直连登记的字段类型不对。")
    dismissed: dict[str, int] = {}
    if len(raw_dismissed) > MAX_DISMISSED:
        raise HomeLanError("忽略记录太多。")
    for node, stamp in raw_dismissed.items():
        if not isinstance(node, str) or not NAME_PATTERN.fullmatch(node) or type(stamp) is not int or stamp <= 0:
            raise HomeLanError("忽略记录格式不对。")
        dismissed[node] = stamp
    if value["network"] is None:
        if raw_addresses or raw_names:
            raise HomeLanError("没登记家里网络时不能有家里地址或单独登记的名字。")
        return {**EMPTY, "dismissed": dict(sorted(dismissed.items()))}
    network = _network(value["network"])
    cidr = ipaddress.ip_network(network["cidr"])
    addresses: dict[str, str] = {}
    for node, address in raw_addresses.items():
        if not isinstance(node, str) or not NAME_PATTERN.fullmatch(node):
            raise HomeLanError("家里地址里有不合法的节点名。")
        clean = _host_in(cidr, address, f"节点 {node} 的家里地址")
        if clean == network["gateway"]:
            raise HomeLanError(f"节点 {node} 的家里地址和网关相同。")
        if clean in addresses.values():
            raise HomeLanError(f"家里地址 {clean} 填给了两台节点。")
        addresses[node] = clean
    if len(raw_names) > MAX_EXTRA_NAMES:
        raise HomeLanError(f"单独登记的名字最多 {MAX_EXTRA_NAMES} 个。")
    names: dict[str, str] = {}
    for name, node in raw_names.items():
        domain = _exact_domain(name, "单独登记的名字")
        if not isinstance(node, str) or node not in addresses:
            raise HomeLanError(f"{domain} 指向的节点要先填家里地址。")
        if domain in names:
            raise HomeLanError(f"{domain} 登记了两次。")
        names[domain] = node
    return {
        "version": VERSION, "network": network, "addresses": dict(sorted(addresses.items())),
        "names": dict(sorted(names.items())), "dismissed": dict(sorted(dismissed.items())),
    }


@dataclass(frozen=True)
class Context:
    """解析和保存时要对照的现状：AWG 节点（名 → 内网地址）、域名管理的两张表、AWG 网段。"""

    nodes: Mapping[str, str]
    node_domains: Mapping[str, list[str]] = field(default_factory=dict)
    address_domains: Mapping[str, list[str]] = field(default_factory=dict)
    awg_network: str = ""

    def domains_of(self, node: str) -> list[str]:
        """节点的内网域名：域名管理里登记给它的，加上自定义记录里解析到它 AWG 地址的（两种登记法效果一样）。"""
        found = list(self.node_domains.get(node, []))
        address = self.nodes.get(node)
        for domain in self.address_domains.get(address, []) if address else []:
            if domain not in found:
                found.append(domain)
        return found

    def reserved(self) -> dict[str, str]:
        """域名管理里已经登记的名字 → 谁（「节点 X」或 IP）：这些名字出门也被订阅改了解析。"""
        owners = {domain: f"节点 {node}" for node, domains in self.node_domains.items() for domain in domains}
        owners.update({domain: address for address, domains in self.address_domains.items() for domain in domains})
        return owners


def resolve(config: dict[str, Any], context: Context) -> tuple[dict[str, Any] | None, list[str]]:
    """登记 → 档案 home.networks 里的一项；对不上现状的条目跳过并说明。锚点落空时整段不发（客户端当不在家）。"""
    network = config["network"]
    if network is None:
        return None, []
    warnings: list[str] = []
    names: dict[str, str] = {}
    for node, address in config["addresses"].items():
        if node not in context.nodes:
            warnings.append(f"节点 {node} 现在不在启用的 AWG 节点里，它的家里地址这次不下发。")
            continue
        for domain in context.domains_of(node):
            if not domain.startswith("*."):
                names[domain] = address
    reserved = context.reserved()
    for name, node in config["names"].items():
        if name in reserved:
            warnings.append(f"{name} 后来在域名管理里登记给了{reserved[name]}，单独登记的这条不下发。")
        elif node not in context.nodes:
            warnings.append(f"{name} 指向的节点 {node} 现在不在启用的 AWG 节点里，这条不下发。")
        else:
            names[name] = config["addresses"][node]
    anchor = network["anchor"]
    if anchor["name"] not in names:
        warnings.append(f"锚点 {anchor['name']} 不在「在家时改解析的名字」里，档案这次不带在家直连。")
        return None, warnings
    if len(names) > MAX_PROFILE_NAMES:
        warnings.append(f"在家时改解析的名字超过 {MAX_PROFILE_NAMES} 个，档案这次不带在家直连。")
        return None, warnings
    return {
        "name": network["name"], "cidr": network["cidr"], "gateway": network["gateway"],
        "gateway_mac": network["gateway_mac"] or None,
        "anchor": {"host": anchor["name"], "address": names[anchor["name"]], "port": anchor["port"]},
        "names": dict(sorted(names.items())),
    }, warnings


def check_context(config: dict[str, Any], context: Context, known_nodes: Mapping[str, str]) -> None:
    """保存前对照现状：节点要在（启用、停用的都算），名字不能和域名管理撞，网段不能盖住 AWG，锚点要落得到。"""
    network = config["network"]
    if network is None:
        return
    if context.awg_network:
        try:
            awg = ipaddress.ip_network(context.awg_network, strict=False)
        except ValueError:
            awg = None
        if awg is not None and awg.overlaps(ipaddress.ip_network(network["cidr"])):
            raise HomeLanError(f"家里网段 {network['cidr']} 和 AWG 网段 {awg} 重叠。")
    for node in config["addresses"]:
        if node not in known_nodes:
            raise HomeLanError(f"节点 {node} 不是现有的 AWG 节点。")
    reserved = context.reserved()
    for name in config["names"]:
        if name in reserved:
            raise HomeLanError(f"{name} 已在域名管理里登记给了{reserved[name]}，在家跟着它走，不用单独登记。")
    resolved, _ = resolve(config, Context({name: known_nodes[name] for name in config["addresses"]},
                                          context.node_domains, context.address_domains, context.awg_network))
    if resolved is None:
        raise HomeLanError(f"锚点 {network['anchor']['name']} 要是「在家时改解析的名字」里的一个。")


def revision(config: dict[str, Any]) -> str:
    return hashlib.sha256(json.dumps(config, ensure_ascii=False, sort_keys=True, separators=(",", ":"))
                          .encode("utf-8")).hexdigest()


def _read_json(path: Path) -> object:
    with path.open("rb") as handle:
        raw = handle.read(MAX_FILE_BYTES + 1)
    if len(raw) > MAX_FILE_BYTES:
        raise ValueError("文件太大")
    return json.loads(raw)


def load_config(path: Path) -> dict[str, Any]:
    """没有文件就是没登记；读不懂抛 HomeLanError（调用方决定是整页报错还是档案不带这一段）。"""
    try:
        value = _read_json(path)
    except FileNotFoundError:
        return {**EMPTY}
    except (OSError, ValueError, RecursionError) as error:
        raise HomeLanError("在家直连登记读不出来。") from error
    return normalize_config(value)


def atomic_write_json(path: Path, document: object) -> None:
    """先写临时文件再改名（读的人看不到半份），0600。"""
    data = (json.dumps(document, ensure_ascii=False, indent=2) + "\n").encode("utf-8")
    handle, temporary = tempfile.mkstemp(prefix=f".{path.name}.", dir=path.parent)
    try:
        with os.fdopen(handle, "wb") as stream:
            stream.write(data)
            stream.flush()
            os.fsync(stream.fileno())
        os.chmod(temporary, 0o600)
        os.replace(temporary, path)
    except BaseException:
        try:
            os.unlink(temporary)
        except OSError:
            pass
        raise


def delete_node(config: dict[str, Any], node: str) -> dict[str, Any]:
    """删节点时一起清：免得同名的新设备接手旧的家里地址。"""
    if config["network"] is None:
        return {**config, "dismissed": {key: value for key, value in config["dismissed"].items() if key != node}}
    return normalize_config({
        **config,
        "addresses": {key: value for key, value in config["addresses"].items() if key != node},
        "names": {key: value for key, value in config["names"].items() if value != node},
        "dismissed": {key: value for key, value in config["dismissed"].items() if key != node},
    })


# ---- 第一次在家时报上来的网关 MAC（9081 上报口写，管理代理只读）----

def normalize_gateway_report(value: object, config: dict[str, Any]) -> dict[str, str]:
    """客户端报的「这是家里网络」：网络名和网关要对上现登记，MAC 补齐，客户端要核过锚点。"""
    if not isinstance(value, dict):
        raise GatewayReportError("body")
    network = config["network"]
    if network is None or value.get("network") != network["name"]:
        raise GatewayReportError("network")
    try:
        gateway = str(_ipv4(value.get("gateway"), "网关"))
    except HomeLanError:
        raise GatewayReportError("gateway") from None
    if gateway != network["gateway"]:
        raise GatewayReportError("gateway")
    try:
        mac = normalize_mac(value.get("gateway_mac"))
    except HomeLanError:
        raise GatewayReportError("gateway_mac") from None
    if value.get("anchor_verified") is not True:
        raise GatewayReportError("anchor_verified")
    return {"network": network["name"], "gateway": gateway, "gateway_mac": mac}


def _pending_entry(value: object, now: float) -> dict[str, Any] | None:
    if not isinstance(value, dict) or set(value) != {"address", "received_at", "network", "gateway", "gateway_mac"}:
        return None
    try:
        ipaddress.ip_address(str(value["address"]))
        _network_name(value["network"])
        _ipv4(value["gateway"], "网关")
    except (HomeLanError, ValueError):
        return None
    received = value["received_at"]
    if type(received) is not int or not 0 < received <= now + 5:
        return None
    if not isinstance(value["gateway_mac"], str) or not MAC_PATTERN.fullmatch(value["gateway_mac"]):
        return None
    return dict(value)


def read_pending(path: Path, registered: Mapping[str, str | None], now: float | None = None) -> dict[str, dict[str, Any]]:
    """节点名 → 它最近报的那份；名字和内网地址都要和现登记对得上（节点删了、地址给了新设备的不算）。

    文件是上报口写的，这里当不可信输入：读它的是 root，不跟符号链接、不等 FIFO（上报口以专用用户跑，状态目录归它）；
    限大小、逐项核格式，读不懂当没有。
    """
    try:
        raw = read_report_state(path, MAX_FILE_BYTES)
    except OSError:
        return {}
    return _parse_pending(raw, registered, time.time() if now is None else now)


def _parse_pending(raw: bytes, registered: Mapping[str, str | None], now: float) -> dict[str, dict[str, Any]]:
    """读出来的那份：太大、读不懂当没有；逐项核格式，名字和地址要对得上现登记。"""
    try:
        document = json.loads(raw) if len(raw) <= MAX_FILE_BYTES else None
    except (ValueError, RecursionError):
        return {}
    if not isinstance(document, dict) or document.get("schema") != 1 or not isinstance(document.get("nodes"), dict):
        return {}
    result = {}
    for node, entry in document["nodes"].items():
        clean = _pending_entry(entry, now)
        if clean is not None and isinstance(node, str) and registered.get(node) == clean["address"]:
            result[node] = clean
    return result


class PendingGateways:
    """上报口这头：每台节点只留最近一份，整份重写。上报口写，删设备收拾撤；两头都在状态目录的锁里读—改—写（X17）。"""

    def __init__(self, path: Path, clock: Callable[[], float] = time.time) -> None:
        self.path = path
        self.clock = clock
        self.lock_seconds = STATE_LOCK_SECONDS
        self._lock = threading.Lock()

    def put(self, node: str, address: str, report: dict[str, str] | None, received_at: int,
            registered: Mapping[str, str]) -> None:
        """report 为 None 时只是撤掉这台的那份（报的 MAC 已经是登记的了）。写不进去、等不到锁、读盘出错时抛 OSError：
        读错时只写回这一台的话，别台待确认的就丢了（审查二低 3，照 ReportStore）；文件不在当没有、读不懂当没有。"""
        with self._lock, state_dir_lock(self.path.parent, self.lock_seconds, follow_symlinks=True):
            try:
                raw = read_report_state(self.path, MAX_FILE_BYTES)
            except FileNotFoundError:
                raw = b"{}"
            current = _parse_pending(raw, {name: address for address, name in registered.items()}, self.clock())
            current.pop(node, None)
            if report is not None:
                current[node] = {"address": address, "received_at": received_at, **report}
            elif not self.path.exists():
                return
            atomic_write_json(self.path, {"schema": 1, "nodes": dict(sorted(current.items()))})


# ---- 给面板的现状（命令 status）----

def awg_network(path: Path) -> str:
    """manager.conf 里的 AWG_SUBNET_CIDR；读不到就不查重叠（root 执行时还会再查）。"""
    try:
        for line in path.read_text(encoding="utf-8").splitlines():
            match = re.fullmatch(r"\s*AWG_SUBNET_CIDR=['\"]?([0-9./]+)['\"]?\s*", line)
            if match:
                return match.group(1)
    except OSError:
        pass
    return ""


def pending_view(config: dict[str, Any], pending: Mapping[str, dict[str, Any]], now: float) -> list[dict[str, Any]]:
    """面板上要管理员处理的：对得上现登记的网络和网关、MAC 和登记的不同、没被忽略、一个月内的。"""
    network = config["network"]
    if network is None:
        return []
    shown = []
    for node, entry in sorted(pending.items()):
        if (
            entry["network"] != network["name"] or entry["gateway"] != network["gateway"]
            or entry["gateway_mac"] == network["gateway_mac"]
            or entry["received_at"] <= config["dismissed"].get(node, 0)
            or entry["received_at"] < now - PENDING_MAX_AGE
        ):
            continue
        shown.append({"node": node, **entry, "previous_mac": network["gateway_mac"]})
    return shown


@dataclass(frozen=True)
class Paths:
    config: Path = DEFAULT_CONFIG
    pending: Path = DEFAULT_PENDING
    active: Path = Path("/etc/amneziawg/peers.tsv")
    disabled: Path = Path("/etc/amneziawg/peers.disabled.tsv")
    node_domains: Path = Path("/etc/server-kit/node-domains.json")
    awg_state: Path = Path("/etc/amneziawg/manager.conf")

    def context(self) -> tuple[Context, dict[str, str]]:
        """(解析用的现状〔只算启用的节点，和订阅一致〕, 保存时认的节点〔启用、停用都算〕)。"""
        active = load_peers(self.active)
        known = load_peers(self.active, self.disabled)
        return Context(active, load_node_domains(self.node_domains), load_address_state(self.node_domains),
                       awg_network(self.awg_state)), known


def status(paths: Paths, now: float | None = None) -> dict[str, Any]:
    now = time.time() if now is None else now
    error = ""
    try:
        config = load_config(paths.config)
    except HomeLanError as failure:
        config, error = {**EMPTY}, str(failure)
    context, known = paths.context()
    resolved, warnings = resolve(config, context)
    nodes = []
    for name, address in sorted(known.items()):
        domains = Context(known, context.node_domains, context.address_domains).domains_of(name)
        nodes.append({
            "name": name, "address": address, "active": name in context.nodes,
            "home_address": config["addresses"].get(name, ""),
            "domains": [item for item in domains if not item.startswith("*.")],
            "wildcards": [item for item in domains if item.startswith("*.")],
        })
    return {
        "schema_version": 1, "error": error, "revision": revision(config), "config": config,
        "network_writes": os.environ.get("SERVER_KIT_NETWORK_WRITES") == "1",
        "awg_network": context.awg_network, "nodes": nodes,
        "address_domains": {address: list(domains) for address, domains in context.address_domains.items()},
        "resolved": resolved, "warnings": warnings,
        "pending": pending_view(config, read_pending(paths.pending, known, now), now), "now": int(now),
    }


def set_config(paths: Paths, request: object) -> dict[str, Any]:
    """整份换：revision 要和现在的一致（面板看到的就是现在的），校验过才写。"""
    if not isinstance(request, dict) or set(request) != {"revision", "config"}:
        raise HomeLanError("请求格式不对。")
    current = load_config(paths.config)
    if request["revision"] != revision(current):
        raise StaleError("在家直连登记已经被别处改过，请刷新后重试。")
    target = normalize_config(request["config"])
    context, known = paths.context()
    check_context(target, context, known)
    before, _ = resolve(current, context)
    after, warnings = resolve(target, context)
    paths.config.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
    atomic_write_json(paths.config, target)
    return {"schema_version": 1, "revision": revision(target), "profile_changed": before != after,
            "warnings": warnings}



def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="在家直连登记（设计 6.7）")
    commands = parser.add_subparsers(dest="command", required=True)
    for command in ("status", "set", "delete-node"):
        sub = commands.add_parser(command)
        sub.add_argument("--config", type=Path, default=DEFAULT_CONFIG)
        if command == "delete-node":
            sub.add_argument("--name", required=True)
            continue
        sub.add_argument("--pending", type=Path, default=DEFAULT_PENDING)
        sub.add_argument("--active", type=Path, default=Paths.active)
        sub.add_argument("--disabled", type=Path, default=Paths.disabled)
        sub.add_argument("--node-domains", type=Path, default=Paths.node_domains)
        sub.add_argument("--awg-state", type=Path, default=Paths.awg_state)
    args = parser.parse_args(argv)
    try:
        if args.command == "delete-node":
            config = load_config(args.config)
            if args.config.exists():
                atomic_write_json(args.config, delete_node(config, args.name))
            return 0
        paths = Paths(args.config, args.pending, args.active, args.disabled, args.node_domains, args.awg_state)
        if args.command == "status":
            result = status(paths)
        else:
            result = set_config(paths, json.loads(sys.stdin.read(MAX_FILE_BYTES + 1)))
    except StaleError as error:
        print(f"HOME_LAN_ERROR:facts_changed:{error}", file=sys.stderr)
        return 1
    except (HomeLanError, NodeDomainError) as error:
        print(f"HOME_LAN_ERROR:invalid_params:{error}", file=sys.stderr)
        return 1
    except (ValueError, RecursionError):
        print("HOME_LAN_ERROR:invalid_params:请求不是有效的 JSON。", file=sys.stderr)
        return 1
    json.dump(result, sys.stdout, ensure_ascii=False)
    print()
    return 0


if __name__ == "__main__":
    sys.exit(main())
