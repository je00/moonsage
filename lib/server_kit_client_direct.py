#!/usr/bin/env python3
"""直连名单（Z13a，设计 7.7；方案 I1、D6、D11、D12）：投影服务这头给每台登记节点算好名单，写进取数文件。

上报口（专用用户）只读取数文件，照对端地址挑出来源那一份回 GET /client/v1/direct；这个模块只在投影服务（root）里用：
它读 /etc 下 root 600 的文件，上报口的进程不许导入它（tests/test_client_facts.py 钉着）。

- 谁和谁：照 lib/awg_rules.py 的 direct_pairs（D11），和 render_nft 读同一份访问策略、同一份启用登记。
  两台都要启用（在 peers.tsv 里）、都握过手（不在 enrollments.json 等首次握手的名单里）、都有能用的公钥。
- 每台最多 16 个，按名字排（大小写不分先后）、截断。截断是各算各的：A 的名单里有 B，B 的名单可能被截掉了 A，
  直连要两头都配上对方，这一对就只是照旧经 VPS（方案 I5）。
- 只给客户端核得过的（client/internal/direct 的 Parse）：地址在 AWG 网段里、不是网段地址、广播地址、VPS；
  名字、地址、公钥都不重复；公钥是规范写法的 base64、32 字节、不全是 0。核不过的那台不进任何名单，不让一台坏数据
  带累整份名单（客户端见了读不懂的名单当成撤）。
- STUN（D6）：默认是 Z12 实测答了的几台，写死 IP、不查 DNS；/etc/server-kit/client-direct.json 能换
  （{"stun": ["IPv4:端口", …]}，最多 8 个）。配置写坏了不连累名单：stun 给空表（不悄悄退回默认，客户端只做
  IPv6 和局域网直连），stun_error 写着原因，投影服务记一行（审查中 2）。
- 算不出来（访问策略、首次握手状态、公钥登记、manager.conf 有不在、读不了、看不懂的）抛 DirectError：取数文件里
  这一节是 null，名单口回 503；不给一份空的，空名单在客户端那头等于撤（方案 I11）。
  访问策略不在也算不出来，不照 render_nft 当空策略（全通）：内核里装着的还是上次的规则，名单却每 2 秒重读文件，
  文件被删、被回滚盖掉时当全通就是多给（审查中 1）。没有首次握手状态 = 没人在等；没有 STUN 配置 = 默认。
- 公钥登记（peer-credentials.tsv）每行「节点名、公钥、PSK、client」：这里只取前两列，PSK 读进来就扔，不进返回值。
"""

from __future__ import annotations

import base64
import binascii
import ipaddress
import json
import re
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Mapping

try:
    from .awg_policy import PolicyError, normalize_policy, parse_peers_text
    from .awg_rules import direct_pairs
    from .awg_enrollment import EnrollmentError, EnrollmentStore
    from .server_kit_public_endpoint import resolve_ipv4s
    from .server_kit_subscription_rules import DEFAULT_PATH as DEFAULT_RULES, SubscriptionRulesError, load, normalize_stun
except ImportError:
    from awg_policy import PolicyError, normalize_policy, parse_peers_text
    from awg_rules import direct_pairs
    from awg_enrollment import EnrollmentError, EnrollmentStore
    from server_kit_public_endpoint import resolve_ipv4s
    from server_kit_subscription_rules import DEFAULT_PATH as DEFAULT_RULES, SubscriptionRulesError, load, normalize_stun

DEFAULT_ACCESS = Path("/etc/server-kit/awg-access.json")
DEFAULT_CREDENTIALS = Path("/etc/amneziawg/peer-credentials.tsv")
DEFAULT_ENROLLMENTS = Path("/etc/amneziawg/enrollments.json")
DEFAULT_AWG_STATE = Path("/etc/amneziawg/manager.conf")
DEFAULT_CONFIG = Path("/etc/server-kit/client-direct.json")
MAX_PEERS = 16       # D12，客户端也核
MAX_STUN = 8         # 客户端 direct.MaxSTUN
MAX_FILE_BYTES = 16 * 1024 * 1024
# Z12 实测（docs/client/实测/结果/z12-真实-*.json）答了的：stun.miwifi.com 两个地址、stun.chat.bilibili.com 一个。
# stun.qq.com（119.91.207.58）在 Z12 的四份结果里都超时，没放。
DEFAULT_STUN = ("111.206.174.2:3478", "111.206.174.3:3478", "106.12.251.193:3478")
KEY_PATTERN = re.compile(r"[A-Za-z0-9+/]{43}=\Z")
STUN_PATTERN = re.compile(r"(\d{1,3}(?:\.\d{1,3}){3}):(\d{1,5})\Z")
PRIVATE_V4 = tuple(ipaddress.ip_network(net) for net in ("10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16"))


class DirectError(ValueError):
    """名单算不出来；原因只进投影服务的日志。"""


@dataclass(frozen=True)
class Sources:
    """名单要读的几份 root 的文件（登记 peers.tsv 由投影服务读好传进来）。"""
    access: Path = DEFAULT_ACCESS
    credentials: Path = DEFAULT_CREDENTIALS
    enrollments: Path = DEFAULT_ENROLLMENTS
    awg_state: Path = DEFAULT_AWG_STATE
    config: Path = DEFAULT_CONFIG
    rules: Path = DEFAULT_RULES


def _read_text(path: Path, what: str) -> str | None:
    """文件不在是 None；读不了、太大、不是 UTF-8 抛 DirectError。"""
    try:
        if path.stat().st_size > MAX_FILE_BYTES:
            raise DirectError(f"{what}太大：{path}")
        return path.read_text(encoding="utf-8")
    except FileNotFoundError:
        return None
    except (OSError, UnicodeError) as error:
        raise DirectError(f"读不了{what} {path}：{type(error).__name__}") from None


def _policy(path: Path) -> dict:
    """生效的访问策略。只有 FileNotFoundError 算不在，不在也不认（不当空策略）；没权限、读不了、看不懂都不认。"""
    text = _read_text(path, "访问策略")
    if text is None:
        raise DirectError(f"访问策略 {path} 不在：不当全通算")
    try:
        value = json.loads(text)
    except (ValueError, RecursionError):
        raise DirectError(f"访问策略 {path} 不是 JSON") from None
    if not isinstance(value, dict):
        raise DirectError(f"访问策略 {path} 顶层不是对象")
    try:
        return normalize_policy(value)
    except PolicyError as error:
        raise DirectError(f"读不了访问策略：{error}") from None


def _pending(path: Path) -> set[str]:
    """等首次握手的节点（awg_enrollment 的状态）；文件不在就是没有。"""
    try:
        return {item["name"] for item in EnrollmentStore(path).overview()["items"]}
    except EnrollmentError as error:
        raise DirectError(f"读不了首次握手状态 {path}：{error}") from None


def _valid_key(value: str) -> bool:
    """规范写法的 base64（解码再编码一字不差：同一把钥匙只有一种写法，比较、去重、发出去都用它）、32 字节、不全是 0。"""
    if not KEY_PATTERN.fullmatch(value):
        return False
    try:
        raw = base64.b64decode(value, validate=True)
    except (binascii.Error, ValueError):
        return False
    return len(raw) == 32 and any(raw) and base64.b64encode(raw).decode("ascii") == value


def _public_keys(path: Path) -> dict[str, str]:
    """节点名 → 公钥。形状不对的行、公钥不能用的、同一个名字出现两次的，那个名字都没有公钥。文件不在算不出来。"""
    text = _read_text(path, "公钥登记")
    if text is None:
        raise DirectError(f"公钥登记 {path} 不在")
    found: dict[str, str | None] = {}
    for line in text.splitlines():
        fields = line.split("\t")
        if len(fields) != 4 or fields[3] != "client":
            continue
        name, key = fields[0], fields[1]
        found[name] = None if name in found or not _valid_key(key) else key
    return {name: key for name, key in found.items() if key is not None}


def _awg_network(path: Path) -> tuple[ipaddress.IPv4Network, ipaddress.IPv4Address]:
    """manager.conf 里的 AWG 网段和 VPS 内网地址（客户端核名单用的是同一对）。"""
    text = _read_text(path, "AWG 设置")
    values: dict[str, str] = {}
    for line in (text or "").splitlines():
        match = re.fullmatch(r"\s*(AWG_SUBNET_CIDR|AWG_SERVER_IP)=['\"]?([^'\"\s]*)['\"]?\s*", line)
        if match:
            values[match.group(1)] = match.group(2)
    try:
        network = ipaddress.IPv4Network(values["AWG_SUBNET_CIDR"], strict=False)
        server = ipaddress.IPv4Address(values["AWG_SERVER_IP"])
    except (KeyError, ValueError):
        raise DirectError(f"{path} 里没有能用的 AWG_SUBNET_CIDR、AWG_SERVER_IP") from None
    return network, server


def _stun_entry(value: object) -> str | None:
    """一个 STUN 地址：IPv4 字面量加端口，不是私网、回环、链路本地、组播、0.0.0.0、广播（客户端照这几条核）。"""
    match = STUN_PATTERN.fullmatch(value) if isinstance(value, str) else None
    if match is None:
        return None
    try:
        address = ipaddress.IPv4Address(match.group(1))
    except ValueError:
        return None
    port = int(match.group(2))
    if (not 1 <= port <= 65535 or str(address) != match.group(1) or address.is_loopback or address.is_link_local
            or address.is_multicast or address.is_unspecified or address == ipaddress.IPv4Address("255.255.255.255")
            or any(address in network for network in PRIVATE_V4)):
        return None
    return value


def load_stun(path: Path) -> list[str]:
    text = _read_text(path, "直连配置")
    if text is None:
        return list(DEFAULT_STUN)
    try:
        document = json.loads(text)
    except (ValueError, RecursionError):
        raise DirectError(f"直连配置 {path} 不是 JSON") from None
    entries = document.get("stun") if isinstance(document, dict) and set(document) == {"stun"} else None
    if not isinstance(entries, list) or len(entries) > MAX_STUN or len(set(map(str, entries))) != len(entries):
        raise DirectError(f"直连配置 {path} 要恰好一项 stun：最多 {MAX_STUN} 个、不重复的「IPv4:端口」")
    result = []
    for entry in entries:
        if _stun_entry(entry):
            result.append(entry)
            continue
        try:
            result.extend(normalize_stun([entry]))
        except SubscriptionRulesError as error:
            raise DirectError(f"直连配置 {path} 里有不能用的 STUN 地址：{entry!r}") from error
    return result


def resolve_stun_entries(entries: list[str]) -> list[str]:
    """管理代理在保存时解析域名，投影进程只读取数字地址。"""
    addresses = []
    for entry in entries:
        host, port = entry.rsplit(":", 1)
        resolved = [host] if _stun_entry(entry) else resolve_ipv4s(host)[0]
        found = []
        for address in resolved:
            ipv4 = ipaddress.IPv4Address(address)
            if ipv4.is_global and not ipv4.is_multicast:
                found.append(f"{ipv4}:{port}")
        if not found:
            raise SubscriptionRulesError(f"STUN 地址 {host} 没有可用的公网 IPv4。")
        addresses.extend(found)
    return list(dict.fromkeys(addresses))[:MAX_STUN]


def projected_stun(sources: Sources) -> list[str]:
    connection = load(sources.rules).get("connection", {})
    if "stun" in connection:
        if "stun_ipv4" in connection:
            return connection["stun_ipv4"]
        values = connection["stun"]
    else:
        values = load_stun(sources.config)
    if any(_stun_entry(entry) is None for entry in values):
        raise DirectError(f"直连配置 {sources.config} 的 STUN 域名需要先在管理面板保存并解析。")
    return values


def build(peers_text: str, registry: Mapping[str, str], sources: Sources) -> dict[str, Any]:
    """{"stun": [...], "stun_error": None 或原因, "nodes": {节点名: [{"name", "address", "public_key"}, ...]}}，
    每台登记节点一份（可能是空的）。

    registry 是投影服务解析好的登记（地址 → 节点名，认身份用的那份）；peers_text 是同一份 peers.tsv 的原文，
    照 render_nft 的读法再解析一遍给 D11 用。两边地址对得上的节点才算。
    """
    enabled = parse_peers_text(peers_text)
    pairs = direct_pairs(_policy(sources.access), enabled)
    pending = _pending(sources.enrollments)
    keys = _public_keys(sources.credentials)
    network, server = _awg_network(sources.awg_state)
    try:
        stun, stun_error = projected_stun(sources), None
    except (DirectError, SubscriptionRulesError) as error:
        stun, stun_error = [], str(error)

    def usable(name: str, address: str) -> bool:
        try:
            ip = ipaddress.IPv4Address(address)
        except ValueError:
            return False
        return (enabled.get(name) == address and name not in pending and name in keys and ip in network
                and ip not in (network.network_address, network.broadcast_address, server))

    eligible = {name: address for address, name in registry.items() if usable(name, address)}
    holders: dict[str, int] = {}
    for name in eligible:
        holders[keys[name]] = holders.get(keys[name], 0) + 1
    eligible = {name: address for name, address in eligible.items() if holders[keys[name]] == 1}
    nodes: dict[str, list[dict[str, str]]] = {}
    for name in sorted(registry.values(), key=lambda item: (item.lower(), item)):
        peers = sorted((other for other in eligible if other != name and frozenset((name, other)) in pairs),
                       key=lambda item: (item.lower(), item)) if name in eligible else []
        nodes[name] = [{"name": other, "address": eligible[other], "public_key": keys[other]}
                       for other in peers[:MAX_PEERS]]
    return {"stun": stun, "stun_error": stun_error, "nodes": nodes}
