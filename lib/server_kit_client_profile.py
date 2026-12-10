#!/usr/bin/env python3
"""MoonSage 客户端档案：每个 AWG 节点一份不含私钥的 JSON（docs/client/客户端设计.md 7.1）。

档案和这个节点的 Clash 订阅挂在同一个前门令牌下，文件名 moonsage-<节点>.json。这里只拼档案、按白名单核对，
数据各从自己的事实来：AWG 部分是新节点向导用的同一份登记上下文（amneziawg-setup.sh enrollment-context），
TCP 线路来自 server_kit_wstunnel.client_profile_tcp，虚拟网卡参数来自 server_kit_client_tun，
在家直连（home 段，只在面板登记了家里网络时才有）来自 server_kit_home_lan.resolve。
私钥只在设备上生成，预共享密钥只在服务端的凭据表里；这两样从不经过这里。
"""

from __future__ import annotations

import base64
import binascii
import ipaddress
import json
import re
from urllib.parse import urlsplit
from typing import Any

try:
    from .server_kit_client_tun import profile_tun
    from .server_kit_home_lan import MAC_PATTERN, MAX_PROFILE_NAMES
    from .server_kit_node_domains import NodeDomainError, normalize_domain
    from .server_kit_subscription_rules import PROFILE_DOH_PRESETS, SubscriptionRulesError, normalize_profile_doh
except ImportError:  # 作为独立脚本运行时，lib 目录位于 sys.path。
    from server_kit_client_tun import profile_tun
    from server_kit_home_lan import MAC_PATTERN, MAX_PROFILE_NAMES
    from server_kit_node_domains import NodeDomainError, normalize_domain
    from server_kit_subscription_rules import PROFILE_DOH_PRESETS, SubscriptionRulesError, normalize_profile_doh


SCHEMA_VERSION = 1
CONTENT_TYPE = "application/json; charset=utf-8"
NAME_PATTERN = re.compile(r"[A-Za-z0-9][A-Za-z0-9_.-]{0,63}\Z")
KEY_PATTERN = re.compile(r"[A-Za-z0-9+/]{43}=\Z")
PATH_PREFIX_PATTERN = re.compile(r"[0-9a-f]{32}\Z")
SHA256_PATTERN = re.compile(r"[0-9a-f]{64}\Z")
PLATFORM_PATTERN = re.compile(r"(linux|darwin|windows)-(amd64|arm64)\Z")
ENDPOINT_PROFILES = ("main", "backup1", "backup2")
# 登记上下文里混淆参数的写法 → 档案里的写法。
OBFUSCATION_KEYS = {"Jc": "jc", "Jmin": "jmin", "Jmax": "jmax", "S1": "s1", "S2": "s2", "S3": "s3", "S4": "s4",
                    "H1": "h1", "H2": "h2", "H3": "h3", "H4": "h4", "I1": "i1"}
OBFUSCATION_INTS = frozenset({"jc", "jmin", "jmax", "s1", "s2", "s3", "s4"})
# 线路上报口（设计 7.2、11 节第 2 问，主会话 11-16 定 TCP 9081）：客户端经隧道上报给 VPS 的内网地址。
# AWG 权限表给所有节点放行它（lib/awg_rules.py 的 render_nft）；服务由 Z6 起，主防火墙那层等 Z6 登记监听再放。
REPORT_PORT = 9081
REPORT_PATH = "/client/v1/report"
# 第一次在家时客户端经隧道报网关 MAC（设计 6.7、7.6），和线路上报同一个口。
HOME_GATEWAY_PATH = "/client/v1/home/gateway"
FIELDS = frozenset({"schema", "node", "awg", "tcp", "probe", "tun", "doh", "report", "hosts"})
OPTIONAL_FIELDS = frozenset({"home", "clash_subscription", "profile_url", "panel_url"})
HOME_NETWORK_FIELDS = frozenset({"name", "cidr", "gateway", "gateway_mac", "anchor", "names"})
# hosts 里的名字：精确域名（*.x、+.x 这种通配 hosts 文件表达不了，只有带 Clash 的设备解析得到，不放）
HOST_LABEL = re.compile(r"[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\Z")
MAX_HOSTS = 512


class ProfileError(ValueError):
    """档案的某样事实缺失或不合法：宁可不发，不发一份错的。"""


def download_name(node: str) -> str:
    if not NAME_PATTERN.fullmatch(node):
        raise ProfileError("节点名称无效")
    return f"moonsage-{node}.json"


def _public_key(value: object) -> str:
    if not isinstance(value, str) or not KEY_PATTERN.fullmatch(value):
        raise ProfileError("服务端公钥格式无效")
    try:
        if len(base64.b64decode(value, validate=True)) != 32:
            raise ProfileError("服务端公钥长度无效")
    except (ValueError, binascii.Error) as error:
        raise ProfileError("服务端公钥编码无效") from error
    return value


def _host(value: object) -> str:
    if not isinstance(value, str) or not value or len(value) > 253 or any(
            character.isspace() or not character.isprintable() or character in "/@[]" for character in value):
        raise ProfileError("AWG 入口地址无效")
    return value


def _port(value: object) -> int:
    if not isinstance(value, int) or isinstance(value, bool) or not 1 <= value <= 65535:
        raise ProfileError("端口无效")
    return value


def awg_section(context: dict[str, Any], address: str) -> dict[str, Any]:
    """只挑客户端连 AWG 要的几样；上下文里别的东西（建议地址之类）不进档案。"""
    if not isinstance(context, dict) or context.get("schema_version") != 1:
        raise ProfileError("AWG 登记上下文版本无效")
    try:
        network = ipaddress.ip_network(str(context.get("network", "")), strict=False)
        node_address = ipaddress.ip_address(address)
    except ValueError as error:
        raise ProfileError("AWG 网段或节点地址无效") from error
    if node_address not in network:
        raise ProfileError("节点地址不在 AWG 网段里")
    mtu = context.get("mtu")
    if not isinstance(mtu, int) or isinstance(mtu, bool) or not 1180 <= mtu <= 1420:
        raise ProfileError("AWG MTU 无效")
    raw_endpoints = context.get("endpoints")
    if not isinstance(raw_endpoints, list) or not raw_endpoints:
        raise ProfileError("AWG 入口缺失")
    endpoints = []
    for item in raw_endpoints:
        if not isinstance(item, dict) or item.get("profile") not in ENDPOINT_PROFILES:
            raise ProfileError("AWG 入口无效")
        endpoints.append({"profile": item["profile"], "host": _host(item.get("host")), "port": _port(item.get("port"))})
    if endpoints[0]["profile"] != "main" or len({item["profile"] for item in endpoints}) != len(endpoints):
        raise ProfileError("AWG 入口顺序无效")
    raw_obfuscation = context.get("obfuscation")
    if not isinstance(raw_obfuscation, dict) or set(raw_obfuscation) != set(OBFUSCATION_KEYS):
        raise ProfileError("AWG 混淆参数不全")
    obfuscation: dict[str, Any] = {}
    for source, target in OBFUSCATION_KEYS.items():
        value = raw_obfuscation[source]
        if target in OBFUSCATION_INTS:
            if not isinstance(value, int) or isinstance(value, bool) or value < 0:
                raise ProfileError("AWG 混淆参数无效")
        elif not isinstance(value, str) or len(value) > 2048 or not value.isprintable():
            raise ProfileError("AWG 混淆参数无效")
        obfuscation[target] = value
    return {
        "address": f"{node_address}/{node_address.max_prefixlen}",
        "server_public_key": _public_key(context.get("server_public_key")),
        "allowed_ips": [str(network)],
        "mtu": mtu,
        "obfuscation": obfuscation,
        "endpoints": endpoints,
    }


def _exact_host(name: object) -> bool:
    if not isinstance(name, str) or not 1 <= len(name) <= 253:
        return False
    labels = name.split(".")
    return len(labels) >= 2 and all(HOST_LABEL.fullmatch(label) for label in labels)


def _host_address(value: object) -> bool:
    if not isinstance(value, str):
        return False
    try:
        return str(ipaddress.ip_address(value)) == value
    except ValueError:
        return False


def profile_hosts(mappings: dict[str, str]) -> dict[str, str]:
    """档案的 hosts：订阅注入的那份映射（server_kit_node_domains.host_mappings）里的精确名字，按名字排好。
    没有 Clash 的设备（Linux、NAS）由 moonsaged 写进 /etc/hosts 里自己那一段（设计 7.1、8.1）。"""
    return {name: mappings[name] for name in sorted(mappings) if _exact_host(name) and _host_address(mappings[name])}


def build_profile(
    *, node: str, address: str, context: dict[str, Any], tcp: dict[str, Any] | None,
    vps_ipv4: str, subscription_url: str | None = None, profile_url: str | None = None,
    hosts: dict[str, str] | None = None, home: dict[str, Any] | None = None,
    panel_url: str | None = None, doh: list[str] | None = None,
) -> dict[str, Any]:
    """profile_url 是这份档案自己的正常地址（订阅令牌下的 moonsage-<节点>.json）：一次性档案里也写它，
    App 取到以后一律从这里刷新（设计 7.4 第 6 步）。hosts 是订阅注入的内网域名映射，档案里只留精确名字；
    没有映射时给空表 {}（客户端照空表清掉 hosts 里自己那一段），不省略这一项。

    home 是 server_kit_home_lan.resolve 解析出的家里网络（None 表示没登记或这次不下发）。"""
    download_name(node)
    server_ip = context.get("server_ip") if isinstance(context, dict) else None
    try:
        probe_target = str(ipaddress.ip_address(str(server_ip)))
    except ValueError as error:
        raise ProfileError("AWG 服务端地址无效") from error
    profile = {
        "schema": SCHEMA_VERSION,
        "node": node,
        "awg": awg_section(context, address),
        "tcp": tcp,
        "probe": {"target": probe_target, "mode": "auto"},
        "tun": profile_tun(vps_ipv4, str(context["network"])),  # 网段上一行 awg_section 核过
        "doh": list(PROFILE_DOH_PRESETS["domestic"]) if doh is None else doh,
        "report": f"http://{probe_target}:{REPORT_PORT}{REPORT_PATH}",
        "hosts": profile_hosts(hosts or {}),
    }
    for key, value in (("clash_subscription", subscription_url), ("profile_url", profile_url), ("panel_url", panel_url)):
        if value is not None:
            profile[key] = value
    if home is not None:
        profile["home"] = {"networks": [home], "register": f"http://{probe_target}:{REPORT_PORT}{HOME_GATEWAY_PATH}"}
    validate_profile(profile)
    return profile


def render(profile: dict[str, Any]) -> bytes:
    validate_profile(profile)
    return (json.dumps(profile, ensure_ascii=False, indent=2) + "\n").encode("utf-8")


# ------------------------------------------------------------------ 白名单
# 档案里能出现的键和类型，一层一层写死：多出一个键、类型不对，整份不发。

def _https_url(value: object) -> bool:
    if not isinstance(value, str) or not value.startswith("https://") or len(value) > 2048 or any(
        char.isspace() or not char.isprintable() or char in "\\?#" for char in value
    ):
        return False
    try:
        url = urlsplit(value)
        return bool(url.hostname and url.username is None and url.port != 0 and url.path.startswith("/"))
    except ValueError:
        return False


def _panel_ok(value: object, allowed_ips: list[str]) -> bool:
    if not isinstance(value, str) or len(value) > 2048 or not value.isprintable():
        return False
    try:
        url = urlsplit(value)
        if (url.scheme not in {"http", "https"} or url.username is not None or not url.port
                or url.path or "?" in value or "#" in value or any(char.isspace() for char in value)):
            return False
        address = ipaddress.IPv4Address(url.hostname)
        return any(address in ipaddress.ip_network(net) for net in allowed_ips)
    except ValueError:
        return False


def _tcp_ok(value: object) -> bool:
    if value is None:
        return True
    if not isinstance(value, dict) or set(value) != {"url", "path_prefix", "remote", "wstunnel"}:
        return False
    wstunnel = value["wstunnel"]
    return (
        isinstance(value["url"], str) and re.fullmatch(r"wss?://[A-Za-z0-9.-]+:[0-9]{1,5}", value["url"]) is not None
        and isinstance(value["path_prefix"], str) and PATH_PREFIX_PATTERN.fullmatch(value["path_prefix"]) is not None
        and isinstance(value["remote"], str) and re.fullmatch(r"[0-9.]+:[0-9]{1,5}", value["remote"]) is not None
        and isinstance(wstunnel, dict) and set(wstunnel) == {"version", "sha256"}
        and isinstance(wstunnel["version"], str) and re.fullmatch(r"[0-9]+\.[0-9]+\.[0-9]+", wstunnel["version"]) is not None
        and isinstance(wstunnel["sha256"], dict) and all(
            isinstance(platform, str) and PLATFORM_PATTERN.fullmatch(platform) and isinstance(digest, str)
            and SHA256_PATTERN.fullmatch(digest) for platform, digest in wstunnel["sha256"].items())
    )


def _tun_ok(value: object) -> bool:
    if not isinstance(value, dict) or value.get("enable") is not True:
        return False
    for key, item in value.items():
        if not isinstance(key, str) or not re.fullmatch(r"[a-z][a-z-]{0,40}", key):
            return False
        if isinstance(item, list):
            if not all(isinstance(entry, str) and len(entry) <= 64 and entry.isprintable() for entry in item):
                return False
        elif not isinstance(item, (bool, int, str)) or isinstance(item, str) and (len(item) > 64 or not item.isprintable()):
            return False
    return True


def _ipv4_in(value: object, network: ipaddress.IPv4Network) -> bool:
    try:
        address = ipaddress.ip_address(value) if isinstance(value, str) else None
    except ValueError:
        return False
    return isinstance(address, ipaddress.IPv4Address) and address in network and str(address) == value


def _exact_name(value: object) -> bool:
    try:
        return isinstance(value, str) and not value.startswith("*.") and normalize_domain(value) == value
    except NodeDomainError:
        return False


def _home_network_ok(value: object) -> bool:
    if not isinstance(value, dict) or set(value) != HOME_NETWORK_FIELDS:
        return False
    try:
        network = ipaddress.ip_network(value["cidr"], strict=True) if isinstance(value["cidr"], str) else None
    except ValueError:
        return False
    if not isinstance(network, ipaddress.IPv4Network) or str(network) != value["cidr"]:
        return False
    names, anchor, mac = value["names"], value["anchor"], value["gateway_mac"]
    return (
        isinstance(value["name"], str) and 1 <= len(value["name"]) <= 32 and value["name"].isprintable()
        and _ipv4_in(value["gateway"], network)
        and (mac is None or isinstance(mac, str) and MAC_PATTERN.fullmatch(mac) is not None)
        and isinstance(names, dict) and 1 <= len(names) <= MAX_PROFILE_NAMES
        and all(_exact_name(name) and _ipv4_in(address, network) for name, address in names.items())
        and isinstance(anchor, dict) and set(anchor) == {"host", "address", "port"}
        and names.get(anchor["host"]) == anchor["address"]
        and type(anchor["port"]) is int and 1 <= anchor["port"] <= 65535
    )


def _home_ok(value: object, target: str) -> bool:
    return (
        isinstance(value, dict) and set(value) == {"networks", "register"}
        and value["register"] == f"http://{target}:{REPORT_PORT}{HOME_GATEWAY_PATH}"
        and isinstance(value["networks"], list) and len(value["networks"]) == 1
        and all(_home_network_ok(item) for item in value["networks"])
    )


def validate_profile(profile: object) -> None:
    if not isinstance(profile, dict) or set(profile) - OPTIONAL_FIELDS != FIELDS:
        raise ProfileError("档案字段不在白名单里")
    awg = profile["awg"]
    ok = (
        profile["schema"] == SCHEMA_VERSION
        and isinstance(profile["node"], str) and NAME_PATTERN.fullmatch(profile["node"]) is not None
        and isinstance(awg, dict)
        and set(awg) == {"address", "server_public_key", "allowed_ips", "mtu", "obfuscation", "endpoints"}
        and isinstance(awg["address"], str) and isinstance(awg["server_public_key"], str)
        and isinstance(awg["allowed_ips"], list) and all(isinstance(item, str) for item in awg["allowed_ips"])
        and isinstance(awg["mtu"], int)
        and isinstance(awg["obfuscation"], dict) and set(awg["obfuscation"]) == set(OBFUSCATION_KEYS.values())
        and isinstance(awg["endpoints"], list) and all(
            isinstance(item, dict) and set(item) == {"profile", "host", "port"} for item in awg["endpoints"])
        and _tcp_ok(profile["tcp"])
        and isinstance(profile["probe"], dict) and set(profile["probe"]) == {"target", "mode"}
        and profile["probe"]["mode"] == "auto" and isinstance(profile["probe"]["target"], str)
        and _tun_ok(profile["tun"])
        and ("clash_subscription" not in profile or _https_url(profile["clash_subscription"]))
        and ("profile_url" not in profile or (_https_url(profile["profile_url"])
             and profile["profile_url"].endswith(f"/moonsage-{profile['node']}.json")))
        and ("panel_url" not in profile or _panel_ok(profile["panel_url"], awg["allowed_ips"]))
        and profile["report"] == f"http://{profile['probe']['target']}:{REPORT_PORT}{REPORT_PATH}"
        and isinstance(profile["hosts"], dict) and len(profile["hosts"]) <= MAX_HOSTS
        and all(_exact_host(name) and _host_address(value) for name, value in profile["hosts"].items())
        and ("home" not in profile or _home_ok(profile["home"], profile["probe"]["target"]))
    )
    if not ok:
        raise ProfileError("档案内容不在白名单里")
    try:
        if normalize_profile_doh(profile["doh"]) != profile["doh"]:
            raise SubscriptionRulesError("客户端 DoH 地址需要使用规范格式。")
    except SubscriptionRulesError as error:
        raise ProfileError(str(error)) from error
    _public_key(awg["server_public_key"])
