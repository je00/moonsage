#!/usr/bin/env python3
"""Private client DNS, routing and reject preferences.

This file stores no defaults that change normal DNS egress. Publication performs
an additional check against the live profile's protected infrastructure.

Optional rule lists are omitted when empty so the file stays readable by
releases that predate them.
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
from pathlib import Path
from urllib.parse import urlsplit, urlunsplit

MAX_RULES = 128
MAX_BYTES = 256 * 1024
DEFAULT_PATH = Path("/etc/server-kit/subscription-rules.json")
LEGACY_RULE_KINDS = ("direct_rules", "dns_rules", "reject_rules")
RULE_KINDS = (*LEGACY_RULE_KINDS, "route_rules")
REQUIRED_KEYS = frozenset({"version", "direct_rules", "dns_rules"})
OPTIONAL_KEYS = frozenset({"reject_rules", "route_rules", "connection"})
NODE_NAME_PATTERN = re.compile(r"[A-Za-z0-9][A-Za-z0-9_.-]{0,63}")
ROUTE_RESOLVERS = {
    "PROXY": ("8.8.8.8", "1.0.0.1"),
    "MID": ("1.1.1.1",),
    "DIRECT": ("223.5.5.5", "1.12.12.12"),
}
PROFILE_DOH_PRESETS = {
    "domestic": ("https://223.5.5.5/resolve", "https://223.6.6.6/resolve"),
    "international": ("https://1.1.1.1/dns-query", "https://8.8.8.8/resolve"),
}
CLASH_DOH_PRESETS = {
    "domestic": {route: tuple(f"https://{ip}/dns-query" for ip in ips) for route, ips in ROUTE_RESOLVERS.items()},
    "international": {
        "DIRECT": ("https://9.9.9.9/dns-query", "https://149.112.112.112/dns-query"),
        "PROXY": ("https://8.8.8.8/dns-query", "https://8.8.4.4/dns-query"),
        "MID": ("https://1.1.1.1/dns-query",),
    },
}
RESERVED_RESOLVER_ROUTES = {
    address: route for route, addresses in ROUTE_RESOLVERS.items() for address in addresses
}


class SubscriptionRulesError(ValueError):
    pass


def normalize_profile_doh(value: object) -> list[str]:
    if not isinstance(value, list) or not 1 <= len(value) <= 4:
        raise SubscriptionRulesError("客户端 DoH 需要 1 至 4 个 IPv4 HTTPS JSON 查询地址。")
    result = []
    for entry in value:
        server = normalize_server(entry, "DIRECT", reserved_routes={})
        if not server.startswith("https://") or ipaddress.ip_address(resolver_address(server)).version != 4:
            raise SubscriptionRulesError("客户端 DoH 需要 IPv4 字面量 HTTPS 地址和查询路径。")
        result.append(server)
    if len(set(result)) != len(result):
        raise SubscriptionRulesError("客户端 DoH 地址不能重复。")
    return result


def clash_doh(state: dict | None = None) -> dict:
    connection = (state or {}).get("connection", {})
    return {**CLASH_DOH_PRESETS[connection.get("preset", "domestic")], **connection.get("clash_doh", {})}


def profile_doh(state: dict) -> list[str]:
    connection = state.get("connection", {})
    return list(connection.get("profile_doh", PROFILE_DOH_PRESETS[connection.get("preset", "domestic")]))


def resolver_roles(state: dict) -> dict[str, str]:
    roles = {}
    for route, urls in clash_doh(state).items():
        for url in urls:
            address = resolver_address(url)
            if address in roles and roles[address] != route:
                raise SubscriptionRulesError("订阅中同一 DNS IP 不能使用不同查询路径。")
            roles[address] = route
    return roles


def normalize_stun(value: object) -> list[str]:
    if not isinstance(value, list) or len(value) > 8:
        raise SubscriptionRulesError("STUN 地址最多 8 个。")
    endpoints = []
    for entry in value:
        if (not isinstance(entry, str) or len(entry) > 260
                or not re.fullmatch(r"[^\s:/@]+:[0-9]{1,5}", entry)):
            raise SubscriptionRulesError("STUN 地址应为完整域名或公网 IPv4 加端口。")
        host, port_text = entry.rsplit(":", 1)
        port = int(port_text)
        if not 1024 <= port <= 65535:
            raise SubscriptionRulesError("STUN 端口必须为 1024–65535。")
        try:
            address = ipaddress.IPv4Address(host)
        except ValueError:
            if re.fullmatch(r"[0-9.]+", host):
                raise SubscriptionRulesError("STUN IPv4 无效。") from None
            host = normalize_domain(host, "exact")
        else:
            if not address.is_global or address.is_multicast:
                raise SubscriptionRulesError("STUN 需要公网 IPv4。")
        endpoints.append(f"{host}:{port}")
    if len(set(endpoints)) != len(endpoints):
        raise SubscriptionRulesError("STUN 地址不能重复。")
    return endpoints


def _normalize_connection(value: object) -> dict:
    if not isinstance(value, dict) or set(value) - {"preset", "profile_doh", "clash_doh", "stun", "stun_ipv4"}:
        raise SubscriptionRulesError("联网预设格式无效。")
    preset = value.get("preset", "domestic")
    if not isinstance(preset, str) or preset not in PROFILE_DOH_PRESETS:
        raise SubscriptionRulesError("请选择国内跨境或国际通用预设。")
    result = {"preset": preset}
    if "profile_doh" in value:
        result["profile_doh"] = normalize_profile_doh(value["profile_doh"])
    if "clash_doh" in value:
        custom = value["clash_doh"]
        if not isinstance(custom, dict) or set(custom) - set(ROUTE_RESOLVERS):
            raise SubscriptionRulesError("Clash DoH 线路无效。")
        result["clash_doh"] = {}
        for route, values in custom.items():
            if (not isinstance(values, list) or not 1 <= len(values) <= (1 if route == "MID" else 4)):
                raise SubscriptionRulesError("VPS DoH 需要 1 个地址；直连或代理 DoH 需要 1 至 4 个地址。")
            servers = [normalize_server(server, route, reserved_routes={}) for server in values]
            if any(not url.startswith("https://") for url in servers) or len(set(servers)) != len(servers):
                raise SubscriptionRulesError("Clash DoH 地址必须是互不重复的数字 IP HTTPS 查询入口。")
            result["clash_doh"][route] = servers
    if "stun" in value:
        result["stun"] = normalize_stun(value["stun"])
    if "stun_ipv4" in value:
        resolved = normalize_stun(value["stun_ipv4"])
        if "stun" not in value or any(not re.fullmatch(r"[0-9.]+:[0-9]+", item) for item in resolved):
            raise SubscriptionRulesError("STUN 投影需要公网 IPv4 地址。")
        result["stun_ipv4"] = resolved
    return result


def default_config() -> dict:
    return {"version": 1, "direct_rules": [], "dns_rules": [], "reject_rules": []}


def normalize_domain(value: object, match: str) -> str:
    if not isinstance(value, str) or len(value) > 1024:
        raise SubscriptionRulesError("域名格式无效。")
    value = value.strip().rstrip(".")
    if value.startswith(("+.", "*.")):
        if match != "suffix":
            raise SubscriptionRulesError("通配域名请使用“域名及子域名”。")
        value = value[2:]
    try:
        value = value.encode("idna").decode("ascii").lower()
    except UnicodeError:
        raise SubscriptionRulesError("域名格式无效。") from None
    labels = value.split(".")
    if len(value) > 253 or len(labels) < 2 or any(
        not re.fullmatch(r"[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?", label)
        for label in labels
    ):
        raise SubscriptionRulesError("请填写完整域名，不含协议、端口、路径或全匹配表达式。")
    try:
        ipaddress.ip_address(value)
    except ValueError:
        return value
    raise SubscriptionRulesError("IP 地址请使用 CIDR 直连规则，DNS 规则需填写域名。")


def resolver_address(server: str) -> str:
    return str(ipaddress.ip_address(urlsplit(server).hostname if "://" in server else server))


def normalize_server(value: object, route: str, *, reserved_routes=RESERVED_RESOLVER_ROUTES) -> str:
    if not isinstance(value, str) or not value.strip() or len(value) > 512:
        raise SubscriptionRulesError("DNS 服务器格式无效。")
    value = value.strip()
    is_doh = "://" in value
    try:
        if is_doh:
            parsed = urlsplit(value)
            if (parsed.scheme != "https" or not parsed.hostname or parsed.username is not None
                    or parsed.password is not None or parsed.query or parsed.fragment
                    or "?" in value or "#" in value or any(char.isspace() for char in value)
                    or not parsed.path or not parsed.path.startswith("/")
                    or parsed.port == 0 or "\\" in value):
                raise ValueError()
            address = ipaddress.ip_address(parsed.hostname)
            host = f"[{address}]" if address.version == 6 else str(address)
            if parsed.port is not None:
                host += f":{parsed.port}"
            value = urlunsplit(("https", host, parsed.path, "", ""))
        else:
            address = ipaddress.ip_address(value)
            value = str(address)
    except ValueError:
        raise SubscriptionRulesError("DNS 仅支持数字 IP 或以数字 IP 为主机的 HTTPS DoH，不支持域名、认证参数和出站片段。") from None
    if (address.is_unspecified or address.is_loopback or address.is_link_local
            or address.is_multicast or getattr(address, "scope_id", None)
            or getattr(address, "ipv4_mapped", None)):
        raise SubscriptionRulesError("DNS 服务器不能使用本机、链路本地、组播或未指定地址。")
    if route in {"PROXY", "MID"} and (not is_doh or not address.is_global):
        raise SubscriptionRulesError("经代理或 VPS 查询的 DNS 必须使用公网数字 IP HTTPS DoH。")
    reserved = reserved_routes.get(str(address))
    if reserved is not None and reserved != route:
        raise SubscriptionRulesError("该 DNS IP 已用于统一出口或启动解析，不能改为其他线路。")
    return value


def normalize_config(value: object) -> dict:
    if not isinstance(value, dict) or set(value) - {"version", *RULE_KINDS, "connection"}:
        raise SubscriptionRulesError("订阅规则必须是受支持的配置对象。")
    if type(value.get("version", 1)) is not int or value.get("version", 1) != 1:
        raise SubscriptionRulesError("订阅规则版本无效。")
    result = {"version": 1, "direct_rules": [], "dns_rules": [], "reject_rules": []}
    if "connection" in value:
        result["connection"] = _normalize_connection(value["connection"])
    reserved_routes = resolver_roles(result)
    resolver_routes = dict(reserved_routes)
    for kind in LEGACY_RULE_KINDS:
        rules = value.get(kind, [])
        if not isinstance(rules, list) or len(rules) > MAX_RULES:
            raise SubscriptionRulesError("每类规则最多支持 128 条。")
        seen = set()
        for item in rules:
            allowed = {"match", "value", "servers", "route"} if kind == "dns_rules" else {"match", "value"}
            if not isinstance(item, dict) or set(item) != allowed:
                raise SubscriptionRulesError("规则字段不完整或包含不支持的字段。")
            match = item["match"]
            if match not in ("exact", "suffix", "cidr") or (kind == "dns_rules" and match == "cidr"):
                raise SubscriptionRulesError("规则匹配方式无效。")
            if match == "cidr":
                try:
                    if not isinstance(item["value"], str):
                        raise ValueError()
                    network = ipaddress.ip_network(item["value"].strip(), strict=True)
                    if network.prefixlen < (8 if network.version == 4 else 32):
                        raise ValueError()
                    if (getattr(network.network_address, "ipv4_mapped", None)
                            or getattr(network.network_address, "scope_id", None)):
                        raise ValueError()
                    normalized = str(network)
                except ValueError:
                    raise SubscriptionRulesError("请填写 IP 或规范网段 CIDR，IPv4 范围不大于 /8，IPv6 不大于 /32。") from None
            else:
                normalized = normalize_domain(item["value"], match)
            if (match, normalized) in seen:
                raise SubscriptionRulesError("存在重复规则，请合并后重试。")
            seen.add((match, normalized))
            clean = {"match": match, "value": normalized}
            if kind == "dns_rules":
                route = item["route"]
                if route not in ("DIRECT", "PROXY", "MID"):
                    raise SubscriptionRulesError("DNS 路径只能选择代理出口、VPS 或本机直连。")
                servers = item["servers"]
                if not isinstance(servers, list) or not 1 <= len(servers) <= 4:
                    raise SubscriptionRulesError("每条 DNS 规则需要 1 至 4 个服务器。")
                servers = [normalize_server(server, route, reserved_routes=reserved_routes) for server in servers]
                if len(set(servers)) != len(servers):
                    raise SubscriptionRulesError("DNS 服务器不能重复。")
                for server in servers:
                    address = resolver_address(server)
                    if address in resolver_routes and resolver_routes[address] != route:
                        raise SubscriptionRulesError("同一 DNS IP 不能使用不同查询路径。")
                    resolver_routes[address] = route
                clean.update(servers=servers, route=route)
            result[kind].append(clean)
    direct_targets = {(item["match"], item["value"]) for item in result["direct_rules"]}
    if any((item["match"], item["value"]) in direct_targets for item in result["reject_rules"]):
        raise SubscriptionRulesError("同一目标不能既指定直连又拦截，请删掉其中一条。")
    route_rules = _normalize_route_rules(value.get("route_rules", []))
    if route_rules:
        result["route_rules"] = route_rules
    if len(_serialized(result)) > MAX_BYTES:
        raise SubscriptionRulesError("规范化后的订阅规则超过 256 KiB，请减少规则或 DNS 地址长度。")
    return result


def _normalize_route_rules(rules: object) -> list[dict]:
    if not isinstance(rules, list) or len(rules) > MAX_RULES:
        raise SubscriptionRulesError("站点分流最多支持 128 条规则。")
    scopes: dict[tuple[str, str], set[str]] = {}
    result = []
    for item in rules:
        if not isinstance(item, dict) or set(item) != {"match", "value", "route", "nodes"}:
            raise SubscriptionRulesError("站点分流需指定匹配方式、域名、出口和适用节点。")
        match, route, nodes = item["match"], item["route"], item["nodes"]
        if match not in ("exact", "suffix") or not isinstance(route, str) or route not in ROUTE_RESOLVERS:
            raise SubscriptionRulesError("站点分流必须匹配域名，出口只能选择 VPS、直连或代理。")
        domain = normalize_domain(item["value"], match)
        if not isinstance(nodes, list) or any(
            not isinstance(node, str) or not NODE_NAME_PATTERN.fullmatch(node) for node in nodes
        ) or len(set(nodes)) != len(nodes):
            raise SubscriptionRulesError("适用节点清单无效或有重复节点。")
        # A global rule and a node override can deliberately share a scope.
        key = match, domain
        previous = scopes.setdefault(key, set())
        targets = set(nodes) or {""}
        if previous & targets:
            raise SubscriptionRulesError("同一匹配范围的站点分流规则中，适用节点有重叠。")
        previous.update(targets)
        result.append({"match": match, "value": domain, "route": route, "nodes": sorted(nodes)})
    return result


def validate_route_nodes(state: dict, known_nodes: set[str]) -> None:
    if any(node not in known_nodes for item in state.get("route_rules", ()) for node in item["nodes"]):
        raise SubscriptionRulesError("适用节点不存在或已停用，请重新选择。")


def route_rules_for_node(state: dict, node_name: str | None) -> list[dict]:
    applicable = sorted(
        (item for item in state.get("route_rules", ()) if not item["nodes"] or node_name in item["nodes"]),
        key=lambda item: (not item["nodes"], -item["value"].count("."), item["match"] != "exact"),
    )
    effective = []
    for item in applicable:
        domain = item["value"]
        # Drop fully shadowed rules for both traffic and DNS. Otherwise an
        # exact global DNS policy could beat a higher-priority node suffix.
        if any(
            (rule["match"] == "suffix" and (domain == rule["value"] or domain.endswith("." + rule["value"])))
            or (rule["match"] == item["match"] == "exact" and domain == rule["value"])
            for rule in effective
        ):
            continue
        effective.append(item)
    return effective


def dns_policy_key(item: dict) -> str:
    return ("+." if item["match"] == "suffix" else "") + item["value"]


def route_dns_rules(site_rules: list[dict], state: dict | None = None) -> list[dict]:
    resolvers = clash_doh(state)
    return [
        {"match": item["match"], "value": item["value"], "route": item["route"],
         "servers": list(resolvers[item["route"]])}
        for item in site_rules
    ]


def explicit_mid_policies(state: dict, node_name: str | None) -> dict[str, list[str]]:
    site_dns = route_dns_rules(route_rules_for_node(state, node_name), state)
    return {
        dns_policy_key(item): item["servers"]
        for item in [*state["dns_rules"], *site_dns] if item["route"] == "MID"
    }


def _serialized(config: dict) -> bytes:
    # Share the exact budget with normalize/load: pretty printing otherwise
    # allows a valid near-limit request to become an unreadable persisted file.
    config = {key: value for key, value in config.items() if key not in OPTIONAL_KEYS or value}
    return (json.dumps(config, ensure_ascii=False, separators=(",", ":")) + "\n").encode("utf-8")


def load(path: Path) -> dict:
    path = Path(path)
    try:
        with path.open("rb") as source:
            raw = source.read(MAX_BYTES + 1)
    except FileNotFoundError:
        return default_config()
    except OSError:
        raise SubscriptionRulesError("无法读取私有订阅规则。") from None
    if len(raw) > MAX_BYTES:
        raise SubscriptionRulesError("订阅规则文件过大。")
    try:
        value = json.loads(raw)
        if not isinstance(value, dict) or set(value) - OPTIONAL_KEYS != REQUIRED_KEYS:
            raise SubscriptionRulesError("私有订阅规则缺少必要字段，拒绝使用空配置替代。")
        return normalize_config(value)
    except (ValueError, UnicodeError) as error:
        if isinstance(error, SubscriptionRulesError):
            raise
        raise SubscriptionRulesError("私有订阅规则不是有效 JSON。") from None


def atomic_write(path: Path, config: dict) -> None:
    config = normalize_config(config)
    content = _serialized(config)
    path = Path(path)
    path.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
    descriptor, temporary = tempfile.mkstemp(prefix=f".{path.name}.", dir=path.parent)
    try:
        with os.fdopen(descriptor, "wb") as target:
            target.write(content)
            target.flush()
            os.fsync(target.fileno())
        os.chmod(temporary, 0o600)
        os.replace(temporary, path)
        directory = os.open(path.parent, os.O_RDONLY)
        try:
            os.fsync(directory)
        finally:
            os.close(directory)
    finally:
        if os.path.exists(temporary):
            os.unlink(temporary)


def revision(config: dict) -> str:
    content = json.dumps(normalize_config(config), ensure_ascii=False, sort_keys=True, separators=(",", ":"))
    return hashlib.sha256(content.encode("utf-8")).hexdigest()


def overview(path: Path) -> dict:
    config = load(path)
    return {"schema_version": 1, **config, "revision": revision(config)}


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    commands = parser.add_subparsers(dest="command", required=True)
    for name in ("overview", "set"):
        command = commands.add_parser(name)
        command.add_argument("--config", type=Path, default=DEFAULT_PATH)
    args = parser.parse_args()
    try:
        if args.command == "overview":
            response = overview(args.config)
        else:
            raw = sys.stdin.read(MAX_BYTES + 1)
            if len(raw.encode("utf-8")) > MAX_BYTES:
                raise SubscriptionRulesError("订阅规则输入过大。")
            try:
                config = normalize_config(json.loads(raw))
            except json.JSONDecodeError:
                raise SubscriptionRulesError("订阅规则输入不是有效 JSON。") from None
            atomic_write(args.config, config)
            response = {"schema_version": 1, "operation": "set", **config}
        print(json.dumps(response, ensure_ascii=False))
        return 0
    except (SubscriptionRulesError, OSError) as error:
        print(str(error) if isinstance(error, SubscriptionRulesError) else "无法保存私有订阅规则。", file=sys.stderr)
        return 1


if __name__ == "__main__":
    raise SystemExit(main())
