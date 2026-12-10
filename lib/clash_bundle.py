#!/usr/bin/env python3
"""从同一 Clash 骨架生成 AWG 和受限 VLESS 的个性化订阅。"""

from __future__ import annotations

import argparse
import copy
import hashlib
import io
import ipaddress
import json
import os
import re
import secrets
import shlex
import sys
import urllib.parse
from pathlib import Path

try:
    from . import server_kit_pydeps
except ImportError:
    import server_kit_pydeps

from ruamel.yaml import YAML
from ruamel.yaml.comments import CommentedMap, CommentedSeq
from ruamel.yaml.util import load_yaml_guess_indent

try:
    from .server_kit_public_endpoint import PublicIPv4Error, load as load_public_endpoint, resolve_public_ipv4
    from .server_kit_subscription_rules import (
        SubscriptionRulesError, clash_doh, resolver_roles as configured_resolver_roles,
        dns_policy_key, explicit_mid_policies, route_dns_rules, route_rules_for_node, validate_route_nodes,
        load as load_subscription_rules, normalize_config as normalize_subscription_rules,
        normalize_domain as normalize_rule_domain, resolver_address,
    )
except ImportError:
    from server_kit_public_endpoint import PublicIPv4Error, load as load_public_endpoint, resolve_public_ipv4
    from server_kit_subscription_rules import (
        SubscriptionRulesError, clash_doh, resolver_roles as configured_resolver_roles,
        dns_policy_key, explicit_mid_policies, route_dns_rules, route_rules_for_node, validate_route_nodes,
        load as load_subscription_rules, normalize_config as normalize_subscription_rules,
        normalize_domain as normalize_rule_domain, resolver_address,
    )

try:
    from .server_kit_node_domains import (
        NodeDomainError, host_mappings as node_host_mappings, load_address_state,
        load_state as load_node_domain_state,
    )
except ImportError:  # 直接执行脚本时 lib 目录本身位于模块搜索路径
    from server_kit_node_domains import (
        NodeDomainError, host_mappings as node_host_mappings, load_address_state,
        load_state as load_node_domain_state,
    )

try:
    from .server_kit_mid_identity import MID_ENDPOINT
    from .server_kit_relay import mid_identity_secret, mid_subscription_uuid, subscription_node, vless_subscription_nodes
    from .server_kit_relay_config import RelayError, load_config as load_relay_config
    from .server_kit_relay_dns import effective_dns_exit_ids, render_exit_dns_workers
except ImportError:
    from server_kit_mid_identity import MID_ENDPOINT
    from server_kit_relay import mid_identity_secret, mid_subscription_uuid, subscription_node, vless_subscription_nodes
    from server_kit_relay_config import RelayError, load_config as load_relay_config
    from server_kit_relay_dns import effective_dns_exit_ids, render_exit_dns_workers

try:
    from .server_kit_profile_publication import path_component, publish_profiles
    from .server_kit_publication_state import validate_file_port
except ImportError:
    from server_kit_profile_publication import path_component, publish_profiles
    from server_kit_publication_state import validate_file_port

try:
    from .clash_airport_projection import apply_clean_projection
    from .stash_bootstrap import apply_stash_bootstrap
    from .server_kit_publication_state import PublicationStateError, load as load_publication_state
    from .server_kit_proxy_resources import (
        ProxyResourceError, normalized_config as load_proxy_inputs, selected_exit_ids,
    )
except ImportError:
    from clash_airport_projection import apply_clean_projection
    from stash_bootstrap import apply_stash_bootstrap
    from server_kit_publication_state import PublicationStateError, load as load_publication_state
    from server_kit_proxy_resources import (
        ProxyResourceError, normalized_config as load_proxy_inputs, selected_exit_ids,
    )


NAME_PATTERN = re.compile(r"^[A-Za-z0-9][A-Za-z0-9_.-]{0,63}$")
TOKEN_PATTERN = re.compile(r"^[0-9a-f]{64}$")
STASH_DISABLED_RULE_PROVIDERS = {
    "reject",
    "proxy",
    "direct",
    "gfw",
    "tld-not-cn",
}
# MID 的 VLESS 入口 MID_ENDPOINT（server_kit_mid_identity）：公网只留 Reality 的 443（ADR 0009），没有 2053 救援口了。
STASH_BENCHMARK_URL = "http://cp.cloudflare.com/generate_204"
STASH_BENCHMARK_TIMEOUT = 5


def fail(message: str) -> None:
    raise SystemExit(message)


def warn(message: str) -> None:
    """不挡发布的问题：写进刷新输出（stderr），这次照常生成。"""
    print(f"警告：{message}", file=sys.stderr)


def load_json(path: Path, default: dict | None = None) -> dict:
    if not path.is_file():
        if default is not None:
            return copy.deepcopy(default)
        fail(f"文件不存在：{path}")
    try:
        with path.open(encoding="utf-8") as handle:
            value = json.load(handle)
    except (OSError, ValueError) as error:
        fail(f"无法读取 JSON {path}：{error}")
    if not isinstance(value, dict):
        fail(f"JSON 顶层必须是对象：{path}")
    return value


def load_assignments(path: Path) -> dict[str, str]:
    values: dict[str, str] = {}
    if not path.is_file():
        return values
    for raw_line in path.read_text(encoding="utf-8").splitlines():
        line = raw_line.strip()
        if not line or line.startswith("#") or "=" not in line:
            continue
        key, raw_value = line.split("=", 1)
        if not re.fullmatch(r"[A-Za-z_][A-Za-z0-9_]*", key):
            continue
        try:
            parts = shlex.split(raw_value, posix=True)
        except ValueError:
            continue
        if len(parts) == 1:
            values[key] = parts[0]
    return values


def load_peer_db(path: Path) -> list[tuple[str, str]]:
    peers: list[tuple[str, str]] = []
    names: set[str] = set()
    addresses: set[str] = set()
    if not path.is_file():
        return peers
    for line_number, raw_line in enumerate(path.read_text(encoding="utf-8").splitlines(), 1):
        if not raw_line:
            continue
        fields = raw_line.split("\t")
        if len(fields) != 2:
            fail(f"节点清单 {path} 第 {line_number} 行格式无效")
        name, address = fields
        if not NAME_PATTERN.fullmatch(name):
            fail(f"节点名称无效：{name}")
        try:
            address = str(ipaddress.ip_address(address))
        except ValueError as error:
            fail(f"节点 {name} 的 IP 无效：{error}")
        if name in names or address in addresses:
            fail(f"节点名称或 IP 重复：{name}")
        names.add(name)
        addresses.add(address)
        peers.append((name, address))
    return peers


def direct_rule(endpoint: str) -> str:
    try:
        address = ipaddress.ip_address(endpoint.strip("[]"))
    except ValueError:
        return f"DOMAIN,{endpoint},DIRECT"
    if address.version == 6:
        return f"IP-CIDR6,{address}/128,DIRECT,no-resolve"
    return f"IP-CIDR,{address}/32,DIRECT,no-resolve"


def normalize_endpoint_address(value: str) -> str:
    """接受数字 IP 或规范 FQDN，供代理启动端点使用。"""

    candidate = value.strip().rstrip(".")
    try:
        return str(ipaddress.ip_address(candidate.strip("[]")))
    except ValueError:
        pass
    try:
        candidate = candidate.encode("idna").decode("ascii").lower()
    except UnicodeError:
        fail("代理启动端点不是有效 IP 或域名")
    labels = candidate.split(".")
    label_pattern = re.compile(r"[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\Z")
    if (
        len(candidate) > 253
        or len(labels) < 2
        or any(not label_pattern.fullmatch(label) for label in labels)
    ):
        fail("代理启动端点不是有效 IP 或域名")
    return candidate


def add_route_exclusion(config: dict, value: str) -> None:
    tun = config.setdefault("tun", CommentedMap())
    if not isinstance(tun, dict):
        fail("基础 Clash 订阅的 tun 必须是映射")
    exclusions = tun.get("route-exclude-address")
    if exclusions is None:
        exclusions = CommentedSeq()
        tun["route-exclude-address"] = exclusions
    if not isinstance(exclusions, list):
        fail("tun.route-exclude-address 必须是列表")
    while value in exclusions:
        exclusions.remove(value)
    exclusions.insert(0, value)


def load_existing_tokens(path: Path) -> dict[str, str]:
    tokens: dict[str, str] = {}
    config = load_json(path, {"downloads": []})
    for item in config.get("downloads", []):
        if not isinstance(item, dict):
            continue
        name = item.get("peer_name", "")
        token = item.get("token", "")
        if NAME_PATTERN.fullmatch(name) and TOKEN_PATTERN.fullmatch(token):
            tokens[name] = token
    return tokens


def append_node(config: dict, node: dict) -> None:
    proxies = config.setdefault("proxies", CommentedSeq())
    if not isinstance(proxies, list):
        fail("基础 Clash 订阅的 proxies 必须是列表")
    proxies.append(CommentedMap(node))
    if "proxy-groups" in config and hasattr(config, "yaml_set_comment_before_after_key"):
        config.yaml_set_comment_before_after_key("proxy-groups", before="\n")


def apply_mid_identity(config: dict, identifier: str | None) -> None:
    """X17 第二段：这份订阅的 MID 节点换成这台自己的身份（None：没有身份密钥，照旧用骨架里共用的）。紧跟着拷出这份
    订阅就换。转发节点：vless_subscription_nodes 拿 VLESS 摘要的 vless_template 算名字和转发 UUID，add_server_relay_group
    再拿这份订阅里的 MID 节点深拷贝建节点、换成转发 UUID，所以每个转发节点都带自己的 UUID，不留 MID 的。"""
    if identifier is None:
        return
    proxies = config.get("proxies", [])
    nodes = [item for item in proxies if isinstance(item, dict) and item.get("name") == MID_ENDPOINT] \
        if isinstance(proxies, list) else []
    if len(nodes) != 1:
        fail("基础 Clash 订阅必须包含 443 的 MID 节点")
    nodes[0]["uuid"] = identifier


def apply_exit_projection(config: dict, catalog: dict, node_name: str, kind: str) -> list[str]:
    """只保留当前订阅身份允许看到的出口节点。"""

    exits = catalog.get("exits", [])
    if not isinstance(exits, list):
        fail("出口节点目录格式无效")
    exit_names = {
        item["id"]: item["proxy"]["name"]
        for item in exits
        if isinstance(item, dict)
        and isinstance(item.get("id"), str)
        and isinstance(item.get("proxy"), dict)
        and isinstance(item["proxy"].get("name"), str)
    }
    if len(exit_names) != len(exits):
        fail("出口节点目录包含无效发布名称")
    selected_ids = selected_exit_ids(catalog, node_name)
    selected_names = [exit_names[item] for item in selected_ids if item in exit_names]
    known_names = set(exit_names.values()) | {"chain.mid.proxy"}

    proxies = config.get("proxies")
    groups = config.get("proxy-groups")
    if not isinstance(proxies, list) or not isinstance(groups, list):
        fail("基础 Clash 订阅缺少出口节点或策略组")
    # EXIT.* is the reserved managed-exit namespace. A stale base must not
    # retain a deleted exit (and its supplier credentials) outside the catalog.
    known_names.update(
        item["name"] for item in proxies
        if isinstance(item, dict) and isinstance(item.get("name"), str)
        and item["name"].startswith("EXIT.")
    )
    proxies[:] = [
        item for item in proxies
        if not (
            isinstance(item, dict)
            and item.get("name") in known_names
            and item.get("name") not in selected_names
        )
    ]
    proxy_group = next((
        item for item in groups
        if isinstance(item, dict) and item.get("name") == "PROXY"
    ), None)
    if not isinstance(proxy_group, dict) or not isinstance(proxy_group.get("proxies"), list):
        fail("基础 Clash 订阅缺少 PROXY 分组")
    proxy_group["proxies"][:] = [
        item for item in proxy_group["proxies"]
        if item not in known_names or item in selected_names
    ]
    return [item for item in selected_ids if item in exit_names]


def prepend_rules(config: dict, rules: list[str]) -> None:
    target = config.setdefault("rules", CommentedSeq())
    if not isinstance(target, list):
        fail("基础 Clash 订阅的 rules 必须是列表")
    for rule in rules:
        while rule in target:
            target.remove(rule)
    for rule in reversed(rules):
        target.insert(0, rule)


# MoonSage 客户端的守护进程和它起的 wstunnel（docs/client/客户端设计.md 6.1、6.5）：内网线路本身，排在所有规则最前面直连。
# 按地址的直连（VPS 地址、前门域名）是第一道；VPS 换了 IP、订阅还没刷新时靠这条，不让任何一条规则把它们送进代理。
# 名字整段匹配：「MoonSage」App、moonsage 命令、上网内核都不算。
CLIENT_PROCESS_DIRECT_RULE = r"PROCESS-NAME-REGEX,(?i)^(moonsaged|wstunnel)(\.exe)?$,DIRECT"


def vps_public_ipv4() -> str:
    """这台 VPS 现在的公网 IPv4，与稳定公网入口状态用同一个来源。

    订阅里按 IP 写死它直连、并从 TUN 里排除：客户端按 IP 连 VPS（AWG 端点解析后、SSH、Reality 节点解析后）时，
    域名规则接不住，不排除的话会被当成普通流量送进代理、再绕回 VPS 自己。取不到、或者是 NAT 后面的私网地址就不写。
    IP 变了要重新生成订阅：动态 DNS 每分钟更新时发现 IP 变了会自动刷新（见 server-kit-manager.sh 的 duckdns update）。
    """
    try:
        return resolve_public_ipv4().address
    except PublicIPv4Error:
        return ""


def internal_domain_rules(mappings: dict[str, str], network: str, target: str) -> list[str]:
    """写死解析到内网的域名，跟内网网段走同一个去向。

    内网网段那条是 IP-CIDR ... no-resolve：请求带着域名进来（mihomo 系客户端的 fake-ip）时它不解析、直接跳过，
    后面先解析的是 lancidr、GEOIP,LAN，10.x 被当成局域网直连，手机就在自己的网络里找内网地址、连不上。
    所以给这些域名各加一条 DOMAIN 规则，紧跟在网段那条后面；只认地址落在内网网段里的，别的写死解析不动。
    """
    subnet = ipaddress.ip_network(network, strict=False)
    rules = []
    for domain, address in sorted(mappings.items()):
        try:
            inside = ipaddress.ip_address(str(address)) in subnet
        except ValueError:
            continue
        if not inside:
            continue
        # hosts 里的 *.x、+.x 是通配；规则里写成后缀匹配（*.x 会顺带把 x 本身和更深的子域也带上，都是同一台内网机器的名字）
        if domain.startswith(("*.", "+.")):
            rules.append(f"DOMAIN-SUFFIX,{domain[2:]},{target}")
        else:
            rules.append(f"DOMAIN,{domain},{target}")
    return rules


def apply_internal_hosts(config: dict, mappings: dict[str, str]) -> None:
    """把全局强制解析记录注入每个订阅，并确保 DNS 尊重 hosts。"""

    hosts = config.setdefault("hosts", CommentedMap())
    if not isinstance(hosts, dict):
        fail("基础 Clash 订阅的 hosts 必须是映射")
    for domain, address in mappings.items():
        hosts[domain] = address
    dns = config.setdefault("dns", CommentedMap())
    if not isinstance(dns, dict):
        fail("基础 Clash 订阅的 dns 必须是映射")
    dns["use-hosts"] = True


def add_fake_ip_filter(config: dict, hostname: str) -> None:
    """让隧道入口域名始终返回真实 IP，避免 VPN 切换时缓存 Fake-IP。"""

    dns = config.get("dns")
    if not isinstance(dns, dict):
        fail("基础 Clash 订阅缺少 dns 映射")
    filters = dns.setdefault("fake-ip-filter", CommentedSeq())
    if not isinstance(filters, list):
        fail("基础 Clash 订阅的 dns.fake-ip-filter 必须是列表")
    filters[:] = [item for item in filters if str(item).casefold() != hostname.casefold()]
    filters.insert(0, hostname)


def apply_vless_proxy_hosts(config: dict, mappings: dict[str, str]) -> None:
    """Stash 向 VLESS 转发域名时，在客户端把代理目标改写为内网 IP。"""

    proxy_hosts = config.setdefault("proxy-hosts", CommentedMap())
    if not isinstance(proxy_hosts, dict):
        fail("基础 Clash 订阅的 proxy-hosts 必须是映射")
    for domain, address in mappings.items():
        proxy_hosts[domain] = address


def _legacy_dns_value(value: object) -> object:
    """移除旧版 Stash 不认识的 DNS 出站片段。"""

    if isinstance(value, str):
        return value.split("#", 1)[0]
    if isinstance(value, list):
        return CommentedSeq(_legacy_dns_value(item) for item in value)
    return value


def add_server_relay(config: dict, node: dict) -> None:
    """把服务端中转加入节点清单和主选择组，但不改变现代订阅默认项。"""

    proxies = config.setdefault("proxies", CommentedSeq())
    groups = config.get("proxy-groups", [])
    if not isinstance(proxies, list) or not isinstance(groups, list):
        fail("基础 Clash 订阅的 proxies 和 proxy-groups 必须是列表")
    relay_name = node["name"]
    proxies[:] = [
        item for item in proxies
        if not isinstance(item, dict) or item.get("name") != relay_name
    ]
    proxies.append(CommentedMap(node))
    main_group = next(
        (item for item in groups if isinstance(item, dict) and item.get("name") == "PROXY"),
        None,
    )
    if main_group is None:
        fail("基础 Clash 订阅缺少 PROXY 策略组")
    members = main_group.get("proxies")
    if not isinstance(members, list):
        fail("PROXY 策略组的 proxies 必须是列表")
    while relay_name in members:
        members.remove(relay_name)
    # 保留现代订阅原来的默认项，只把中转放在其后作为可选救援节点。
    members.insert(1 if members else 0, relay_name)


def set_generated_yaml_field(mapping: dict, key: str, value: object, *, before: str = "") -> None:
    """Keep new fields ahead of round-trip YAML's trailing section comments.

    ruamel attaches a following section heading to the previous last value.
    Appending after it makes the new field appear under the wrong heading.
    Existing fields stay in place so their own comments are never relocated.
    """

    if key in mapping and mapping[key] == value:
        # Python equates 5.0 with 5 (and True with 1); keep generated numeric
        # fields typed exactly as before while preserving YAML ScalarInt style.
        if type(value) is not int or (isinstance(mapping[key], int) and not isinstance(mapping[key], bool)):
            return
    if isinstance(mapping, CommentedMap) and key not in dict(mapping.non_merged_items()):
        keys = list(mapping)
        # Merge keys have their own serialized position; insertion at the head
        # is unambiguous and preserves the anchor/alias and inherited fields.
        position = keys.index(before) if before in mapping and not mapping.merge else 0
        mapping.insert(position, key, value)
    else:
        mapping[key] = value


def apply_stash_benchmark(config: dict) -> None:
    """Use Stash's native benchmark fields, including remotely refreshed nodes.

    Provider benchmark-url/benchmark-timeout have been supported since 2.6.5.
    Mihomo health-check.url is not a substitute for these fields in Stash.
    """

    proxies = config.get("proxies", [])
    if not isinstance(proxies, list):
        fail("基础 Clash 订阅的 proxies 必须是列表")
    for proxy in proxies:
        if not isinstance(proxy, dict):
            continue
        set_generated_yaml_field(proxy, "benchmark-url", STASH_BENCHMARK_URL, before="type")
        set_generated_yaml_field(proxy, "benchmark-timeout", STASH_BENCHMARK_TIMEOUT, before="type")
    providers = config.get("proxy-providers", {})
    if not isinstance(providers, dict):
        fail("基础 Clash 订阅的 proxy-providers 必须是映射")
    for provider in providers.values():
        if isinstance(provider, dict):
            set_generated_yaml_field(provider, "benchmark-url", STASH_BENCHMARK_URL, before="type")
            set_generated_yaml_field(provider, "benchmark-timeout", STASH_BENCHMARK_TIMEOUT, before="type")


def resource_endpoints(config: dict) -> set[str]:
    """收集远程 Provider/规则资源 URL 的主机，供启动链路使用。"""

    endpoints: set[str] = set()
    for section_name, section in config.items():
        if not isinstance(section_name, str) or not section_name.endswith("-providers"):
            continue
        if not isinstance(section, dict):
            continue
        for provider in section.values():
            if not isinstance(provider, dict):
                continue
            url = provider.get("url")
            if not isinstance(url, str):
                continue
            parsed = urllib.parse.urlsplit(url)
            if parsed.scheme not in {"http", "https"} or not parsed.hostname:
                continue
            endpoints.add(normalize_endpoint_address(parsed.hostname))
    return endpoints


def configure_resource_download_proxy(config: dict, proxy_name: str) -> None:
    """让现代 Mihomo 的远程 Provider/规则下载显式经过启动组。"""

    for section_name, section in config.items():
        if not isinstance(section_name, str) or not section_name.endswith("-providers"):
            continue
        if not isinstance(section, dict):
            continue
        for provider in section.values():
            if (
                isinstance(provider, dict)
                and provider.get("type") == "http"
                and isinstance(provider.get("url"), str)
            ):
                set_generated_yaml_field(provider, "proxy", proxy_name, before="url")


def endpoint_rule(endpoint: str, target: str) -> str:
    try:
        address = ipaddress.ip_address(endpoint)
    except ValueError:
        return f"DOMAIN,{endpoint},{target}"
    family = "IP-CIDR6" if address.version == 6 else "IP-CIDR"
    return f"{family},{address}/{address.max_prefixlen},{target},no-resolve"


def uses_resource_resolver(value: object, address: str | None = None) -> bool:
    """资源解析器的所有协议和端口都会命中其保留路由。"""
    address = address or resolver_address(clash_doh()["MID"][0])

    values = value if isinstance(value, list) else [value]
    for upstream in values:
        if not isinstance(upstream, str):
            continue
        try:
            parsed = urllib.parse.urlsplit(upstream if "://" in upstream else "//" + upstream)
            if parsed.hostname == address:
                return True
        except ValueError:
            fail("DNS 上游格式无效")
    return False


def configure_vps_resource_downloads(
    config: dict,
    relay_prefix: str = "SERVER.RELAY.VLESS",
    *,
    subscription_rules: dict | None = None,
    node_name: str | None = None,
    force: bool = False,
) -> None:
    """资源下载和解析固定经独立 MID 到 VPS，不依赖任何业务出口。"""

    # Only explicitly saved, validated exceptions may share the resource DNS
    # IP. A template policy merely ending in #MID is not an authorization.
    state = normalize_subscription_rules(subscription_rules) if subscription_rules is not None else {}
    doh = clash_doh(state)
    bootstrap_doh = [f"{url}#DIRECT" for url in doh["DIRECT"]]
    resource_doh = doh["MID"][0]
    resource_ip = resolver_address(resource_doh)
    resource_upstream = f"{resource_doh}#MID"
    approved_mid_policies = {}
    if subscription_rules is not None:
        approved_mid_policies = {
            domain: [f"{server}#MID" for server in servers]
            for domain, servers in explicit_mid_policies(state, node_name).items()
        }
    endpoints = resource_endpoints(config)
    if not force and not endpoints and not approved_mid_policies:
        return
    proxies = config.get("proxies", [])
    groups = config.get("proxy-groups", [])
    dns = config.get("dns")
    rules = config.get("rules")
    if not isinstance(proxies, list) or not isinstance(groups, list):
        fail("VPS 资源下载缺少 MID 节点或策略组")
    if not isinstance(dns, dict) or not isinstance(rules, list):
        fail("VPS 资源下载缺少 DNS 或路由配置")
    mid_groups = [item for item in groups if isinstance(item, dict) and item.get("name") == "MID"]
    mid_names = [MID_ENDPOINT]
    mid_nodes = [item for item in proxies if isinstance(item, dict) and item.get("name") in mid_names]
    if (
        len(mid_groups) != 1
        or mid_groups[0].get("type") != "select"
        or mid_groups[0].get("proxies") != mid_names
        or mid_groups[0].get("use")
        or len(mid_nodes) != 1
        or {item.get("name") for item in mid_nodes} != set(mid_names)
        or any(isinstance(item, dict) and item.get("name") == "MID" for item in proxies)
        or any(
            item.get("type") != "vless"
            or item.get("port") != int(item["name"].rsplit(".", 1)[1])
            or item.get("dialer-proxy") is not None
            or not isinstance(item.get("uuid"), str) or not item["uuid"]
            or not isinstance(item.get("server"), str) or not item["server"]
            for item in mid_nodes
        )
        or any(
            isinstance(item, dict)
            and str(item.get("name", "")).startswith((f"{relay_prefix}.", "EXIT."))
            and item.get("uuid") == mid_nodes[0]["uuid"]
            for item in proxies
        )
    ):
        fail("VPS 资源下载需要 MID 独立的 443 VLESS 入口，拒绝循环依赖")
    entry = normalize_endpoint_address(mid_nodes[0]["server"])
    if entry in endpoints:
        fail("资源域名与 MID 入口重叠，不能安全建立 VPS 下载通道")
    policies = dns.get("nameserver-policy", {})
    if not isinstance(policies, dict):
        fail("基础 Clash 订阅的 dns.nameserver-policy 必须是映射")
    # 原始模板中的精确策略属于用户；不根据名字猜测旧的生成策略。
    # 先完整校验，再更新当前配置，避免覆盖国内直连或其他自定义策略。
    for endpoint in endpoints:
        value = policies.get(endpoint)
        if endpoint in policies and value not in (resource_upstream, [resource_upstream]):
            fail("资源域名已有不同的 DNS 策略，拒绝覆盖用户配置")
    if entry in policies:
        values = policies[entry] if isinstance(policies[entry], list) else [policies[entry]]
        if (
            {str(value).split("#", 1)[0] for value in values}
            != set(doh["DIRECT"])
            or any("#" in str(value) and not str(value).endswith("#DIRECT") for value in values)
        ):
            fail("MID 入口已有不同的 DNS 策略，拒绝覆盖用户配置")
    resource_rules = [endpoint_rule(endpoint, "MID") for endpoint in sorted(endpoints)]
    resource_rules.insert(0, endpoint_rule(resource_ip, "MID"))
    for rule in rules:
        if not isinstance(rule, str):
            continue
        parts = [part.strip() for part in rule.split(",")]
        if len(parts) < 3:
            continue
        kind, value, target = parts[:3]
        resource_match = (
            (kind == "DOMAIN" and value in endpoints)
            or (kind == "DOMAIN-SUFFIX" and any(host == value or host.endswith("." + value) for host in endpoints))
            or any(rule.split(",")[:2] == generated.split(",")[:2] for generated in resource_rules)
        )
        if resource_match and target != "MID":
            fail("资源域名或资源 DNS 已有不同的路由，拒绝覆盖用户配置")
    for section_name, section in config.items():
        if not isinstance(section_name, str) or not section_name.endswith("-providers") or not isinstance(section, dict):
            continue
        if any(
            isinstance(provider, dict) and provider.get("type") == "http"
            and isinstance(provider.get("url"), str)
            and "proxy" in provider and provider["proxy"] != "MID"
            for provider in section.values()
        ):
            fail("资源下载已有不同的代理，拒绝覆盖用户配置")
    upstream_updates = {}
    for key in ("nameserver", "direct-nameserver"):
        if key == "direct-nameserver" and key not in dns:
            continue
        values = dns.get(key, [])
        if not isinstance(values, list):
            fail(f"基础 Clash 订阅的 dns.{key} 必须是列表")
        remaining = [value for value in values if value != f"{resource_doh}#PROXY"]
        if not remaining:
            fail("请为普通 DNS 保留有别于资源解析的上游")
        if uses_resource_resolver(remaining, resource_ip):
            fail("资源 DNS 已被自定义普通上游使用，拒绝覆盖用户配置")
        upstream_updates[key] = CommentedSeq(remaining)
    if (
        any(uses_resource_resolver(dns.get(key, []), resource_ip) for key in ("fallback", "default-nameserver"))
        or any(
            uses_resource_resolver(value, resource_ip)
            and (value if isinstance(value, list) else [value]) != approved_mid_policies.get(domain)
            for domain, value in policies.items() if domain not in endpoints
        )
    ):
        fail("资源 DNS 已被其他自定义策略使用，拒绝覆盖用户配置")
    proxy_nameservers = dns.get("proxy-server-nameserver", bootstrap_doh)
    proxy_values = proxy_nameservers if isinstance(proxy_nameservers, list) else [proxy_nameservers]
    if not proxy_values or any(
        str(value).split("#", 1)[0] not in set(doh["DIRECT"])
        or ("#" in str(value) and not str(value).endswith("#DIRECT"))
        for value in proxy_values
    ):
        fail("MID 入口解析需独立直连 IP DoH，拒绝覆盖可能循环的自定义上游")
    proxy_policies = dns.get("proxy-server-nameserver-policy", {})
    if not isinstance(proxy_policies, dict):
        fail("代理入口 DNS 策略必须是映射")
    for value in proxy_policies.values():
        values = value if isinstance(value, list) else [value]
        if not values or any(
            str(item).split("#", 1)[0] not in set(doh["DIRECT"])
            or ("#" in str(item) and not str(item).endswith("#DIRECT"))
            for item in values
        ):
            fail("MID 入口 DNS 策略需独立直连 IP DoH，拒绝覆盖用户配置")

    dns.update(upstream_updates)
    dns.setdefault("proxy-server-nameserver", CommentedSeq(bootstrap_doh))
    dns["nameserver-policy"] = policies
    set_generated_yaml_field(policies, entry, CommentedSeq(bootstrap_doh))
    for endpoint in sorted(endpoints):
        set_generated_yaml_field(policies, endpoint, CommentedSeq([resource_upstream]))
    configure_resource_download_proxy(config, "MID")
    prepend_rules(config, [
        *(endpoint_rule(resolver_address(url), "DIRECT") for url in doh["DIRECT"]),
        *resource_rules,
        direct_rule(entry),
    ])


def apply_resolver_settings(config: dict, state: dict) -> None:
    doh = clash_doh(state)
    dns = config.get("dns")
    if not isinstance(dns, dict) or not isinstance(config.get("rules"), list):
        fail("基础 Clash 订阅缺少 DNS 或分流规则。")
    dns["nameserver"] = CommentedSeq(f"{url}#PROXY" for url in doh["PROXY"])
    dns["proxy-server-nameserver"] = CommentedSeq(f"{url}#DIRECT" for url in doh["DIRECT"])
    dns["direct-nameserver"] = CommentedSeq(doh["DIRECT"])
    policies = dns.setdefault("nameserver-policy", CommentedMap())
    if not isinstance(policies, dict):
        fail("基础 Clash 订阅的 dns.nameserver-policy 必须是映射")
    if state["connection"]["preset"] == "international":
        policies.pop("geosite:cn", None)
        domestic_rules = {"RULE-SET,direct,DIRECT", "RULE-SET,cncidr,DIRECT", "GEOIP,CN,DIRECT"}
        config["rules"][:] = [rule for rule in config["rules"] if rule not in domestic_rules]
    elif "geosite:cn" in policies:
        policies["geosite:cn"] = CommentedSeq(doh["DIRECT"])


def apply_subscription_rules(
    config: dict,
    state: dict,
    *,
    node_name: str | None = None,
    protected_endpoints: tuple[str, ...] | list[str] = (),
    protected_networks: tuple[str, ...] | list[str] = (),
    protected_hosts: dict[str, str] | None = None,
    catalog: dict | None = None,
) -> None:
    """Apply explicit user exceptions without changing global/entry DNS.

    Validation is completed before touching round-trip YAML objects. Resolver
    IP routes are necessary because Stash 3.4.1 drops the DoH route fragment.
    """
    state = normalize_subscription_rules(state)
    site_rules = route_rules_for_node(state, node_name)
    manual_dns = state["dns_rules"]
    site_dns = route_dns_rules(site_rules, state)
    dns_rules = [*manual_dns, *site_dns]
    dns = config.get("dns")
    rules = config.get("rules")
    if not isinstance(dns, dict) or not isinstance(rules, list):
        raise SubscriptionRulesError("订阅缺少有效 DNS 或路由配置。")
    policies = dns.get("nameserver-policy", {})
    if not isinstance(policies, dict):
        raise SubscriptionRulesError("订阅 DNS 策略必须是映射。")
    if not (state["direct_rules"] or dns_rules or state["reject_rules"]):
        return

    resolver_dns = dns
    if any(item["route"] == "MID" for item in dns_rules):
        # Validate the actual independent VPS path even on provider-free
        # profiles. Work on a copy so a failed validation changes no YAML.
        resource_projection = copy.deepcopy(config)
        try:
            configure_vps_resource_downloads(resource_projection, subscription_rules=state, node_name=node_name)
        except SystemExit as error:
            raise SubscriptionRulesError(str(error)) from None
        # Check the resolver roles after the validated 1.1.1.1 migration.
        # The publisher inserts resource policies after applying site rules.
        resolver_dns = resource_projection["dns"]

    domains: set[str] = set()
    protected_scopes: list[tuple[str, str]] = []
    addresses: set[str] = set()
    networks = [ipaddress.ip_network(value) for value in protected_networks]

    def protect(value: object) -> None:
        if not isinstance(value, str) or not value:
            return
        try:
            addresses.add(str(ipaddress.ip_address(value.strip("[]"))))
        except ValueError:
            try:
                match = "suffix" if value.startswith(("+.", "*.")) else "exact"
                domain = normalize_rule_domain(value, match)
                domains.add(domain)
                protected_scopes.append((match, domain))
            except SubscriptionRulesError:
                pass

    for value in (*protected_endpoints, *resource_endpoints(config)):
        protect(value)
    for node in config.get("proxies", []):
        if isinstance(node, dict):
            protect(node.get("server"))
    for mapping in (config.get("hosts", {}), config.get("proxy-hosts", {}), protected_hosts or {}):
        if isinstance(mapping, dict):
            for hostname, address in mapping.items():
                protect(hostname)
                for item in address if isinstance(address, list) else [address]:
                    protect(item)
    for airport in (catalog or {}).get("airports", []):
        if isinstance(airport, dict) and airport.get("enabled"):
            inventory = airport.get("bootstrap_dns")
            if isinstance(inventory, dict):
                for domain in inventory.get("domains", []):
                    protect(domain)

    # Track established resolver roles, including user-owned existing policies.
    # Never reroute another domain's DNS just to satisfy a new local exception.
    resolver_roles: dict[str, set[str]] = {
        address: {route} for address, route in configured_resolver_roles(state).items()
    }
    for field, values in resolver_dns.items():
        if "nameserver" not in str(field) and field != "fallback":
            continue
        rows = values.values() if isinstance(values, dict) else [values]
        for row in rows:
            for server in row if isinstance(row, list) else [row]:
                if not isinstance(server, str):
                    continue
                plain, _, fragment = server.partition("#")
                try:
                    address = resolver_address(plain)
                except ValueError:
                    # Legacy private templates may still use hostname DoH.
                    # Do not let a website exception turn that shared resolver
                    # into DIRECT for all other domains on older Stash.
                    try:
                        host = urllib.parse.urlsplit(plain if "://" in plain else "//" + plain).hostname
                    except ValueError:
                        host = None
                    protect(host)
                    continue
                roles = resolver_roles.setdefault(address, set())
                if fragment:
                    roles.add(fragment)
                elif field in {"proxy-server-nameserver", "default-nameserver", "direct-nameserver"}:
                    roles.add("DIRECT")
                elif not roles:
                    # Without an explicit fragment, follow-rule uses the first
                    # matching IP route; the remaining DNS is general PROXY.
                    target = "PROXY"
                    for rule in rules:
                        parts = str(rule).split(",")
                        if len(parts) >= 3 and parts[0] in {"IP-CIDR", "IP-CIDR6"}:
                            try:
                                if ipaddress.ip_address(address) in ipaddress.ip_network(parts[1]):
                                    target = parts[2]
                                    break
                            except ValueError:
                                continue
                    roles.add(target)

    def matches(match: str, value: str, domain: str) -> bool:
        return domain == value or (match == "suffix" and domain.endswith("." + value))

    def overlaps(first: tuple[str, str], second: tuple[str, str]) -> bool:
        return matches(*first, second[1]) or matches(*second, first[1])

    def policy_scope(key: object) -> tuple[str, str] | None:
        if not isinstance(key, str):
            return None
        match = "suffix" if key.startswith(("+.", "*.")) else "exact"
        try:
            return match, normalize_rule_domain(key, match)
        except SubscriptionRulesError:
            return None

    generated: list[str] = []
    policy_updates: list[tuple[str, list[str]]] = []
    requested_roles: dict[str, str] = {}
    all_protected_addresses = addresses | set(resolver_roles)
    # Reject rules come first so a matching direct exception can never undo
    # them; like direct rules they must not cover any protected path, or the
    # device would cut itself off from its own nodes, resolvers or tunnel.
    for item in state["reject_rules"]:
        match, value = item["match"], item["value"]
        if match == "cidr":
            network = ipaddress.ip_network(value)
            if (any(ipaddress.ip_address(address) in network for address in all_protected_addresses)
                    or any(network.version == other.version and network.overlaps(other) for other in networks)):
                raise SubscriptionRulesError("拦截范围包含内网通道、节点入口或保留 DNS，拒绝拦断保护路由。")
            family = "IP-CIDR6" if network.version == 6 else "IP-CIDR"
            generated.append(f"{family},{network},REJECT,no-resolve")
        else:
            if any(overlaps((match, value), scope) for scope in protected_scopes):
                raise SubscriptionRulesError("拦截规则与节点入口、资源下载或强制解析域名重叠。")
            generated.append(f"{'DOMAIN-SUFFIX' if match == 'suffix' else 'DOMAIN'},{value},REJECT")
    for item in site_rules:
        kind = "DOMAIN-SUFFIX" if item["match"] == "suffix" else "DOMAIN"
        generated.append(f"{kind},{item['value']},{item['route']}")
    for item in state["direct_rules"]:
        match, value = item["match"], item["value"]
        if match == "cidr":
            network = ipaddress.ip_network(value)
            if (any(ipaddress.ip_address(address) in network for address in all_protected_addresses)
                    or any(network.version == other.version and network.overlaps(other) for other in networks)):
                raise SubscriptionRulesError("直连范围包含内网通道、节点入口或保留 DNS，拒绝覆盖保护路由。")
            family = "IP-CIDR6" if network.version == 6 else "IP-CIDR"
            generated.append(f"{family},{network},DIRECT,no-resolve")
        else:
            if any(overlaps((match, value), scope) for scope in protected_scopes):
                raise SubscriptionRulesError("直连规则与节点入口、资源下载或强制解析域名重叠。")
            generated.append(f"{'DOMAIN-SUFFIX' if match == 'suffix' else 'DOMAIN'},{value},DIRECT")

    generated_site_policies = {
        dns_policy_key(item): [f"{server}#{item['route']}" for server in item["servers"]]
        for item in site_dns
    }
    for index, item in enumerate(dns_rules):
        scope = item["match"], item["value"]
        if any(overlaps(scope, protected) for protected in protected_scopes):
            label = "DNS 规则" if index < len(manual_dns) else "站点分流规则"
            raise SubscriptionRulesError(f"{label}与节点入口、资源下载或强制解析域名重叠。")
        servers = []
        for server in item["servers"]:
            # The fragment prevents clients' bare-IP parser from recognizing
            # IPv6. An explicit UDP URL keeps its colons out of the port field.
            if "://" not in server and ipaddress.ip_address(server).version == 6:
                server = f"udp://[{server}]:53"
            servers.append(f"{server}#{item['route']}")
        key = dns_policy_key(item)
        for existing_key, existing_value in policies.items():
            old_scope = policy_scope(existing_key)
            if old_scope is not None and overlaps(scope, old_scope):
                old_values = existing_value if isinstance(existing_value, list) else [existing_value]
                if index >= len(manual_dns) and old_values == generated_site_policies.get(existing_key):
                    continue
                if existing_key != key or old_values != servers:
                    raise SubscriptionRulesError("域名已有重叠 DNS 策略，请先处理原有策略，不能静默覆盖。")
        # Site exceptions already share one precedence for traffic and DNS.
        # User-specified DNS policies still require explicit conflict resolution.
        for previous_key, previous_servers in policy_updates[:len(manual_dns)]:
            if overlaps(scope, policy_scope(previous_key)) and previous_servers != servers:
                raise SubscriptionRulesError("DNS 规则范围重叠且服务器不同，请拆分规则。")
        for server in item["servers"]:
            address = resolver_address(server)
            if address in addresses or any(ipaddress.ip_address(address) in network for network in networks):
                raise SubscriptionRulesError("DNS 服务器不能指向节点入口或受保护的内网通道。")
            established = resolver_roles.get(address, set())
            if established and established != {item["route"]}:
                raise SubscriptionRulesError("DNS IP 已被其他策略用于不同线路，不能改变其出口。")
            for rule in rules:
                parts = str(rule).split(",")
                if len(parts) >= 3 and parts[0] in {"IP-CIDR", "IP-CIDR6"}:
                    try:
                        conflict = (ipaddress.ip_address(address) in ipaddress.ip_network(parts[1])
                                    and parts[2] != item["route"])
                    except ValueError:
                        continue
                    if conflict:
                        raise SubscriptionRulesError("DNS IP 与现有路由冲突，不能覆盖原有线路。")
            for direct in state["direct_rules"]:
                if (direct["match"] == "cidr" and item["route"] != "DIRECT"
                        and ipaddress.ip_address(address) in ipaddress.ip_network(direct["value"])):
                    raise SubscriptionRulesError("直连 CIDR 包含代理 DNS，不能同时使用。")
            requested_roles[address] = item["route"]
        policy_updates.append((key, servers))

    # Validation above deliberately has no mutations. Infrastructure retains
    # first priority; later resource/AWG projection prepends its own safeguards.
    protected_rules = []
    protected_network_strings = {str(network) for network in networks}
    for rule in rules:
        parts = str(rule).split(",")
        if len(parts) < 3:
            continue
        if parts[0] == "DOMAIN" and parts[1] in domains:
            protected_rules.append(rule)
        elif parts[0] in {"IP-CIDR", "IP-CIDR6"}:
            try:
                network = ipaddress.ip_network(parts[1])
            except ValueError:
                continue
            if (str(network) in protected_network_strings or
                    (network.prefixlen == network.max_prefixlen and str(network.network_address) in all_protected_addresses)):
                protected_rules.append(rule)
    infrastructure_rules = list(dict.fromkeys([
        *protected_rules,
        *(endpoint_rule(address, route) for address, route in requested_roles.items()),
    ]))
    prepend_rules(config, infrastructure_rules)
    # Explicit reject rules and website/LAN exceptions belong after the
    # template's leading reject block, but before its general LAN/UDP routing.
    # They must not turn an advertising/security rejection into a direct
    # connection. Keep every other template rule in its existing relative order.
    generated = list(dict.fromkeys(generated))
    for rule in generated:
        while rule in rules:
            rules.remove(rule)
    position = len(infrastructure_rules)
    while position < len(rules):
        parts = str(rules[position]).split(",")
        target = parts[-2] if len(parts) > 2 and parts[-1] == "no-resolve" else parts[-1]
        if target not in {"REJECT", "REJECT-DROP"}:
            break
        position += 1
    for rule in reversed(generated):
        rules.insert(position, rule)
    if policy_updates:
        policies = dns.setdefault("nameserver-policy", CommentedMap())
        for key, servers in policy_updates:
            set_generated_yaml_field(policies, key, CommentedSeq(servers))
        dns["direct-nameserver-follow-policy"] = True
        dns["respect-rules"] = True
        dns["follow-rule"] = True


def configure_provider_empty_fallback(config: dict, relay_name: str) -> None:
    """Mihomo 的远程 Provider 为空时使用服务端中转，禁止退回 DIRECT。"""

    groups = config.get("proxy-groups", [])
    if not isinstance(groups, list):
        fail("基础 Clash 订阅的 proxy-groups 必须是列表")
    for group in groups:
        if isinstance(group, dict) and isinstance(group.get("use"), list):
            set_generated_yaml_field(group, "empty-fallback", relay_name, before="use")


def relay_endpoint_name(relay_name: str) -> str:
    name = f"{relay_name}.443"
    if (
        len(name) > 96
        or not name.strip()
        or any(ord(character) < 32 or ord(character) == 127 for character in name)
    ):
        fail("服务端 VLESS 转发组名称过长，无法生成 443 节点名称")
    return name


def apply_exit_dns_projection(
    config: dict,
    exit_records: list[dict],
    relay_nodes: list[dict],
    consistent_exit_ids: set[str],
) -> None:
    """把受保护出口绑定到同身份的服务端入口，避免客户端绕过出口 DNS。"""

    if not any(record["id"] in consistent_exit_ids for record in exit_records):
        return
    if len(exit_records) != len(relay_nodes):
        fail("出口一致 DNS 缺少匹配的 VLESS 服务端转发身份")
    proxies = config.get("proxies")
    if not isinstance(proxies, list):
        fail("基础 Clash 订阅的 proxies 必须是列表")
    endpoints = {
        item.get("name"): item for item in proxies if isinstance(item, dict)
    }
    replacements: dict[str, dict] = {}
    # vless_subscription_nodes 按出口记录的顺序生成对应身份。
    for record, relay in zip(exit_records, relay_nodes):
        if record["id"] not in consistent_exit_ids:
            continue
        exit_name = record["proxy"]["name"]
        primary_name = relay_endpoint_name(relay["name"])
        endpoint = endpoints.get(primary_name)
        if (
            not isinstance(endpoint, dict)
            or endpoint.get("type") != "vless"
            or endpoint.get("port") != 443
            or endpoint.get("uuid") != relay["uuid"]
            or endpoint.get("dialer-proxy") is not None
        ):
            fail(f"出口一致 DNS 缺少独立的 443 服务端入口：{exit_name}")
        # 纯净订阅只保留服务端转发组，仍须验证入口，不能绕过失败检查。
        if exit_name not in endpoints:
            continue
        replacement = copy.deepcopy(endpoint)
        replacement["name"] = exit_name
        replacements[exit_name] = replacement
    proxies[:] = [
        CommentedMap(replacements[item["name"]])
        if isinstance(item, dict) and item.get("name") in replacements else item
        for item in proxies
    ]


def move_proxy_group_first(config: dict) -> None:
    groups = config.get("proxy-groups", [])
    if not isinstance(groups, list):
        fail("基础 Clash 订阅的 proxy-groups 必须是列表")
    main_group = next(
        (item for item in groups if isinstance(item, dict) and item.get("name") == "PROXY"),
        None,
    )
    if main_group is None:
        fail("基础 Clash 订阅缺少 PROXY 策略组")
    groups.remove(main_group)
    groups.insert(0, main_group)


def add_server_relay_group(
    config: dict,
    relay_nodes: list[dict],
    server_address: str,
    relay_group_name: str = "SERVER.RELAY.VLESS",
    *,
    rules: dict | None = None,
) -> tuple[list[str], set[str]]:
    """为每个出口建立独立双入口组，业务 DNS 跟随 PROXY。"""

    fixed_address = normalize_endpoint_address(server_address)

    proxies = config.setdefault("proxies", CommentedSeq())
    groups = config.get("proxy-groups", [])
    dns = config.get("dns")
    if not isinstance(proxies, list) or not isinstance(groups, list):
        fail("基础 Clash 订阅的 proxies 和 proxy-groups 必须是列表")
    if not isinstance(dns, dict):
        fail("基础 Clash 订阅的 dns 必须是映射")

    endpoint_templates = [
        item for item in proxies if isinstance(item, dict) and item.get("name") == MID_ENDPOINT
    ]
    if len(endpoint_templates) != 1:
        fail("SERVER.RELAY.VLESS 需要 443 的 MID VLESS 节点模板")
    endpoint_template = endpoint_templates[0]
    if not relay_nodes:
        fail("SERVER.RELAY.VLESS 缺少可发布出口")
    endpoint_names: list[str] = []
    primary_names: list[str] = []
    group_names: list[str] = []
    for relay_node in relay_nodes:
        relay_uuid = relay_node.get("uuid")
        relay_name = relay_node.get("name")
        if not isinstance(relay_uuid, str) or not relay_uuid:
            fail("SERVER.RELAY.VLESS 的服务端转发身份缺少 UUID")
        if not isinstance(relay_name, str) or not relay_name:
            fail("SERVER.RELAY.VLESS 转发节点名称无效")
        primary_node = relay_endpoint_name(relay_name)
        group_names.append(relay_name)
        primary_names.append(primary_node)
        endpoint_names.append(primary_node)
    node_names = set(endpoint_names)
    proxies[:] = [
        item for item in proxies
        if not isinstance(item, dict)
        or (
            item.get("name") not in node_names | {relay_group_name}
            and not str(item.get("name", "")).startswith(f"{relay_group_name}.")
        )
    ]
    for relay_node in relay_nodes:
        node = copy.deepcopy(endpoint_template)
        node["name"] = relay_endpoint_name(str(relay_node["name"]))
        node["server"] = fixed_address
        node["port"] = 443
        node["uuid"] = relay_node["uuid"]
        node.pop("dialer-proxy", None)
        proxies.append(CommentedMap(node))

    groups[:] = [
        item for item in groups
        if not isinstance(item, dict)
        or (
            item.get("name") != relay_group_name
            and not str(item.get("name", "")).startswith(f"{relay_group_name}.")
        )
    ]
    relay_groups = CommentedSeq()
    for relay_name, primary_name in zip(group_names, primary_names):
        relay_groups.append(CommentedMap({
            "name": relay_name,
            "type": "select",
            "proxies": CommentedSeq([primary_name]),
        }))
    main_group = next(
        (item for item in groups if isinstance(item, dict) and item.get("name") == "PROXY"),
        None,
    )
    if main_group is None or not isinstance(main_group.get("proxies"), list):
        fail("基础 Clash 订阅缺少有效的 PROXY 策略组")
    main_group["proxies"][:] = [
        item for item in main_group["proxies"]
        if item != relay_group_name
        and not str(item).startswith(f"{relay_group_name}.")
    ]
    main_group["proxies"][:0] = group_names
    move_proxy_group_first(config)
    groups[1:1] = relay_groups

    doh = clash_doh(rules)
    bootstrap_doh = [f"{url}#DIRECT" for url in doh["DIRECT"]]
    dns["proxy-server-nameserver"] = CommentedSeq(bootstrap_doh)
    dns["direct-nameserver"] = CommentedSeq(doh["DIRECT"])
    dns["nameserver"] = CommentedSeq(f"{url}#PROXY" for url in doh["PROXY"])
    policies = dns.setdefault("nameserver-policy", CommentedMap())
    if not isinstance(policies, dict):
        fail("基础 Clash 订阅的 dns.nameserver-policy 必须是映射")
    set_generated_yaml_field(policies, fixed_address, CommentedSeq(bootstrap_doh))
    prepend_rules(config, [
        *(endpoint_rule(resolver_address(url), "DIRECT") for url in doh["DIRECT"]),
        direct_rule(fixed_address),
    ])
    configure_provider_empty_fallback(config, primary_names[0])
    return group_names, node_names


def apply_legacy_stash_compat(
    config: dict,
    public_address: str,
    relay_name: str = "",
    preserved_vless_names: set[str] | None = None,
    vless_relay_group_names: list[str] | None = None,
) -> None:
    """把现代 Mihomo/Stash 配置降级为老 Stash 可反序列化的语法。

    老版本把 ``route-exclude-address`` 和 DNS policy 的若干字段声明为
    单个字符串；现代配置中的数组会触发 ``cannot unmarshal !!seq into
    string``。兼容投影仅用于被标记的 VLESS 订阅。
    """

    public_address = normalize_endpoint_address(public_address)

    # Stash 自己管理 iOS VPN 隧道，旧版本不接受 Mihomo 的 tun 数组字段。
    config.pop("tun", None)

    proxies = config.get("proxies", [])
    if not isinstance(proxies, list):
        fail("基础 Clash 订阅的 proxies 必须是列表")
    unsupported_names: set[str] = set()
    # 兼容订阅仍需保留 MID 的 VLESS 入口。旧版 Stash 不支持的是
    # 通过 dialer-proxy 把 SOCKS 节点套在 MID 上的链式写法，而不是 MID
    # 策略组本身。
    mid_vless_names = {MID_ENDPOINT}
    preserved_vless_names = (preserved_vless_names or set()) | mid_vless_names
    vless_relay_group_names = vless_relay_group_names or []
    for proxy in proxies:
        if (
            isinstance(proxy, dict)
            and proxy.get("type") == "vless"
            and (
                proxy.get("name") in mid_vless_names
                or str(proxy.get("name", "")).startswith("PRIVATE-")
            )
        ):
            proxy["server"] = public_address
        if isinstance(proxy, dict) and (
            (
                proxy.get("type") == "vless"
                and proxy.get("name") not in preserved_vless_names
            )
            or proxy.get("dialer-proxy") is not None
        ):
            name = proxy.get("name")
            if isinstance(name, str):
                unsupported_names.add(name)
    if relay_name or preserved_vless_names:
        proxies[:] = [
            proxy for proxy in proxies
            if not isinstance(proxy, dict) or proxy.get("name") not in unsupported_names
        ]

        groups = config.get("proxy-groups", [])
        if not isinstance(groups, list):
            fail("基础 Clash 订阅的 proxy-groups 必须是列表")
        for group in groups:
            if not isinstance(group, dict):
                continue
            empty_fallback = group.pop("empty-fallback", "")
            members = group.get("proxies")
            if (
                isinstance(group.get("use"), list)
                and isinstance(empty_fallback, str)
                and empty_fallback in preserved_vless_names
            ):
                if not isinstance(members, list):
                    members = CommentedSeq()
                    group["proxies"] = members
                if empty_fallback not in members:
                    # 旧 Stash 不支持 Mihomo empty-fallback；给 Provider 组
                    # 放入真实中转节点，避免空 Provider 被解释为 DIRECT。
                    members.append(empty_fallback)
            if not isinstance(members, list):
                continue
            members[:] = [
                member for member in members
                if member not in unsupported_names
            ]
            if group.get("name") == "PROXY":
                # 只提升原本就在 PROXY 中的服务端中转组；443 实际
                # 节点需在兼容订阅中保留，但不能越过中转组直接混入
                # 日常出口选择。
                relay_vless_names = sorted(
                    (preserved_vless_names - mid_vless_names) & set(members)
                )
                relay_group_names = [
                    name for name in vless_relay_group_names if name in members
                ]
                preferred = [
                    name for name in [*relay_group_names, relay_name, *relay_vless_names, "MID"]
                    if name
                ]
                members[:] = [member for member in members if member not in preferred]
                members[:0] = preferred
        rules = config.get("rules", [])
        if not isinstance(rules, list):
            fail("基础 Clash 订阅的 rules 必须是列表")
        rules[:] = [
            rule for rule in rules
            if not isinstance(rule, str)
            or not any(
                rule.endswith(f",{name}") or f",{name}," in rule
                for name in unsupported_names
            )
        ]
    prepend_rules(config, [direct_rule(public_address)])
    move_proxy_group_first(config)

    # 旧 Stash 不声明 Provider 下载代理；前置 DOMAIN 规则承担同一职责。
    for section_name, section in config.items():
        if not isinstance(section_name, str) or not section_name.endswith("-providers"):
            continue
        if isinstance(section, dict):
            for provider in section.values():
                if isinstance(provider, dict):
                    provider.pop("proxy", None)

    dns = config.get("dns")
    if dns is None:
        return
    if not isinstance(dns, dict):
        fail("基础 Clash 订阅的 dns 必须是映射")

    # 这些键是现代 Mihomo 的扩展；旧 Stash 通过 follow-rule 路由 IP 形式 DoH。
    dns.pop("respect-rules", None)
    dns.pop("direct-nameserver", None)
    dns.pop("direct-nameserver-follow-policy", None)
    if "nameserver" in dns:
        dns["nameserver"] = _legacy_dns_value(dns["nameserver"])

    proxy_nameservers = dns.get("proxy-server-nameserver")
    if isinstance(proxy_nameservers, list):
        if proxy_nameservers:
            dns["proxy-server-nameserver"] = _legacy_dns_value(proxy_nameservers[0])
        else:
            dns.pop("proxy-server-nameserver", None)
    elif proxy_nameservers is not None:
        dns["proxy-server-nameserver"] = _legacy_dns_value(proxy_nameservers)

    policies = dns.get("nameserver-policy")
    if isinstance(policies, dict):
        for key, value in list(policies.items()):
            if isinstance(value, list):
                if value:
                    policies[key] = _legacy_dns_value(value[0])
                else:
                    del policies[key]
            else:
                policies[key] = _legacy_dns_value(value)


def comment_yaml_line(line: str) -> str:
    """保留缩进和换行，把一行 YAML 内容改为注释。"""
    match = re.match(r"^(\s*)(.*?)(\r?\n)?$", line)
    if match is None:
        return line
    indent, content, ending = match.groups()
    if not content or content.lstrip().startswith("#"):
        return line
    return f"{indent}# {content}{ending or ''}"


def comment_stash_rules(text: str) -> str:
    """注释 Stash 停用的规则及规则集，完整保留骨架中的原始内容。"""
    lines = text.splitlines(keepends=True)
    section = ""
    provider_indent: int | None = None
    provider_disabled = False
    output: list[str] = []

    for line in lines:
        stripped = line.lstrip()
        indent = len(line) - len(stripped)
        active = bool(stripped.strip()) and not stripped.startswith("#")

        if active and indent == 0:
            key_match = re.match(r"^([^:#]+):", stripped)
            key = key_match.group(1).strip() if key_match else ""
            section = key if key in {"rule-providers", "rules"} else ""
            provider_indent = None
            provider_disabled = False
            output.append(line)
            continue

        if section == "rule-providers" and active:
            key_match = re.match(r"^(\s+)([A-Za-z0-9_.-]+):", line)
            if key_match:
                current_indent = len(key_match.group(1))
                if provider_indent is None:
                    provider_indent = current_indent
                if current_indent == provider_indent:
                    provider_disabled = (
                        key_match.group(2) in STASH_DISABLED_RULE_PROVIDERS
                    )
            if provider_disabled:
                line = comment_yaml_line(line)
        elif section == "rules" and active:
            rule_match = re.match(r"^\s*-\s*RULE-SET,([^,\s]+),", line)
            if rule_match and rule_match.group(1) in STASH_DISABLED_RULE_PROVIDERS:
                line = comment_yaml_line(line)

        output.append(line)

    return "".join(output)

def apply_stash_bootstrap_with_layout(config: dict, catalog: dict, rules: dict | None = None) -> None:
    """Keep newly discovered entry policies inside their existing DNS section."""

    original_keys = set(config.get("dns", {}).get("nameserver-policy", {}))
    apply_stash_bootstrap(config, catalog, direct_doh=clash_doh(rules)["DIRECT"])
    policies = config["dns"]["nameserver-policy"]
    if isinstance(policies, CommentedMap):
        # These new keys have no source comments. Leave all original keys and
        # their comments in place, including user-defined domestic policies.
        added = [key for key in policies if key not in original_keys]
        for key in reversed(added):
            value = policies.pop(key)
            set_generated_yaml_field(policies, key, value)


def write_subscription(
    yaml: YAML,
    config: dict,
    path: Path,
    comment_disabled_rules: bool = False,
) -> bytes:
    stream = io.StringIO()
    yaml.dump(config, stream)
    text = stream.getvalue()
    if comment_disabled_rules:
        text = comment_stash_rules(text)
    with path.open("w", encoding="utf-8", newline="") as handle:
        handle.write(text)
        handle.flush()
        os.fsync(handle.fileno())
    return path.read_bytes()


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--base", type=Path)
    parser.add_argument("--profiles-only", action="store_true")
    parser.add_argument("--publication-mode", choices=("domain", "public-ip", "offline"))
    parser.add_argument("--awg-credentials", type=Path)
    parser.add_argument("--management", type=Path, default=Path("/etc/server-kit/management.conf"))
    parser.add_argument("--awg-peer-db", type=Path, required=True)
    parser.add_argument("--awg-state", type=Path, required=True)
    # 新节点向导用的同一份登记上下文（amneziawg-setup.sh enrollment-context）：客户端档案的 AWG 部分从它出。
    parser.add_argument("--awg-context", type=Path)
    # 批准新设备时登记的一次性取档案令牌（设计 7.4），和订阅服务记「已取」的目录。
    parser.add_argument("--profile-tokens", type=Path, default=Path("/etc/server-kit/client-profile-tokens.json"))
    parser.add_argument("--one-time-state-dir", type=Path, default=Path("/var/lib/secure-clash-once"))
    parser.add_argument("--public-endpoint", type=Path, default=Path("/etc/server-kit/public-endpoint.json"))
    # 面板登记的家里网络（设计 6.7）：档案的 home 段从它出，没有这个文件就是没登记。
    parser.add_argument("--home-lan", type=Path, default=Path("/etc/server-kit/home-lan.json"))
    parser.add_argument("--allow-empty", action="store_true",
                        help="一台都没有时发空的（删设备收拾删到一台不剩，把删掉的那些撤下来）")
    parser.add_argument("--vless-policy", type=Path, required=True)
    parser.add_argument("--vless-summary", type=Path)
    parser.add_argument("--staging-dir", type=Path, required=True)
    parser.add_argument("--final-dir", type=Path, required=True)
    parser.add_argument("--existing-config", type=Path, required=True)
    parser.add_argument("--publication-state", type=Path, required=True)
    parser.add_argument("--proxy-inputs", type=Path, required=True)
    parser.add_argument("--node-domains", type=Path, required=True)
    parser.add_argument("--server-relay", type=Path, required=True)
    parser.add_argument("--subscription-rules", type=Path, default=Path("/etc/server-kit/subscription-rules.json"))
    parser.add_argument("--validate-route-nodes", action="store_true",
                        help="保存站点分流时，校验指定节点均可发布订阅")
    parser.add_argument("--output-config", type=Path, required=True)
    parser.add_argument("--port", type=int, required=True)
    parser.add_argument("--server-address", required=True)
    parser.add_argument("--relay-address", default="")
    parser.add_argument("--cert", required=True)
    parser.add_argument("--key", required=True)
    args = parser.parse_args()
    if args.publication_mode and args.awg_credentials is None:
        parser.error("档案发布需要 AWG 凭据表。")
    try:
        private_rules = load_subscription_rules(args.subscription_rules)
    except SubscriptionRulesError as error:
        fail(str(error))

    awg_state = load_assignments(args.awg_state)
    awg_network = awg_state.get("AWG_SUBNET_CIDR", "10.20.0.0/24")
    stable_endpoint = load_public_endpoint(args.public_endpoint, strict=True)
    awg_endpoint = stable_endpoint or awg_state.get("AWG_PUBLIC_IP", "")
    ipaddress.ip_network(awg_network, strict=False)
    awg_peers = load_peer_db(args.awg_peer_db)
    if awg_peers and not awg_endpoint:
        fail(f"AWG 已有普通节点，但状态文件缺少 AWG_PUBLIC_IP：{args.awg_state}")
    if awg_endpoint and not stable_endpoint:
        try:
            ipaddress.ip_address(awg_endpoint)
        except ValueError as error:
            fail(f"AWG_PUBLIC_IP 不是有效 IP：{error}")
    awg_names = {name for name, _ in awg_peers}
    awg_addresses = dict(awg_peers)
    try:
        node_domains = load_node_domain_state(args.node_domains)
        address_domains = load_address_state(args.node_domains)
    except NodeDomainError as error:
        fail(str(error))
    vps_ipv4 = vps_public_ipv4()
    host_mappings = node_host_mappings(node_domains, address_domains, awg_addresses)
    existing_tokens = load_existing_tokens(args.existing_config)
    used_tokens: set[str] = set()
    downloads: list[dict] = []
    args.staging_dir.mkdir(parents=True, exist_ok=True)

    def token_for(name: str) -> str:
        token = existing_tokens.get(name, "")
        while not TOKEN_PATTERN.fullmatch(token) or token in used_tokens:
            token = secrets.token_hex(32)
        used_tokens.add(token)
        return token

    def write_publication() -> int:
        try:
            one_time = publish_profiles(
                args, awg_peers, downloads, token_for, awg_endpoint=awg_endpoint, awg_network=awg_network,
                vps_ipv4=vps_ipv4, host_mappings=host_mappings, node_domains=node_domains,
                address_domains=address_domains, rules=private_rules,
            )
        except (ValueError, OSError) as error:
            fail(str(error))
        service_config = {
            "mode": "clash", "port": args.port, "server_address": args.server_address,
            "downloads": downloads, "one_time": one_time,
            "one_time_state_dir": str(args.one_time_state_dir),
            "cert_path": args.cert, "key_path": args.key,
        }
        if args.publication_mode:
            service_config["publication_mode"] = args.publication_mode
            service_config["subscriptions"] = not args.profiles_only
        args.output_config.parent.mkdir(parents=True, exist_ok=True)
        fd = os.open(args.output_config, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
        with os.fdopen(fd, "w", encoding="utf-8") as handle:
            json.dump(service_config, handle, ensure_ascii=False, indent=2)
            handle.write("\n")
            handle.flush()
            os.fsync(handle.fileno())
        os.chmod(args.output_config, 0o600)
        return 0

    if args.publication_mode != "offline":
        try:
            validate_file_port(args.port)
        except ValueError as error:
            fail(str(error))
    elif not args.profiles_only:
        fail("部署代理订阅需要可信 HTTPS。")
    if args.profiles_only:
        if not awg_peers and not args.allow_empty:
            fail("当前没有启用的 AWG 节点。")
        return write_publication()
    if args.base is None or args.vless_summary is None:
        fail("生成订阅需要 Clash 骨架与 VLESS 摘要。")
    base_text = args.base.read_text(encoding="utf-8")
    yaml = YAML(typ="rt")
    yaml.preserve_quotes = True
    yaml.width = 4096
    _, indent, offset = load_yaml_guess_indent(base_text)
    if indent is not None:
        yaml.indent(mapping=max(indent - (offset or 0), 1), sequence=indent, offset=offset or 0)
    yaml.line_break = "\r\n" if "\r\n" in base_text else "\n"
    base = yaml.load(base_text)
    if not isinstance(base, dict):
        fail("基础 Clash 订阅必须是 YAML 映射")
    if "connection" in private_rules:
        apply_resolver_settings(base, private_rules)

    relay_address = normalize_endpoint_address(args.relay_address or args.server_address)

    try:
        relay_config = load_relay_config(args.server_relay, required=False)
        relay_node = subscription_node(args.server_relay, relay_address)
    except RelayError as error:
        fail(str(error))
    if relay_node is not None:
        add_server_relay(base, relay_node)
        prepend_rules(base, [direct_rule(str(relay_node["server"]))])
    if not mid_identity_secret(relay_config):
        warn("没有服务端转发身份密钥（或没有 server-relay.json），这次各订阅的 MID 用共用身份")

    def mid_identity(name: str) -> str | None:
        try:
            return mid_subscription_uuid(relay_config, name)
        except RelayError as error:
            fail(str(error))

    if stable_endpoint:
        add_fake_ip_filter(base, stable_endpoint)
        proxies = base.get("proxies", [])
        if not isinstance(proxies, list):
            fail("基础 Clash 订阅的 proxies 必须是列表")
        endpoint_nodes = [
            item for item in proxies
            if isinstance(item, dict) and item.get("name") == MID_ENDPOINT
        ]
        if len(endpoint_nodes) != 1:
            fail("基础 Clash 订阅必须包含 443 的 MID 节点")
        for endpoint_node in endpoint_nodes:
            endpoint_node["server"] = stable_endpoint
    vless_policy = load_json(args.vless_policy, {"version": 1, "clients": {}})
    vless_summary = load_json(args.vless_summary)
    vless_template = vless_summary.get("vless_template")
    if not isinstance(vless_template, dict):
        fail("VLESS 摘要缺少节点模板")
    if vless_summary.get("mid_legacy_retired") is True and not mid_identity_secret(relay_config):
        # 审查一低 4：骨架里的 MID UUID 是退役值，照旧发就等于把它重新给了每台
        fail("共用 MID 身份已经退役，又没有服务端转发身份密钥：订阅只能带退役值，不发。补回 server-relay.json 的 "
             "identity_secret 再刷新。")

    def add_vless_server_relay(
        subscription: dict, name: str, selected_ids: list[str]
    ) -> tuple[list[str], set[str]]:
        records_by_id = {
            item["id"]: item
            for item in proxy_inputs.get("exits", [])
            if isinstance(item, dict) and isinstance(item.get("id"), str)
        }
        selected_records = [records_by_id[item] for item in selected_ids if item in records_by_id]
        try:
            relay_nodes = vless_subscription_nodes(
                args.server_relay, name, vless_template, selected_records
            )
        except RelayError as error:
            fail(str(error))
        if not relay_nodes:
            if consistent_exit_ids.intersection(selected_ids):
                fail("出口一致 DNS 缺少匹配的 VLESS 服务端转发身份，拒绝发布直连出口")
            return [], set()
        for relay in relay_nodes:
            endpoint = str(relay.get("server", ""))
            if not endpoint:
                fail("VLESS 服务端转发节点缺少 server")
        relay_group_names, endpoint_names = add_server_relay_group(
            subscription, relay_nodes, relay_address, rules=private_rules
        )
        apply_exit_dns_projection(
            subscription, selected_records, relay_nodes, consistent_exit_ids
        )
        return relay_group_names, endpoint_names
    vless_clients = vless_policy.get("clients", {})
    if not isinstance(vless_clients, dict):
        fail("VLESS 权限文件中的 clients 必须是对象")
    all_names = set(awg_names)
    for name, client in vless_clients.items():
        if not NAME_PATTERN.fullmatch(name):
            fail(f"VLESS 客户端名称无效：{name}")
        if not isinstance(client, dict) or not client.get("enabled", True):
            continue
        if name in all_names:
            fail(f"普通节点与 VLESS 客户端重名：{name}")
        all_names.add(name)
    if args.validate_route_nodes:
        try:
            validate_route_nodes(private_rules, all_names)
        except SubscriptionRulesError as error:
            fail(str(error))
    if not all_names and not args.allow_empty:
        # 平时一台都没有多半是登记读错了，不拿空的盖掉现有订阅；删设备收拾（X16）删到一台不剩时才许发空的
        fail("当前没有可发布的普通节点或 VLESS 客户端")

    try:
        publication_state = load_publication_state(args.publication_state)
    except PublicationStateError as error:
        fail(str(error))
    disabled_publications = set(publication_state["disabled"])
    clean_mode_nodes = set(publication_state["clean_mode"])
    try:
        proxy_inputs = load_proxy_inputs(args.proxy_inputs)
        consistent_exit_ids = effective_dns_exit_ids(relay_config, proxy_inputs["exits"])
        # Standalone publication must pass the same type/gateway/worker-port
        # checks as server reconciliation; never advertise a bypass instead.
        if consistent_exit_ids and set(render_exit_dns_workers(args.server_relay, args.proxy_inputs)) != consistent_exit_ids:
            fail("出口一致 DNS 缺少匹配的服务端解析进程配置")
    except (ProxyResourceError, RelayError) as error:
        fail(str(error))
    def apply_private_rules(subscription: dict, name: str) -> None:
        try:
            if any(item["route"] == "MID" for item in private_rules["dns_rules"]):
                # Older skeletons still list 1.1.1.1#PROXY as a general
                # upstream. Complete the existing guarded resource migration
                # before validating an explicitly requested MID exception.
                # Profiles without MID exceptions retain their exact ordering.
                configure_vps_resource_downloads(
                    subscription, str((relay_config or {}).get("vless_node_name", "SERVER.RELAY.VLESS")),
                    subscription_rules=private_rules, node_name=name,
                )
            apply_subscription_rules(
                subscription, private_rules, node_name=name,
                protected_endpoints=[awg_endpoint, relay_address, stable_endpoint, str(vless_template.get("server", ""))],
                protected_networks=[awg_network], protected_hosts=host_mappings, catalog=proxy_inputs,
            )
        except SubscriptionRulesError as error:
            fail(str(error))

    def preserve_local_proxy(subscription: dict) -> None:
        if proxy_inputs["exits"]:
            return
        group = next((item for item in subscription.get("proxy-groups", []) if item.get("name") == "PROXY"), None)
        if isinstance(group, dict) and not group.get("proxies"):
            group["proxies"] = CommentedSeq(["MID"])
        configure_provider_empty_fallback(subscription, "MID")

    def publish(
        name: str,
        kind: str,
        subscription: dict,
        comment_disabled_rules: bool = False,
    ) -> None:
        download_name = f"clash-{name}.yaml"
        path = args.staging_dir / download_name
        content = write_subscription(
            yaml,
            subscription,
            path,
            comment_disabled_rules=comment_disabled_rules,
        )
        token = token_for(name)
        disk_name = download_name
        if args.awg_credentials is not None:
            disk_name = path_component(token, download_name)
            os.link(path, args.staging_dir / disk_name)
        downloads.append({
            "peer_name": name,
            "node_kind": kind,
            "token": token,
            "download_name": download_name,
            "payload_path": str(args.final_dir / disk_name),
            "content_type": "text/yaml; charset=utf-8",
            "sha256": hashlib.sha256(content).hexdigest(),
            "file_size": len(content),
        })

    for name, _ in awg_peers:
        if name in disabled_publications:
            continue
        subscription = copy.deepcopy(base)
        apply_mid_identity(subscription, mid_identity(name))
        selected_exit_ids_for_node = apply_exit_projection(
            subscription, proxy_inputs, name, "awg"
        )
        if name in clean_mode_nodes:
            apply_clean_projection(subscription)
        add_vless_server_relay(subscription, name, selected_exit_ids_for_node)
        preserve_local_proxy(subscription)
        apply_private_rules(subscription, name)
        configure_vps_resource_downloads(
            subscription, str((relay_config or {}).get("vless_node_name", "SERVER.RELAY.VLESS")),
            subscription_rules=private_rules, node_name=name, force="connection" in private_rules,
        )
        apply_internal_hosts(subscription, host_mappings)
        add_route_exclusion(subscription, awg_network)
        rules = [f"IP-CIDR,{awg_network},DIRECT,no-resolve",
                 *internal_domain_rules(host_mappings, awg_network, "DIRECT")]
        if vps_ipv4:
            add_route_exclusion(subscription, f"{vps_ipv4}/32")
            rules.insert(0, direct_rule(vps_ipv4))
        if awg_endpoint:
            try:
                endpoint_address = ipaddress.ip_address(awg_endpoint)
                add_route_exclusion(
                    subscription,
                    f"{endpoint_address}/{endpoint_address.max_prefixlen}",
                )
            except ValueError:
                pass
            rules.insert(0, direct_rule(awg_endpoint))
        prepend_rules(subscription, list(dict.fromkeys(rules)))  # AWG 端点写的就是这个 IP 时不重复
        prepend_rules(subscription, [CLIENT_PROCESS_DIRECT_RULE])
        publish(name, "amneziawg", subscription)

    for name in sorted(vless_clients):
        client = vless_clients[name]
        if not isinstance(client, dict) or not client.get("enabled", True):
            continue
        if name in disabled_publications:
            continue
        client_id = client.get("uuid", "")
        if not isinstance(client_id, str) or not client_id:
            fail(f"VLESS 客户端 {name} 缺少 UUID")
        legacy_stash = client.get("legacy_stash", False)
        if not isinstance(legacy_stash, bool):
            fail(f"VLESS 客户端 {name} 的 legacy_stash 必须是布尔值")
        subscription = copy.deepcopy(base)
        apply_mid_identity(subscription, mid_identity(name))
        selected_exit_ids_for_node = apply_exit_projection(
            subscription, proxy_inputs, name, "vless"
        )
        if name in clean_mode_nodes:
            apply_clean_projection(subscription)
        vless_relay_group_names, preserved_relay_names = add_vless_server_relay(
            subscription, name, selected_exit_ids_for_node
        )
        preserve_local_proxy(subscription)
        apply_private_rules(subscription, name)
        configure_vps_resource_downloads(
            subscription, str((relay_config or {}).get("vless_node_name", "SERVER.RELAY.VLESS")),
            subscription_rules=private_rules, node_name=name, force="connection" in private_rules,
        )
        apply_internal_hosts(subscription, host_mappings)
        apply_vless_proxy_hosts(subscription, host_mappings)
        node = copy.deepcopy(vless_template)
        node_name = f"PRIVATE-{name}"
        node["name"] = node_name
        node["uuid"] = client_id
        if stable_endpoint:
            node["server"] = stable_endpoint
        endpoint = str(node.get("server", ""))
        if not endpoint:
            fail(f"VLESS 客户端 {name} 的节点模板缺少 server")
        append_node(subscription, node)
        if endpoint:
            try:
                endpoint_address = ipaddress.ip_address(endpoint)
                add_route_exclusion(subscription, f"{endpoint_address}/{endpoint_address.max_prefixlen}")
            except ValueError:
                pass
        if vps_ipv4:
            add_route_exclusion(subscription, f"{vps_ipv4}/32")
        prepend_rules(subscription, [
            *([direct_rule(vps_ipv4)] if vps_ipv4 else []),
            direct_rule(endpoint),
            f"IP-CIDR,{awg_network},{node_name},no-resolve",
            *internal_domain_rules(host_mappings, awg_network, node_name),
        ])
        apply_stash_benchmark(subscription)
        if legacy_stash:
            apply_legacy_stash_compat(
                subscription,
                relay_address,
                str(relay_node["name"]) if relay_node is not None else "",
                preserved_relay_names,
                vless_relay_group_names,
            )
        else:
            try:
                apply_stash_bootstrap_with_layout(subscription, proxy_inputs, private_rules)
            except ValueError as error:
                fail(str(error))
        publish(name, "vless", subscription, comment_disabled_rules=True)

    return write_publication()


if __name__ == "__main__":
    raise SystemExit(main())
