#!/usr/bin/env python3
"""管理 Clash/Stash 的服务端 Shadowsocks 与 VLESS 转发身份。"""

from __future__ import annotations

import argparse
import copy
import hashlib
import hmac
import ipaddress
import json
import re
import secrets
import sys
import uuid
from collections.abc import Iterable
from pathlib import Path

try:
    from .server_kit_mid_identity import MID_BLOCK_TAG, MID_EMAIL_PREFIX, MID_LEGACY_EMAIL_PATTERN, guard_rule, guard_targets, \
        insert_legacy_guard, insert_mid_guard, mid_email, retire_legacy, tag_legacy_clients, verify_subscriptions
    from .server_kit_proxy_resources import ProxyResourceError, exit_publish_token
    from .server_kit_public_endpoint import vps_self_addresses
    from .server_kit_xray_stats import XrayStatsError, render_xray_stats
    from .xray_dial_guard import DialGuardError, apply_dial_marks
    from .server_kit_relay_config import DEFAULT_CLIENT_CIPHER, DEFAULT_METHOD, DEFAULT_VLESS_NODE_NAME, MAX_SALTS, \
        NAME_PATTERN, SCHEMA_VERSION, RelayError, _atomic_write, _exit_proxies, _load_json, _valid_port, load_config
    from .server_kit_relay_dns import _consistent_dns_endpoints, configure_dns
except ImportError:
    from server_kit_mid_identity import MID_BLOCK_TAG, MID_EMAIL_PREFIX, MID_LEGACY_EMAIL_PATTERN, guard_rule, guard_targets, \
        insert_legacy_guard, insert_mid_guard, mid_email, retire_legacy, tag_legacy_clients, verify_subscriptions
    from server_kit_proxy_resources import ProxyResourceError, exit_publish_token
    from server_kit_public_endpoint import vps_self_addresses
    from server_kit_xray_stats import XrayStatsError, render_xray_stats
    from xray_dial_guard import DialGuardError, apply_dial_marks
    from server_kit_relay_config import DEFAULT_CLIENT_CIPHER, DEFAULT_METHOD, DEFAULT_VLESS_NODE_NAME, MAX_SALTS, \
        NAME_PATTERN, SCHEMA_VERSION, RelayError, _atomic_write, _exit_proxies, _load_json, _valid_port, load_config
    from server_kit_relay_dns import _consistent_dns_endpoints, configure_dns


# 2026-10 以前的 2053 Reality 救援入站（ADR 0009 去掉了）：重写 xray 配置时删掉它。
RETIRED_RESCUE_TAG = "vless-public-rescue"
INBOUND_TAG = "server-kit-relay"
OUTBOUND_TAG = "server-kit-relay-exit"
BLOCK_OUTBOUND_TAG = "server-kit-relay-block"
DEFAULT_NODE_NAME = "SERVER.RELAY"
VLESS_EMAIL_PREFIX = "server-kit-relay-vless:"
DEFAULT_AWG_STATE = Path("/etc/amneziawg/manager.conf")
DEFAULT_XRAY_PUBLIC_STATE = Path("/etc/default/vless-manager-public")


class NameCaseConflict(RelayError):
    """新名字和已有的只差大小写（见 case_clash）：命令行打安全诊断 name_case_conflict，面板说「换个名字」。"""


def initialize(path: Path, port: int) -> dict:
    existing = load_config(path, required=False)
    if existing is not None:
        if existing["port"] != port:
            raise RelayError(f"服务端中转已使用端口 {existing['port']}，不会静默改成 {port}。")
        return existing
    value = {
        "schema_version": SCHEMA_VERSION,
        "enabled": True,
        "shadowsocks_enabled": True,
        "listen": "0.0.0.0",
        "port": _valid_port(port),
        "method": DEFAULT_METHOD,
        "client_cipher": DEFAULT_CLIENT_CIPHER,
        "password": secrets.token_urlsafe(32),
        "node_name": DEFAULT_NODE_NAME,
        "vless_enabled": False,
        "identity_secret": "",
        "vless_node_name": DEFAULT_VLESS_NODE_NAME,
    }
    _atomic_write(path, value)
    return value


def enable_vless(path: Path) -> dict:
    value = load_config(path)
    assert value is not None
    if not value["identity_secret"]:
        value["identity_secret"] = secrets.token_urlsafe(32)
    value["vless_enabled"] = True
    _atomic_write(path, value)
    return value


def disable_shadowsocks(path: Path) -> dict:
    value = load_config(path)
    assert value is not None
    value["shadowsocks_enabled"] = False
    _atomic_write(path, value)
    return value


def case_clash(name: str, existing: Iterable[str]) -> str:
    """existing 里和 name 只差大小写的那个（没有是空串）。xray 按小写给 VLESS 客户端的 email 判重（26.3.27
    proxy/vless/validator.go），server-kit-mid:Phone 和 server-kit-mid:phone 同在一个入站时入站起不来，
    relay-refresh、整份刷新全跟着失败（转发身份 server-kit-relay-vless: 也一样）。"""
    return next((other for other in existing if other != name and other.lower() == name.lower()), "")


def existing_names(peer_dbs: Iterable[Path] = (), vless_policies: Iterable[Path] = ()) -> list[str]:
    """登记里现有的名字：AWG（启用、停用的清单）和 VLESS 客户端（现行、候选策略里的，启用、停用都算）。文件不在就是没有。"""
    names: list[str] = []
    for path in peer_dbs:
        try:
            names += [line.split("\t", 1)[0] for line in path.read_text(encoding="utf-8").splitlines() if line]
        except FileNotFoundError:
            pass
    for vless_policy in vless_policies:
        if vless_policy.exists():
            clients = _load_json(vless_policy).get("clients", {})
            names += [name for name in clients if isinstance(name, str)] if isinstance(clients, dict) else []
    return names


def new_identity(path: Path, name: str, existing: Iterable[str] = ()) -> bool:
    """给新建的设备（同名的旧设备可能删过）一份新盐，返回写没写。没配服务端转发就什么都不做：没发过转发身份，
    以后启用时的身份密钥也是新生成的。写不进去抛错，调用方整个导入失败（不退回只按名字算）。
    和已有名字只差大小写的不建（审查一低 8，见 case_clash）。"""
    if not NAME_PATTERN.fullmatch(name):
        raise RelayError(f"订阅名称无效：{name}")
    other = case_clash(name, existing)
    if other:
        raise NameCaseConflict(f"名字 {name} 和已有的 {other} 只差大小写：xray 按小写认身份，两台同在会让代理入站起不来。换个名字。")
    value = load_config(path, required=False)
    if value is None:
        return False
    salts = dict(value.get("identity_salts", {}))
    salts[name] = secrets.token_hex(16)
    if len(salts) > MAX_SALTS:
        raise RelayError("服务端转发身份盐太多。")
    value["identity_salts"] = dict(sorted(salts.items()))
    _atomic_write(path, value)
    return True


def forget_identity(path: Path, name: str) -> bool:
    """删设备收拾时删它的盐（没配服务端转发、没有它的盐就不动）。"""
    if not NAME_PATTERN.fullmatch(name):
        raise RelayError(f"订阅名称无效：{name}")
    value = load_config(path, required=False)
    if value is None or name not in value.get("identity_salts", {}):
        return False
    salts = {key: item for key, item in value["identity_salts"].items() if key != name}
    if salts:
        value["identity_salts"] = salts
    else:
        value.pop("identity_salts")
    _atomic_write(path, value)
    return True


def _derived_uuid(secret: str, message: str) -> str:
    digest = hmac.new(secret.encode("utf-8"), message.encode("utf-8"), hashlib.sha256).digest()
    identity = bytearray(digest[:16])
    identity[6] = (identity[6] & 0x0F) | 0x40
    identity[8] = (identity[8] & 0x3F) | 0x80
    return str(uuid.UUID(bytes=bytes(identity)))


def _identity_subject(relay: dict, name: str) -> str:
    if not NAME_PATTERN.fullmatch(name):
        raise RelayError(f"订阅名称无效：{name}")
    # 名字里不许有「#」：带盐的输入和任何不带盐的名字都撞不上
    salt = relay.get("identity_salts", {}).get(name, "")
    return f"{name}#{salt}" if salt else name


def relay_client_uuid(relay: dict, name: str, exit_id: str = "") -> str:
    subject = _identity_subject(relay, name)
    secret = relay.get("identity_secret", "")
    if not isinstance(secret, str) or len(secret) < 32:
        raise RelayError("VLESS 服务端转发身份密钥无效。")
    return _derived_uuid(secret, f"{VLESS_EMAIL_PREFIX}{subject}:{exit_id}")


def mid_identity_secret(relay: dict | None) -> str:
    """每台 MID 身份用的密钥（X17 第二段）：和转发身份同一把，不看 enabled、vless_enabled。没有 server-relay.json 或
    没有密钥（只开过 Shadowsocks 中转、没配过）时是空串：xray 里不写每台的，订阅照旧用共用的。relay-refresh 和订阅生成
    都只经这里判断，两边一致（订阅发了 xray 没有的 UUID，那台的 MID 就断）。"""
    secret = relay.get("identity_secret", "") if isinstance(relay, dict) else ""
    return secret if isinstance(secret, str) and len(secret) >= 32 else ""


def mid_client_uuid(relay: dict, name: str) -> str:
    """这台的 MID 身份：HMAC(identity_secret, "server-kit-mid:<名字>[#<盐>]")。前缀和转发身份不同，不会相等；
    不带出口，换出口不变；换盐（同名重新导入、新建）就换，删设备收拾删盐。"""
    subject = _identity_subject(relay, name)
    secret = mid_identity_secret(relay)
    if not secret:
        raise RelayError("没有服务端转发身份密钥，MID 只能用共用身份。")
    return _derived_uuid(secret, f"{MID_EMAIL_PREFIX}{subject}")


def mid_subscription_uuid(relay: dict | None, name: str) -> str | None:
    """订阅里这台 ENDPOINT.MID.443 该用的 UUID；None 是用共用的（骨架里那个）。"""
    return mid_client_uuid(relay, name) if relay is not None and mid_identity_secret(relay) else None


def _subscription_names(peer_db_path: Path, vless_policy_path: Path) -> list[str]:
    names: set[str] = set()
    try:
        peer_lines = peer_db_path.read_text(encoding="utf-8").splitlines()
    except FileNotFoundError:
        peer_lines = []
    for line in peer_lines:
        name = line.split("\t", 1)[0]
        if not NAME_PATTERN.fullmatch(name):
            raise RelayError(f"AWG 节点名称无效：{name}")
        names.add(name)
    # 没有权限文件就是没有 VLESS 客户端（订阅生成那边也这样读）
    policy = _load_json(vless_policy_path) if vless_policy_path.exists() else {}
    clients = policy.get("clients", {})
    if not isinstance(clients, dict):
        raise RelayError("VLESS 权限文件中的 clients 必须是对象。")
    for name, client in clients.items():
        if not NAME_PATTERN.fullmatch(name):
            raise RelayError(f"VLESS 客户端名称无效：{name}")
        if isinstance(client, dict) and client.get("enabled", True):
            names.add(name)
    clashes = sorted({tuple(sorted((name, case_clash(name, names)))) for name in names if case_clash(name, names)})
    if clashes:   # 渲染出来 xray 也起不来：先说清楚是哪几个名字（审查一低 8）
        raise RelayError("这些名字只差大小写，xray 按小写认身份，入站起不来：" + "；".join("、".join(pair) for pair in clashes)
                         + "。改掉其中一个再刷新。")
    return sorted(names)


def render_xray(
    config_path: Path,
    inputs_path: Path,
    xray_path: Path,
    peer_db_path: Path = Path("/etc/amneziawg/peers.tsv"),
    vless_policy_path: Path = Path("/etc/server-kit/vless-access.json"),
    public_tag: str = "vless-public",
    *,
    self_addresses: Iterable[str] = (),
) -> dict:
    relay = load_config(config_path)
    assert relay is not None
    try:
        targets = guard_targets(self_addresses)
    except ValueError as error:
        raise RelayError(str(error)) from error
    xray = copy.deepcopy(_load_json(xray_path))
    inbounds = xray.setdefault("inbounds", [])
    outbounds = xray.setdefault("outbounds", [])
    routing = xray.setdefault("routing", {})
    rules = routing.setdefault("rules", []) if isinstance(routing, dict) else None
    if not isinstance(inbounds, list) or not isinstance(outbounds, list) or not isinstance(rules, list):
        raise RelayError("Xray 的 inbounds、outbounds 或 routing.rules 格式无效。")

    inbounds[:] = [item for item in inbounds if not isinstance(item, dict) or item.get("tag") != INBOUND_TAG]
    outbounds[:] = [
        item for item in outbounds
        if not isinstance(item, dict)
        or (
            not str(item.get("tag", "")).startswith(f"{OUTBOUND_TAG}-")
            and item.get("tag") not in {OUTBOUND_TAG, BLOCK_OUTBOUND_TAG, MID_BLOCK_TAG}
        )
    ]
    rules[:] = [
        item for item in rules
        if not isinstance(item, dict)
        or (
            not str(item.get("outboundTag", "")).startswith(f"{OUTBOUND_TAG}-")
            and item.get("outboundTag") not in {OUTBOUND_TAG, BLOCK_OUTBOUND_TAG, MID_BLOCK_TAG}
            and INBOUND_TAG not in item.get("inboundTag", [])
            and not any(
                isinstance(user, str)
                and (user.startswith((VLESS_EMAIL_PREFIX, MID_EMAIL_PREFIX)) or MID_LEGACY_EMAIL_PATTERN.fullmatch(user))
                for user in item.get("user", [])
            )
        )
    ]
    # 公网只留 443（ADR 0009）：旧的 2053 救援入站重写时直接删掉，不再给它同步转发身份。
    inbounds[:] = [item for item in inbounds if not (isinstance(item, dict) and item.get("tag") == RETIRED_RESCUE_TAG)]
    vless_inbounds = [
        item for item in inbounds
        if isinstance(item, dict) and item.get("protocol") == "vless" and item.get("tag") == public_tag
    ]
    for inbound in vless_inbounds:
        clients = inbound.setdefault("settings", {}).setdefault("clients", [])
        if not isinstance(clients, list):
            raise RelayError(f"VLESS 入站 {inbound.get('tag', '')} 的客户端格式无效。")
        clients[:] = [
            client for client in clients
            if not isinstance(client, dict)
            or not str(client.get("email", "")).startswith((VLESS_EMAIL_PREFIX, MID_EMAIL_PREFIX))
        ]
        # X17（独立审查中 1）：嗅探 routeOnly 开着时，按名字连 A、Host 或 SNI 写公网域名 B，路由按 B 比、拨号按 A 连，
        # 挡法就绕过去了。规则里没有按域名、协议匹配的，嗅探出来的东西没人用，去掉。
        inbound.pop("sniffing", None)
    # X17：共用 MID 身份（通用客户端）打标、挡私网和 VPS 自己的地址，转发关着也写（server_kit_mid_identity）
    legacy_emails = tag_legacy_clients(vless_inbounds)
    default_flow = next(
        (
            str(client.get("flow", ""))
            for inbound in vless_inbounds
            for client in inbound["settings"]["clients"]
            if isinstance(client, dict) and client.get("flow")
        ),
        "",
    )
    # X17 第二段：每个订阅名字一个 MID 身份，和通用客户端一样带 flow、排在它后面（通用客户端照旧是第一个），走 direct；
    # 转发关着也写，只看有没有身份密钥（mid_identity_secret，订阅生成也只看它）
    mid_emails: list[str] = []
    if mid_identity_secret(relay):
        for name in _subscription_names(peer_db_path, vless_policy_path):
            entry = {"id": mid_client_uuid(relay, name), "email": mid_email(name)}
            if default_flow:
                entry["flow"] = default_flow
            for inbound in vless_inbounds:
                inbound["settings"]["clients"].append(dict(entry))
            mid_emails.append(entry["email"])

    if not relay["enabled"]:
        insert_mid_guard(xray, mid_emails, targets)
        insert_legacy_guard(xray, legacy_emails, targets, BLOCK_OUTBOUND_TAG)
        return apply_dial_marks(xray)   # X20：拨号挡法的 mark，恢复的旧配置经 relay-refresh 也补上

    exit_proxies, default_exit_id, node_exit_selections = _exit_proxies(inputs_path)
    dns_endpoints = _consistent_dns_endpoints(relay, exit_proxies)
    exit_ids = [item["id"] for item in exit_proxies]
    if relay["shadowsocks_enabled"]:
        inbounds.append({
            "tag": INBOUND_TAG,
            "listen": relay["listen"],
            "port": relay["port"],
            "protocol": "shadowsocks",
            "settings": {
                "network": "tcp,udp",
                "method": relay["method"],
                "password": relay["password"],
                "email": "server-kit-relay",
            },
            "sniffing": {"enabled": True, "destOverride": ["http", "tls", "quic"]},
        })
    outbound_tags: dict[str, str] = {}
    for exit_proxy in exit_proxies:
        server = {
            "address": exit_proxy["server"],
            "port": exit_proxy["port"],
        }
        if exit_proxy["username"] or exit_proxy["password"]:
            server["users"] = [{
                "user": exit_proxy["username"],
                "pass": exit_proxy["password"],
                "level": 0,
            }]
        if exit_proxy["id"] in dns_endpoints:
            server = dns_endpoints[exit_proxy["id"]]
        outbound_tag = f"{OUTBOUND_TAG}-{exit_proxy['id']}"
        outbound_tags[exit_proxy["id"]] = outbound_tag
        outbounds.append({
            "tag": outbound_tag,
            "protocol": "socks",
            "settings": {"servers": [server]},
        })
    outbounds.append({
        "tag": BLOCK_OUTBOUND_TAG,
        "protocol": "blackhole",
        "settings": {},
    })
    if relay["shadowsocks_enabled"]:
        rules.insert(0, {
            "type": "field", "inboundTag": [INBOUND_TAG],
            "outboundTag": outbound_tags[default_exit_id],
        })
        rules.insert(0, {
            "type": "field", "inboundTag": [INBOUND_TAG], "ip": ["geoip:private"],
            "outboundTag": BLOCK_OUTBOUND_TAG,
        })
    if relay["vless_enabled"]:
        if not vless_inbounds:
            raise RelayError("没有可承载服务端转发身份的公网 VLESS 入站。")
        routing["domainStrategy"] = "IPIfNonMatch"
        names = _subscription_names(peer_db_path, vless_policy_path)
        emails_by_exit: dict[str, list[str]] = {exit_id: [] for exit_id in exit_ids}
        all_emails: list[str] = []
        for name in names:
            selected_ids = node_exit_selections.get(name, [default_exit_id])
            for exit_id in selected_ids:
                if exit_id not in outbound_tags:
                    continue
                email = f"{VLESS_EMAIL_PREFIX}{name}:{exit_id}"
                emails_by_exit[exit_id].append(email)
                all_emails.append(email)
                for inbound in vless_inbounds:
                    clients = inbound["settings"]["clients"]
                    entry = {
                        "id": relay_client_uuid(relay, name, exit_id), "email": email,
                    }
                    if default_flow:
                        entry["flow"] = default_flow
                    clients.append(entry)
        for exit_id, emails in emails_by_exit.items():
            if emails:
                rules.insert(0, {
                    "type": "field", "user": emails,
                    "outboundTag": outbound_tags[exit_id],
                })
        if all_emails:
            rules.insert(0, guard_rule(all_emails, targets, BLOCK_OUTBOUND_TAG))
    insert_mid_guard(xray, mid_emails, targets)
    insert_legacy_guard(xray, legacy_emails, targets, BLOCK_OUTBOUND_TAG)
    if relay["vless_enabled"]:
        try:
            xray = render_xray_stats(xray)
        except XrayStatsError as error:
            raise RelayError(str(error)) from error
    return apply_dial_marks(xray)


def retire_mid_legacy(
    config_path: Path, xray_path: Path, public_tag: str = "vless-public", *, payload_dir: Path | None = None,
) -> tuple[dict, bool]:
    """X17 第二步：共用 MID 身份换成哪都不发的值，返回（候选配置，换没换）；怎么换见 server_kit_mid_identity.retire_legacy。
    新值由身份密钥算（固定输入）：跑两次第二次不换。给了 payload_dir（现发布的订阅）就先核：每份的 MID 在换完的配置里。"""
    secret = mid_identity_secret(load_config(config_path))
    if not secret:
        raise RelayError("没有服务端转发身份密钥：设备没有自己的 MID 身份，退了共用的全体 MID 断，不退。")
    xray = copy.deepcopy(_load_json(xray_path))
    try:
        changed = retire_legacy(xray, public_tag, lambda email: _derived_uuid(secret, f"server-kit-mid-legacy-retired:{email}"))
    except ValueError as error:
        raise RelayError(str(error)) from error
    problems = verify_subscriptions(payload_dir, xray) if payload_dir is not None else []
    if problems:
        raise RelayError("现发布的订阅还有用着共用 MID 的，先整份刷新订阅再退：" + "；".join(problems))
    return xray, changed


def subscription_node(config_path: Path, server_address: str) -> dict | None:
    relay = load_config(config_path, required=False)
    if relay is None or not relay["enabled"] or not relay["shadowsocks_enabled"]:
        return None
    candidate = server_address.strip().rstrip(".")
    try:
        server_address = str(ipaddress.ip_address(candidate.strip("[]")))
    except ValueError:
        try:
            server_address = candidate.encode("idna").decode("ascii").lower()
        except UnicodeError as error:
            raise RelayError("服务端中转订阅地址必须是有效 IP 或域名。") from error
        labels = server_address.split(".")
        label_pattern = re.compile(r"[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\Z")
        if (
            len(server_address) > 253
            or len(labels) < 2
            or any(not label_pattern.fullmatch(label) for label in labels)
        ):
            raise RelayError("服务端中转订阅地址必须是有效 IP 或域名。")
    return {
        "name": relay["node_name"],
        "type": "ss",
        "server": server_address,
        "port": relay["port"],
        "cipher": relay["client_cipher"],
        "password": relay["password"],
        "udp": True,
    }


def vless_subscription_nodes(
    config_path: Path,
    name: str,
    template: dict,
    exit_records: list[dict],
) -> list[dict]:
    relay = load_config(config_path, required=False)
    if relay is None or not relay["enabled"] or not relay["vless_enabled"]:
        return []
    if not isinstance(template, dict) or template.get("type") != "vless":
        raise RelayError("VLESS 服务端转发缺少有效节点模板。")
    nodes: list[dict] = []
    for record in exit_records:
        if not isinstance(record, dict):
            raise RelayError("VLESS 服务端转发出口记录无效。")
        exit_id = record.get("id")
        exit_name = record.get("name")
        if not isinstance(exit_id, str) or not re.fullmatch(r"[a-f0-9]{12}", exit_id):
            raise RelayError("VLESS 服务端转发出口标识无效。")
        if not isinstance(exit_name, str) or not exit_name.strip():
            raise RelayError("VLESS 服务端转发出口名称无效。")
        node = copy.deepcopy(template)
        try:
            publish_token = exit_publish_token(exit_name)
        except ProxyResourceError as error:
            raise RelayError(str(error)) from error
        node["name"] = f"{relay['vless_node_name']}.{publish_token}"
        node["uuid"] = relay_client_uuid(relay, name, exit_id)
        nodes.append(node)
    return nodes


def vless_subscription_node(config_path: Path, name: str, template: dict) -> dict | None:
    """兼容旧调用方；新订阅应使用 vless_subscription_nodes。"""

    nodes = vless_subscription_nodes(
        config_path, name, template,
        [{"id": "000000000001", "name": "默认出口"}],
    )
    return nodes[0] if nodes else None


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    subparsers = parser.add_subparsers(dest="command", required=True)
    init = subparsers.add_parser("init")
    init.add_argument("--config", type=Path, required=True)
    init.add_argument("--port", type=int, required=True)
    enable = subparsers.add_parser("enable-vless")
    enable.add_argument("--config", type=Path, required=True)
    disable_ss = subparsers.add_parser("disable-shadowsocks")
    disable_ss.add_argument("--config", type=Path, required=True)
    dns_mode = subparsers.add_parser("configure-dns")
    dns_mode.add_argument("--config", type=Path, required=True)
    dns_mode.add_argument("--clash-inputs", type=Path, required=True)
    dns_mode.add_argument("--exit-id", action="append", default=[])
    for command in ("new-identity", "forget-identity"):
        identity = subparsers.add_parser(command)
        identity.add_argument("--config", type=Path, required=True)
        identity.add_argument("--name", required=True)
        if command == "new-identity":   # 核和已有名字只差大小写（审查一低 8）
            identity.add_argument("--peers", type=Path, action="append", default=[])
            identity.add_argument("--vless-policy", type=Path, action="append", default=[])   # 现行、候选都给
    render = subparsers.add_parser("render-xray")
    render.add_argument("--config", type=Path, required=True)
    render.add_argument("--clash-inputs", type=Path, required=True)
    render.add_argument("--xray", type=Path, required=True)
    render.add_argument("--output", type=Path, required=True)
    render.add_argument("--peer-db", type=Path, default=Path("/etc/amneziawg/peers.tsv"))
    render.add_argument("--vless-policy", type=Path, default=Path("/etc/server-kit/vless-access.json"))
    render.add_argument("--public-tag", default="vless-public")
    render.add_argument("--awg-state", type=Path, default=DEFAULT_AWG_STATE)
    render.add_argument("--xray-public-state", type=Path, default=DEFAULT_XRAY_PUBLIC_STATE)
    retire = subparsers.add_parser("retire-mid-legacy")
    retire.add_argument("--config", type=Path, required=True)
    retire.add_argument("--xray", type=Path, required=True)
    retire.add_argument("--public-tag", default="vless-public")
    retire.add_argument("--payload-dir", type=Path, required=True)
    retire.add_argument("--output", type=Path, required=True)
    args = parser.parse_args()
    try:
        if args.command == "init":
            relay = initialize(args.config, args.port)
            print(json.dumps({
                "schema_version": SCHEMA_VERSION,
                "enabled": relay["enabled"],
                "port": relay["port"],
                "node_name": relay["node_name"],
            }, ensure_ascii=False, separators=(",", ":")))
        elif args.command == "enable-vless":
            relay = enable_vless(args.config)
            print(json.dumps({
                "schema_version": SCHEMA_VERSION,
                "vless_enabled": relay["vless_enabled"],
                "vless_node_name": relay["vless_node_name"],
            }, ensure_ascii=False, separators=(",", ":")))
        elif args.command == "disable-shadowsocks":
            relay = disable_shadowsocks(args.config)
            print(json.dumps({
                "schema_version": SCHEMA_VERSION,
                "shadowsocks_enabled": relay["shadowsocks_enabled"],
                "port": relay["port"],
            }, ensure_ascii=False, separators=(",", ":")))
        elif args.command == "new-identity":
            new_identity(args.config, args.name, existing_names(args.peers, args.vless_policy))
        elif args.command == "forget-identity":
            forget_identity(args.config, args.name)
        elif args.command == "retire-mid-legacy":
            rendered, changed = retire_mid_legacy(args.config, args.xray, args.public_tag, payload_dir=args.payload_dir)
            _atomic_write(args.output, rendered, 0o640)
            print(json.dumps({"changed": changed}))   # 新 UUID 不往外打
        elif args.command == "configure-dns":
            relay = configure_dns(args.config, args.clash_inputs, args.exit_id)
            print(json.dumps({"dns_consistent_exit_ids": relay["dns_consistent_exit_ids"]}))
        else:
            addresses, warnings = vps_self_addresses(args.awg_state, args.xray_public_state)
            for message in warnings:
                print(f"警告：{message}", file=sys.stderr)
            rendered = render_xray(
                args.config, args.clash_inputs, args.xray,
                args.peer_db, args.vless_policy, args.public_tag, self_addresses=addresses,
            )
            _atomic_write(args.output, rendered, 0o640)
    except NameCaseConflict as error:   # 管理脚本只转安全诊断（审查二低 5）
        print(f"SERVER_KIT_DIAGNOSTIC:name_case_conflict\n{error}", file=sys.stderr)
        return 1
    except (RelayError, DialGuardError, OSError) as error:
        parser.error(str(error))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
