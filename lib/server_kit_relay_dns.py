"""出口一致 DNS：每个出口一个本机 DNS worker（端点、配置），VLESS 转发经它解析，解析和出站走同一个出口。

94 从 server_kit_relay 拆出来。render_xray 用 _consistent_dns_endpoints 把出站指到 worker；worker 的起停在
server_kit_exit_dns（事务化）。只朝 server_kit_relay_config 引，不导入 server_kit_relay（它当脚本跑时叫 __main__）。
"""

from __future__ import annotations

import copy
import hashlib
import hmac
import ipaddress
import re
from pathlib import Path

try:
    from .server_kit_relay_config import RelayError, _atomic_write, _exit_proxies, load_config
except ImportError:
    from server_kit_relay_config import RelayError, _atomic_write, _exit_proxies, load_config


def configure_dns(config_path: Path, inputs_path: Path, exit_ids: list[str]) -> dict:
    """Compatibility command: validate old selectors, then enforce every exit."""
    relay = load_config(config_path)
    assert relay is not None
    exits = _exit_proxies(inputs_path)[0]
    known = {item["id"] for item in exits}
    if len(exit_ids) != len(set(exit_ids)) or any(item not in known for item in exit_ids):
        raise RelayError("出口一致 DNS 包含不存在或重复的出口 ID。")
    if not relay["enabled"] or not relay["vless_enabled"]:
        raise RelayError("出口一致 DNS 需要启用 VLESS 服务端转发。")
    # Retain a useful snapshot for older tools. It is not a policy selector:
    # new/deleted exits must take effect without editing this historical field.
    relay["dns_consistent_exit_ids"] = sorted(known)
    _consistent_dns_endpoints(relay, exits)
    _atomic_write(config_path, relay)
    return relay


def effective_dns_exit_ids(relay: dict | None, exits: list[dict]) -> set[str]:
    """Derive the mandatory DNS policy from the live managed-exit catalog.

    Raw catalog records and normalized worker records share the same ``id``.
    SS-only initialization has not yet provisioned the per-exit VLESS identity;
    it remains a transitional state, not an option to disable an active policy.
    """
    if relay is None:
        return set()
    if not relay.get("enabled") or not relay.get("vless_enabled"):
        if relay.get("dns_consistent_exit_ids"):
            raise RelayError("出口一致 DNS 需要启用 VLESS 服务端转发。")
        return set()
    ids: set[str] = set()
    for record in exits:
        exit_id = record.get("id") if isinstance(record, dict) else None
        if not isinstance(exit_id, str) or not re.fullmatch(r"[a-f0-9]{12}", exit_id):
            raise RelayError("出口一致 DNS 的出口节点标识无效。")
        if exit_id in ids:
            raise RelayError("出口一致 DNS 包含重复的出口 ID。")
        ids.add(exit_id)
    return ids


def _consistent_dns_endpoints(relay: dict, exits: list[dict]) -> dict[str, dict]:
    selected = effective_dns_exit_ids(relay, exits)
    endpoints: dict[str, dict] = {}
    used_ports: set[int] = set()
    for item in exits:
        exit_id = item["id"]
        if exit_id not in selected:
            continue
        port = 20000 + int(exit_id, 16) % 30000
        if port in used_ports:
            raise RelayError("出口一致 DNS 本机端口发生冲突，请重新添加其中一个出口以生成新 ID。")
        used_ports.add(port)
        # Only native gateway connections may bootstrap via the OS resolver.
        # A local upstream would allow the worker to dial itself or another worker.
        try:
            address = ipaddress.ip_address(item["server"])
        except ValueError:
            if item["server"].rstrip(".").lower() == "localhost":
                raise RelayError("出口一致 DNS 不允许本机 SOCKS5 上游。")
        else:
            if not address.is_global:
                raise RelayError("出口一致 DNS 需要公网 SOCKS5 上游。")
        password = hmac.new(
            relay["identity_secret"].encode(), f"exit-dns:{exit_id}".encode(), hashlib.sha256,
        ).hexdigest()
        endpoints[exit_id] = {
            "address": "127.0.0.1", "port": port,
            "users": [{"user": "server-kit", "pass": password, "level": 0}],
        }
    return endpoints


def render_exit_dns_workers(config_path: Path, inputs_path: Path) -> dict[str, dict]:
    """Each exit gets its own DNS cache/context; raw DoH transport cannot recurse."""
    relay = load_config(config_path)
    assert relay is not None
    exits = _exit_proxies(inputs_path)[0]
    endpoints = _consistent_dns_endpoints(relay, exits)
    result: dict[str, dict] = {}
    for item in exits:
        local = endpoints.get(item["id"])
        if local is None:
            continue
        server = {"address": item["server"], "port": item["port"]}
        if item["username"] or item["password"]:
            server["users"] = [{"user": item["username"], "pass": item["password"], "level": 0}]
        def outbound(tag: str, strategy: str) -> dict:
            return {
                "tag": tag, "protocol": "socks", "targetStrategy": strategy,
                "settings": {"servers": [copy.deepcopy(server)]},
                "streamSettings": {"sockopt": {"domainStrategy": "AsIs"}},
            }
        result[item["id"]] = {
            "log": {"loglevel": "warning"},
            "dns": {
                "tag": "consistent-dns", "queryStrategy": "UseIPv4",
                "disableFallback": True, "enableParallelQuery": True,
                "servers": [
                    {"address": url, "domains": ["regexp:.*"]}
                    for url in ("https://1.0.0.1/dns-query", "https://8.8.8.8/dns-query")
                ],
                "hosts": {"localhost": "127.0.0.1"},
            },
            "inbounds": [{
                "tag": "local", "listen": "127.0.0.1", "port": local["port"],
                "protocol": "socks", "settings": {
                    "auth": "password", "accounts": [{
                        "user": "server-kit", "pass": local["users"][0]["pass"],
                    }], "udp": True, "ip": "127.0.0.1",
                },
                "sniffing": {"enabled": False},
            }],
            "outbounds": [
                {"tag": "block", "protocol": "blackhole"},
                outbound("resolved-exit", "ForceIPv4"),
                outbound("dns-transport", "AsIs"),
            ],
            "routing": {"domainStrategy": "IPOnDemand", "rules": [
                {"type": "field", "inboundTag": ["consistent-dns"],
                 "ip": ["1.0.0.1/32", "8.8.8.8/32"], "port": "443", "network": "tcp",
                 "outboundTag": "dns-transport"},
                {"type": "field", "inboundTag": ["consistent-dns"], "outboundTag": "block"},
                {"type": "field", "ip": ["geoip:private"], "outboundTag": "block"},
                {"type": "field", "inboundTag": ["local"], "outboundTag": "resolved-exit"},
            ]},
        }
    return result
