"""Synthetic visual-review data; never reads host configuration or credentials."""

from __future__ import annotations

from datetime import datetime, timezone


LONG_NAME = "office-workstation-development-team-01"
SERVICE_IDS = ("amneziawg", "management", "vless", "clash", "mosh", "ssh", "firewall")
TASK_STATES = ("waiting_confirmation", "queued", "running", "succeeded", "failed", "cancelled", "waiting_rollback_confirmation", "rolled_back")
TASK_IDS = {state: "task-" + format(index, "032x") for index, state in enumerate(TASK_STATES, 1)}


# 和线上一致：公网只开 443，客户端经公网前门连 wss://域名:443，wstunnel 只听本机。
PASSTHROUGH = [{"sni": "hub.example.net", "upstream": "10.20.0.73:8444"},
               {"sni": "app.example.net", "upstream": "10.20.0.150:8443"}]
FRONTDOOR = {"fqdn": "www.example.net", "port": 443, "exclusive": True, "passthrough": PASSTHROUGH}


def peer_ports_status() -> dict:
    """节点互访临时端口拦截：已开启，有几条最近被拦的记录（UU 远程这类远控软件的直连）。"""
    return {
        "schema_version": 1, "enabled": True, "pending": False, "active": True, "blocked": 37,
        "range": [49152, 65535], "error": "", "network_writes": True,
        "recent": [
            {"at": "2026-11-11T09:12:40Z", "source": "10.20.0.202", "source_name": "apie-p15v",
             "target": "10.20.0.110", "target_name": "mackbook", "protocol": "TCP", "port": 54063},
            {"at": "2026-11-11T09:12:31Z", "source": "10.20.0.110", "source_name": "mackbook",
             "target": "10.20.0.202", "target_name": "apie-p15v", "protocol": "UDP", "port": 56871},
        ],
    }


def home_lan_status(registered: bool = True) -> dict:
    """在家直连：登记了家里网络，NAS 和台式机有家里地址，单独登记了 hub；路由器换过，有一份新 MAC 等确认。

    MAC 用文档保留段，地址、域名都是示例：真实的家里数据不进仓库。
    """
    nodes = [
        {"name": "demo-desktop", "address": "10.20.0.10", "active": True, "home_address": "192.168.0.105",
         "domains": [], "wildcards": []},
        {"name": LONG_NAME, "address": "10.20.0.11", "active": True, "home_address": "", "domains": [], "wildcards": []},
        {"name": "nas-storage-primary", "address": "10.20.0.12", "active": True, "home_address": "192.168.0.101",
         "domains": ["nas.internal.example", "backup-storage.internal.example"], "wildcards": ["*.apps.internal.example"]},
    ]
    empty = {"version": 1, "network": None, "addresses": {}, "names": {}, "dismissed": {}}
    if not registered:
        return {"schema_version": 1, "error": "", "revision": "e" * 64, "config": empty, "network_writes": True,
                "awg_network": "10.20.0.0/24", "nodes": [{**item, "home_address": ""} for item in nodes],
                "address_domains": {}, "resolved": None, "warnings": [], "pending": [], "now": 1_800_000_000}
    config = {"version": 1, "network": {"name": "家里", "cidr": "192.168.0.0/24", "gateway": "192.168.0.1",
                                        "gateway_mac": "00:00:5e:00:53:01",
                                        "anchor": {"name": "nas.internal.example", "port": 443}},
              "addresses": {"demo-desktop": "192.168.0.105", "nas-storage-primary": "192.168.0.101"},
              "names": {"hub.internal.example": "demo-desktop"}, "dismissed": {}}
    names = {"backup-storage.internal.example": "192.168.0.101", "hub.internal.example": "192.168.0.105",
             "nas.internal.example": "192.168.0.101"}
    return {
        "schema_version": 1, "error": "", "revision": "e" * 64, "config": config, "network_writes": True,
        "awg_network": "10.20.0.0/24", "nodes": nodes, "address_domains": {"192.168.50.12": ["git.internal.example"]},
        "resolved": {"name": "家里", "cidr": "192.168.0.0/24", "gateway": "192.168.0.1",
                     "gateway_mac": "00:00:5e:00:53:01",
                     "anchor": {"host": "nas.internal.example", "address": "192.168.0.101", "port": 443}, "names": names},
        "warnings": [],
        "pending": [{"node": LONG_NAME, "address": "10.20.0.11", "received_at": 1_800_000_000 - 600, "network": "家里",
                     "gateway": "192.168.0.1", "gateway_mac": "00:00:5e:00:53:2a", "previous_mac": "00:00:5e:00:53:01"}],
        "now": 1_800_000_000,
    }


def frontdoor_status() -> dict:
    """network.frontdoor.status：一条直通都好，一条后端没在答、DNS 还没加。"""
    return {
        "schema_version": 1, "error": "", "revision": "d" * 64, "network_writes": True,
        "config": {"schema_version": 1, "enabled": True, "fqdn": "www.example.net", "listen_port": 9443,
                   "public_port": 443, "tls_cert": "", "tls_key": "", "exclusive": True, "site_port": 9444,
                   "passthrough": [dict(item) for item in PASSTHROUGH]},
        "nginx_installed": True, "nginx_active": True, "listening": True, "site_listening": True,
        "stream_module": True, "public_listeners": [], "cert_present": True, "routes": [], "site": {},
        "reality_targets": ["127.0.0.1:9443"], "reality_uses_frontdoor": True, "probe": {"ok": True},
        "passthrough_checks": [
            {"sni": "app.example.net", "upstream": "10.20.0.150:8443", "reachable": False, "dns": "missing",
             "addresses": [], "frontdoor_addresses": ["203.0.113.10"]},
            {"sni": "hub.example.net", "upstream": "10.20.0.73:8444", "reachable": True, "dns": "ok",
             "addresses": ["203.0.113.10"], "frontdoor_addresses": ["203.0.113.10"]},
        ],
    }


def wstunnel_status(enabled: bool = True, firewall_open: bool = False, channels: list[dict] | None = None,
                    listen_port: int = 8444, tls_enabled: bool = False, frontdoor: dict | None = FRONTDOOR,
                    **facts) -> dict:
    """network.wstunnel.status as lib/server_kit_wstunnel.build_status reports it, built with root's own helpers.

    frontdoor=None 是没有公网前门、直连公网端口的老样子。"""
    from lib.server_kit_wstunnel import (
        RESERVED_PORTS, assign_local_ports, client_instructions, enabled_channels, normalize_config, revision_of,
    )
    if channels is None:
        channels = [
            # 覆盖包含低位本地端口的 SSH 和 HTTPS 通道。
            {"id": "awg", "name": "AWG 隧道", "protocol": "udp", "target_host": "127.0.0.1", "target_port": 443,
             "local_port": 51820, "enabled": True},
            {"id": "storage-ssh", "name": "存储节点 SSH", "protocol": "tcp", "target_host": "10.20.0.73", "target_port": 22,
             "local_port": 12222, "enabled": True},
            {"id": "storage-https", "name": "存储节点 HTTPS", "protocol": "tcp", "target_host": "10.20.0.73", "target_port": 443,
             "local_port": 443, "enabled": True},
            {"id": "storage-admin", "name": "存储管理页", "protocol": "tcp", "target_host": "10.20.0.73",
             "target_port": 9443, "enabled": False},
        ]
    config = normalize_config({"enabled": enabled, "listen_port": listen_port, "tls_enabled": tls_enabled,
                               "firewall_open": firewall_open, "channels": channels,
                               **({"listen_host": "127.0.0.1"} if frontdoor else {})})
    config["channels"] = assign_local_ports(config["channels"], listen_port)
    path_prefix = "/" + "5" * 32 if enabled else ""
    show_client = enabled and (frontdoor or firewall_open) and enabled_channels(config)
    instructions = (client_instructions(config, path_prefix, "203.0.113.10",
                                        frontdoor=(frontdoor["fqdn"], frontdoor["port"]) if frontdoor else None)
                    if show_client else {"client_command": "", "channel_forwards": [], "awg_endpoint": "", "mtu_note": ""})
    return {"schema_version": 1, "available": True, "error": "", "revision": revision_of(config), "config": config,
            "awg_udp_port": 443, "path_prefix": path_prefix, "binary_installed": enabled,
            "unit": "server-kit-wstunnel.service", "service_enabled": enabled, "service_active": enabled,
            "listening": enabled, "firewall_active": True, "firewall_open_runtime": firewall_open,
            "firewall_temporary_runtime": False, "firewall_in_sync": True, "firewall_pending": False,
            "default_port": 8443, "reserved_ports": sorted(RESERVED_PORTS), "awg_address": "10.20.0.1",
            "instructions": instructions, "network_writes": True,
            "firewall_base": {"active": True, "public": firewall_open, "temporary": False},
            "hot_reload": enabled, "public_host": "203.0.113.10", "active_connections": 3 if enabled else 0,
            "frontdoor": dict(frontdoor) if frontdoor else None,
            "channel_checks": {
                channel["id"]: (
                    {"reachable": True, "latency_ms": None, "error": "", "note": "本机 AWG 正在监听"}
                    if channel["protocol"] == "udp" else
                    {"reachable": True, "latency_ms": 4, "error": "", "note": ""}
                    if channel["target_host"] != "office-pc" else
                    {"reachable": False, "latency_ms": None, "error": "主机名解析不了", "note": ""}
                ) for channel in enabled_channels(config)
            } if enabled else {},
            "peers": [{"name": "bot-grok", "address": "10.20.0.150"}, {"name": "office-pc", "address": "10.20.0.101"},
                      {"name": "home-nas", "address": "10.20.0.73"}],
            **facts}


def make_task(state: str, task_id: str | None = None) -> dict:
    labels = {"waiting_confirmation": "待确认", "queued": "排队中", "running": "执行中",
              "succeeded": "成功", "failed": "失败", "cancelled": "已取消",
              "waiting_rollback_confirmation": "等待回滚确认", "rolled_back": "已回滚"}
    task = {
        "id": task_id or TASK_IDS[state], "action": "network.permission.allow", "actor": "preview",
        "state": state, "state_label": labels[state],
        "terminal": state in {"succeeded", "failed", "cancelled", "rolled_back"},
        "preview": {"title": "为开发工作站新增内网访问权限", "summary": "这是一项仅在本地内存中模拟的变更，不会修改任何真实节点或服务。",
                    "facts": {"受限节点": LONG_NAME, "目标": "nas-storage-primary", "端口": "22,443,8000-8010", "协议": "TCP", "连接保护": "现有管理入口保持不变"},
                    "stages": ["核验当前权限", "校验候选配置", "应用并验证"]},
        "progress": {"message": "正在校验候选配置…" if state == "running" else labels[state]},
        "created_at": "2026-09-24T09:41:05.000Z", "result": {},
        "transitions": [{"to_state": "waiting_confirmation", "message": "已生成影响预览", "occurred_at": "2026-09-24T09:41:05.000Z"}],
    }
    if state == "failed":
        task["error"] = {"code": "preview_validation_failed", "message": "模拟校验失败：目标节点已离线。原访问策略已保留，可检查节点连接后重试。"}
    if state == "succeeded":
        task["result"] = {"client": LONG_NAME, "target": "nas-storage-primary", "operation": "allow"}
    if state == "waiting_rollback_confirmation":
        task["action"] = "network.public_endpoint.apply"
        task["result"] = {"remaining_seconds": 240}
    return task


def build_fixtures(scenario: str = "rich") -> dict:
    now = datetime.now(timezone.utc).isoformat()
    # 和线上一样：登记表里的每个服务都列出来（lib/server_kit_services.py）
    from lib.server_kit_services import SERVICES as REGISTERED
    services = [{"id": item.id, "label": item.label, "state": "已停止" if item.id == "mosh" else "运行中",
                 "autostart": "按需" if item.id in {"mosh", "exit-dns"} else "自启", "unit": item.unit,
                 "detail": ("仅公钥认证 · 内网管理入口受保护" if item.id == "ssh"
                            else "5 个实例运行中 · " + item.detail if item.template else item.detail or "配置与实际状态一致"),
                 "ports": [{"protocol": "tcp", "port": "9080" if item.id == "management" else "443",
                            "scope": "AWG 内网" if item.id == "management" else "公网", "state": "监听中"}]
                 if item.managed else []}
                for item in REGISTERED]
    snapshot = {"schema_version": 1, "summary": {"running": len(services) - 1, "stopped": 1, "failed": 0, "missing": 0},
                "services": services,
                "unregistered_units": [{"unit": "server-kit-tcp-split@.service", "retired": "TCP 中转 2026-10-24 已下线"}],
                "resources": {"cpu": {"cores": 4, "load_1": 0.82, "load_5": 0.46, "load_15": 0.38},
                              "memory": {"total_bytes": 4 * 1024**3, "used_bytes": 1879048192, "usage_percent": 43.75},
                              "disk": {"total_bytes": 80 * 1024**3, "used_bytes": 23 * 1024**3, "usage_percent": 28.75}, "uptime_seconds": 3841532}}
    exits = [{"id": "333333333333", "name": "dedicated-us-primary", "default": True, "type": "socks5", "server": "us-egress.example", "port": 1080},
             {"id": "444444444444", "name": "dedicated-eu-failover", "default": False, "type": "vless", "server": "eu-backup-egress-with-a-long-name.example", "port": 443}]
    names = ["demo-desktop", LONG_NAME, "nas-storage-primary", "iphone-travel", "retired-laptop"]
    nodes = []
    for index, name in enumerate(names):
        awg = index < 3
        node = {"name": name, "kind": "awg" if awg else "vless", "kind_label": "AmneziaWG" if awg else "VLESS",
                "address": f"10.20.0.{index + 10}" if awg else "—", "state": "已禁用" if index == 4 else "已启用",
                "published": index < 3, "publication_state": "已发布" if index < 3 else "待同步",
                "detail": "普通双向节点" if awg else "单向访问节点 · 2 条内网授权", "protected": index == 0,
                "access_mode": "unrestricted" if index == 0 else "restricted", "custody": "client", "public_key_fingerprint": "0123456789abcdef",
                "domains": ["nas.internal.example", "backup-storage.internal.example"] if index == 2 else [],
                "legacy_stash": False, "clean_mode": False, "exit_ids": [exits[0]["id"]], "exit_names": [exits[0]["name"]],
                "permissions": [{"target": "all", "target_label": "全部节点", "ip": "", "ports": [], "ports_label": "全部端口", "network": "all", "network_label": "全部协议"}] if index == 0 else [
                    {"target": "nas-storage-primary", "target_label": "nas-storage-primary", "ip": "10.20.0.12", "ports": [22, 443, *range(8000, 8011)], "ports_label": "22, 443, 8000-8010", "network": "tcp", "network_label": "TCP"},
                    {"target": "vps", "target_label": "VPS 本机", "ip": "10.20.0.1", "ports": [53], "ports_label": "53", "network": "udp", "network_label": "UDP"}]}
        nodes.append(node)
    # 临时端口拦截开着（同 peer_ports_status）：连接视图里不受限的 demo-desktop 到别的 AWG 节点是「临时端口除外」（X11）
    network = {"schema_version": 1, "writes_enabled": True, "subscriptions_configured": True, "sync_available": True,
               "topology_context": {"hub_address": "10.20.0.1", "vless_networks": {}, "peer_ephemeral_block": True},
               "pending_vless": False, "pending_access": False, "management_peer": names[0], "management_port": 9080, "exit_options": exits, "nodes": nodes,
               "summary": {"awg_active": 3, "awg_disabled": 0, "vless_active": 1, "vless_disabled": 1, "disabled_total": 1, "published": 3, "stale": 1},
               "host_records": [{"address": "192.168.50.12", "domains": ["git.internal.example", "*.build-cache.internal.example"]},
                                {"address": "2001:db8:100:200::50", "domains": ["ipv6-storage.internal.example"]}],
               "publications": [{"name": n["name"], "kind": n["kind"], "kind_label": n["kind_label"], "state": n["publication_state"], "resource_id": n["name"]} for n in nodes if n["published"]],
               "subscription_items": [{**n, "resource_id": n["name"]} for n in nodes],
               "targets": [{"name": "all", "label": "全部节点"}, {"name": "vps", "label": "VPS 本机"}] + [{"name": n["name"], "label": n["name"] + " · " + n["address"]} for n in nodes[:3]],
               "enrollment_history": [{"name": "new-tablet", "state": "已超时", "completed_at": now}], "pending_enrollments": []}
    countries = [("all", "全部地区"), ("hk", "香港"), ("tw", "台湾"), ("jp", "日本"), ("sg", "新加坡"), ("us", "美国"), ("de", "德国"), ("fr", "法国"), ("kr", "韩国"), ("uk", "英国")]
    proxy = {"schema_version": 2, "revision": "a" * 64, "configured": True, "airport_count": 3, "active_airport_count": 2,
             "airports": [{"id": str(index + 1) * 12, "name": name, "host": host, "enabled": index != 2, "countries": ["hk", "jp", "sg", "us", "de"], "country_labels": ["香港", "日本", "新加坡", "美国", "德国"]}
                          for index, (name, host) in enumerate([("主用机场 · 日常与远程办公", "primary-subscription.example"), ("备用机场 · 亚太与欧美跨地区线路", "subscription-with-a-deliberately-long-hostname.example"), ("归档机场", "archived.example")])],
             "country_options": [{"id": code, "label": label} for code, label in countries], "exits": exits, "exit_count": 2, "exit": {**exits[0], "configured": True}}
    firewall_ports = {"schema_version": 1, "firewall_active": True, "items": [
        {"scope": "public", "scope_label": "公网", "protocol": "tcp", "port": 5201, "duration": "temporary", "remaining_seconds": 3450, "active": True, "expires_at": now},
        {"scope": "amneziawg", "scope_label": "AmneziaWG 内网", "protocol": "udp", "port": 5202, "duration": "permanent", "remaining_seconds": 0, "active": True, "expires_at": ""}]}
    ssh_keys = {"schema_version": 1, "items": [{"type": "ssh-ed25519", "fingerprint": "SHA256:ABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789abcdefghi", "name": name, "key_id": "key-" + str(i) * 64, "deletable": i != 1} for i, name in enumerate(["管理工作站（受保护）", "开发笔记本 - development-team-workstation", "应急恢复密钥"], 1)]}
    managed_ports = {"schema_version": 1, "items": [{"target_id": key, "service_id": key, "label": label, "port": port, "protocol": "udp" if key == "amneziawg" else "tcp", "scope": "public", "scope_label": "公网", "changeable": True} for key, label, port in [("amneziawg", "AWG 入口", 51820), ("clash", "Clash 订阅", 52541)]]}
    descriptions = {}
    for service in services:
        key = service["id"]
        descriptions[key] = {"service": service, "allowed_operations": ["start"] if key == "mosh" else ["stop", "restart"] if key == "clash" else [],
                             "restriction": "网络入口受保护，修改前需经过独立确认与回滚验证。" if key in {"amneziawg", "management", "vless", "ssh", "firewall"} else "",
                             "inventory": {"schema_version": 1, "service_id": key, "facts": {"运行模式": "已托管", "连接保护": "已开启", "配置核验": "通过"},
                                           "items": [{"name": n["name"], "state": n["state"], "detail": n["detail"], "resource_id": n["name"]} for n in nodes[:3]]},
                             "firewall_ports": firewall_ports, "ssh_keys": ssh_keys, "managed_ports": managed_ports}
    endpoint = {"configured": True, "fqdn": "vpn-gateway-development.example", "current_ipv4": "203.0.113.10", "dns_ipv4s": ["203.0.113.10"], "matches_current_ipv4": True, "dns_ttl_status": "60 秒", "diagnostics": [], "recovery_hint": "开机后会立即上报新的公网地址。"}
    duckdns = {"configured": True, "enabled": True, "provider": "dnspod", "provider_label": "腾讯云 DNSPod", "fqdn": endpoint["fqdn"], "zone": "example", "record": "vpn-gateway-development", "credentials_present": True, "last_result": "ok", "last_update_at": now, "last_ipv4": "203.0.113.10", "dns_ipv4s": ["203.0.113.10"], "timer_state": "enabled", "diagnostics": []}
    titles = {
        "ssh_auth": "SSH 仅公钥认证", "ssh_listener": "SSH 公网 / 内网监听", "firewall": "主机防火墙",
        "wstunnel_firewall": "wstunnel 公网放行",
    }
    transactions = {key: {"schema_version": 1, "transaction_type": key, "title": title, "state": "idle", "expires_at": "", "remaining_seconds": 0, "writes_enabled": True, "ready": True, "blockers": [], "rollback_seconds": 300, "independent_session": True, "changes": [{"label": "公网监听", "current": "原配置", "target": "候选配置", "changed": True}], "verifications": ["新建公网 SSH 连接", "新建 AWG 内网 SSH 连接"]} for key, title in titles.items()}
    transactions["wstunnel_firewall"].update(
        changes=[{"label": "公网 TCP 8444（wstunnel）", "current": "已放行", "target": "未放行", "changed": True}],
        verifications=["从受限网络用 wstunnel 客户端探测隧道是否建立", "确认 SSH、VLESS、管理面板与 AWG 内网仍正常"])
    backups = {"schema_version": 1, "items": [{"backup_id": "backup-20260924T094100Z-1234abcd", "format_version": 2, "created_at": now, "host": "preview-host", "cipher": "AES-256-GCM", "categories": ["amneziawg", "management", "server-kit", "firewall"], "file_count": 24, "size": 327680, "download_name": "backup-20260924T094100Z-1234abcd.skb", "key_custody_version": 2, "client_private_keys": "excluded", "restore_allowed": True, "assurance_state": "cleanup_ready"}]}
    restore = {"schema_version": 1, "state": "idle", "backup_id": "", "expires_at": "", "remaining_seconds": 0, "rollback_seconds": 300, "changed_count": 0, "categories": [], "verifications": [], "writes_enabled": True, "last_outcome": ""}
    endpoint_transaction = {"state": "idle", "remaining_seconds": 0, "rollback_seconds": 300, "independent_session": True, "last_outcome": ""}
    if scenario == "pending":
        network.update(pending_access=True, pending_vless=True)
        transactions["firewall"].update(state="pending", remaining_seconds=240)
        endpoint_transaction.update(state="pending", remaining_seconds=240)
        restore.update(state="pending", remaining_seconds=240, backup_id=backups["items"][0]["backup_id"], changed_count=3, categories=["server-kit"], verifications=["请使用另一条连接核验内网"])
    result = {"overview": snapshot, "network": network, "proxy": proxy, "descriptions": descriptions,
              "endpoint": endpoint, "endpoint_transaction": endpoint_transaction, "duckdns": duckdns,
              "firewall_ports": firewall_ports, "ssh_keys": ssh_keys, "managed_ports": managed_ports,
              "transactions": transactions, "backups": backups, "restore": restore,
              "wstunnel": wstunnel_status(), "frontdoor": frontdoor_status(),
              "peer_ports": peer_ports_status(), "home_lan": home_lan_status(),
              "enrollment": {"schema_version": 1, "suggested_address": "10.20.0.20/32", "server_public_key": "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=", "endpoint": "vpn-gateway-development.example:51820", "address": "10.20.0.20/32", "allowed_ips": "10.20.0.0/24", "dns": "10.20.0.1", "mtu": 1280},
              "tasks": {TASK_IDS[state]: make_task(state) for state in TASK_STATES},
              "audit": {"chain_valid": True, "items": [{"operation": "network.permission.allow", "timestamp": now, "actor": "preview", "service_id": "network", "outcome": outcome} for outcome in ("success", "timeout", "failed")]}}
    if scenario == "empty":
        for key in ("nodes", "publications", "subscription_items", "host_records", "enrollment_history"):
            network[key] = []
        network["summary"] = {key: 0 for key in network["summary"]}
        proxy.update(airports=[], exits=[], airport_count=0, active_airport_count=0, exit_count=0, configured=False)
        for group in (backups, firewall_ports, ssh_keys, result["audit"]):
            group["items"] = []
        transactions["wstunnel_firewall"].update(
            ready=False, blockers=["请先启用 wstunnel 服务。"],
            changes=[{"label": "公网 TCP 8444（wstunnel）", "current": "未放行", "target": "已放行", "changed": True}])
        result["wstunnel"] = wstunnel_status(enabled=False, firewall_open=False, channels=[
            {"id": "awg", "name": "AWG 隧道", "protocol": "udp", "target_host": "127.0.0.1", "target_port": 443, "enabled": True}])
        result["tasks"] = {}
        result["home_lan"] = home_lan_status(registered=False)
        endpoint.update(configured=False, fqdn="", dns_ipv4s=[], matches_current_ipv4=None)
        duckdns.update(configured=False, enabled=False, credentials_present=False, fqdn="", provider_label="未配置")
        for description in descriptions.values():
            description["inventory"]["items"] = []
    return result
