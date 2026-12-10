"""通过唯一管理 seam 读取和变更托管服务。"""

from __future__ import annotations

import json
from typing import Any

from django.conf import settings

from control_plane.client import AgentClient, AgentError


SUBSCRIPTION_RULES_REQUEST_MAX_BYTES = 60 * 1024


def read_host(intent: str, service_id: str = "") -> dict[str, Any]:
    """按页面意图读取完整视图，页面无需了解底层事实组合。"""
    # A cold page collector may use the runner's full 15-second budget.
    # Only extend these read-only requests, not unrelated management actions.
    try:
        result = AgentClient(settings.SERVER_KIT_AGENT_SOCKET, timeout=20.0).request(
            "host.read", {"intent": intent, "service_id": service_id}
        )
    except OSError as error:
        # Deep-link landings use the same safe unavailable-state UI as home.
        # Do not expose socket details or automatically repeat any request.
        raise AgentError("暂时无法读取主机状态，请稍后重试。", "agent_unavailable") from error
    view = result.get("view")
    if not isinstance(view, dict):
        raise RuntimeError("管理代理返回了无效主机视图")
    return view


def describe_service(service_id: str) -> dict[str, Any]:
    return read_host("service", service_id)


def preview_change_task(
    service_id: str, operation: str, actor: str
) -> dict[str, Any]:
    return AgentClient(settings.SERVER_KIT_AGENT_SOCKET).request(
        "task.preview",
        {
            "action": "service.change",
            "arguments": {"service_id": service_id, "operation": operation},
            "actor": actor,
        },
    )


def confirm_change_task(task_id: str, actor: str, confirm_text: str = "") -> dict[str, Any]:
    """确认任务。root 在预览里标了 protected_confirm 的（会断开经隧道接入的 VPN），必须手打对那段文字。

    所有确认入口都走这里，所以换一个会话、或把任务交给别的确认地址，都绕不过去。
    """
    task = change_task(task_id)
    preview = task.get("preview") if isinstance(task, dict) and isinstance(task.get("preview"), dict) else {}
    expected = preview.get("protected_confirm")
    if isinstance(expected, str) and expected and confirm_text.strip() != expected:
        raise AgentError(f"这一步会断开经隧道接入的 VPN，需要在确认框里输入「{expected}」", code="confirm_text_required")
    return AgentClient(settings.SERVER_KIT_AGENT_SOCKET).request(
        "task.confirm", {"task_id": task_id, "actor": actor}
    )


def cancel_change_task(task_id: str, actor: str) -> dict[str, Any]:
    return AgentClient(settings.SERVER_KIT_AGENT_SOCKET).request(
        "task.cancel", {"task_id": task_id, "actor": actor}
    )


def change_task(task_id: str) -> dict[str, Any]:
    return AgentClient(settings.SERVER_KIT_AGENT_SOCKET).request(
        "task.get", {"task_id": task_id}
    )


def change_tasks() -> dict[str, Any]:
    return AgentClient(settings.SERVER_KIT_AGENT_SOCKET).request("task.list", {})


def reveal_clash_resource(resource: str, item_id: str, actor: str) -> dict[str, Any]:
    client = AgentClient(settings.SERVER_KIT_AGENT_SOCKET, timeout=30.0)
    return client.request(
        "service.reveal",
        {
            "service_id": "clash",
            "resource": resource,
            "item_id": item_id,
            "actor": actor,
            "confirmed": True,
        },
    )


def network_overview() -> dict[str, Any]:
    return read_host("network")


def network_telemetry() -> dict[str, Any]:
    """Use the shared lightweight sampler, never the full configuration reader."""
    return AgentClient(settings.SERVER_KIT_AGENT_SOCKET, timeout=5.0).request(
        "network.telemetry", {}
    )


def public_endpoint_status() -> dict[str, Any]:
    return AgentClient(settings.SERVER_KIT_AGENT_SOCKET).request("network.public_endpoint.status", {})


def public_endpoint_transaction_status(actor: str, session_id: str) -> dict[str, Any]:
    return AgentClient(settings.SERVER_KIT_AGENT_SOCKET).request(
        "network.public_endpoint.transaction.status",
        {"actor": actor, "session_id": session_id},
    )


def duckdns_status() -> dict[str, Any]:
    return AgentClient(settings.SERVER_KIT_AGENT_SOCKET).request("network.duckdns.status", {})


def preview_duckdns_task(
    operation: str, provider: str, fqdn: str, token: str, secret_id: str,
    secret_key: str, zone: str, actor: str,
) -> dict[str, Any]:
    return AgentClient(settings.SERVER_KIT_AGENT_SOCKET, timeout=35.0).request(
        "task.preview",
        {
            "action": "network.duckdns.change",
            "arguments": {
                "operation": operation, "provider": provider, "fqdn": fqdn, "token": token,
                "secret_id": secret_id, "secret_key": secret_key, "zone": zone,
            },
            "actor": actor,
        },
    )


def preview_public_endpoint_task(
    operation: str, fqdn: str, session_id: str, actor: str
) -> dict[str, Any]:
    return AgentClient(settings.SERVER_KIT_AGENT_SOCKET).request(
        "task.preview", {
            "action": "network.public_endpoint.change",
            "arguments": {
                "operation": operation, "fqdn": fqdn, "session_id": session_id,
            },
            "actor": actor,
        }
    )


def enrollment_context() -> dict[str, Any]:
    """返回网页内置密钥生成器创建客户端配置所需的公开参数。"""
    return AgentClient(settings.SERVER_KIT_AGENT_SOCKET).request("network.enrollment.context", {})


def enrollment_overview() -> dict[str, Any]:
    return AgentClient(settings.SERVER_KIT_AGENT_SOCKET).request("network.enrollment.overview", {})


def preview_network_node_task(
    kind: str, operation: str, name: str, address: str, actor: str,
) -> dict[str, Any]:
    return AgentClient(settings.SERVER_KIT_AGENT_SOCKET).request(
        "task.preview",
        {
            "action": "network.node.change",
            "arguments": {
                "kind": kind,
                "operation": operation,
                "name": name,
                "address": address,
            },
            "actor": actor,
        },
    )


def preview_node_domains_task(
    name: str, domains: list[str], actor: str,
) -> dict[str, Any]:
    return AgentClient(settings.SERVER_KIT_AGENT_SOCKET).request(
        "task.preview",
        {
            "action": "network.node.domains",
            "arguments": {"name": name, "domains": domains},
            "actor": actor,
        },
    )


def preview_address_domains_task(
    address: str, domains: list[str], actor: str,
) -> dict[str, Any]:
    return AgentClient(settings.SERVER_KIT_AGENT_SOCKET).request(
        "task.preview",
        {
            "action": "network.address.domains",
            "arguments": {"address": address, "domains": domains},
            "actor": actor,
        },
    )


def preview_network_node_import_task(
    name: str, address: str, public_key: str, preshared_key: str, actor: str,
) -> dict[str, Any]:
    return AgentClient(settings.SERVER_KIT_AGENT_SOCKET).request(
        "task.preview",
        {
            "action": "network.node.import",
            "arguments": {
                "name": name, "address": address, "public_key": public_key,
                "preshared_key": preshared_key,
            },
            "actor": actor,
        },
    )


def preview_network_device_approve_task(
    name: str, address: str, public_key: str, preshared_key: str, profile_token: str, actor: str,
) -> dict[str, Any]:
    return AgentClient(settings.SERVER_KIT_AGENT_SOCKET).request(
        "task.preview",
        {
            "action": "network.node.approve",
            "arguments": {
                "name": name, "address": address, "public_key": public_key,
                "preshared_key": preshared_key, "profile_token": profile_token,
            },
            "actor": actor,
        },
    )


def preview_network_node_rekey_task(
    name: str, address: str, public_key: str, preshared_key: str, actor: str,
) -> dict[str, Any]:
    return AgentClient(settings.SERVER_KIT_AGENT_SOCKET).request(
        "task.preview",
        {
            "action": "network.node.rekey",
            "arguments": {
                "name": name, "address": address,
                "public_key": public_key, "preshared_key": preshared_key,
            },
            "actor": actor,
        },
    )


def preview_network_permission_task(
    operation: str, client_name: str, target: str, ports: str,
    network: str, actor: str,
) -> dict[str, Any]:
    return AgentClient(settings.SERVER_KIT_AGENT_SOCKET).request(
        "task.preview",
        {
            "action": "network.permission.change",
            "arguments": {
                "operation": operation,
                "client": client_name,
                "target": target,
                "ports": ports,
                "network": network,
            },
            "actor": actor,
        },
    )


def preview_network_permission_batch_task(
    client_name: str, rules: list[dict[str, str]], actor: str,
) -> dict[str, Any]:
    return AgentClient(settings.SERVER_KIT_AGENT_SOCKET).request(
        "task.preview",
        {"action": "network.permission.batch", "arguments": {"client": client_name, "rules": rules}, "actor": actor},
    )


def preview_subscription_sync_task(actor: str) -> dict[str, Any]:
    return AgentClient(settings.SERVER_KIT_AGENT_SOCKET).request(
        "task.preview",
        {"action": "network.subscriptions.sync", "arguments": {}, "actor": actor},
    )


def subscription_rules_status() -> dict[str, Any]:
    return AgentClient(settings.SERVER_KIT_AGENT_SOCKET).request(
        "network.subscription_rules.status", {},
    )


def preview_subscription_rules_task(
    direct_rules: list[dict[str, Any]], dns_rules: list[dict[str, Any]],
    reject_rules: list[dict[str, Any]], actor: str, expected_revision: str,
    *, route_rules: list[dict[str, Any]] | None = None, connection: dict[str, Any] | None = None,
) -> dict[str, Any]:
    params = {"action": "network.subscription_rules.change", "arguments": {
        "direct_rules": direct_rules, "dns_rules": dns_rules, "reject_rules": reject_rules,
        "route_rules": route_rules or [], "expected_revision": expected_revision,
    }, "actor": actor}
    if connection is not None:
        params["arguments"]["connection"] = connection
    # Match AgentClient's actual UTF-8 wire encoding, including its fixed-size
    # request identifier and newline. Leave headroom below the 64 KiB socket cap.
    envelope = {"version": 1, "request_id": "0" * 32, "action": "task.preview", "params": params}
    encoded_size = len(json.dumps(envelope, ensure_ascii=False, separators=(",", ":")).encode("utf-8")) + 1
    if encoded_size > SUBSCRIPTION_RULES_REQUEST_MAX_BYTES:
        raise AgentError("规则内容超过 60 KiB，请减少规则数量或缩短 DNS 地址后重试；现有规则未修改。", "invalid_params")
    return AgentClient(settings.SERVER_KIT_AGENT_SOCKET).request(
        "task.preview", params,
    )


def preview_subscription_rotate_task(name: str, actor: str) -> dict[str, Any]:
    return AgentClient(settings.SERVER_KIT_AGENT_SOCKET).request(
        "task.preview",
        {
            "action": "network.subscription.rotate",
            "arguments": {"name": name},
            "actor": actor,
        },
    )


def preview_subscription_state_task(
    name: str, state: str, actor: str
) -> dict[str, Any]:
    return AgentClient(settings.SERVER_KIT_AGENT_SOCKET).request(
        "task.preview",
        {
            "action": "network.subscription.state",
            "arguments": {"name": name, "state": state},
            "actor": actor,
        },
    )


def audit_log() -> dict[str, Any]:
    return AgentClient(settings.SERVER_KIT_AGENT_SOCKET).request("audit.list", {})


def record_audit_event(operation: str, actor: str) -> dict[str, Any]:
    return AgentClient(settings.SERVER_KIT_AGENT_SOCKET).request(
        "audit.event", {"service_id": "accounts", "operation": operation, "actor": actor}
    )


def proxy_resources() -> dict[str, Any]:
    return read_host("proxy")


def reveal_proxy_resource(resource: str, item_id: str, actor: str) -> dict[str, Any]:
    """通过统一敏感资源 seam 领取机场链接或出口配置。"""

    return AgentClient(settings.SERVER_KIT_AGENT_SOCKET, timeout=30.0).request(
        "service.reveal",
        {
            "service_id": "clash",
            "resource": resource,
            "item_id": item_id,
            "actor": actor,
            "confirmed": True,
        },
    )


def test_proxy_resources(actor: str) -> dict[str, Any]:
    return AgentClient(settings.SERVER_KIT_AGENT_SOCKET, timeout=35.0).request(
        "network.proxy.test", {"actor": actor}
    )


def preview_proxy_change_task(
    values: dict[str, object], actor: str
) -> dict[str, Any]:
    return AgentClient(settings.SERVER_KIT_AGENT_SOCKET).request(
        "task.preview",
        {
            "action": "network.proxy.update",
            "arguments": values,
            "actor": actor,
        },
    )


def preview_node_exits_task(name: str, exit_ids: list[str], actor: str) -> dict[str, Any]:
    """Preview a node exit selection through the transactional proxy updater."""
    return preview_proxy_change_task({
        "operation": "node_exits_set",
        "airport_id": "", "airport_name": "", "airport_url": "",
        "airport_enabled": False, "countries": [],
        "exit_id": "", "exit_name": "", "exit_default": False,
        "exit_proxy_yaml": "", "awg_name": name, "exit_ids": exit_ids,
    }, actor)


def preview_deployment_task(
    service_id: str, values: dict[str, str], actor: str
) -> dict[str, Any]:
    arguments = {
        "service_id": service_id,
        "port": values.get("port", ""),
        "server_name": values.get("server_name", ""),
        "public_key": values.get("public_key", ""),
        "allow_push": values.get("allow_push", ""),
        "airport_url": values.get("airport_url", ""),
        "exit_proxy_yaml": values.get("exit_proxy_yaml", ""),
    }
    return AgentClient(settings.SERVER_KIT_AGENT_SOCKET).request(
        "task.preview",
        {"action": "deployment.install", "arguments": arguments, "actor": actor},
    )


def manage_security_transaction(
    transaction_type: str, operation: str, actor: str
) -> dict[str, Any]:
    client = AgentClient(settings.SERVER_KIT_AGENT_SOCKET, timeout=190.0)
    return client.request(
        "security.transaction",
        {
            "transaction_type": transaction_type,
            "operation": operation,
            "actor": actor,
            "confirmed": operation in {"apply", "confirm", "rollback"},
        },
    )


TRANSACTIONS_WITHOUT_ENDPOINT = frozenset({"wstunnel_firewall"})


def preview_security_transaction_task(
    transaction_type: str, operation: str, session_id: str,
    public_ip: str, public_port: str, actor: str,
) -> dict[str, Any]:
    arguments: dict[str, str] = {
        "transaction_type": transaction_type,
        "operation": operation,
        "session_id": session_id,
    }
    # wstunnel_firewall 的任务参数不含 SSH 公网监听字段，
    # 管理代理按字段集合严格校验，多传空字符串也会被拒为 invalid_params。
    if transaction_type not in TRANSACTIONS_WITHOUT_ENDPOINT:
        arguments.update({"public_ip": public_ip, "public_port": public_port})
    return AgentClient(settings.SERVER_KIT_AGENT_SOCKET).request(
        "task.preview",
        {
            "action": "security.transaction.change",
            "arguments": arguments,
            "actor": actor,
        },
    )


def firewall_ports() -> dict[str, Any]:
    return AgentClient(settings.SERVER_KIT_AGENT_SOCKET).request(
        "firewall.ports.overview", {}
    )


def managed_ports() -> dict[str, Any]:
    return AgentClient(settings.SERVER_KIT_AGENT_SOCKET).request(
        "managed.ports.overview", {}
    )


def preview_managed_port_task(target_id: str, port: int, actor: str) -> dict[str, Any]:
    return AgentClient(settings.SERVER_KIT_AGENT_SOCKET, timeout=35.0).request(
        "task.preview",
        {
            "action": "managed.port.change",
            "arguments": {"target_id": target_id, "port": port},
            "actor": actor,
        },
    )


def preview_firewall_port_task(
    operation: str, port: int, scope: str, protocol: str,
    duration_seconds: int, actor: str,
) -> dict[str, Any]:
    return AgentClient(settings.SERVER_KIT_AGENT_SOCKET, timeout=35.0).request(
        "task.preview",
        {
            "action": "firewall.port.change",
            "arguments": {
                "operation": operation, "port": port, "scope": scope,
                "protocol": protocol, "duration_seconds": duration_seconds,
            },
            "actor": actor,
        },
    )


def wstunnel_status() -> dict[str, Any]:
    return AgentClient(settings.SERVER_KIT_AGENT_SOCKET, timeout=65.0).request(
        "network.wstunnel.status", {}
    )


def frontdoor_status() -> dict[str, Any]:
    # root 每次都探测前门、逐条查直通的 DNS 和后端（每条最多几秒）
    return AgentClient(settings.SERVER_KIT_AGENT_SOCKET, timeout=65.0).request(
        "network.frontdoor.status", {}
    )


def preview_frontdoor_task(revision: str, actor: str, passthrough: list[dict[str, str]]) -> dict[str, Any]:
    return AgentClient(settings.SERVER_KIT_AGENT_SOCKET, timeout=75.0).request(
        "task.preview",
        {
            "action": "network.frontdoor.change",
            "arguments": {"operation": "passthrough", "revision": revision, "passthrough": passthrough},
            "actor": actor,
        },
    )


def peer_ports_status() -> dict[str, Any]:
    return AgentClient(settings.SERVER_KIT_AGENT_SOCKET, timeout=65.0).request(
        "network.peer_ports.status", {}
    )


def preview_peer_ports_task(operation: str, actor: str) -> dict[str, Any]:
    return AgentClient(settings.SERVER_KIT_AGENT_SOCKET, timeout=75.0).request(
        "task.preview",
        {"action": "network.peer_ports.change", "arguments": {"operation": operation}, "actor": actor},
    )


def home_lan_status() -> dict[str, Any]:
    return AgentClient(settings.SERVER_KIT_AGENT_SOCKET, timeout=65.0).request("network.home_lan.status", {})


def preview_home_lan_task(arguments: dict[str, Any], actor: str) -> dict[str, Any]:
    return AgentClient(settings.SERVER_KIT_AGENT_SOCKET, timeout=75.0).request(
        "task.preview", {"action": "network.home_lan.change", "arguments": arguments, "actor": actor},
    )


def _wstunnel_preview_arguments(
    operation: str, listen_port: int, tls_enabled: bool, revision: str,
    channels: list[dict[str, object]] | None,
) -> dict[str, object]:
    if operation == "channels":
        return {"operation": operation, "revision": revision, "channels": channels or []}
    return {
        "operation": operation,
        "listen_port": listen_port,
        "tls_enabled": tls_enabled,
        "revision": revision,
    }


def preview_wstunnel_task(
    operation: str, listen_port: int, tls_enabled: bool, revision: str, actor: str,
    channels: list[dict[str, object]] | None = None,
) -> dict[str, Any]:
    return AgentClient(settings.SERVER_KIT_AGENT_SOCKET, timeout=75.0).request(
        "task.preview",
        {
            "action": "network.wstunnel.change",
            "arguments": _wstunnel_preview_arguments(operation, listen_port, tls_enabled, revision, channels),
            "actor": actor,
        },
    )


def ssh_keys() -> dict[str, Any]:
    return AgentClient(settings.SERVER_KIT_AGENT_SOCKET).request(
        "ssh.keys.overview", {}
    )


def preview_ssh_key_change_task(
    operation: str, item_id: str, name: str, public_key: str, actor: str
) -> dict[str, Any]:
    return AgentClient(settings.SERVER_KIT_AGENT_SOCKET, timeout=35.0).request(
        "task.preview",
        {
            "action": "ssh.key.change",
            "arguments": {
                "operation": operation,
                "item_id": item_id,
                "name": name,
                "public_key": public_key,
            },
            "actor": actor,
        },
    )


def manage_backup(
    operation: str, actor: str, backup_id: str = "", passphrase: str = ""
) -> dict[str, Any]:
    client = AgentClient(settings.SERVER_KIT_AGENT_SOCKET, timeout=190.0)
    return client.request(
        "backup.manage",
        {
            "operation": operation,
            "backup_id": backup_id,
            "passphrase": passphrase,
            "actor": actor,
            "confirmed": operation not in {"list", "restore_status"},
        },
    )


def preview_backup_task(
    operation: str, backup_id: str, passphrase: str, actor: str
) -> dict[str, Any]:
    return AgentClient(settings.SERVER_KIT_AGENT_SOCKET, timeout=190.0).request(
        "task.preview",
        {
            "action": "backup.manage",
            "arguments": {
                "operation": operation,
                "backup_id": backup_id,
                "passphrase": passphrase,
            },
            "actor": actor,
        },
    )


def preview_backup_restore_task(
    operation: str, backup_id: str, passphrase: str,
    session_id: str, actor: str,
) -> dict[str, Any]:
    return AgentClient(settings.SERVER_KIT_AGENT_SOCKET, timeout=190.0).request(
        "task.preview",
        {
            "action": "backup.restore.change",
            "arguments": {
                "operation": operation, "backup_id": backup_id,
                "passphrase": passphrase, "session_id": session_id,
            },
            "actor": actor,
        },
    )
