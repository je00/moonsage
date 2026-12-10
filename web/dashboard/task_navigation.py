"""Task return links derived from public task facts, never request URLs.

Remember only an allowlisted destination key, not the task payload: this keeps
the source reachable during a later agent outage without retaining secrets.
"""

from collections.abc import Mapping
import re

from django.urls import reverse

from lib import server_kit_services as service_registry


_SESSION_KEY = "task_return_destinations"
_MAX_REMEMBERED = 20
_TASK_ID = re.compile(r"task-[a-f0-9]{32}\Z")
_DESTINATIONS = {
    "nodes": ("network-nodes", "内网节点", ""),
    "proxy": ("network-proxy-resources", "代理资源", ""),
    "domains": ("network-subscriptions", "域名管理", "#host-records"),
    "subscription-rules": ("network-subscription-rules", "通用规则", ""),
    # TCP 中转已下线（2026-10-24）：历史的 network.tcp_split.* 任务和会话里记下的这个键都回到内网访问页。
    "tcp-split": ("network-access", "内网访问", ""),
    "wstunnel": ("network-wstunnel", "wstunnel 配置", ""),
    "passthrough": ("network-passthrough", "按域名直通", ""),
    "peer-ports": ("network-peer-ports", "节点互访端口", ""),
    "home-lan": ("network-home-lan", "在家直连", ""),
    "endpoint": ("network-subscriptions", "域名管理", "#public-endpoint"),
    "ddns": ("network-subscriptions", "域名管理", "#dynamic-dns"),
    "backups": ("backups", "备份", ""),
    "deploy": ("deployment-wizard", "部署向导", ""),
    "security": ("security-transactions", "安全事务", ""),
    "dashboard": ("dashboard", "服务总览", ""),
}
# 任务标题里的服务名 → 服务详情页：名称取自服务登记表，另加几个旧标题里用过的叫法
_SERVICE_LABELS = {
    **{service.label: service.id for service in service_registry.SERVICES if service.managed},
    "公网 VLESS REALITY": "vless",
}
_SERVICE_IDS = frozenset(_SERVICE_LABELS.values())
_MANAGED_PORT_TITLES = {
    "修改Clash 订阅端口": "clash",
    "修改AWG 备用入口 1": "amneziawg",
    "修改AWG 备用入口 2": "amneziawg",
}


def _mapping(value):
    return value if isinstance(value, Mapping) else {}


def _destination_key(task):
    task = _mapping(task)
    action = task.get("action")
    if not isinstance(action, str):
        return ""
    preview = _mapping(task.get("preview"))
    facts = _mapping(preview.get("facts"))
    result = _mapping(task.get("result"))
    if action == "network.subscription_rules.change":
        return "subscription-rules"
    if action.startswith("network.tcp_split."):
        return "tcp-split"
    if action.startswith("network.wstunnel."):
        return "wstunnel"
    if action.startswith("network.frontdoor."):
        return "passthrough"
    if action.startswith("network.peer_ports."):
        return "peer-ports"
    if action.startswith("network.home_lan."):
        return "home-lan"
    if action in {"network.node.domains", "network.address.domains"}:
        return "domains"
    if action.startswith("network.public_endpoint."):
        return "endpoint"
    if action.startswith("network.duckdns."):
        return "ddns"
    if action == "network.proxy.update":
        # Node exit selection shares the proxy action, but its controls live on
        # the node page. No parsing of user-supplied names or summaries needed.
        return "nodes" if "订阅节点" in facts or result.get("operation") == "node_exits_set" else "proxy"
    if action.startswith(("network.node.", "network.permission.", "network.subscription.", "network.subscriptions.")):
        return "nodes"
    if action.startswith("deployment."):
        return "deploy"
    if action.startswith("backup."):
        return "backups"
    if action.startswith("security."):
        return "security"
    if action.startswith("firewall.port."):
        return "service:firewall"
    if action.startswith("ssh.key."):
        return "service:ssh"
    if action == "managed.port.change":
        plan = _mapping(result.get("plan"))
        service_id = plan.get("service_id")
        if not isinstance(service_id, str) or service_id not in _SERVICE_IDS:
            title = preview.get("title")
            service_id = _MANAGED_PORT_TITLES.get(title, "") if isinstance(title, str) else ""
        return f"service:{service_id}:ports" if service_id else "dashboard"
    if action in {"service.start", "service.stop", "service.restart"}:
        service_id = _mapping(result.get("service")).get("id") or result.get("service_id")
        if not isinstance(service_id, str) or service_id not in _SERVICE_IDS:
            label = facts.get("服务")
            service_id = _SERVICE_LABELS.get(label, "") if isinstance(label, str) else ""
        return f"service:{service_id}" if service_id else "dashboard"
    return ""


def _destination(key):
    if not isinstance(key, str):
        return None
    if key in _DESTINATIONS:
        route, label, fragment = _DESTINATIONS[key]
        return {"url": reverse(route) + fragment, "label": label}
    parts = key.split(":")
    if len(parts) in {2, 3} and parts[0] == "service" and parts[1] in _SERVICE_IDS:
        if len(parts) == 3 and parts[2] != "ports":
            return None
        fragment = "#managed-ports" if len(parts) == 3 else ""
        return {"url": reverse("service-detail", kwargs={"service_id": parts[1]}) + fragment, "label": "服务详情"}
    return None


def task_navigation_context(task, session, task_id):
    """Return template context; retain at most 20 non-sensitive destination keys.

    Pass ``task=None`` only when the agent cannot return the task. An unknown
    action or a never-seen task gets the existing audit fallback, not a guessed
    destination. Repeated read-only polling does not rewrite the session.
    """
    previous = _mapping(session.get(_SESSION_KEY))
    if task is None:
        return {"task_origin": _destination(previous.get(task_id))}
    key = _destination_key(task)
    destination = _destination(key)
    if destination and isinstance(task_id, str) and _TASK_ID.fullmatch(task_id):
        if previous.get(task_id) != key:
            remembered = {
                identifier: value for identifier, value in previous.items()
                if isinstance(identifier, str) and _TASK_ID.fullmatch(identifier)
                and _destination(value)
            }
            remembered[task_id] = key
            session[_SESSION_KEY] = dict(list(remembered.items())[-_MAX_REMEMBERED:])
    return {"task_origin": destination}
