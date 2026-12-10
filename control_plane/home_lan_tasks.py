"""在家直连的变更任务（docs/client/客户端设计.md 6.7、7.6）。

面板上的四种操作（保存整张表、确认客户端报的网关 MAC、忽略它、清除登记）在这里一律换成
「整份新登记 + 预览时的 revision」，交给 root 的 `network home-lan set`：root 只认整份，
revision 对不上就不写，所以预览后别处改过、客户端又报了新的，都不会被顺手带进去。

确认 MAC 时把预览看到的那份上报（节点、MAC、收到的时刻）放进 params 和事实摘要：执行前那台节点
又报了一个别的 MAC，摘要对不上，任务作废，不会把新报的那个当成管理员确认过的。
"""

from __future__ import annotations

import hashlib
import json
from typing import Any, Mapping, Protocol

from lib.server_kit_home_lan import (
    EMPTY, Context, HomeLanError, NAME_PATTERN, check_context, normalize_config, normalize_mac, resolve, revision,
)

from .actions import ActionCatalogError, validate_action_request
from .tasks import PreparedAction, TaskEngineError

ACTION = "network.home_lan.change"
OPERATIONS = ("save", "confirm_gateway", "dismiss_gateway", "clear")
ARGUMENTS = {
    "save": {"operation", "revision", "network", "addresses", "names"},
    "confirm_gateway": {"operation", "revision", "node", "gateway_mac", "received_at"},
    "dismiss_gateway": {"operation", "revision", "node", "received_at"},
    "clear": {"operation", "revision"},
}


class Runner(Protocol):
    def home_lan_status(self) -> dict[str, Any]: ...


def context_from_status(status: Mapping[str, Any]) -> tuple[Context, dict[str, str]]:
    """status 里的节点清单 → (解析用的现状〔只算启用的〕, 保存时认的节点〔启用、停用都算〕)。"""
    nodes = [item for item in status.get("nodes") or [] if isinstance(item, dict)]
    domains = {item["name"]: [*item.get("domains", []), *item.get("wildcards", [])] for item in nodes}
    context = Context(
        {item["name"]: item["address"] for item in nodes if item.get("active")},
        {name: values for name, values in domains.items() if values},
        dict(status.get("address_domains") or {}), str(status.get("awg_network") or ""),
    )
    return context, {item["name"]: item["address"] for item in nodes}


def _ago(seconds: int) -> str:
    """多久前报的：用 VPS 的钟算两边的差，不写钟面时刻（VPS 是 UTC，面板看的人不在 UTC）。"""
    if seconds < 60:
        return "刚刚"
    for unit, size in (("天", 86400), ("小时", 3600), ("分钟", 60)):
        if seconds >= size:
            return f"{seconds // size} {unit}前"
    return "刚刚"


def _pending(status: Mapping[str, Any], arguments: Mapping[str, object]) -> dict[str, Any]:
    node, received = arguments.get("node"), arguments.get("received_at")
    if not isinstance(node, str) or not NAME_PATTERN.fullmatch(node) or type(received) is not int:
        raise TaskEngineError("invalid_params", "待确认的网关参数不正确。")
    found = next((item for item in status.get("pending") or []
                  if item.get("node") == node and item.get("received_at") == received), None)
    if found is None or "gateway_mac" in arguments and found.get("gateway_mac") != arguments["gateway_mac"]:
        raise TaskEngineError("facts_changed", "这份上报已经处理过或者那台节点又报了新的，请刷新后再看。")
    return found


def _target(operation: str, current: dict[str, Any], arguments: Mapping[str, object],
            status: Mapping[str, Any]) -> tuple[dict[str, Any], dict[str, Any] | None]:
    """(新登记, 这次处理的那份上报)。"""
    if operation == "clear":
        if current["network"] is None:
            raise TaskEngineError("invalid_params", "还没有登记家里网络。")
        return {**EMPTY}, None
    if operation == "save":
        return normalize_config({
            "version": 1, "network": arguments["network"], "addresses": arguments["addresses"],
            "names": arguments["names"], "dismissed": current["dismissed"],
        }), None
    pending = _pending(status, arguments)
    dismissed = {**current["dismissed"], pending["node"]: pending["received_at"]}
    if operation == "dismiss_gateway":
        return normalize_config({**current, "dismissed": dismissed}), pending
    if current["network"] is None or pending["network"] != current["network"]["name"]:
        raise TaskEngineError("facts_changed", "家里网络的登记已经变了，请刷新后再看。")
    network = {**current["network"], "gateway_mac": normalize_mac(pending["gateway_mac"])}
    return normalize_config({**current, "network": network, "dismissed": dismissed}), pending


def _facts(operation: str, current: dict[str, Any], target: dict[str, Any], status: Mapping[str, Any],
           pending: dict[str, Any] | None, after: dict[str, Any] | None, warnings: list[str]) -> dict[str, str]:
    facts: dict[str, str] = {}
    if pending is not None:
        old = current["network"]["gateway_mac"] if current["network"] else ""
        ago = _ago(max(0, int(status.get("now") or pending["received_at"]) - pending["received_at"]))
        facts["上报的节点"] = f"{pending['node']}（{pending['address']}，{ago}报的）"
        facts["网关"] = f"{pending['gateway']} 的 MAC {pending['gateway_mac']}"
        if operation == "confirm_gateway":
            facts["登记的 MAC"] = f"{old} → {pending['gateway_mac']}" if old else f"还没有 → {pending['gateway_mac']}"
        else:
            facts["处理"] = "这份上报不再显示；登记不变，这台以后再报新的还会出现"
    elif target["network"] is None:
        facts["改后"] = "不登记家里网络：客户端档案不再带在家直连，客户端在家也走 AWG"
    else:
        network = target["network"]
        facts["家里网络"] = f"{network['name']} · {network['cidr']} · 网关 {network['gateway']}"
        facts["网关 MAC"] = network["gateway_mac"] or "还没有：第一次在家时客户端问一句，报上来在这里确认"
        facts["锚点"] = f"{network['anchor']['name']}:{network['anchor']['port']}（客户端连它的家里地址核证书）"
    if after is not None and operation == "save":   # 确认、忽略 MAC 时名字不变，不再列一遍
        names = after["names"]
        shown = "、".join(f"{name} → {address}" for name, address in list(names.items())[:8])
        facts["在家时改解析"] = shown + (f" 等 {len(names)} 个" if len(names) > 8 else "")
    if (status.get("resolved") or None) == after:
        facts["客户端档案"] = "不变，不刷新订阅"
    else:
        facts["客户端档案"] = "所有 AWG 节点的档案重新生成（和订阅一起刷新，不重启 AWG）；客户端下次刷新档案时用上"
    for index, message in enumerate(warnings, 1):
        facts[f"提醒 {index}"] = message
    return facts


def prepare(runner: Runner, arguments: dict[str, object], actor: str) -> PreparedAction:
    operation = arguments.get("operation")
    if operation not in OPERATIONS or set(arguments) != ARGUMENTS[str(operation)]:
        raise TaskEngineError("invalid_params", "在家直连任务参数不正确。")
    status = runner.home_lan_status()
    if status.get("error"):
        raise TaskEngineError("operation_forbidden", f"在家直连登记读不出来：{status['error']}")
    if not status.get("network_writes"):
        raise TaskEngineError("operation_forbidden", "当前主机未启用网络写操作。")
    if arguments.get("revision") != status.get("revision"):
        raise TaskEngineError("facts_changed", "在家直连登记已经被别处改过，请刷新后重试。")
    try:
        current = normalize_config(status.get("config"))
        target, pending = _target(str(operation), current, arguments, status)
        context, known = context_from_status(status)
        check_context(target, context, known)
    except HomeLanError as error:
        raise TaskEngineError("invalid_params", str(error)) from error
    if target == current:
        raise TaskEngineError("invalid_params", "在家直连登记没有变化。")
    after, warnings = resolve(target, context)
    params: dict[str, object] = {"operation": operation, "revision": status["revision"], "config": target,
                                 "actor": actor, "confirmed": True}
    try:
        definition = validate_action_request(ACTION, params)
    except ActionCatalogError as error:
        raise TaskEngineError(error.code, error.message) from error
    if pending is not None:
        params["_pending"] = {key: pending[key] for key in ("node", "received_at", "gateway_mac")}
    titles = {"save": "保存在家直连登记", "confirm_gateway": "登记家里网关 MAC",
              "dismiss_gateway": "忽略这份网关上报", "clear": "清除在家直连登记"}
    summaries = {
        "save": "客户端在家时把这些名字解析成家里地址，出门撤掉；判断在家靠网关 MAC 加锚点证书，都对上才切。",
        "confirm_gateway": "确认后，客户端在这个网关下核过锚点证书就判成在家。确认前请核对 MAC 确实是家里路由器的。",
        "dismiss_gateway": "只是不再显示这份上报，登记不变。",
        "clear": "清除后客户端在家也走 AWG（照样能用，只是绕 VPS 慢一些）。",
    }
    return PreparedAction(
        canonical_action=definition.name, params=params,
        preview={"title": titles[str(operation)], "summary": summaries[str(operation)],
                 "facts": _facts(str(operation), current, target, status, pending, after, warnings),
                 "protected_confirm": ""},
        fact_digest=fact_digest(params, status), timeout_seconds=definition.timeout_seconds,
    )


def fact_digest(params: Mapping[str, object], status: Mapping[str, Any]) -> str:
    """登记的 revision、写开关，确认、忽略时再加那台节点现在挂着的那份上报。"""
    handled = params.get("_pending") if isinstance(params.get("_pending"), dict) else None
    source = {
        "params": {key: value for key, value in params.items()
                   if key not in {"actor", "confirmed"} and not key.startswith("_")},
        "revision": status.get("revision", ""),
        "network_writes": bool(status.get("network_writes")),
        "pending": None if handled is None else next((
            {key: item.get(key) for key in ("node", "received_at", "gateway_mac")}
            for item in status.get("pending") or [] if item.get("node") == handled.get("node")), None),
        "handled": handled,
    }
    return hashlib.sha256(json.dumps(source, ensure_ascii=False, sort_keys=True, separators=(",", ":"))
                          .encode("utf-8")).hexdigest()


def inspect(runner: Runner, params: Mapping[str, object]) -> dict[str, object]:
    current = runner.home_lan_status()
    config = params.get("config")
    return {
        "fact_digest": fact_digest(params, current), "verified": True,
        "applied": isinstance(config, dict) and current.get("revision") == revision(config),
        "registered": bool((current.get("config") or {}).get("network")),
    }
