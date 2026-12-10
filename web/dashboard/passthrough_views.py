"""公网前门 · 按域名直通：别的子域名的 TLS 不在 VPS 上解开，按 SNI 原样转给 AWG 上的某台机器。

列出每条直通（域名 → 后端）、后端在不在答、DNS 是否已指向前门；增、删、改都换一张新表，
经变更任务交给 root 的 `network frontdoor configure`。校验和 root 用同一套（lib.server_kit_frontdoor），
Reality 认的域名、本机地址、网站端口被占这几条要到 root 执行时才查得出来。设计见 docs/adr/0009-public-frontdoor.md。
"""

from __future__ import annotations

import ipaddress
import logging
import re

from django.contrib import messages
from django.contrib.auth.decorators import login_required
from django.http import HttpResponseBadRequest, HttpResponseForbidden
from django.shortcuts import redirect, render
from django.views.decorators.cache import never_cache
from django.views.decorators.http import require_POST

from control_plane.client import AgentError
from lib.server_kit_frontdoor import PASSTHROUGH_LIMIT, FrontdoorError, normalize_config

from .services import confirm_change_task, frontdoor_status, network_overview, preview_frontdoor_task

logger = logging.getLogger("dashboard.views")

TASK_ID_PATTERN = re.compile(r"task-[0-9a-f]{32}\Z")
AGENT_LOG = "journalctl -u server-kit-agent.service -n 50 --no-pager"
NEXT_STEPS = {
    "facts_changed": "页面上的配置已过期，请重新加载后再操作。",
    "operation_forbidden": "按原因处理后重新预览。",
    "invalid_params": "按提示修改后重新预览。",
    "queue_full": "等正在执行的变更任务完成后，重新预览并确认。",
    "unknown_action": "管理代理还不支持按域名直通，请把管理代理更新到与网页相同的版本。",
}
DEFAULT_STEP = f"重新加载页面后再试；仍然失败时在主机上查看 {AGENT_LOG}。"
STAGES = ("核对前门配置版本", "核对域名、后端和端口（没装 stream 模块时先装上）", "写入分流表并重新加载 nginx（不重启）",
          "探测前门和网站都答对")
DNS_TEXT = {
    "ok": ("healthy", "已指向前门"),
    "missing": ("warning", "DNS 还没有记录"),
    "other": ("danger", "解析到了别处"),
    "unknown": ("neutral", "没法核对"),
}


def _failure(summary: str, error: Exception, step: str = "") -> str:
    if isinstance(error, TimeoutError):
        code, detail, default = "timeout", "管理代理响应超时", "重新加载页面，确认配置是否已经变化后再重试。"
    elif isinstance(error, OSError):
        code, detail = type(error).__name__, "无法连接管理代理"
        default = "在主机上用 systemctl status server-kit-agent.socket 检查管理代理后再试。"
    else:
        code = getattr(error, "code", "") or "agent_error"
        detail = str(error).strip()
        default = NEXT_STEPS.get(code, DEFAULT_STEP)
    logger.info("按域名直通操作被拒（%s）：%s", code, detail)
    return f"{summary}：{detail.rstrip('。') or '管理代理没有返回原因'}。下一步：{step or default}"


def _awg_nodes() -> tuple[list[dict[str, str]], str]:
    """后端从 AWG 节点里挑：[{name, address}]；读不到时只能填其他地址。"""
    try:
        overview = network_overview()
    except (AgentError, OSError) as error:
        logger.exception("读取 AWG 节点失败")
        return [], _failure("暂时读不到 AWG 节点列表，只能手填后端地址", error)
    nodes = [{"name": str(node.get("name", "")), "address": str(node.get("address", ""))}
             for node in (overview or {}).get("nodes") or []
             if isinstance(node, dict) and node.get("kind") == "awg" and node.get("address")]
    return sorted(nodes, key=lambda node: node["name"]), ""


def _form(values: dict | None = None, errors: dict | None = None, message: str = "", open_: bool = False) -> dict:
    values = {"sni": "", "target_choice": "", "target_host": "", "port": "", **(values or {})}
    return {"values": values, "errors": errors or {}, "message": message, "open": open_ or bool(message)}


def _dns_view(check: dict, fqdn: str) -> dict:
    tone, label = DNS_TEXT.get(str(check.get("dns")), ("neutral", "没法核对"))
    sni = check.get("sni", "")
    addresses = "、".join(check.get("addresses") or [])
    frontdoor = "、".join(check.get("frontdoor_addresses") or [])
    text = {
        "ok": f"{sni} 解析到 {addresses}，和前门 {fqdn} 一样。",
        "missing": f"在域名的 DNS 设置中给 {sni} 加一条 CNAME，指向 {fqdn}（换 IP 时跟着前门走）。",
        "other": f"{sni} 解析到 {addresses}，前门 {fqdn} 是 {frontdoor}：改成 CNAME 指向 {fqdn}。",
        # unknown：这次没查出来（超时、临时失败），不是没有记录
        "unknown": (f"{sni} 这次没查出来（DNS 超时或临时出错），点“重新检测”再试。" if check.get("frontdoor_addresses")
                    else f"前门域名 {fqdn} 这次没查出来，没法比；点“重新检测”再试。"),
    }.get(str(check.get("dns")), "")
    return {"tone": tone, "label": label, "text": text}


def _context(request, status: dict | None, error: str = "", forms: dict | None = None) -> dict:
    context = {"active_page": "access", "frontdoor": status, "error": error, "limit": PASSTHROUGH_LIMIT}
    if status is None:
        return context
    nodes, nodes_error = _awg_nodes()
    names = {node["address"]: node["name"] for node in nodes}
    config = status.get("config") or {}
    checks = {item.get("sni"): item for item in status.get("passthrough_checks") or [] if isinstance(item, dict)}
    forms = forms or {}
    entries = []
    for entry in config.get("passthrough") or []:
        address, _, port = entry["upstream"].rpartition(":")
        check = checks.get(entry["sni"], {})
        reachable = check.get("reachable")
        entries.append({
            "sni": entry["sni"], "upstream": entry["upstream"], "address": address, "port": port,
            "node": names.get(address, ""),
            "backend": ({"tone": "healthy", "label": "后端在答"} if reachable
                        else {"tone": "danger", "label": "后端连不上"} if reachable is False
                        else {"tone": "neutral", "label": "没检测"}),
            "dns": _dns_view(check, config.get("fqdn", "")) if check else {"tone": "neutral", "label": "没检测", "text": ""},
            "form": forms.get(entry["sni"]) or _form({"sni": entry["sni"],
                                                      "target_choice": address if address in names else "other",
                                                      "target_host": "" if address in names else address,
                                                      "port": port}),
        })
    blocker = ""
    if not request.user.is_superuser:
        blocker = "只有超级管理员可以修改按域名直通；当前账号只能查看。"
    elif not config.get("enabled"):
        blocker = "公网前门没有启用：先启用前门，才能加按域名直通。"
    elif not status.get("network_writes"):
        blocker = "当前主机未启用网络写操作（管理代理要设 SERVER_KIT_NETWORK_WRITES=1）：只能查看。"
    context.update({
        "config": config, "entries": entries, "nodes": nodes, "nodes_error": nodes_error,
        "add_form": forms.get("") or _form(),
        "can_change": not blocker, "blocker": blocker,
        "at_limit": len(entries) >= PASSTHROUGH_LIMIT,
        "site_port": config.get("site_port"),
    })
    return context


def _read_status() -> tuple[dict | None, str]:
    try:
        status = frontdoor_status()
        if not isinstance(status, dict) or status.get("schema_version") != 1:
            raise ValueError("unknown schema")
        return status, ""
    except (AgentError, OSError, ValueError) as error:
        logger.exception("读取公网前门状态失败")
        return None, _failure("暂时无法读取公网前门状态", error)


@login_required
@never_cache
def passthrough(request):
    """按域名直通：列表、检查、增删改。"""
    status, error = _read_status()
    return render(request, "dashboard/passthrough.html", _context(request, status, error))


def _target(values: dict, nodes: list[dict[str, str]], errors: dict) -> str:
    choice = values["target_choice"]
    if choice == "other":
        host = values["target_host"].strip()
        try:
            address = str(ipaddress.IPv4Address(host))
        except ValueError:
            errors["target_host"] = "填目标设备的 AWG IPv4 地址。"
            return ""
    elif choice in {node["address"] for node in nodes}:
        address = choice
    else:
        errors["target_choice"] = "选一台 AWG 设备。"
        return ""
    port = values["port"].strip()
    if not port.isdigit() or not 1 <= int(port) <= 65535:
        errors["port"] = "端口是 1–65535 的整数。"
        return ""
    return f"{address}:{int(port)}"


@login_required
@require_POST
@never_cache
def passthrough_preview(request):
    """把一次增、删、改算成整张新表，交 root 生成预览；表单有错时原页带着填写内容和错误重新显示。"""
    if not request.user.is_superuser:
        return HttpResponseForbidden("只有超级管理员可以修改按域名直通。")
    status, error = _read_status()
    if status is None:
        messages.error(request, error)
        return redirect("network-passthrough")
    operation = request.POST.get("passthrough_operation", "")
    if operation not in {"add", "update", "delete"}:
        return HttpResponseBadRequest("直通操作无效。")
    config = status.get("config") or {}
    current = [dict(entry) for entry in config.get("passthrough") or []]
    values = {key: request.POST.get(key, "") for key in ("sni", "target_choice", "target_host", "port")}
    form_key = "" if operation == "add" else values["sni"]
    if operation != "add" and not any(entry["sni"] == values["sni"] for entry in current):
        messages.error(request, "这条直通已经不在了，请重新加载后再操作。")
        return redirect("network-passthrough")
    if request.POST.get("revision", "") != status.get("revision"):
        messages.error(request, "页面上的前门配置已过期（别处改过），已重新加载，请再操作一次。")
        return redirect("network-passthrough")
    errors: dict[str, str] = {}
    if operation == "delete":
        target = [entry for entry in current if entry["sni"] != values["sni"]]
    else:
        nodes, _ = _awg_nodes()
        upstream = _target(values, nodes, errors)
        sni = values["sni"].strip()
        if operation == "add" and any(entry["sni"] == sni.rstrip(".").lower() for entry in current):
            errors["sni"] = "这个域名已经有一条直通了，改它的后端请用那一条的“修改”。"
        if not sni:
            errors["sni"] = "填要直通的域名，例如 hub.example.net。"
        new = {"sni": sni, "upstream": upstream}
        target = ([*current, new] if operation == "add"
                  else [new if entry["sni"] == values["sni"] else entry for entry in current])
        if not errors:
            try:
                normalize_config({**config, "passthrough": target})
            except FrontdoorError as failure:
                text = str(failure)
                # “直通后端必须是‘私网 IPv4:端口’……”里也有“端口”：先认“后端”
                field = ("sni" if "域名" in text
                         else ("target_host" if values["target_choice"] == "other" else "target_choice") if "后端" in text
                         else "port" if "端口" in text else "target_choice")
                errors[field] = text
    if errors:
        form = _form(values, errors, "没有生成预览，按标出的字段修改后再试。", open_=True)
        return render(request, "dashboard/passthrough.html", _context(request, status, forms={form_key: form}))
    try:
        task = preview_frontdoor_task(status["revision"], request.user.get_username(), target)
    except (AgentError, TimeoutError, OSError) as failure:
        form = _form(values, {}, _failure("没有生成预览，配置保持不变", failure), open_=True)
        return render(request, "dashboard/passthrough.html", _context(request, status, forms={form_key: form}))
    facts = list((task.get("preview") or {}).get("facts", {}).items())
    title = {"add": "新增按域名直通", "update": "修改按域名直通", "delete": "删除按域名直通"}[operation]
    return render(request, "dashboard/passthrough_confirm.html", {
        "active_page": "access", "task": task, "title": title, "facts": facts, "stages": STAGES,
        "destructive": operation == "delete", "button": "确认删除" if operation == "delete" else "确认并执行",
        "sni": values["sni"].strip(), "fqdn": config.get("fqdn", ""),
    })


@login_required
@require_POST
@never_cache
def passthrough_execute(request):
    """确认 root 已持久化的直通任务。"""
    if not request.user.is_superuser:
        return HttpResponseForbidden("只有超级管理员可以修改按域名直通。")
    task_id = request.POST.get("task_id", "")
    if not TASK_ID_PATTERN.fullmatch(task_id):
        return HttpResponseBadRequest("直通确认无效。")
    try:
        confirm_change_task(task_id, request.user.get_username(), "")
    except TimeoutError as error:
        logger.exception("确认直通任务时管理代理响应超时")
        messages.error(request, _failure("无法确定直通任务是否已进入队列", error,
                                         "到“任务与审计”查看这项任务的状态，再决定是否重新预览。"))
        return redirect("network-passthrough")
    except (AgentError, OSError) as error:
        messages.error(request, _failure("直通任务没有进入队列，配置保持不变", error))
        return redirect("network-passthrough")
    messages.success(request, "直通任务已进入队列；失败时会恢复变更前配置。")
    return redirect("change-task-detail", task_id=task_id)
