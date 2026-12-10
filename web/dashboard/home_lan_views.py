"""在家直连（docs/client/客户端设计.md 6.7）：登记家里网络、节点的家里地址、在家时改解析的名字。

客户端（moonsaged）按网关 MAC 加锚点证书判断在家，在家时把这些名字解析成家里地址、出门撤掉；
这一页登记的内容经变更任务交给 root 的 `network home-lan set`，随客户端档案的 home 段下发。
客户端第一次在家时会把网关 MAC 经隧道报上来，这里列成「待确认」，管理员点一下才写进登记。
"""

from __future__ import annotations

import logging
import re
from datetime import datetime, timezone

from django.contrib import messages
from django.contrib.auth.decorators import login_required
from django.http import HttpResponseBadRequest, HttpResponseForbidden
from django.shortcuts import redirect, render
from django.views.decorators.cache import never_cache
from django.views.decorators.http import require_POST

from control_plane.client import AgentError

from .services import confirm_change_task, home_lan_status, preview_home_lan_task

logger = logging.getLogger("dashboard.views")

TASK_ID_PATTERN = re.compile(r"task-[0-9a-f]{32}\Z")
NODE_PATTERN = re.compile(r"[A-Za-z0-9][A-Za-z0-9_.-]{0,63}\Z")
REVISION_PATTERN = re.compile(r"[0-9a-f]{64}\Z")
AGENT_LOG = "journalctl -u server-kit-agent.service -n 50 --no-pager"
NEXT_STEPS = {
    "facts_changed": "重新加载页面，看过现在的登记再改。",
    "operation_forbidden": "按原因处理后重新预览。",
    "invalid_params": "按提示改好后重新预览。",
    "queue_full": "等正在执行的变更任务完成后，重新预览并确认。",
    "unknown_action": "管理代理还不支持在家直连，请把管理代理更新到与网页相同的版本。",
}
DEFAULT_STEP = f"重新加载页面后再试；仍然失败时在主机上查看 {AGENT_LOG}。"
STAGES = ("核对登记版本和待确认的上报", "写入在家直连登记", "档案有变化时刷新订阅和全部客户端档案（不重启 AWG）",
          "核对登记已是新的")
BLANK_NAME_ROWS = 2


def _failure(summary: str, error: Exception) -> str:
    if isinstance(error, TimeoutError):
        code, detail, step = "timeout", "管理代理响应超时", "重新加载页面，确认登记是否已经变化后再重试。"
    elif isinstance(error, OSError):
        code, detail = type(error).__name__, "无法连接管理代理"
        step = "在主机上用 systemctl status server-kit-agent.socket 检查管理代理后再试。"
    else:
        code = getattr(error, "code", "") or "agent_error"
        detail = str(error).strip()
        step = NEXT_STEPS.get(code, DEFAULT_STEP)
    logger.info("在家直连操作被拒（%s）：%s", code, detail)
    return f"{summary}：{detail.rstrip('。') or '管理代理没有返回原因'}。下一步：{step}"


def _read_status() -> tuple[dict | None, str]:
    try:
        status = home_lan_status()
        if not isinstance(status, dict) or status.get("schema_version") != 1:
            raise ValueError("unknown schema")
        return status, ""
    except (AgentError, OSError, TimeoutError, ValueError, TypeError) as error:
        logger.warning("读取在家直连登记失败：%s", type(error).__name__)
        return None, _failure("暂时读不到在家直连登记", error)


def _iso(epoch: object) -> str:
    return datetime.fromtimestamp(int(epoch), timezone.utc).isoformat() if isinstance(epoch, int) else ""


def _values(status: dict, post=None) -> dict:
    """表单上显示的值：刚提交过就用提交的（出错时不丢已填的），否则用现在的登记。"""
    config = status.get("config") or {}
    network = config.get("network") or {}
    anchor = network.get("anchor") or {}
    if post is not None:
        names = [(name.strip(), node) for name, node in zip(post.getlist("extra_name"), post.getlist("extra_node"))
                 if name.strip()]
        return {
            "network_name": post.get("network_name", ""), "cidr": post.get("cidr", ""),
            "gateway": post.get("gateway", ""), "gateway_mac": post.get("gateway_mac", ""),
            "anchor_name": post.get("anchor_name", ""), "anchor_port": post.get("anchor_port", ""),
            "addresses": {item["name"]: post.get(f"home__{item['name']}", "") for item in status.get("nodes") or []},
            "names": names,
        }
    return {
        "network_name": network.get("name", "家里"), "cidr": network.get("cidr", ""),
        "gateway": network.get("gateway", ""), "gateway_mac": network.get("gateway_mac", ""),
        "anchor_name": anchor.get("name", ""), "anchor_port": anchor.get("port", 443),
        "addresses": dict(config.get("addresses") or {}), "names": list((config.get("names") or {}).items()),
    }


def _context(request, status: dict | None, error: str = "", post=None, form_error: str = "") -> dict:
    context = {"active_page": "nodes", "status": status, "error": error}
    if status is None:
        return context
    config = status.get("config") or {}
    blocker = ""
    if not request.user.is_superuser:
        blocker = "只有超级管理员可以改在家直连登记；当前账号只能查看。"
    elif not status.get("network_writes"):
        blocker = "当前主机未启用网络写操作（管理代理要设 SERVER_KIT_NETWORK_WRITES=1）：只能查看。"
    elif status.get("error"):
        blocker = f"在家直连登记读不出来（{status['error']}），先在 VPS 上核对 /etc/server-kit/home-lan.json。"
    values = _values(status, post)
    nodes = []
    for item in status.get("nodes") or []:
        nodes.append({**item, "value": values["addresses"].get(item["name"], "")})
    owners = {domain: item["name"] for item in nodes for domain in item.get("domains", [])}
    resolved = status.get("resolved") or None
    resolved_names = []
    if resolved:
        extra = config.get("names") or {}
        for name, address in resolved["names"].items():
            source = f"节点 {owners[name]} 的内网域名" if name in owners else f"单独登记 → {extra.get(name, '?')}"
            resolved_names.append({"name": name, "address": address, "source": source,
                                   "anchor": name == resolved["anchor"]["host"]})
    rows = [{"name": name, "node": node} for name, node in values["names"]]
    rows += [{"name": "", "node": ""} for _ in range(BLANK_NAME_ROWS)]
    pending = [{**item, "at": _iso(item.get("received_at"))} for item in status.get("pending") or []]
    context.update({
        "config": config, "registered": config.get("network") is not None, "resolved": resolved,
        "resolved_names": resolved_names, "warnings": status.get("warnings") or [], "pending": pending,
        "nodes": nodes, "values": values, "name_rows": rows,
        "anchor_choices": sorted({*owners, *(name for name, _ in values["names"])}),
        "home_nodes": [item for item in nodes if item.get("home_address") or item["value"]],
        "can_change": not blocker, "blocker": blocker, "form_error": form_error,
        "revision": status.get("revision", ""),
    })
    return context


@login_required
@never_cache
def home_lan(request):
    status, error = _read_status()
    return render(request, "dashboard/home_lan.html", _context(request, status, error))


def _save_arguments(post, status: dict) -> dict:
    try:
        port = int(post.get("anchor_port", "").strip() or 443)
    except ValueError:
        raise ValueError("锚点端口要是数字。") from None
    names: dict[str, str] = {}
    for name, node in zip(post.getlist("extra_name"), post.getlist("extra_node")):
        name = name.strip()
        if not name:
            continue
        if name in names:
            raise ValueError(f"{name} 填了两次。")
        names[name] = node
    return {
        "network": {
            "name": post.get("network_name", "").strip(), "cidr": post.get("cidr", "").strip(),
            "gateway": post.get("gateway", "").strip(), "gateway_mac": post.get("gateway_mac", "").strip(),
            "anchor": {"name": post.get("anchor_name", "").strip(), "port": port},
        },
        "addresses": {item["name"]: value for item in status.get("nodes") or []
                      if (value := post.get(f"home__{item['name']}", "").strip())},
        "names": names,
    }


def _arguments(post, status: dict, operation: str) -> dict:
    if operation == "save":
        return _save_arguments(post, status)
    if operation == "clear":
        return {}
    node = post.get("node", "")
    try:
        received_at = int(post.get("received_at", ""))
    except ValueError:
        raise ValueError("待确认的上报参数无效。") from None
    if not NODE_PATTERN.fullmatch(node):
        raise ValueError("待确认的上报参数无效。")
    arguments: dict = {"node": node, "received_at": received_at}
    if operation == "confirm_gateway":
        arguments["gateway_mac"] = post.get("gateway_mac", "")
    return arguments


@login_required
@require_POST
@never_cache
def home_lan_preview(request):
    if not request.user.is_superuser:
        return HttpResponseForbidden("只有超级管理员可以改在家直连登记。")
    operation = request.POST.get("operation", "")
    revision = request.POST.get("revision", "")
    if operation not in {"save", "confirm_gateway", "dismiss_gateway", "clear"} or not REVISION_PATTERN.fullmatch(revision):
        return HttpResponseBadRequest("在家直连操作无效。")
    status, error = _read_status()
    if status is None:
        messages.error(request, error)
        return redirect("network-home-lan")
    try:
        arguments = {"operation": operation, "revision": revision, **_arguments(request.POST, status, operation)}
        task = preview_home_lan_task(arguments, request.user.get_username())
    except ValueError as failure:
        return _form_error(request, status, operation, str(failure))
    except (AgentError, TimeoutError, OSError) as failure:
        if operation == "save" and getattr(failure, "code", "") == "invalid_params":
            return _form_error(request, status, operation, f"{str(failure).rstrip('。')}。已填写的内容已保留。")
        messages.error(request, _failure("没有生成预览，登记保持不变", failure))
        return redirect("network-home-lan")
    preview = task.get("preview") or {}
    return render(request, "dashboard/home_lan_confirm.html", {
        "active_page": "nodes", "task": task, "title": preview.get("title", "在家直连"),
        "facts": list((preview.get("facts") or {}).items()), "stages": STAGES,
        "danger": operation == "clear",
    })


def _form_error(request, status: dict, operation: str, message: str):
    if operation != "save":
        messages.error(request, message)
        return redirect("network-home-lan")
    response = render(request, "dashboard/home_lan.html",
                      _context(request, status, post=request.POST, form_error=message))
    response.status_code = 400
    return response


@login_required
@require_POST
@never_cache
def home_lan_execute(request):
    if not request.user.is_superuser:
        return HttpResponseForbidden("只有超级管理员可以改在家直连登记。")
    task_id = request.POST.get("task_id", "")
    if not TASK_ID_PATTERN.fullmatch(task_id):
        return HttpResponseBadRequest("在家直连确认无效。")
    try:
        confirm_change_task(task_id, request.user.get_username(), "")
    except TimeoutError as error:
        logger.exception("确认在家直连任务时管理代理响应超时")
        messages.error(request, _failure("无法确定任务是否已进入队列", error))
        return redirect("network-home-lan")
    except (AgentError, OSError) as error:
        messages.error(request, _failure("任务没有进入队列，登记保持不变", error))
        return redirect("network-home-lan")
    messages.success(request, "在家直连任务已进入队列；失败时任务详情会写明改没改、订阅有没有恢复。")
    return redirect("change-task-detail", task_id=task_id)
