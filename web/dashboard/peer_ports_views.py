"""AWG 节点互访 · 临时端口拦截。

远控软件（UU 远程等）会把对方的 AWG 地址当成“局域网”直连，流量绕到 VPS 再回来，延时翻倍。
它们直连用的是系统临时分配的高位端口（49152–65535），正常内网服务用固定端口，所以 VPS 可以
只拒绝节点之间新建到这一段端口的连接。开关放在 AWG 访问策略里（lib/awg_policy.py），
经变更任务交给 root 的 `network peer-ports set`；这一页把开关、内核规则在不在、拦了多少、
最近拦了谁都摆出来，端口连不上时能在这里查到原因。
"""

from __future__ import annotations

import logging
import re

from django.contrib import messages
from django.contrib.auth.decorators import login_required
from django.http import HttpResponseBadRequest, HttpResponseForbidden
from django.shortcuts import redirect, render
from django.views.decorators.cache import never_cache
from django.views.decorators.http import require_POST

from control_plane.client import AgentError

from .services import confirm_change_task, peer_ports_status, preview_peer_ports_task

logger = logging.getLogger("dashboard.views")

TASK_ID_PATTERN = re.compile(r"task-[0-9a-f]{32}\Z")
AGENT_LOG = "journalctl -u server-kit-agent.service -n 50 --no-pager"
NEXT_STEPS = {
    "facts_changed": "开关在别处改过了，请重新加载后再操作。",
    "operation_forbidden": "按原因处理后重新预览。",
    "invalid_params": "重新加载页面看看现在的状态。",
    "queue_full": "等正在执行的变更任务完成后，重新预览并确认。",
    "unknown_action": "管理代理还不支持这个开关，请把管理代理更新到与网页相同的版本。",
}
DEFAULT_STEP = f"重新加载页面后再试；仍然失败时在主机上查看 {AGENT_LOG}。"
STAGES = ("核对开关和待应用策略", "改写 AWG 访问策略", "重新加载 VPS 防火墙规则（不重启 AWG）", "核对内核里的规则和开关一致")


def _failure(summary: str, error: Exception, step: str = "") -> str:
    if isinstance(error, TimeoutError):
        code, detail, default = "timeout", "管理代理响应超时", "重新加载页面，确认开关是否已经变化后再重试。"
    elif isinstance(error, OSError):
        code, detail = type(error).__name__, "无法连接管理代理"
        default = "在主机上用 systemctl status server-kit-agent.socket 检查管理代理后再试。"
    else:
        code = getattr(error, "code", "") or "agent_error"
        detail = str(error).strip()
        default = NEXT_STEPS.get(code, DEFAULT_STEP)
    logger.info("节点互访端口操作被拒（%s）：%s", code, detail)
    return f"{summary}：{detail.rstrip('。') or '管理代理没有返回原因'}。下一步：{step or default}"


def read_status() -> tuple[dict | None, str]:
    """别的页面也用它摆出开关状态；读不到时返回 (None, 原因)。"""
    try:
        status = peer_ports_status()
        if not isinstance(status, dict) or status.get("schema_version") != 1:
            raise ValueError("unknown schema")
        return status, ""
    except (AgentError, OSError, ValueError, TypeError) as error:
        # 内网节点、内网访问页每次都顺带读它：读不到只记一行，不刷整段堆栈
        logger.warning("读取节点互访临时端口拦截状态失败：%s", type(error).__name__)
        return None, _failure("暂时读不到节点互访临时端口拦截的状态", error)


def summary(status: dict | None) -> dict:
    """一句话状态，给本页头部、内网节点页提示条和内网访问概况共用。"""
    # on：现在实际在不在拦（读不到防火墙时按开关算）；short 是内网访问概况里的一句
    if status is None:
        return {"tone": "neutral", "label": "状态未知", "short": "读不到", "on": None,
                "text": "读不到节点互访临时端口拦截的状态。"}
    low, high = status.get("range") or [49152, 65535]
    enabled, active = bool(status.get("enabled")), status.get("active")
    blocked = status.get("blocked")
    count = f"已拦截 {blocked} 次" if isinstance(blocked, int) else "拦截次数读不到"
    if enabled and active:
        return {"tone": "warning", "label": "已开启", "short": "不放行", "on": True,
                "text": f"节点之间新建到 {low}–{high} 端口的连接会被 VPS 拒绝（{count}）。"}
    if enabled and active is None:
        return {"tone": "warning", "label": "已开启 · 防火墙读不到", "short": "按开关不放行", "on": True,
                "text": f"访问策略里是开启，节点之间到 {low}–{high} 的新连接应当被拒绝；这次读不到 VPS 防火墙规则，没法核对。"}
    if enabled:
        return {"tone": "danger", "label": "开启但没生效", "short": "实际放行", "on": False,
                "text": "访问策略里是开启，可 VPS 防火墙里没有这条规则：把开关关掉再打开一次会重新加载规则。"}
    if active:
        return {"tone": "danger", "label": "关闭但规则还在", "short": "实际不放行", "on": True,
                "text": f"访问策略里是关闭，可 VPS 防火墙里还在拦 {low}–{high}：把开关打开再关掉一次会重新加载规则。"}
    if active is None:
        return {"tone": "neutral", "label": "已关闭 · 防火墙读不到", "short": "按开关放行", "on": False,
                "text": f"访问策略里是关闭，节点之间到 {low}–{high} 的连接应当放行；这次读不到 VPS 防火墙规则，没法核对。"}
    return {"tone": "neutral", "label": "已关闭", "short": "放行", "on": False,
            "text": f"节点之间到 {low}–{high} 端口的连接照常放行；远控软件可能经 VPS 绕路直连。"}


def _context(request, status: dict | None, error: str = "") -> dict:
    context = {"active_page": "access", "status": status, "error": error, "summary": summary(status)}
    if status is None:
        return context
    blocker = ""
    if not request.user.is_superuser:
        blocker = "只有超级管理员可以改这个开关；当前账号只能查看。"
    elif not status.get("network_writes"):
        blocker = "当前主机未启用网络写操作（管理代理要设 SERVER_KIT_NETWORK_WRITES=1）：只能查看。"
    elif status.get("pending"):
        blocker = ("VPS 上有命令行留下的 AWG 待应用策略（/etc/server-kit/awg-access.pending.json），面板处理不了："
                   "先在 VPS 上核对后用命令行应用或删掉它，才能改这个开关。")
    low, high = status.get("range") or [49152, 65535]
    context.update({
        "low": low, "high": high, "recent": status.get("recent") or [],
        "can_change": not blocker, "blocker": blocker,
        "operation": "disable" if status.get("enabled") else "enable",
    })
    return context


@login_required
@never_cache
def peer_ports(request):
    status, error = read_status()
    return render(request, "dashboard/peer_ports.html", _context(request, status, error))


@login_required
@require_POST
@never_cache
def peer_ports_preview(request):
    if not request.user.is_superuser:
        return HttpResponseForbidden("只有超级管理员可以改节点互访临时端口拦截。")
    operation = request.POST.get("operation", "")
    if operation not in {"enable", "disable"}:
        return HttpResponseBadRequest("开关动作无效。")
    try:
        task = preview_peer_ports_task(operation, request.user.get_username())
    except (AgentError, TimeoutError, OSError) as failure:
        messages.error(request, _failure("没有生成预览，开关保持不变", failure))
        return redirect("network-peer-ports")
    preview = task.get("preview") or {}
    return render(request, "dashboard/peer_ports_confirm.html", {
        "active_page": "access", "task": task, "title": preview.get("title", "节点互访临时端口拦截"),
        "facts": list((preview.get("facts") or {}).items()), "stages": STAGES,
        "enable": operation == "enable",
    })


@login_required
@require_POST
@never_cache
def peer_ports_execute(request):
    if not request.user.is_superuser:
        return HttpResponseForbidden("只有超级管理员可以改节点互访临时端口拦截。")
    task_id = request.POST.get("task_id", "")
    if not TASK_ID_PATTERN.fullmatch(task_id):
        return HttpResponseBadRequest("开关确认无效。")
    try:
        confirm_change_task(task_id, request.user.get_username(), "")
    except TimeoutError as error:
        logger.exception("确认节点互访端口任务时管理代理响应超时")
        messages.error(request, _failure("无法确定任务是否已进入队列", error,
                                         "到“任务与审计”查看这项任务的状态，再决定是否重新预览。"))
        return redirect("network-peer-ports")
    except (AgentError, OSError) as error:
        messages.error(request, _failure("任务没有进入队列，开关保持不变", error))
        return redirect("network-peer-ports")
    messages.success(request, "开关任务已进入队列；失败时任务详情会写明改没改、有没有恢复。")
    return redirect("change-task-detail", task_id=task_id)
