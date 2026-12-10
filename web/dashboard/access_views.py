"""「内网访问」：连不上 AWG 的设备经公网隧道（wstunnel）用到内网服务。

页面按“谁 → 访问什么 → 怎么连”列出每一条隧道通道，配一张实时架构图，并提供一个按意图来的向导：
“开放〈哪台设备〉的〈什么服务〉”，落成一条 wstunnel 通道，确认页和执行沿用公网隧道页的流程。
TCP 中转（经 AWG 内网的 socat 转发）已于 2026-10-24 下线（ADR 0005、0008 修订）：AWG 设备之间
互相访问按「内网节点」里的权限直连，不经过这一页。
"""

import logging
from datetime import datetime, timezone

from django.contrib.auth.decorators import login_required
from django.http import HttpResponseForbidden, QueryDict
from django.shortcuts import redirect, render
from django.urls import reverse
from django.views.decorators.cache import never_cache
from django.views.decorators.http import require_POST

from control_plane.client import AgentError

from . import access_map, peer_ports_views, wstunnel_views
from .net_access import SERVICE_PRESETS, peer_names, service_label
from .services import wstunnel_status

logger = logging.getLogger("dashboard.views")

DRAFT_SESSION_KEY = "access_draft"
# 架构图每 30 秒刷新一次：每次都会让 root 真连一遍各通道目标（2 秒探测），不宜更勤。
MAP_REFRESH_SECONDS = 30
FIELDS = ("target", "service", "port", "name")


def _safe(read, label):
    try:
        value = read()
        if not isinstance(value, dict) or value.get("schema_version") != 1:
            raise ValueError("unknown schema")
        return value, ""
    except (AgentError, OSError, ValueError, TypeError) as error:
        logger.exception("读取%s状态失败", label)
        return None, f"暂时读不到{label}的状态（{type(error).__name__}）"


def _rows(model: dict) -> list[dict]:
    """每一条“访问”一行，直接用架构图算好的那份（同一套目标、状态和说法），按目标设备排序。"""
    rows = [{
        "who": "公网访客" if access["kind"] == "pt" else "跑隧道客户端的设备",
        "target": access["target"], "service": access["service"],
        "route": access["route"],
        # 127.0.0.1 写明是谁的：客户端那台设备自己的，不是 VPS 的
        "how": (f"浏览器打开 https://{access['name']}" if access["kind"] == "pt"
                else f"在客户端那台设备上连 127.0.0.1:{access['local_port']}" if access["local_port"]
                else "通道保存后分配本地端口"),
        "name": access["name"], "state": access["state"], "tone": access["tone"], "link": access["link"],
        "protected": access["protected"], "key": access["key"],
    } for access in model["accesses"]]
    rows.sort(key=lambda row: (str(row["target"]), str(row["name"])))
    return rows


def _wizard_state(values: dict, errors: dict | None = None, message: str = "") -> dict:
    return {"values": values, "errors": errors or {}, "message": message}


def _pop_draft(request):
    draft = request.session.pop(DRAFT_SESSION_KEY, None)
    if not isinstance(draft, dict):
        return None
    values = draft.get("values") if isinstance(draft.get("values"), dict) else {}
    return _wizard_state(
        {field: str(values.get(field, ""))[:80] for field in FIELDS},
        {key: str(value)[:300] for key, value in (draft.get("errors") or {}).items() if key in FIELDS},
        str(draft.get("message", ""))[:600],
    )


@login_required
@never_cache
def network_access(request):
    """内网访问总览 + 新建向导。"""
    ws, ws_error = _safe(wstunnel_status, "公网隧道")
    names = peer_names((ws or {}).get("peers"))
    context = _map_context(ws)
    wizard = _pop_draft(request) or _wizard_state({"target": "", "service": "ssh", "port": "", "name": ""})
    ws_config = (ws or {}).get("config") or {}
    context.update({
        "active_page": "access",
        "rows": _rows(context["map"]),
        "ws": ws, "ws_error": ws_error,
        "ws_summary": {
            "enabled": bool(ws_config.get("enabled")), "entry": wstunnel_views.entry_view(ws or {}),
            "channels": sum(1 for channel in ws_config.get("channels") or [] if channel.get("enabled")),
            "hot_reload": bool((ws or {}).get("hot_reload")),
            "connections": int((ws or {}).get("active_connections") or 0),
        },
        "awg_devices": len(names),
        "peer_ports": peer_ports_views.summary(peer_ports_views.read_status()[0]),
        # 直通表跟着 wstunnel 状态来：读不到时写“读不到”，不能显示成“没有”
        "passthrough_count": len(((ws or {}).get("frontdoor") or {}).get("passthrough") or []) if ws else None,
        "wizard": wizard,
        "peer_choices": [{"address": address, "name": name}
                         for address, name in sorted(names.items(), key=lambda item: item[1])],
        "presets": SERVICE_PRESETS,
        "can_change": request.user.is_superuser,
        "tunnel_ready": bool(ws_config.get("enabled")),
    })
    return render(request, "dashboard/network_access.html", context)


def _map_context(ws: dict | None) -> dict:
    return {
        "map": access_map.build(ws),
        "map_generated_at": datetime.now(timezone.utc).isoformat(timespec="seconds"),
        "map_refresh_seconds": MAP_REFRESH_SECONDS,
    }


@login_required
@never_cache
def network_access_map(request):
    """架构图的可替换部分，给页面定时刷新用；只读，和页面一样谁登录都能看（没有任何秘密）。"""
    ws, _ws_error = _safe(wstunnel_status, "公网隧道")
    response = render(request, "dashboard/_access_map.html", _map_context(ws))
    response["Cache-Control"] = "no-store, max-age=0"
    return response


def _reject(request, message: str, errors: dict | None = None) -> None:
    request.session[DRAFT_SESSION_KEY] = {
        "values": {field: request.POST.get(field, "").strip()[:80] for field in FIELDS},
        "errors": errors or {}, "message": message,
    }


@login_required
@require_POST
@never_cache
def network_access_preview(request):
    """向导提交：落成一条公网隧道通道，进公网隧道的确认页。"""
    if not request.user.is_superuser:
        return HttpResponseForbidden("只有超级管理员可以新增内网访问。")
    post = request.POST
    target = post.get("target", "").strip()
    service = post.get("service", "")
    preset = {key: port for key, _label, port in SERVICE_PRESETS}
    port_text = str(preset[service]) if service in preset else post.get("port", "").strip()
    errors = {}
    if not target:
        errors["target"] = "选一台设备。"
    if not port_text.isdigit() or not 1 <= int(port_text) <= 65535:
        errors["port"] = "端口必须是 1–65535 的整数。"
    if errors:
        _reject(request, "还差几项没填好，已在下方标出。", errors)
        return redirect("network-access")
    back = reverse("network-access")
    port = int(port_text)
    try:
        status = wstunnel_status()
        names = peer_names(status.get("peers"))
        host = "127.0.0.1" if target == "local" else target
        label = "这台 VPS" if target == "local" else names.get(target, target)
        name = post.get("name", "").strip() or f"{label} {service_label(port)}"
        values = {"channel_id": "", "name": name[:64], "protocol": "tcp", "target_host": host, "target_port": str(port)}
        channels = (status.get("config") or {}).get("channels") or []
        query = QueryDict(mutable=True)
        query.update({**values, "channel_operation": "add"})
        values = wstunnel_views._post_values(query, channels)
        return wstunnel_views.preview_channel_change(request, status, "add", values["channel_id"], values, return_url=back)
    except wstunnel_views.ChannelFormError as error:
        field_map = {"target_host": "target", "target_port": "port", "channel_id": "name", "name": "name"}
        mapped = {field_map.get(key, "name"): text for key, text in getattr(error, "errors", {}).items()}
        _reject(request, f"没能生成预览，未执行任何变更：{error}", mapped)
    except (AgentError, OSError) as error:
        _reject(request, wstunnel_views._failure("没能生成预览，未执行任何变更", error))
    return redirect("network-access")
