"""公网隧道（wstunnel）页面：把 root 的状态翻译成概况、检查项和通道卡片，变更走“预览 → 确认 → 任务详情”。

通道在网页上逐条新增、修改、启停和删除；提交时按当前事实生成完整通道列表，
发给管理代理的仍是原来的 operation=channels 请求，control_plane 与 root 的契约不变。

经隧道接入的 VPN（AWG 通道）跑在这条隧道上：停用或删除 AWG 通道、停用整个服务、改公网端口，
都会让它一直断到有人改回来，所以这几种操作在确认页上要手打名称才能确认。
"""

import logging
import re

from django.contrib import messages
from django.contrib.auth.decorators import login_required
from django.http import HttpResponseBadRequest, HttpResponseForbidden, JsonResponse
from django.shortcuts import redirect, render
from django.views.decorators.cache import never_cache
from django.views.decorators.http import require_POST

from control_plane.client import AgentError
from lib.server_kit_wstunnel import (
    CHANNEL_ID_PATTERN,
    WstunnelError,
    assign_local_ports,
    client_instructions,
    is_awg_channel,
    normalize_channel,
    normalize_channels,
)

from .net_access import peer_label, peer_names, unique_id
from .services import (
    confirm_change_task,
    manage_security_transaction,
    preview_wstunnel_task,
    wstunnel_status,
)
from .views import _sensitive_unlock_required_response, _sensitive_unlocked

logger = logging.getLogger("dashboard.views")

TASK_ID_PATTERN = re.compile(r"task-[0-9a-f]{32}\Z")
AGENT_LOG = "journalctl -u server-kit-agent.service -n 50 --no-pager"
FIREWALL_RESTORE = "moonsage-server manager network wstunnel firewall-restore --json"
MAX_CHANNELS = 32
DRAFT_SESSION_KEY = "wstunnel_draft"
SECRET_PLACEHOLDER = "‹路径密钥›"
CHANNEL_FIELDS = ("channel_id", "name", "protocol", "target_host", "target_port", "local_port")
CHANNEL_FIELD_LIMITS = {"channel_id": 40, "name": 80, "protocol": 8, "target_host": 260, "target_port": 16,
                        "local_port": 16}
SERVICE_OPERATIONS = {"enable": "启用", "disable": "停用", "configure": "调整"}
CHANNEL_OPERATIONS = {"add": "新增", "update": "修改", "enable": "启用", "disable": "停用", "delete": "删除"}
PROTOCOL_LABELS = {"udp": "UDP", "tcp": "TCP"}
# root 的通道错误原文能对上字段时就地标出，其余放在表单顶部。
# 按先具体后笼统排列：“目标重复”的原文里也提到协议。
CHANNEL_ERROR_FIELDS = (
    ("本地端口", "local_port"),
    ("目标重复", "target_port"),
    ("通道 id", "channel_id"),
    ("通道名称", "name"),
    ("目标主机", "target_host"),
    ("目标端口", "target_port"),
    ("协议", "protocol"),
)
NEXT_STEPS = {
    "wstunnel_stale": "页面上的配置已过期，请重新加载后再操作。",
    "wstunnel_firewall_pending": "先到“安全事务”确认或回滚 wstunnel 公网放行，再回来修改。",
    "operation_forbidden": "按原因处理后重新预览。",
    "invalid_params": "按提示修改后重新预览。",
    "queue_full": "等正在执行的变更任务完成后，重新预览并确认。",
    "unknown_action": "管理代理还不支持 wstunnel，请把管理代理更新到与网页相同的版本。",
    "confirm_text_required": "重新预览，在确认页的确认框里输入要求的文字后再确认。",
}
DEFAULT_STEP = f"重新加载页面后再试；仍然失败时在主机上查看 {AGENT_LOG}。"
UNREACHABLE_STEP = "在主机上用 systemctl status server-kit-agent.socket 检查管理代理后再试。"
SERVICE_STAGES = {
    "enable": ("核对配置版本", "安装或校验 wstunnel", "写入配置并启动服务"),
    "configure": ("核对配置版本", "写入新配置", "重启 wstunnel 服务"),
    "disable": ("核对配置版本", "撤掉公网放行（有的话）", "停止 wstunnel 服务"),
}


class ChannelFormError(ValueError):
    """网页按 root 同一套规则就能判定的通道错误。"""

    code = "invalid_params"

    def __init__(self, message: str, errors: dict[str, str] | None = None) -> None:
        super().__init__(message)
        self.errors = errors or {}


def _explain(error: Exception) -> tuple[str, str, str]:
    """返回错误码、原因和下一步。"""
    if isinstance(error, TimeoutError):
        return "timeout", "管理代理响应超时", "重新加载页面，确认配置是否已经变化后再重试。"
    if isinstance(error, OSError):
        return type(error).__name__, "无法连接管理代理", UNREACHABLE_STEP
    code = getattr(error, "code", "") or "agent_error"
    detail = str(error).strip()
    if "公网放行事务待确认" in detail:
        return code, detail, NEXT_STEPS["wstunnel_firewall_pending"]
    return code, detail, NEXT_STEPS.get(code, DEFAULT_STEP)


def _failure(summary: str, error: Exception, step: str = "") -> str:
    """“摘要：原因。下一步：……”；英文错误码只进日志。"""
    code, detail, default_step = _explain(error)
    logger.info("wstunnel 操作被拒（%s）：%s", code, detail)
    reason = detail.rstrip("。") or "管理代理没有返回原因"
    return f"{summary}：{reason}。下一步：{step or default_step}"


def _mask(command: str, path_prefix: str) -> str:
    """页面上显示的客户端命令不带路径密钥；完整命令只能由超级管理员按需复制。"""
    secret = str(path_prefix or "").lstrip("/")
    return command.replace(secret, SECRET_PLACEHOLDER) if secret else command


def entry_view(status: dict) -> dict:
    """客户端连哪里、wstunnel 自己听在哪：页面、内网访问页和架构图都从这里取，不各写各的。

    有公网前门时客户端连前门（wss://域名:443，TLS 由前门做），前门按路径密钥转给本机的 wstunnel；
    这时 wstunnel 的端口只是本机端口，不用、也不该在公网放行。没有前门时才是直连公网端口。
    """
    config = status.get("config") if isinstance(status.get("config"), dict) else {}
    port = config.get("listen_port")
    local_only = config.get("listen_host") == "127.0.0.1"
    listen = f"{'127.0.0.1' if local_only else '0.0.0.0'}:{port}"
    frontdoor = status.get("frontdoor") if isinstance(status.get("frontdoor"), dict) else None
    if frontdoor and frontdoor.get("fqdn"):
        address = f"{frontdoor['fqdn']}:{frontdoor.get('port') or 443}"
        return {
            "via_frontdoor": True, "url": f"wss://{address}", "address": address, "listen": listen,
            "local_only": local_only, "reachable": True, "transport": "WSS（TLS 由公网前门做）",
            "text": (f"客户端连 wss://{address}（公网前门），前门按路径密钥转给本机 {listen} 上的 wstunnel；"
                     + ("公网只开前门这一个口。" if frontdoor.get("exclusive") else "不单独开公网端口。")),
        }
    host = str(status.get("public_host") or "") or "这台 VPS"
    address = f"{host}:{port}"
    scheme = "wss" if config.get("tls_enabled") else "ws"
    return {
        "via_frontdoor": False, "url": f"{scheme}://{address}", "address": address, "listen": listen,
        "local_only": local_only, "reachable": bool(config.get("firewall_open")) and not local_only,
        "transport": "WSS（TLS）" if config.get("tls_enabled") else "WS（不加密）",
        "text": (f"wstunnel 只听本机 {listen}，又读不到公网前门，客户端现在连不上。" if local_only
                 else f"客户端直连 {scheme}://{address}，这个 TCP 端口要在公网放行。"),
    }


def _channel_route(channel: dict, entry: dict) -> str:
    return f"{entry['address']} → {_channel_target(channel)}"


def _channel_target(channel: dict) -> str:
    protocol = PROTOCOL_LABELS.get(str(channel.get("protocol")), str(channel.get("protocol", "")).upper())
    return f"{protocol} {channel.get('target_host')}:{channel.get('target_port')}"


def _is_awg(channel: dict, status: dict) -> bool:
    """这条通道是不是经隧道接入的 VPN：id 是 awg，或者 UDP 指向本机的 AWG 端口。"""
    return is_awg_channel(channel, status.get("awg_udp_port"))


def _channel_values(channel: dict, local_port: object = None) -> dict[str, str]:
    return {
        "channel_id": str(channel.get("id", "")), "name": str(channel.get("name", "")),
        "protocol": str(channel.get("protocol", "tcp")), "target_host": str(channel.get("target_host", "")),
        "target_port": str(channel.get("target_port", "")),
        "local_port": str(channel.get("local_port") or local_port or ""),
    }


def _assigned_local_ports(config: dict) -> dict[str, int]:
    """每条通道的客户端本地端口：已记下的照旧，还没记下的按 root 同一套算法补上（和下次保存时一样）。"""
    try:
        channels = [channel for channel in config.get("channels") or [] if isinstance(channel, dict)]
        return {str(item["id"]): int(item["local_port"])
                for item in assign_local_ports(channels, int(config.get("listen_port") or 0))}
    except (KeyError, TypeError, ValueError, StopIteration):
        return {}


def _form_state(values: dict[str, str], peers: dict[str, str] | None = None, *, open_: bool = False,
                errors=None, message: str = "") -> dict:
    host = values.get("target_host", "")
    if host == "127.0.0.1":
        choice = "local"
    elif not host or host in (peers or {}):
        choice = host
    else:
        choice = "other"
    return {
        "values": values, "open": open_ or bool(message), "errors": errors or {}, "message": message,
        "target_choice": choice, "other_open": choice == "other",
    }


def _pop_draft(request):
    """取出上一次被拒绝的通道表单；会话里的异常数据直接丢弃。"""
    draft = request.session.pop(DRAFT_SESSION_KEY, None)
    if not isinstance(draft, dict) or draft.get("operation") not in {"add", "update"}:
        return None
    values = draft.get("values") if isinstance(draft.get("values"), dict) else {}
    errors = draft.get("errors") if isinstance(draft.get("errors"), dict) else {}
    return {
        "operation": draft["operation"],
        "channel_id": str(draft.get("channel_id", ""))[:40],
        "values": {field: str(values.get(field, ""))[:limit] for field, limit in CHANNEL_FIELD_LIMITS.items()},
        "errors": {field: str(errors[field])[:300] for field in CHANNEL_FIELDS if field in errors},
        "message": str(draft.get("message", ""))[:600],
    }


def _firewall_view(status: dict, transaction: dict | None, transaction_error: str) -> dict:
    """公网放行的当前状态、下一步和本页能否直接生成放行预览。"""
    config = status.get("config") or {}
    base = status.get("firewall_base") if isinstance(status.get("firewall_base"), dict) else {}
    pending = bool(status.get("firewall_pending")) or (transaction or {}).get("state") == "pending"
    if pending:
        label, tone = "待确认", "warning"
        text = "公网放行正在试运行，需要从另一条登录连接到“安全事务”确认，否则会自动回滚。"
    elif not status.get("firewall_in_sync", True):
        label, tone = "运行态不一致", "danger"
        if config.get("firewall_open") and base.get("active") and not base.get("public"):
            text = (f"配置里写着已放行，但主防火墙里没有公网 TCP {config.get('listen_port')}，"
                    "外面的设备可能连不上。先在主机上按事实配置恢复，再回来操作。")
        else:
            text = "防火墙运行态与事实配置不一致。先在主机上按事实配置恢复，再回来操作。"
    elif config.get("firewall_open"):
        label, tone = "已放行", "success"
        text = (f"公网 TCP {config.get('listen_port')} 已放行"
                f"{'（wstunnel 自己的防火墙表和主防火墙都已放行）' if base.get('active') else ''}。"
                "关闭放行同样需要在回滚窗口内从另一条连接确认。")
    elif config.get("enabled"):
        label, tone = "未放行", "warning"
        text = f"服务已启用，但公网 TCP {config.get('listen_port')} 还没有放行，受限网络里的设备暂时连不上。"
    else:
        label, tone = "未放行", "neutral"
        text = "启用 wstunnel 后才能放行公网端口。"
    blockers = [str(item) for item in (transaction or {}).get("blockers") or []]
    return {
        "label": label, "tone": tone, "text": text, "pending": pending,
        "drift": not status.get("firewall_in_sync", True),
        "action": "关闭公网放行" if config.get("firewall_open") else "放行公网端口",
        "can_preview": bool(
            transaction and not pending and transaction.get("ready") is not False and config.get("enabled")
        ),
        "writes_enabled": bool((transaction or {}).get("writes_enabled")),
        "blockers": blockers,
        "error": transaction_error,
        "remaining_seconds": int((transaction or {}).get("remaining_seconds") or 0),
        "shown": True,
    }


def _checks(status: dict, firewall: dict, entry: dict) -> list[dict]:
    config = status.get("config") or {}
    enabled = bool(config.get("enabled"))
    channels = config.get("channels") or []
    active = sum(1 for channel in channels if channel.get("enabled"))
    port = config.get("listen_port")
    checks = []
    if enabled:
        checks.append(("服务", "运行中" if status.get("service_active") else "未运行",
                       "success" if status.get("service_active") else "danger"))
        checks.append(("监听", entry["listen"] if status.get("listening") else f"{entry['listen']} 未监听",
                       "success" if status.get("listening") else "danger"))
    else:
        checks.append(("服务", "已停用", "neutral"))
        checks.append(("监听", f"停用时不监听 · 端口 {port}", "neutral"))
    if entry["via_frontdoor"]:
        checks.append(("客户端连", entry["address"], "success"))
    else:
        checks.append(("公网放行", firewall["label"], firewall["tone"]))
    checks.append(("当前连接", f"{int(status.get('active_connections') or 0)} 条", "neutral"))
    checks.append(("转发通道", f"{active} / {len(channels)} 条启用",
                   "success" if active else ("warning" if enabled else "neutral")))
    if enabled:
        checks.append(("改通道时", "自动重新加载，不重启" if status.get("hot_reload") else "下一次会重启一次（之后不再重启）",
                       "success" if status.get("hot_reload") else "warning"))
    checks.append(("传输", entry["transport"], "neutral"))
    return [{"label": label, "value": value, "tone": tone} for label, value, tone in checks]


def _issues(status: dict, firewall: dict, entry: dict) -> list[dict]:
    config = status.get("config") or {}
    unit = str(status.get("unit") or "server-kit-wstunnel.service")
    issues = []
    if config.get("enabled") and not status.get("service_active"):
        issues.append({
            "tone": "danger", "text": f"{unit} 没有运行。",
            "next": "先查看服务日志找出原因；修复后在主机上重启这个服务。",
            "commands": [f"journalctl -u {unit} -n 50 --no-pager", f"systemctl restart {unit}"],
        })
    elif config.get("enabled") and not status.get("listening"):
        issues.append({
            "tone": "danger", "text": f"服务在运行，但没有监听 {entry['listen']}。",
            "next": "查看服务日志，确认端口没有被其他程序占用。",
            "commands": [f"journalctl -u {unit} -n 50 --no-pager"],
        })
    if firewall["drift"]:
        issues.append({
            "tone": "danger", "text": "公网放行的运行态与事实配置不一致。",
            "next": "在主机上按事实配置恢复防火墙；有待确认的放行事务时会先自动回滚。",
            "commands": [f"SERVER_KIT_NETWORK_WRITES=1 {FIREWALL_RESTORE}"],
        })
    if config.get("enabled") and entry["local_only"] and not entry["via_frontdoor"]:
        issues.append({
            "tone": "danger", "text": "wstunnel 只听本机，但读不到公网前门，受限网络里的设备连不上。",
            "next": "到主机上看公网前门：moonsage-server manager network frontdoor status --json；前门恢复后重新加载本页。",
            "commands": ["moonsage-server manager network frontdoor status --json"],
        })
    if config.get("enabled") and not any(channel.get("enabled") for channel in config.get("channels") or []):
        issues.append({
            "tone": "warning", "text": "没有启用的转发通道，客户端连上后无处可去。",
            "next": "在下方启用或新增一条通道。", "commands": [],
        })
    if not entry["via_frontdoor"] and str(status.get("public_host") or "") == "YOUR_VPS_PUBLIC_IP":
        issues.append({
            "tone": "warning", "text": "认不出这台主机的公网地址，客户端命令里暂时是占位符。",
            "next": "在 server-kit-agent.service 的 drop-in 里设 WSTUNNEL_PUBLIC_HOST=<公网 IP 或域名>，重启管理代理后重新加载。",
            "commands": [],
        })
    return issues


def _check_view(check: dict | None, enabled: bool) -> dict:
    if not enabled:
        return {"label": "停用", "tone": "neutral"}
    if not isinstance(check, dict):
        return {"label": "未探测", "tone": "neutral"}
    if check.get("reachable") is True:
        latency = check.get("latency_ms")
        return {"label": check.get("note") or (f"目标可达 · {latency} ms" if latency is not None else "目标可达"),
                "tone": "success"}
    if check.get("reachable") is False:
        return {"label": f"目标{str(check.get('error') or '不可达').removeprefix('目标')}", "tone": "danger"}
    return {"label": str(check.get("note") or "无法探测"), "tone": "neutral"}


def _page(status: dict, user, firewall: dict, draft=None) -> dict:
    config = status.get("config") if isinstance(status.get("config"), dict) else {}
    channels = [channel for channel in config.get("channels") or [] if isinstance(channel, dict)]
    instructions = status.get("instructions") if isinstance(status.get("instructions"), dict) else {}
    forwards = {str(item.get("id")): item for item in instructions.get("channel_forwards") or []}
    names = peer_names(status.get("peers"))
    checks = status.get("channel_checks") if isinstance(status.get("channel_checks"), dict) else {}
    blocker = None
    if user.is_superuser and status.get("available"):
        if not status.get("network_writes"):
            blocker = {
                "text": "管理代理关闭了网络写操作，当前只能查看隧道配置。",
                "next": "需要变更时请 root 检查 server-kit-agent.service 的 drop-in（SERVER_KIT_NETWORK_WRITES=1）。",
            }
        elif firewall["pending"]:
            blocker = {
                "text": "公网放行事务待确认，确认或回滚之前不能修改隧道。",
                "next": "到“安全事务”确认或回滚后再回来操作。", "link": True,
            }
    entry = entry_view(status)
    # 经前门时公网端口用不上：只在还放着旧端口、运行态不一致或有待确认事务时露出“公网放行”，好去收拾。
    firewall["shown"] = not entry["via_frontdoor"] or bool(
        config.get("firewall_open") or firewall["drift"] or firewall["pending"])
    if entry["local_only"] and not config.get("firewall_open"):
        # 只听本机时放行公网端口没有用（root 也会拒绝），不给“放行”的按钮
        firewall["can_preview"] = False
    can_change = bool(user.is_superuser and status.get("available") and blocker is None)
    # root 只在服务启用时接受通道变更，所以停用时通道只读。
    can_edit_channels = can_change and bool(config.get("enabled"))
    items = []
    local_ports = _assigned_local_ports(config)
    for channel in channels:
        channel_id = str(channel.get("id", ""))
        forward = forwards.get(channel_id)
        host = str(channel.get("target_host", ""))
        items.append({
            "channel": channel, "id": channel_id, "anchor": f"wstunnel-channel-{channel_id}",
            "route": _channel_route(channel, entry),
            "target_label": "本机" if host == "127.0.0.1" else peer_label(host, names),
            "protocol_label": PROTOCOL_LABELS.get(str(channel.get("protocol")), ""),
            "local": f"本地 127.0.0.1:{forward['local_port']}" if forward else "",
            "is_awg": _is_awg(channel, status),
            "check": _check_view(checks.get(channel_id), bool(channel.get("enabled")) and bool(config.get("enabled"))),
            "form": _form_state(_channel_values(channel, local_ports.get(channel_id)), names),
        })
    add_form = _form_state(
        {"channel_id": "", "name": "", "protocol": "tcp", "target_host": "", "target_port": "", "local_port": ""}, names,
    )
    form_message = ""
    if draft:
        state = _form_state(draft["values"], names, open_=True, errors=draft["errors"], message=draft["message"])
        target = next((item for item in items if item["id"] == draft["channel_id"]), None)
        if can_edit_channels and draft["operation"] == "add" and len(items) < MAX_CHANNELS:
            add_form = state
        elif can_edit_channels and draft["operation"] == "update" and target is not None:
            target["form"] = state
        else:
            form_message = draft["message"]
    enabled = bool(config.get("enabled"))
    if not status.get("available"):
        badge = "不可用"
    elif enabled and entry["via_frontdoor"]:
        badge = "已启用 · 经公网前门"
    elif enabled:
        badge = f"已启用 · 公网{firewall['label']}"
    else:
        badge = "未启用"
    issues = _issues(status, firewall, entry)
    command = str(instructions.get("client_command") or "")
    return {
        "wstunnel": status, "config": config, "instructions": instructions,
        "client_command_display": _mask(command, str(status.get("path_prefix") or "")),
        "checks": _checks(status, firewall, entry), "issues": issues, "entry": entry,
        "has_commands": any(issue["commands"] for issue in issues),
        "firewall": firewall, "channels": items, "badge": badge,
        "can_change": can_change, "can_edit_channels": can_edit_channels, "change_blocker": blocker,
        "add_form": add_form, "form_message": form_message,
        "at_channel_limit": len(items) >= MAX_CHANNELS, "channel_limit": MAX_CHANNELS,
        "reserved_ports": "、".join(str(port) for port in status.get("reserved_ports") or []),
        "peers": [{"address": address, "name": name} for address, name in sorted(names.items(), key=lambda item: item[1])],
    }


def _read_status_or_page_error(request, context):
    try:
        status = wstunnel_status()
        if not isinstance(status, dict) or status.get("schema_version") != 1:
            raise ValueError("unknown schema")
        return status
    except AgentError as error:
        logger.exception("读取 wstunnel 状态失败")
        context["error"] = _failure("暂时无法读取 wstunnel 状态", error, "稍后点“重新加载”；持续失败时在主机上查看 " + AGENT_LOG + "。")
    except OSError as error:
        logger.exception("无法连接管理代理读取 wstunnel 状态")
        context["error"] = _failure("暂时无法读取 wstunnel 状态", error)
    except (ValueError, TypeError) as error:
        logger.exception("wstunnel 状态格式无效")
        context["error"] = (
            f"暂时无法读取 wstunnel 状态（{type(error).__name__}）：{error}。"
            "下一步：管理代理返回的状态与网页版本不一致，请把管理代理和网页更新到同一版本后重新加载。"
        )
    return None


@login_required
@never_cache
def wstunnel(request):
    """公网隧道：受限网络里的设备经公网 TCP/WebSocket 接入，再按通道转到 AWG 或内网服务。"""
    draft = _pop_draft(request)
    context = {"active_page": "access", "wstunnel": None, "form_message": draft["message"] if draft else ""}
    status = _read_status_or_page_error(request, context)
    if status is None:
        return render(request, "dashboard/wstunnel.html", context)
    transaction, transaction_error = None, ""
    try:
        transaction = manage_security_transaction("wstunnel_firewall", "status", request.user.get_username())
    except (AgentError, OSError) as error:
        logger.exception("读取 wstunnel 公网放行事务失败")
        transaction_error = _failure("暂时无法读取公网放行事务", error)
    try:
        context.update(_page(status, request.user, _firewall_view(status, transaction, transaction_error), draft))
    except (KeyError, TypeError, ValueError, AttributeError) as error:
        logger.exception("wstunnel 状态格式无效")
        context["error"] = f"暂时无法读取 wstunnel 状态（{type(error).__name__}）：{error}"
    return render(request, "dashboard/wstunnel.html", context)


@login_required
@require_POST
@never_cache
def wstunnel_client_command(request):
    """按需返回完整的客户端命令（含路径密钥）。值只在 JSON 里，不渲染进页面。"""
    if not request.user.is_superuser:
        return HttpResponseForbidden("只有超级管理员可以读取隧道客户端命令。")
    if not _sensitive_unlocked(request):
        return _sensitive_unlock_required_response()
    try:
        status = wstunnel_status()
    except (AgentError, OSError):
        logger.exception("读取 wstunnel 客户端命令失败")
        return JsonResponse({"error": "隧道客户端命令读取失败。"}, status=503)
    command = str((status.get("instructions") or {}).get("client_command") or "")
    if not command:
        return JsonResponse({"error": "还没有可用的客户端命令。"}, status=409)
    response = JsonResponse({"value": command, "name": "隧道客户端命令"})
    response["Cache-Control"] = "no-store, max-age=0"
    return response


def channel_from_values(values: dict[str, str]) -> dict[str, object]:
    """把一条通道的表单字段按 root 的规则规范化；能对上字段的错误就地标出。"""
    raw = {field: str(values.get(field, "")).strip() for field in CHANNEL_FIELDS}
    errors = {}
    if not CHANNEL_ID_PATTERN.fullmatch(raw["channel_id"]):
        errors["channel_id"] = "通道标识必须以小写字母开头，1–32 位小写字母、数字、连字符或下划线；也可以留空，自动生成。"
    if raw["protocol"] not in PROTOCOL_LABELS:
        errors["protocol"] = "请选择 UDP 或 TCP。"
    if not raw["target_port"].isdigit() or not 1 <= int(raw["target_port"]) <= 65535:
        errors["target_port"] = "目标端口必须是 1–65535 的整数。"
    if not raw["target_host"]:
        errors["target_host"] = "请选择转到哪台设备，或在“其他地址”里填写。"
    if raw["local_port"] and (not raw["local_port"].isdigit() or not 1 <= int(raw["local_port"]) <= 65535):
        errors["local_port"] = "客户端本地端口要填 1–65535 的整数，或者留空。"
    if errors:
        raise ChannelFormError("有字段需要修改", errors)
    channel = {
        "id": raw["channel_id"], "name": raw["name"] or raw["channel_id"], "protocol": raw["protocol"],
        "target_host": raw["target_host"], "target_port": int(raw["target_port"]), "enabled": True,
    }
    if raw["local_port"]:  # 留空：新增时由 root 分配，修改时沿用原来的
        channel["local_port"] = int(raw["local_port"])
    try:
        return normalize_channel(channel)
    except WstunnelError as error:
        raise ChannelFormError(str(error), _field_errors(str(error))) from error


def _post_values(post, channels: list[dict]) -> dict[str, str]:
    """表单字段：目标在下拉里选（本机 / 节点 / 其他），选“其他”时用手填的地址；标识留空时自动生成。"""
    values = {field: post.get(field, "").strip() for field in CHANNEL_FIELDS}
    choice = post.get("target_choice", "").strip()
    if choice == "local":
        values["target_host"] = "127.0.0.1"
    elif choice and choice != "other":
        values["target_host"] = choice
    if post.get("channel_operation") == "add" and not values["channel_id"]:
        base = values["name"] if re.search(r"[A-Za-z0-9]", values["name"]) else f"{values['target_host']}-{values['target_port']}"
        values["channel_id"] = unique_id(base, {str(channel.get("id")) for channel in channels}, first_letter=True)
    return values


def _field_errors(detail: str) -> dict[str, str]:
    for fragment, field in CHANNEL_ERROR_FIELDS:
        if fragment in detail:
            return {field: detail}
    return {}


def next_channels(status: dict, operation: str, channel_id: str, values: dict[str, str] | None = None
                  ) -> tuple[list[dict], dict]:
    """按当前事实算出提交后的完整通道列表，以及确认页要展示的这一条变化。"""
    config = status.get("config") or {}
    if not config.get("enabled"):
        raise ChannelFormError("请先启用 wstunnel 再编辑通道")
    channels = [dict(channel) for channel in config.get("channels") or []]
    before = None
    index = next((i for i, channel in enumerate(channels) if channel.get("id") == channel_id), None)
    if operation == "add":
        if index is not None:
            raise ChannelFormError("有字段需要修改", {"channel_id": f"通道标识 {channel_id} 已存在。"})
        if len(channels) >= MAX_CHANNELS:
            raise ChannelFormError(f"已达到 {MAX_CHANNELS} 条通道上限")
        changed = channel_from_values(values or {})
        channels.append(changed)
    elif index is None:
        raise ChannelFormError(f"通道 {channel_id or '（空）'} 已不存在，请重新加载页面")
    elif operation == "update":
        changed = {**channel_from_values(values or {}), "enabled": channels[index].get("enabled", True)}
        if "local_port" not in changed and "local_port" in channels[index]:
            changed["local_port"] = channels[index]["local_port"]
        if changed["id"] != channel_id:
            raise ChannelFormError("通道标识创建后不能修改")
        before, channels[index] = channels[index], changed
    elif operation in {"enable", "disable"}:
        channels[index]["enabled"] = operation == "enable"
        changed = channels[index]
    elif operation == "delete":
        changed = channels.pop(index)
    else:
        raise ChannelFormError("通道操作未登记")
    try:
        channels = normalize_channels(channels, awg_udp_port=None)
    except WstunnelError as error:
        raise ChannelFormError(str(error), _field_errors(str(error))) from error
    return channels, {"operation": operation, "channel": changed, "before": before}


def _reject(request, summary: str, error: Exception, return_to: str = "network-wstunnel") -> None:
    """新增和修改把填写内容和字段错误留到下一页；启停和删除没有表单，用页面消息。"""
    message = _failure(summary, error)
    operation = request.POST.get("channel_operation", "")
    if request.POST.get("operation") != "channels" or operation not in {"add", "update"}:
        messages.error(request, message)
        return
    errors = dict(getattr(error, "errors", {})) or _field_errors(str(error))
    request.session[DRAFT_SESSION_KEY] = {
        "operation": operation, "channel_id": request.POST.get("channel_id", "").strip(),
        "values": {field: request.POST.get(field, "")[:limit] for field, limit in CHANNEL_FIELD_LIMITS.items()},
        "errors": errors, "message": message,
    }


def _client_diff(status: dict, channels: list[dict]) -> dict:
    """变更前后客户端命令的差别：客户端那边要不要换命令，多了或少了哪些 -L。"""
    config = status.get("config") or {}
    secret = str(status.get("path_prefix") or "")
    host = str(status.get("public_host") or "YOUR_VPS_PUBLIC_IP")
    entry = entry_view(status)
    frontdoor = (status["frontdoor"]["fqdn"], int(status["frontdoor"].get("port") or 443)) if entry["via_frontdoor"] else None
    before_config = {**config, "channels": config.get("channels") or []}
    after_config = {**config, "channels": assign_local_ports(channels, int(config.get("listen_port") or 0))}
    try:
        before = client_instructions(before_config, secret, host, frontdoor=frontdoor)["channel_forwards"]
        after = client_instructions(after_config, secret, host, frontdoor=frontdoor)["channel_forwards"]
        command = client_instructions(after_config, secret, host, frontdoor=frontdoor)["client_command"]
    except (KeyError, TypeError, ValueError):
        return {"changed": False}
    old, new = {item["flag"] for item in before}, {item["flag"] for item in after}
    # 同一条通道、目标没变、只换了本地端口：不算“去掉一条再加一条”，旧命令对服务端照样有效
    old_by_id = {item["id"]: item for item in before}
    moved = [
        {**item, "from_port": old_by_id[item["id"]]["local_port"]} for item in after
        if item["id"] in old_by_id and item["flag"] not in old
        and old_by_id[item["id"]]["target"] == item["target"] and old_by_id[item["id"]]["protocol"] == item["protocol"]
    ]
    moved_ids = {item["id"] for item in moved}
    return {
        "changed": old != new,
        "added": [item for item in after if item["flag"] not in old and item["id"] not in moved_ids],
        "removed": [item for item in before if item["flag"] not in new and item["id"] not in moved_ids],
        "moved": moved,
        "command": _mask(command, secret),
    }


def _impact(status: dict, operation: str, change: dict | None, listen_port: int | None,
            tls_enabled: bool | None = None) -> dict:
    """确认页最上面那段：会不会断、断多久、谁受影响；不同操作分开写，不再一句话套所有。"""
    hot = bool(status.get("hot_reload"))
    config = status.get("config") or {}
    connections = int(status.get("active_connections") or 0)
    entry = entry_view(status)
    if change is None:
        if operation == "enable" and entry["via_frontdoor"]:
            return {"tone": "neutral", "title": "启动 wstunnel 服务",
                    "text": f"按下面的端口启动服务并生成路径密钥；客户端经公网前门 {entry['address']} 连进来，不用另外放行公网端口。"
                            "前门只给启用着的 wstunnel 分流：确认后在主机上以 root 执行一次 "
                            "echo '{\"actor\":\"root\"}' | SERVER_KIT_NETWORK_WRITES=1 moonsage-server manager network frontdoor apply --json。"}
        if operation == "enable":
            return {"tone": "neutral", "title": "启动 wstunnel 服务",
                    "text": "按下面的端口启动服务并生成路径密钥。公网放行不在这一步，启用后再到本页“公网放行”单独完成。"}
        if operation == "disable":
            return {"tone": "danger", "title": "经隧道接入的 VPN 和所有经隧道的连接会一直断，直到重新启用",
                    "text": f"停用会停止 wstunnel{'' if entry['via_frontdoor'] else '并关闭公网放行'}；现在有 {connections} 条隧道连接。"
                            "通道配置保留，之后可以重新启用。"}
        if listen_port is not None and listen_port != config.get("listen_port") and entry["via_frontdoor"]:
            return {"tone": "danger", "title": "公网前门要跟着改，改之前经隧道的连接都断",
                    "text": f"本机端口从 {config.get('listen_port')} 改成 {listen_port} 会重启 wstunnel；现在有 {connections} 条隧道连接。"
                            "客户端命令不变（还是连前门），但前门要转到新端口：确认后在主机上以 root 执行一次 "
                            "echo '{\"actor\":\"root\"}' | SERVER_KIT_NETWORK_WRITES=1 moonsage-server manager network frontdoor apply --json，之前客户端都连不上。"}
        if listen_port is not None and listen_port != config.get("listen_port"):
            return {"tone": "danger", "title": "客户端要换成新端口的命令，换之前一直连不上",
                    "text": f"公网端口从 {config.get('listen_port')} 改成 {listen_port} 会重启 wstunnel；现在有 {connections} 条隧道连接。"}
        if tls_enabled is not None and tls_enabled != bool(config.get("tls_enabled")):
            return {"tone": "danger", "title": "客户端要换成新命令（ws ↔ wss），换之前一直连不上",
                    "text": f"切换加密方式会重启 wstunnel，旧命令连不上新服务；现在有 {connections} 条隧道连接。"
                            "开 TLS 前先确认 tls.crt / tls.key 已放好且服务读得到，否则启动失败会回滚，期间断十几秒。"}
        return {"tone": "neutral", "title": "没有变化需要生效", "text": "端口和加密方式都没变。"}
    channel, op = change["channel"], change["operation"]
    before = change.get("before") or {}
    keys = ("protocol", "target_host", "target_port", "enabled")
    old_local = _assigned_local_ports(config).get(str(channel.get("id")))
    if (op == "update" and hot and before and all(before.get(key) == channel.get(key) for key in keys)
            and channel.get("local_port") not in (None, old_local)):
        new_local = channel.get("local_port")
        endpoint = f"，AWG 配置里的 Endpoint 也要改成 127.0.0.1:{new_local}" if change.get("awg") else ""
        return {"tone": "warning" if change.get("awg") else "neutral",
                "title": f"客户端那台设备要换成新命令（本地端口 {old_local} → {new_local}）",
                "text": "本地端口只在客户端那台设备上用，这台 VPS 上的 wstunnel 不重启、现有连接都不断；"
                        f"但面板给出的客户端命令会变，旧命令照样能用到下次换命令为止。换成新命令{endpoint}，两边对不上就连不上。"}
    if change.get("awg") and op in {"disable", "delete"} and not hot:
        return {"tone": "danger", "title": "经隧道接入的 VPN 立刻断开，而且连不回来，直到有人重新启用这条通道",
                "text": "这条是 AWG 通道，这一次还会重启 wstunnel（换成自动重新加载），所以正在跑的 VPN 也会马上断。"
                        "如果你现在就是经这样的设备在用面板，确认后你自己也会断开。"}
    if change.get("awg") and op in {"disable", "delete"}:
        return {"tone": "danger", "title": "经隧道接入的 VPN 一旦断线就连不回来，直到有人重新启用这条通道",
                "text": "这条是 AWG 通道：经隧道接入的设备，VPN 以及经 AWG 的一切访问（Git、面板……）都跑在它上面。"
                        "已经连着的不会立刻断，但客户端一重连（网络抖一下、重启）就会被拒绝。"
                        "如果你现在就是经这样的设备在用面板，之后你自己也会进不来。"}
    if change.get("awg") and op == "update":
        return {"tone": "danger", "title": "改错了经隧道接入的 VPN 就连不上",
                "text": "这条是 AWG 通道，改目标或协议会让经隧道接入的 VPN 走到新的地方；只在你确定新目标正确时修改。"}
    if not hot:
        return {"tone": "danger", "title": "这一次会重启 wstunnel，之后改通道不再重启",
                "text": f"服务还在用旧的启动方式，这次顺带换成“限制文件自动重新加载”；重启时现有 {connections} 条隧道连接（包括经隧道接入的 VPN）会断开几秒，客户端会自己重连。"}
    if op in {"disable", "delete"}:
        return {"tone": "neutral", "title": "不重启 wstunnel，经隧道接入的 VPN 不受影响",
                "text": f"之后连到 {_channel_target(channel)} 的新连接会被拒绝；已经连着的不会被立即切断。"}
    return {"tone": "neutral", "title": "不重启 wstunnel，现有连接都不断",
            "text": "wstunnel 会自动重新加载通道限制。客户端要用到新通道，得换成下面的新客户端命令（重启客户端那一下会断几秒）。"}


def _confirm_context(request, task: dict, operation: str, change: dict | None, status: dict,
                     channels: list[dict] | None = None, listen_port: int | None = None,
                     return_url: str = "", tls_enabled: bool | None = None) -> dict:
    preview = task.get("preview") if isinstance(task.get("preview"), dict) else {}
    facts = [(label, value) for label, value in (preview.get("facts") or {}).items() if label not in {"操作", "变更后"}]
    # 要不要手打、手打什么由 root 在预览时算好写进任务；执行时 services.confirm_change_task 按同一项核对。
    protected_text = str(preview.get("protected_confirm") or "")
    diff = {"changed": False}
    if change:
        channel = change["channel"]
        label = CHANNEL_OPERATIONS[change["operation"]]
        title = f"{label}通道「{channel.get('name') or channel['id']}」"
        facts.insert(0, ("通道", f"{channel['name']} · {_channel_target(channel)}"))
        if change.get("before"):
            facts.insert(0, ("修改前", f"{change['before']['name']} · {_channel_target(change['before'])}"))
            ports = _assigned_local_ports(status.get("config") or {})
            old_local, new_local = ports.get(str(channel["id"])), channel.get("local_port")
            if new_local and old_local and new_local != old_local:
                facts.insert(2, ("客户端本地端口", f"127.0.0.1:{old_local} → 127.0.0.1:{new_local}"))
        button = f"确认{label}通道"
        anchor = "" if change["operation"] in {"add", "delete"} else f"#wstunnel-channel-{channel['id']}"
        # 停用或删除 AWG 通道时不提示“换新命令”：要做的是别停它，而不是去改客户端。
        if not (change.get("awg") and change["operation"] in {"disable", "delete"}):
            diff = _client_diff(status, channels or [])
        stages = ("核对配置版本", "写入通道列表",
                  "wstunnel 自动重新加载（不重启）" if status.get("hot_reload") else "重启 wstunnel（换成自动重新加载）")
    else:
        label = SERVICE_OPERATIONS[operation]
        title = f"{label} wstunnel"
        button = f"确认{label}"
        anchor = ""
        stages = SERVICE_STAGES[operation]
    facts.insert(0, ("现在", f"{int(status.get('active_connections') or 0)} 条隧道连接"))
    impact = _impact(status, operation, change, listen_port, tls_enabled)
    return {
        "task": task, "active_page": "access", "title": title, "facts": facts, "button": button,
        "impact": {**impact, "stages": stages}, "anchor": anchor, "diff": diff,
        "protected_text": protected_text,
        "destructive": impact["tone"] == "danger",
        "return_url": return_url,
    }


def preview_channel_change(request, status: dict, operation: str, channel_id: str, values: dict | None,
                           return_url: str = ""):
    """生成通道变更预览并渲染确认页；内网访问页的向导也走这里。"""
    channels, change = next_channels(status, operation, channel_id, values)
    change["awg"] = _is_awg(change["before"] or change["channel"], status)
    task = preview_wstunnel_task(
        "channels", 0, False, status.get("revision", ""), request.user.get_username(), channels,
    )
    return render(request, "dashboard/wstunnel_confirm.html",
                  _confirm_context(request, task, "channels", change, status, channels, return_url=return_url))


@login_required
@require_POST
@never_cache
def wstunnel_preview(request):
    """请求 root 按实时事实生成 wstunnel 变更预览；通道变更由网页按当前事实拼出完整列表。"""
    if not request.user.is_superuser:
        return HttpResponseForbidden("只有超级管理员可以变更 wstunnel。")
    operation = request.POST.get("operation", "")
    revision = request.POST.get("revision", "")
    if operation == "channels":
        channel_label = CHANNEL_OPERATIONS.get(request.POST.get("channel_operation", ""), "变更")
        summary = f"无法生成“{channel_label}通道”的变更预览，未执行任何变更"
    else:
        summary = f"无法生成“{SERVICE_OPERATIONS.get(operation, '变更')} wstunnel”的变更预览，未执行任何变更"
    try:
        status = wstunnel_status()
        if operation == "channels":
            if revision and revision != status.get("revision"):
                raise AgentError("配置已被其他会话修改，请刷新后重试。", code="wstunnel_stale")
            config = status.get("config") or {}
            values = _post_values(request.POST, config.get("channels") or [])
            return preview_channel_change(
                request, status, request.POST.get("channel_operation", ""), values["channel_id"], values,
            )
        if operation in SERVICE_OPERATIONS:
            port = request.POST.get("listen_port", "").strip()
            if operation == "disable":
                listen_port, tls_enabled = 0, False
            elif port.isdigit() and 1024 <= int(port) <= 65535:
                listen_port, tls_enabled = int(port), request.POST.get("tls_enabled") == "on"
            else:
                raise ChannelFormError("监听端口必须是 1024–65535 的整数")
            task = preview_wstunnel_task(
                operation, listen_port, tls_enabled, revision, request.user.get_username(),
            )
            return render(request, "dashboard/wstunnel_confirm.html", _confirm_context(
                request, task, operation, None, status, listen_port=listen_port if operation == "configure" else None,
                tls_enabled=tls_enabled if operation == "configure" else None,
            ))
        raise ChannelFormError("wstunnel 操作未登记")
    except (ChannelFormError, AgentError) as error:
        _reject(request, summary, error)
        return redirect("network-wstunnel")
    except OSError as error:
        logger.exception("生成 wstunnel 预览时无法连接管理代理")
        _reject(request, summary, error)
        return redirect("network-wstunnel")


@login_required
@require_POST
@never_cache
def wstunnel_execute(request):
    """确认 root 已持久化的 wstunnel 任务；会断掉隧道 VPN 的任务要先手打名称。"""
    if not request.user.is_superuser:
        return HttpResponseForbidden("只有超级管理员可以变更 wstunnel。")
    task_id = request.POST.get("task_id", "")
    if not TASK_ID_PATTERN.fullmatch(task_id):
        return HttpResponseBadRequest("wstunnel 确认无效。")
    try:
        confirm_change_task(task_id, request.user.get_username(), request.POST.get("confirm_text", ""))
    except AgentError as error:
        messages.error(request, _failure("wstunnel 任务没有进入队列，配置保持不变", error))
        return redirect("network-wstunnel")
    except TimeoutError as error:
        # 请求可能已经送达，不能断言配置没有变化。
        logger.exception("确认 wstunnel 任务时管理代理响应超时")
        messages.error(request, _failure(
            "无法确定 wstunnel 任务是否已进入队列", error,
            "到“任务与审计”查看这项任务的状态，再决定是否重新预览。",
        ))
        return redirect("network-wstunnel")
    except OSError as error:
        logger.exception("确认 wstunnel 任务时无法连接管理代理")
        messages.error(request, _failure("wstunnel 任务没有进入队列，配置保持不变", error))
        return redirect("network-wstunnel")
    messages.success(request, "wstunnel 任务已进入队列；失败时会恢复变更前配置。")
    return redirect("change-task-detail", task_id=task_id)
