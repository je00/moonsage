"""「内网访问」页的架构图：把公网隧道（wstunnel）的状态排成一张三栏图。

左栏“谁发起”：跑隧道客户端的设备（可能不止一台），按通道列出它自己的 127.0.0.1 端口；
中间“这台 VPS”：公网隧道入口和各条通道，下面是 VPS 自己的服务（通道里写 127.0.0.1 的落在这里，
awg 通道落在 AWG 服务端上）；右栏“AWG 内网”：一个外框装着所有 AWG 设备，VPS 经 AWG 连到其中的
目标端口；隧道连上 AWG 服务端后，跑客户端的设备也成了这一组的一员：外框里有它的一格，一条虚线从
AWG 服务端连过去。文字按方框宽度量好再截断（中文按一个字宽、英文按半个多），能放下就不缩写。
通道里的 127.0.0.1 指 VPS，客户端命令里的 127.0.0.1 指客户端那台设备，图上分开写。
公网前门的按域名直通另占中间一道：左边是公网访客（浏览器打开那个域名），VPS 不解开 TLS，原样转到 AWG 设备的端口。
每一条访问是一组连线，按健康状态着色；点一条线展开逐跳说明。坐标在这里算好，模板只负责画，
网页脚本只负责高亮和定时刷新。
"""

from django.urls import reverse
from django.utils.text import slugify

from . import wstunnel_views
from .net_access import peer_names, service_text

WIDTH = 980
COL_LEFT = (16, 228)          # 来源方框的 x 范围（停用的一行要写得下“· 停用”）
COL_MID = (300, 680)          # 这台 VPS 的 x 范围
COL_RIGHT = (784, 964)        # AWG 内网里设备方框的 x 范围（外框再往外 8）
PILL_H = 30
PILL_GAP = 10
LANE_HEAD = 46                # 每一道上方的标题高度
LANE_GAP = 26
HOST_HEAD = 50                # VPS 方框顶上的名字和地址
BOX_HEAD = 30                 # 目标方框里设备名一行
PORT_H = 26
CLIENT_HEAD = 56              # 客户端方框里设备名和说明三行
GROUP_HEAD = 38               # “AWG 内网”外框的标题两行
MEMBER_H = 40                 # 外框里“跑隧道客户端的设备”那一格（两行）
PEER_H = 26                   # 不是通道目标的 AWG 设备只占一行
MAX_IDLE_PEERS = 8            # 不是通道目标的设备最多列这么多，其余写“另外 N 台”
SELF_HEAD = 40                # VPS 本机服务方框的标题两行
TOP = 56                      # 栏标题下面
LOOPBACK = {"127.0.0.1", "localhost", "::1"}
TONE_RANK = {"danger": 3, "warning": 2, "success": 1, "neutral": 0}


def _worst(*tones: str) -> str:
    return max(tones, key=lambda tone: TONE_RANK.get(tone, 0))


def _text_width(text: str, size: float, mono: bool) -> float:
    """按字号估一段文字画出来多宽：中文、全角符号占一个字宽，英文数字占半个多（等宽字体 0.6，其余按偏宽的 0.62 算）。"""
    narrow = size * (0.6 if mono else 0.62)
    return sum(size * 1.25 if ord(ch) > 0xFFFF else size if ord(ch) > 0x2E7F else narrow for ch in text)


def _fit(text: object, width: float, size: float = 11.5, mono: bool = True) -> str:
    """放得下就原样返回，放不下才从尾部截掉、补“…”。"""
    text = str(text)
    if _text_width(text, size, mono) <= width:
        return text
    while text and _text_width(text + "…", size, mono) > width:
        text = text[:-1]
    return text.rstrip() + "…"


def _curve(x1: float, y1: float, x2: float, y2: float) -> str:
    middle = (x1 + x2) / 2
    return f"M{x1:.0f},{y1:.0f} C{middle:.0f},{y1:.0f} {middle:.0f},{y2:.0f} {x2:.0f},{y2:.0f}"


def on_host(address: object, awg_address: str = "") -> bool:
    """通道目标是不是 VPS 自己：127.0.0.1（wstunnel 在 VPS 上连出去，指的就是 VPS）或它的 AWG 地址。"""
    return str(address) in LOOPBACK or bool(awg_address and str(address) == awg_address)


def local_ports(ws: dict | None) -> dict[str, int]:
    """每条通道在客户端那台设备上的本地端口（客户端命令 -L 里的 127.0.0.1:端口）。

    端口由 root 给每条通道分配并记在 wstunnel.json 里，不是写死的 51820；客户端命令还没给出
    （公网没放行、通道停用）时按同一套算法补上，和下次保存时分配的一样。
    """
    config = (ws or {}).get("config") or {}
    ports: dict[str, int] = {}
    try:
        assigned = wstunnel_views.assign_local_ports(
            [channel for channel in config.get("channels") or [] if isinstance(channel, dict)],
            int(config.get("listen_port") or 0))
        ports = {str(item["id"]): int(item["local_port"]) for item in assigned}
    except (KeyError, TypeError, ValueError, StopIteration):
        ports = {}
    for item in ((ws or {}).get("instructions") or {}).get("channel_forwards") or []:
        if isinstance(item, dict) and isinstance(item.get("local_port"), int):
            ports[str(item.get("id"))] = item["local_port"]
    return ports


def _ws_access(channel: dict, status: dict, names: dict[str, str], ports: dict[str, int], checks: dict,
               service_tone: str, awg_address: str) -> dict:
    config = status.get("config") or {}
    channel_id = str(channel.get("id"))
    host = str(channel.get("target_host"))
    port = channel.get("target_port")
    awg = wstunnel_views._is_awg(channel, status)
    self_target = on_host(host, awg_address)
    enabled = bool(channel.get("enabled")) and bool(config.get("enabled"))
    check = dict(wstunnel_views._check_view(checks.get(channel_id), enabled))
    if self_target:  # root 的探测结果写“本机”，图上 VPS 和客户端都出现，写明是 VPS
        check["label"] = str(check["label"]).replace("本机", "VPS 上")
    protocol = "UDP" if channel.get("protocol") == "udp" else "TCP"
    local_port = ports.get(channel_id)
    local = f"127.0.0.1:{local_port}" if local_port else "127.0.0.1:（保存后分配）"
    has_command = any(str(item.get("id")) == channel_id
                      for item in ((status.get("instructions") or {}).get("channel_forwards") or []))
    entry = wstunnel_views.entry_view(status)
    entry_tone = service_tone if entry["reachable"] else _worst(service_tone, "warning")
    tone = _worst(entry_tone, check["tone"]) if enabled else "neutral"
    if self_target:
        target_label = "这台 VPS"
        service = "AWG VPN 服务端" if awg else service_text(port)
        target_text = f"这台 VPS 自己的 {service}"
    else:
        target_label = names.get(host) or host
        service = "AWG VPN" if awg else service_text(port)
        target_text = f"{target_label} 的 {service}"

    if awg:
        use = (f"这台设备的 AWG 配置里 Endpoint 写 {local}（不是 VPS 的公网地址），"
               f"客户端命令里的 -L {protocol.lower()}://{local}:… 把它接进隧道。")
    else:
        use = (f"原来要连 {target_label} {host}:{port} 的程序，在这台设备上改连 {local}。"
               "这里的 127.0.0.1 是客户端那台设备自己，只有它上面的程序连得到。")
    origin = (f"端口 {local_port} 记在面板的通道配置里（在「wstunnel 配置」页可以改），不随别的通道增删而变；"
              "要和那台设备上实际跑的客户端命令一致，不一致时以那台设备上的为准。"
              if local_port else "通道保存后由面板分配端口。")
    if not has_command:
        origin += ("通道启用后，「wstunnel 配置」页才给出客户端命令。" if entry["via_frontdoor"]
                   else "公网端口放行且通道启用后，「wstunnel 配置」页才给出客户端命令。")
    if self_target:
        allow = f"通道 {channel_id}：只放行到这台 VPS 自己的 {protocol} :{port}"
        allow_note = f"通道里写的 {host} 指的是 VPS 本身（wstunnel 在 VPS 上连它），不是客户端那台设备。"
    else:
        allow = f"通道 {channel_id}：只放行 {protocol} {target_label} {host}:{port}"
        allow_note = ""
    allow_note += ("改通道时 wstunnel 自动重新加载，不重启。" if status.get("hot_reload")
                   else "下一次改通道会重启一次 wstunnel，之后改通道不再重启。")
    if awg:
        arrive = f"到这台 VPS 上的 AWG 服务端（UDP :{port}{'，内网地址 ' + awg_address if awg_address else ''}）"
        arrive_note = ("连上以后，这台设备就有了 AWG 地址，成了图上右边“AWG 内网”里的一员；"
                       "它和别的 AWG 设备之间按「内网节点」里的权限直连，这些访问也都靠这条通道。")
    elif self_target:
        arrive = f"到这台 VPS 自己的 {service}"
        arrive_note = f"wstunnel 在 VPS 本机连 {host}:{port}。"
    elif host in names:
        arrive = f"由这台 VPS 经 AWG 连到 {target_label} {host}:{port}（{service}）"
        arrive_note = f"{target_label} 是 AWG 内网里的设备；连接从这台 VPS 发起，不经过客户端那台设备的 AWG。"
    else:
        arrive = f"由这台 VPS 连到 {target_label} {host}:{port}（{service}）"
        arrive_note = "连接从这台 VPS 发起；这个地址不是已登记的 AWG 设备，要这台 VPS 本身连得到。"
    hops = [
        {"title": f"在跑隧道客户端的设备上，连它自己的 {protocol} {local}",
         "detail": f"{use}{origin}",
         "check": {"text": "面板看不到客户端那一侧", "tone": "neutral"}},
        {"title": (f"经公网连到 {entry['url']}（公网前门），转给 VPS 上的 wstunnel" if entry["via_frontdoor"]
                   else f"经公网连到 {entry['address']}（VPS 上的 wstunnel）"),
         "detail": ("WebSocket 上带着路径密钥，外面包着前门的 TLS；不单独开公网端口。" if entry["via_frontdoor"]
                    else "WebSocket 上带着路径密钥；公网要放行这个 TCP 端口。"),
         "check": {"text": ("经前门" if entry["via_frontdoor"] else "已放行" if entry["reachable"] else "公网未放行")
                   + f" · {int(status.get('active_connections') or 0)} 条隧道连接",
                   "tone": entry_tone}},
        {"title": allow, "detail": allow_note,
         "check": {"text": "启用" if channel.get("enabled") else "已停用", "tone": "success" if enabled else "neutral"}},
        {"title": arrive, "detail": arrive_note, "check": {"text": check["label"], "tone": check["tone"]}},
    ]
    return {
        "key": f"ws-{channel_id}", "kind": "ws", "name": channel.get("name") or channel_id,
        "who": ["隧道客户端"], "target": target_label, "target_address": host, "port": port,
        "protocol": protocol, "local_port": local_port, "local": local,
        "service": service, "entry": channel_id, "on_host": self_target,
        "summary": f"跑隧道客户端的设备连它自己的 {local} → 经公网隧道 → {target_text}",
        "route": "经公网隧道", "tone": tone, "state": check["label"] if enabled else "已停用",
        "enabled": enabled, "hops": hops, "issues": [],
        "link": f"{reverse('network-wstunnel')}#wstunnel-channel-{channel_id}", "protected": awg,
    }


def _pt_access(entry: dict, names: dict[str, str], frontdoor: dict) -> dict:
    """按域名直通：公网访客 → 前门 443（按 SNI，不解开 TLS）→ 经 AWG 到那台设备的端口。"""
    sni = str(entry.get("sni"))
    host, _, port = str(entry.get("upstream")).rpartition(":")
    target_label = names.get(host) or host
    fqdn = str(frontdoor.get("fqdn") or "")
    hops = [
        {"title": f"公网访客打开 https://{sni}",
         "detail": f"DNS 里 {sni} 是指向 {fqdn} 的 CNAME，连到这台 VPS 的 443。",
         "check": {"text": "面板看不到访客那一侧", "tone": "neutral"}},
        {"title": f"公网前门按域名（SNI）认出 {sni}，原样转出去",
         "detail": "Reality 认不出的连接交给前门；前门只看握手里的域名，不解开 TLS，证书和内容都在后端。"
                   "转出去时带 PROXY 头，后端从它拿访客的真实地址。",
         "check": {"text": "按域名直通", "tone": "neutral"}},
        {"title": f"由这台 VPS 经 AWG 连到 {target_label} {host}:{port}",
         "detail": "后端只听 AWG 地址、只收 10.20.0.1 来的连接，自己申请证书（TLS-ALPN-01）。后端在不在答、DNS 对不对，"
                   "到「按域名直通」页看。",
         "check": {"text": "到「按域名直通」页检测", "tone": "neutral"}},
    ]
    return {
        "key": f"pt-{sni}", "kind": "pt", "name": sni, "who": ["公网访客"], "target": target_label,
        "target_address": host, "port": port, "protocol": "TCP", "local_port": None, "local": "",
        "service": f"直通 {sni}", "entry": sni, "on_host": False,
        "summary": f"公网访客打开 https://{sni} → 公网前门按域名直通 → {target_label} 的 :{port}",
        "route": "按域名直通", "tone": "neutral", "state": "按域名直通", "enabled": True, "hops": hops, "issues": [],
        "link": f"{reverse('network-passthrough')}#passthrough-{slugify(sni)}", "protected": False,
    }


def build(ws: dict | None) -> dict:
    """返回画图所需的一切：方框、道、连线坐标，以及每条访问的逐跳说明。"""
    ws_ok = bool(ws and ws.get("available"))
    names = peer_names((ws or {}).get("peers"))
    awg_address = str((ws or {}).get("awg_address") or "")
    ws_config = (ws or {}).get("config") or {}
    service_tone = "neutral"
    if ws_ok and ws_config.get("enabled"):
        service_tone = "success" if ws.get("service_active") and ws.get("listening") else "danger"
    accesses: list[dict] = []
    if ws_ok:
        ports = local_ports(ws)
        checks = ws.get("channel_checks") if isinstance(ws.get("channel_checks"), dict) else {}
        accesses = [
            _ws_access(channel, ws, names, ports, checks, service_tone, awg_address)
            for channel in ws_config.get("channels") or [] if isinstance(channel, dict)
        ]
        # 指向 VPS 自己的通道（awg）排在最后，紧挨着下面的本机服务方框，绕下来的线不横穿别的通道
        accesses.sort(key=lambda access: access["on_host"])

    # ---- 中间：这台 VPS。上面是公网隧道入口，下面是 VPS 自己的服务（通道里的 127.0.0.1）
    public_host = str((ws or {}).get("public_host") or "")
    addresses = [text for text in (
        f"公网 {public_host}" if public_host and public_host != "YOUR_VPS_PUBLIC_IP" else "",
        f"AWG 内网 {awg_address}" if awg_address else "") if text]
    lane_x = COL_MID[0] + 14
    lane_w = COL_MID[1] - COL_MID[0] - 28
    # 左边进来的线不用在道里留位；右边留 40 给绕到本机服务的线
    inner_x, inner_w = lane_x + 20, lane_w - 60
    pill_pos: dict[str, tuple[float, float, float]] = {}
    lane_y = TOP + HOST_HEAD
    subtitle = "未启用"
    if ws_config.get("enabled"):
        entry = wstunnel_views.entry_view(ws or {})
        where = (entry["url"] if entry["via_frontdoor"]
                 else f"公网 {entry['address']} · {'已放行' if entry['reachable'] else '公网未放行'}")
        subtitle = where + (" · 改通道不重启" if (ws or {}).get("hot_reload") else "")
    subtitle = _fit(subtitle, lane_w - 24, 11, mono=False)
    lane = {"kind": "ws", "title": "公网隧道入口（wstunnel）", "subtitle": subtitle, "x": lane_x, "y": lane_y,
            "w": lane_w, "h": LANE_HEAD + max(1, len(accesses)) * (PILL_H + PILL_GAP) + 4, "pills": [],
            "available": ws_ok, "empty": "读不到状态" if not ws_ok else ("还没有通道" if not accesses else ""),
            "tone": service_tone}
    for index, access in enumerate(accesses):
        pill_y = lane_y + LANE_HEAD + index * (PILL_H + PILL_GAP)
        room = inner_w - 28 - 14 - (20 if access["protected"] else 0)
        name = _fit(access["name"], room)
        tag = str(access["entry"]) if access["entry"] != access["name"] else ""
        if tag and _text_width(f"{name}  {tag}", 11.5, True) > room:
            tag = ""
        full = f"通道 {access['entry']}  {access['name']}"
        lane["pills"].append({"key": access["key"], "label": name, "tag": tag, "full": full, "x": inner_x,
                              "y": pill_y, "w": inner_w, "tone": access["tone"], "protected": access["protected"]})
        pill_pos[access["key"]] = (inner_x, inner_x + inner_w, pill_y + PILL_H / 2)
    lane_y += lane["h"] + LANE_GAP

    # VPS 自己的服务：通道目标是 127.0.0.1（或 VPS 的 AWG 地址）的，线从入口右边绕下来落在这里
    self_box = None
    self_row_y: dict[str, float] = {}
    self_items = [access for access in accesses if access["on_host"]]
    if self_items:
        rows: dict[str, dict] = {}
        for access in self_items:
            if access["protected"]:
                label = f"AWG 服务端{' ' + awg_address if awg_address else ''} · UDP :{access['port']}"
            else:
                label = f"{access['service']} · {access['protocol']} :{access['port']}"
            row = rows.setdefault(f"{access['protocol']}:{access['port']}",
                                  {"label": label, "accesses": [], "protected": access["protected"]})
            row["accesses"].append(access["key"])
        ordered = sorted(rows.values(), key=lambda row: not row["protected"])
        self_box = {"x": inner_x, "y": lane_y, "w": inner_w, "h": SELF_HEAD + len(ordered) * PORT_H + 6,
                    "title": "VPS 本机上的服务", "note": "通道里写的 127.0.0.1 指的是这里", "rows": []}
        for index, row in enumerate(ordered):
            row_y = lane_y + SELF_HEAD + index * PORT_H
            self_box["rows"].append({"label": _fit(row["label"], inner_w - 24), "full": row["label"], "y": row_y,
                                     "accesses": row["accesses"], "protected": row["protected"]})
            for key in row["accesses"]:
                self_row_y[key] = row_y + PORT_H / 2
        lane_y += self_box["h"] + LANE_GAP
    # 按域名直通：另占一道，放在本机服务下面（绕到本机服务的线在它上面；awg 的虚线横过去时可能和直通的线交叉）
    lanes = [lane]
    frontdoor = (ws or {}).get("frontdoor") or {}
    pt_accesses = [_pt_access(entry, names, frontdoor) for entry in frontdoor.get("passthrough") or []
                   if isinstance(entry, dict)]
    if pt_accesses:
        pt_lane = {"kind": "pt", "title": "公网前门 · 按域名直通",
                   "subtitle": _fit(f"{frontdoor.get('fqdn')}:443 · 只看域名，不解开 TLS", lane_w - 24, 11, mono=False),
                   "x": lane_x, "y": lane_y, "w": lane_w, "h": LANE_HEAD + len(pt_accesses) * (PILL_H + PILL_GAP) + 4,
                   "pills": [], "available": True, "empty": "", "tone": "neutral"}
        for index, access in enumerate(pt_accesses):
            pill_y = lane_y + LANE_HEAD + index * (PILL_H + PILL_GAP)
            pt_lane["pills"].append({"key": access["key"], "label": _fit(access["name"], inner_w - 42), "tag": "",
                                     "full": f"按域名直通 {access['name']}", "x": inner_x, "y": pill_y, "w": inner_w,
                                     "tone": access["tone"], "protected": False})
            pill_pos[access["key"]] = (inner_x, inner_x + inner_w, pill_y + PILL_H / 2)
        lanes.append(pt_lane)
        lane_y += pt_lane["h"] + LANE_GAP
    mid_bottom = lane_y - LANE_GAP + 16
    host_box = {"x": COL_MID[0], "y": TOP, "w": COL_MID[1] - COL_MID[0], "h": mid_bottom - TOP,
                "label": "这台 VPS", "note": _fit(" · ".join(addresses), COL_MID[1] - COL_MID[0] - 100, 10.5, mono=False)}

    # ---- 右栏：AWG 内网。外框里先放通道目标设备（带端口），再放其余 AWG 设备；不是 AWG 设备的目标放在框外下面
    awg_access = next((access for access in accesses if access["protected"] and access["enabled"]), None)
    carry_needed = bool(awg_access and awg_access["on_host"] and awg_access["key"] in self_row_y)
    targets: dict[str, dict] = {}
    for access in [*accesses, *pt_accesses]:
        if access["on_host"]:
            continue
        address = str(access["target_address"])
        box = targets.setdefault(address, {"label": access["target"], "address": address, "ports": {}})
        port = box["ports"].setdefault(str(access["port"]), {"label": f":{access['port']} {access['service']}",
                                                             "accesses": []})
        port["accesses"].append(access["key"])
    port_y: dict[tuple[str, str], float] = {}
    target_boxes: list[dict] = []
    peer_boxes: list[dict] = []

    def target_box(address: str, box: dict, y: float) -> float:
        rows = []
        for index, (port_key, port) in enumerate(box["ports"].items()):
            row_y = y + BOX_HEAD + index * PORT_H
            rows.append({"label": _fit(port["label"], COL_RIGHT[1] - COL_RIGHT[0] - 24), "full": port["label"], "y": row_y,
                         "accesses": port["accesses"]})
            port_y[(address, port_key)] = row_y + PORT_H / 2
        height = BOX_HEAD + len(rows) * PORT_H + 8
        target_boxes.append({"label": _fit(box["label"], COL_RIGHT[1] - COL_RIGHT[0] - 24
                                           - (_text_width(address, 10.5, False) + 6 if address != box["label"] else 0),
                                           12, mono=False),
                             "address": address if address != box["label"] else "",
                             "x": COL_RIGHT[0], "y": y, "w": COL_RIGHT[1] - COL_RIGHT[0], "h": height, "ports": rows})
        return y + height + 10

    group = None
    member = None
    y = TOP
    if names or any(address in names for address in targets):
        group = {"x": COL_RIGHT[0] - 8, "y": y, "w": COL_RIGHT[1] - COL_RIGHT[0] + 16, "title": "AWG 内网",
                 "note": "VPS 经 AWG 连到这里的设备", "more": ""}
        y += GROUP_HEAD
        for address, box in sorted(((a, b) for a, b in targets.items() if a in names), key=lambda item: str(item[1]["label"])):
            y = target_box(address, box, y)
        idle = sorted(((address, name) for address, name in names.items() if address not in targets),
                      key=lambda item: item[1])
        for address, name in idle[:MAX_IDLE_PEERS]:
            peer_boxes.append({"label": _fit(name, COL_RIGHT[1] - COL_RIGHT[0] - 26 - _text_width(address, 10.5, False),
                                             11.5, mono=False),
                               "full": name, "address": address, "x": COL_RIGHT[0], "y": y,
                               "w": COL_RIGHT[1] - COL_RIGHT[0], "h": PEER_H - 4})
            y += PEER_H
        if len(idle) > MAX_IDLE_PEERS:
            group["more"] = f"另外 {len(idle) - MAX_IDLE_PEERS} 台"
            group["more_y"] = y + 12
            y += 20
        if carry_needed:
            # 隧道连上以后，跑客户端的设备也在这一组里：给它一格，虚线连到这一格（不是连到外框上）
            member = {"x": COL_RIGHT[0], "y": y + 4, "w": COL_RIGHT[1] - COL_RIGHT[0], "h": MEMBER_H,
                      "label": "跑隧道客户端的设备", "note": "经 awg 通道连上后，也在这一组",
                      "access": awg_access["key"]}
            y += MEMBER_H + 8
        y += 2
        group["h"] = y - group["y"]
        y += 14
    for address, box in sorted(((a, b) for a, b in targets.items() if a not in names), key=lambda item: str(item[1]["label"])):
        y = target_box(address, box, y)
    right_bottom = y

    # ---- 左栏：跑隧道客户端的设备（可能不止一台），按通道列出它自己的本地端口，对着公网隧道入口
    source_boxes = []
    starts: dict[str, float] = {}
    y = lane["y"]
    if accesses:
        box = {"label": "跑隧道客户端的设备", "x": COL_LEFT[0], "y": y, "w": COL_LEFT[1] - COL_LEFT[0],
               "h": CLIENT_HEAD + len(accesses) * PORT_H + 6, "accesses": [access["key"] for access in accesses],
               "note": "可能不止一台，每台只跑它要的通道", "note2": "下面是它们各自的 127.0.0.1",
               "rows": [], "client": True}
        for index, access in enumerate(accesses):
            row_y = y + CLIENT_HEAD + index * PORT_H
            text = f"{access['protocol']} {access['local']}" + ("" if access["enabled"] else " · 停用")
            box["rows"].append({"label": _fit(text, COL_LEFT[1] - COL_LEFT[0] - 24), "y": row_y,
                                "key": access["key"],
                                "full": f"在这台设备上连 {access['local']}（{access['protocol']}）= 经通道 {access['entry']} 到 {access['target']}的 {access['service']}"})
            starts[access["key"]] = row_y + PORT_H / 2
        source_boxes.append(box)
        y += box["h"] + 14
    if pt_accesses:
        # 公网访客对着按域名直通那一道
        y = max(y, lanes[-1]["y"])
        box = {"label": "公网访客", "x": COL_LEFT[0], "y": y, "w": COL_LEFT[1] - COL_LEFT[0],
               "h": CLIENT_HEAD + len(pt_accesses) * PORT_H + 6, "accesses": [access["key"] for access in pt_accesses],
               "note": "浏览器、手机 App 等", "note2": "打开下面的域名", "rows": [], "client": False}
        for index, access in enumerate(pt_accesses):
            row_y = y + CLIENT_HEAD + index * PORT_H
            box["rows"].append({"label": _fit(f"https://{access['name']}", COL_LEFT[1] - COL_LEFT[0] - 24), "y": row_y,
                                "key": access["key"], "full": access["summary"]})
            starts[access["key"]] = row_y + PORT_H / 2
        source_boxes.append(box)
        y += box["h"] + 14
    left_bottom = y

    # ---- 连线：客户端本地端口 → 通道 → 目标端口；目标是 VPS 自己的，从通道右边绕下来落到本机服务
    paths = []
    loop = 0
    for access in [*accesses, *pt_accesses]:
        left, right, cy = pill_pos[access["key"]]
        segments = [_curve(COL_LEFT[1], starts[access["key"]], left, cy)] if access["key"] in starts else []
        if access["key"] in self_row_y:
            ry = self_row_y[access["key"]]
            bend = right + 36 + 8 * loop
            loop += 1
            segments.append(f"M{right:.0f},{cy:.0f} C{bend:.0f},{cy:.0f} {bend:.0f},{ry:.0f} {right:.0f},{ry:.0f}")
        elif (str(access["target_address"]), str(access["port"])) in port_y:
            segments.append(_curve(right, cy, COL_RIGHT[0], port_y[(str(access["target_address"]), str(access["port"]))]))
        paths.append({"key": access["key"], "d": " ".join(segments), "tone": access["tone"],
                      "dashed": not access["enabled"]})

    # 隧道连上 VPS 上的 AWG 服务端后，跑客户端的设备就有了 AWG 地址，成了“AWG 内网”的一员：
    # 从本机服务方框底边出发，经中间和右栏之间的空当，箭头指到外框里它那一格
    carry = None
    carry_bottom = 0
    if carry_needed and self_box and group and member:
        start_x = self_box["x"] + self_box["w"] - 24
        start_y = self_box["y"] + self_box["h"]
        drop = carry_bottom = start_y + 12
        end_x = member["x"] - 2
        end_y = member["y"] + member["h"] / 2
        bend = (COL_MID[1] + group["x"]) / 2
        carry = {"d": (f"M{start_x:.0f},{start_y:.0f} L{start_x:.0f},{drop:.0f} L{bend:.0f},{drop:.0f} "
                       f"L{bend:.0f},{end_y:.0f} L{end_x:.0f},{end_y:.0f}"),
                 "arrow": f"M{end_x - 6:.0f},{end_y - 4:.0f} L{end_x:.0f},{end_y:.0f} L{end_x - 6:.0f},{end_y + 4:.0f}"}

    height = max(right_bottom, mid_bottom, left_bottom, carry_bottom + 12) + 12
    accesses = [*accesses, *pt_accesses]
    by_key = {access["key"]: access for access in accesses}
    return {
        "width": WIDTH, "height": height, "accesses": accesses, "by_key": by_key,
        "sources": source_boxes, "group": group, "member": member, "targets": target_boxes, "peers": peer_boxes,
        "host": host_box, "lanes": lanes, "self_box": self_box, "paths": paths, "carry": carry,
        "columns": [
            {"label": "谁发起", "x": (COL_LEFT[0] + COL_LEFT[1]) / 2},
            {"label": "经过这台 VPS 的哪个入口", "x": (COL_MID[0] + COL_MID[1]) / 2},
            {"label": "到 AWG 内网哪台设备的哪个端口", "x": (COL_RIGHT[0] + COL_RIGHT[1]) / 2},
        ],
        "summary": {
            "danger": sum(1 for access in accesses if access["tone"] == "danger"),
            "warning": sum(1 for access in accesses if access["tone"] == "warning"),
            "total": len(accesses),
        },
    }
