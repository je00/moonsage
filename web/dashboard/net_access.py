"""「内网访问」和「公网隧道」页共用的小工具：服务名称、自动生成标识、节点显示名。

这里只放不碰管理代理的纯函数。
"""

import re

# 向导里的常用服务；端口只是填表的默认值，root 仍按自己的规则校验。
SERVICE_PRESETS = (
    ("ssh", "SSH", 22),
    ("https", "HTTPS 网页", 443),
    ("http", "HTTP 网页", 80),
    ("rdp", "远程桌面", 3389),
)
SERVICE_LABELS = {22: "SSH", 443: "HTTPS", 80: "HTTP", 8080: "HTTP", 3389: "远程桌面"}


def service_label(port: object) -> str:
    """端口对应的常见服务名；认不出时写“端口 N”。"""
    if isinstance(port, int) and port in SERVICE_LABELS:
        return SERVICE_LABELS[port]
    return f"端口 {port}"


def service_text(port: object) -> str:
    """“SSH（22）”；认不出的端口只写“端口 8096”，不重复数字。"""
    label = service_label(port)
    return label if label.startswith("端口 ") else f"{label}（{port}）"


def peer_names(peers: object) -> dict[str, str]:
    """AWG 节点列表（[{name, address}]）→ {地址: 名称}。"""
    return {
        str(peer.get("address")): str(peer.get("name"))
        for peer in peers or [] if isinstance(peer, dict) and peer.get("address")
    }


def peer_label(address: str, names: dict[str, str]) -> str:
    name = names.get(address)
    return f"{name}（{address}）" if name else address


def unique_id(base: str, existing: set[str], *, first_letter: bool = False, max_length: int = 32) -> str:
    """把名称转成小写字母、数字和连字符的标识，和已有的撞了就加 -2、-3。

    中文名称转不出来时用 fallback 的部分；first_letter 为真时保证以字母开头（隧道通道的规则）。
    """
    slug = re.sub(r"[^a-z0-9]+", "-", base.lower()).strip("-")
    slug = re.sub(r"-{2,}", "-", slug) or "access"
    if first_letter and not slug[0].isalpha():
        slug = f"c-{slug}"
    slug = slug[:max_length].strip("-")
    candidate, number = slug, 2
    while candidate in existing:
        suffix = f"-{number}"
        candidate = f"{slug[:max_length - len(suffix)].strip('-')}{suffix}"
        number += 1
    return candidate
