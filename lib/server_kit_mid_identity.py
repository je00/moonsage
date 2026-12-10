#!/usr/bin/env python3
"""订阅里 MID 节点（ENDPOINT.MID.443）的身份，和经它出 VPS 不许去哪（X17）。

现在所有设备共用一个：vless-public 入站里没 email 的通用客户端（debian_vless_manager.sh install 建的）。没 email 就
中不了按 user 的规则，落到第一个出站 direct；xray 以 nobody 跑，nft 只管 awg0 的转发、不管本机发出的，拿着它的
（删掉的设备、受限节点）能经 VPS 连 AWG 网段任何端口、本机 127.0.0.1 上的服务、VPS 自己地址上的面板和 SSH（生产
11-19 只读核过）。这里给它打上 server-kit-mid-legacy（UUID 不动，订阅不用改），按 user 挡；也好在 xray 统计里看它
还有没有人用。

第二段（X17 第二段）：每个订阅名字（启用的 AWG 设备、启用的 VLESS 客户端）一个 MID 身份，email
`server-kit-mid:<名字>`，UUID 用 server-relay.json 的 identity_secret 加这台的盐算（server_kit_relay.mid_client_uuid）。
删一台只撤它自己的；共用的那个过渡期照认，第二步 mid-legacy-retire 换成哪都不发的值。

写进 xray 的只有 server_kit_relay.render_xray（relay-refresh）一家，这里只管名字、挑人、挡哪些地址，和发布前核对
订阅里的 MID 在不在 xray 配置里。
"""

from __future__ import annotations

import argparse
import ipaddress
import json
import re
import sys
from collections.abc import Callable, Iterable
from pathlib import Path

try:
    from . import server_kit_pydeps
except ImportError:
    import server_kit_pydeps


MID_LEGACY_EMAIL = "server-kit-mid-legacy"
MID_LEGACY_EMAIL_PATTERN = re.compile(rf"{MID_LEGACY_EMAIL}(?:-[1-9][0-9]*)?\Z")
MID_EMAIL_PREFIX = "server-kit-mid:"
MID_EMAIL_PATTERN = re.compile(rf"{re.escape(MID_EMAIL_PREFIX)}[A-Za-z0-9][A-Za-z0-9_.-]{{0,63}}\Z")
MID_ENDPOINT = "ENDPOINT.MID.443"   # 订阅里的 MID 节点（clash_bundle 也用这个名字）
# 每台 MID 身份的挡法送去的黑洞：自己一个标签，不用转发那边的 server-kit-relay-block。退回旧代码时旧 relay-refresh
# 按出站标签（server-kit-relay-exit*、server-kit-relay-block）和用户（转发身份、通用身份）删规则，这两样都不沾，
# 挡法和这个出站就原样留着（MID 客户端旧代码也当别人的留着）。
MID_BLOCK_TAG = "server-kit-mid-block"
# 经 VPS 出去也不许去的：私网（geoip.dat 那份）和本机。私网各段、本机几段另写一遍，不全靠 geoip.dat 里有没有
# （独立审查 11-19：生产的 geoip.dat 是安装包自带的，来源没核）。再加 VPS 自己的地址
# （server_kit_public_endpoint.vps_self_addresses）。受限 VLESS 客户端（vless_access）也用这一份。
PRIVATE_TARGETS = ("10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16", "100.64.0.0/10", "169.254.0.0/16",
                   "fc00::/7", "fe80::/10")
LOCAL_TARGETS = ("0.0.0.0/8", "127.0.0.0/8", "::/128", "::1/128")
GUARDED_TARGETS = ("geoip:private", *PRIVATE_TARGETS, *LOCAL_TARGETS)


def guard_targets(self_addresses: Iterable[str]) -> list[str]:
    """挡法的目的地：固定那几段加 VPS 自己的地址（去重、保持先后）。地址写错抛 ValueError。"""
    targets = list(GUARDED_TARGETS)
    for item in self_addresses:
        try:
            network = ipaddress.ip_network(item, strict=False)
        except ValueError as error:
            raise ValueError(f"VPS 自己的地址无效：{item}") from error
        if str(network) not in targets:
            targets.append(str(network))
    return targets


def tag_legacy_clients(inbounds: list[dict]) -> list[str]:
    """给入站里没 email 的客户端打上 server-kit-mid-legacy（第二个起 -2、-3……），只加 email、别的字段和先后
    不动（通用客户端照旧排第一，订阅骨架和 read_public_inbound 都取它）；返回要挡的这些 email。"""
    emails: list[str] = []
    for inbound in inbounds:
        clients = inbound["settings"]["clients"]
        taken = {client.get("email") for client in clients if isinstance(client, dict) and client.get("email")}
        for client in clients:
            if not isinstance(client, dict):
                continue
            if not client.get("email"):
                number = 1
                candidate = MID_LEGACY_EMAIL
                while candidate in taken:
                    number += 1
                    candidate = f"{MID_LEGACY_EMAIL}-{number}"
                client["email"] = candidate
                taken.add(candidate)
            email = client["email"]
            if isinstance(email, str) and MID_LEGACY_EMAIL_PATTERN.fullmatch(email) and email not in emails:
                emails.append(email)
    return emails


def guard_rule(users: list[str], targets: list[str], block_tag: str) -> dict:
    """这些用户去 targets 的一律送黑洞；调用方排在它们别的规则前面。"""
    return {"type": "field", "user": users, "ip": targets, "outboundTag": block_tag}


def insert_legacy_guard(xray: dict, emails: list[str], targets: list[str], block_tag: str) -> None:
    """通用身份的挡法插到路由最前；要的黑洞出站没有就补上；域名目标要解析成 IP 再比，按域名连本机、私网也挡。"""
    if not emails:
        return
    outbounds, routing = xray["outbounds"], xray["routing"]
    if not any(isinstance(item, dict) and item.get("tag") == block_tag for item in outbounds):
        outbounds.append({"tag": block_tag, "protocol": "blackhole", "settings": {}})
    routing["rules"].insert(0, guard_rule(emails, targets, block_tag))
    if routing.get("domainStrategy") != "IPOnDemand":
        routing["domainStrategy"] = "IPIfNonMatch"


def mid_email(name: str) -> str:
    return f"{MID_EMAIL_PREFIX}{name}"


def insert_mid_guard(xray: dict, emails: list[str], targets: list[str]) -> None:
    """每台的 MID 身份挡法插到路由最前：单独一条、只放 server-kit-mid: 的、送去自己的黑洞 MID_BLOCK_TAG（退回旧代码时
    旧过滤不删它，见 MID_BLOCK_TAG）。别的规则不点它们的名，挡法以外照通用客户端落到第一个出站 direct。"""
    if emails:
        insert_legacy_guard(xray, emails, targets, MID_BLOCK_TAG)


def retire_legacy(xray: dict, public_tag: str, retired_id: Callable[[str], str]) -> bool:
    """X17 第二步：公网入站里共用 MID 身份（server-kit-mid-legacy）的 UUID 换成 retired_id(email)，返回换没换。

    客户端不删、email 和别的字段不动、照旧排第一：订阅骨架、vless_access 的 flow、read_public_inbound 都靠它在。
    没有它、还没打标（relay-refresh 没跑过）抛 ValueError。
    """
    legacy = [
        client
        for inbound in xray.get("inbounds", [])
        if isinstance(inbound, dict) and inbound.get("protocol") == "vless" and inbound.get("tag") == public_tag
        for client in inbound.get("settings", {}).get("clients", [])
        if isinstance(client, dict) and (not client.get("email") or MID_LEGACY_EMAIL_PATTERN.fullmatch(str(client["email"])))
    ]
    if not legacy:
        raise ValueError(f"公网入站 {public_tag} 里没有共用 MID 身份（通用客户端）。")
    if any(not client.get("email") for client in legacy):
        raise ValueError("通用客户端还没打 server-kit-mid-legacy：先跑 relay-refresh。")
    changed = False
    for client in legacy:
        retired = retired_id(client["email"])
        if client.get("id") != retired:
            client["id"] = retired
            changed = True
    return changed


def _vless_clients(xray: dict) -> dict[str, str]:
    """xray 配置里 VLESS 入站的客户端：UUID → email（没有 email 的记空串）。"""
    result: dict[str, str] = {}
    for inbound in xray.get("inbounds", []) if isinstance(xray, dict) else []:
        if not isinstance(inbound, dict) or inbound.get("protocol") != "vless":
            continue
        settings = inbound.get("settings", {})
        clients = settings.get("clients", []) if isinstance(settings, dict) else []
        for client in clients if isinstance(clients, list) else []:
            if isinstance(client, dict) and isinstance(client.get("id"), str):
                result[client["id"]] = str(client.get("email", ""))
    return result


def verify_subscriptions(bundle_dir: Path, xray: dict) -> list[str]:
    """发布前核对：每份 clash-<名字>.yaml 的 MID 节点 UUID 在 xray 配置里；xray 有这台自己的 server-kit-mid:<名字> 时
    必须就是它（不许拿别人的、共用的）。返回问题（空就是都对）；问题里只有文件名，不带 UUID。"""
    from ruamel.yaml import YAML   # 只在发布时要（VPS 上装着）；挑人、挡法这些不靠它

    clients = _vless_clients(xray)
    own = {email[len(MID_EMAIL_PREFIX):]: identifier for identifier, email in clients.items()
           if MID_EMAIL_PATTERN.fullmatch(email)}
    yaml = YAML(typ="safe")
    problems = []
    for path in sorted(bundle_dir.glob("clash-*.yaml")):
        name = path.name[len("clash-"):-len(".yaml")]
        try:
            config = yaml.load(path.read_text(encoding="utf-8"))
        except Exception:   # 读不懂就当没核过
            problems.append(f"{path.name}：读不出来")
            continue
        proxies = config.get("proxies", []) if isinstance(config, dict) else []
        nodes = [item for item in proxies if isinstance(item, dict) and item.get("name") == MID_ENDPOINT]
        if len(nodes) != 1 or not isinstance(nodes[0].get("uuid"), str):
            problems.append(f"{path.name}：没有、或不止一个 {MID_ENDPOINT}")
            continue
        identifier = nodes[0]["uuid"]
        if identifier not in clients:
            problems.append(f"{path.name}：MID 身份不在 xray 配置里")
        elif name in own and identifier != own[name]:
            problems.append(f"{path.name}：MID 用的不是这台自己的身份")
    return problems


def main() -> int:
    parser = argparse.ArgumentParser(description="MID 身份：发布前核对订阅")
    commands = parser.add_subparsers(dest="command", required=True)
    verify = commands.add_parser("verify-subscriptions")
    verify.add_argument("--bundle-dir", type=Path, required=True)
    verify.add_argument("--xray", type=Path, required=True)
    args = parser.parse_args()
    if not any(args.bundle_dir.glob("clash-*.yaml")):
        return 0   # 一份都不发（删到一台不剩）：没什么可核
    try:
        xray = json.loads(args.xray.read_text(encoding="utf-8"))
    except (OSError, ValueError) as error:
        print(f"读不到 xray 配置，不发布：{error}", file=sys.stderr)
        return 1
    problems = verify_subscriptions(args.bundle_dir, xray)
    for problem in problems:
        print(f"MID 身份核对没过，不发布：{problem}", file=sys.stderr)
    return 1 if problems else 0


if __name__ == "__main__":
    raise SystemExit(main())
