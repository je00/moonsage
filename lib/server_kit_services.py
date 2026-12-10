#!/usr/bin/env python3
"""托管服务登记表：主机总览列哪些服务、各自看哪个 systemd unit，只在这里写一次。

新增一个会在主机上装 systemd unit 的组件时，在 SERVICES 里加一条（unit 或 related 里写上它装的每个 unit）。
tests/test_service_registry.py 会扫仓库里出现的 server-kit-*/secure-* unit 名，没登记的直接失败；
主机上装着、却没登记的 unit 文件，总览上也会单独列出来。下线一个组件时把它的 unit 挪进 RETIRED_UNITS，
主机上还留着它的 unit 文件时总览会提示可以删。

collector="manager" 的服务由 server-kit-manager.sh 采集（有各自的统计，比如 AWG 节点数），
其余的按 systemd 状态通用采集（render_snapshot 里做）。managed=True 的才有“服务详情”页、能在网页上启停，
管理脚本的 SERVICE_IDS 和管理代理的 SERVICE_IDS 就是这些。
"""

from __future__ import annotations

import argparse
import fnmatch
import os
import re
import shlex
import subprocess
import sys
from dataclasses import dataclass
from pathlib import Path
from typing import Iterable

# 本项目装的 unit 都以这些开头；主机上以它们开头、却不在登记表里的 unit 文件算“未登记”。
PROJECT_UNIT_PATTERNS = ("server-kit-*", "secure-*")
AWG_STATE_FILE = Path("/etc/amneziawg/manager.conf")
AWG_INTERFACE = re.compile(r"[A-Za-z0-9_=+.\-]{1,15}")


def awg_interface(path: Path | None) -> str:
    if path is not None:
        try:
            for line in path.read_text(encoding="utf-8").splitlines():
                key, separator, value = line.strip().partition("=")
                if separator and key == "AWG_IFACE":
                    parts = shlex.split(value, comments=True)
                    if len(parts) == 1 and parts[0] not in {".", ".."} and AWG_INTERFACE.fullmatch(parts[0]):
                        return parts[0]
                    break
        except (OSError, ValueError):
            pass
    return "awg0"


def awg_unit(path: Path = AWG_STATE_FILE) -> str:
    return f"awg-quick@{awg_interface(path)}.service"


@dataclass(frozen=True)
class Service:
    id: str
    label: str
    unit: str                       # 总览看状态的那个 unit；模板写 name@.service，看它的所有实例
    detail: str = ""                # 没有专门统计时卡片上的一句话
    related: tuple[str, ...] = ()   # 同一组件的其它 unit（定时器背后的 service、附属的一次性 service），不单列
    config: str = ""                # 这个文件不在时算“未安装”（比如 nginx 装着但前门没启用）
    page: str = ""                  # 网页上管理它的页面（URL 名）；空则 managed 的进服务详情页
    managed: bool = False           # 有服务详情页、能在网页上启停
    collector: str = "systemd"      # manager：由管理脚本采集；systemd：按 systemd 状态通用采集

    @property
    def template(self) -> bool:
        return self.unit.endswith("@.service")

    def units(self) -> tuple[str, ...]:
        return (self.unit, *self.related)


SERVICES: tuple[Service, ...] = (
    Service("amneziawg", "AmneziaWG", awg_unit(), related=("awg-quick@.service",),
            managed=True, collector="manager"),
    Service("management", "管理网站", "server-kit-web.service", managed=True, collector="manager"),
    Service("agent", "管理代理", "server-kit-agent.socket", related=("server-kit-agent.service",),
            detail="网页经它以 root 读写主机，有请求时才拉起"),
    Service("vless", "Xray / VLESS", "xray.service", related=("xray@.service",), managed=True, collector="manager"),
    Service("frontdoor", "公网前门", "nginx.service", config="/etc/server-kit/frontdoor.json", page="network-passthrough",
            detail="443 上不是 Reality 的连接到这里：网站、隧道、订阅，以及按域名直通"),
    Service("wstunnel", "公网隧道", "server-kit-wstunnel.service", related=("server-kit-wstunnel-firewall.service",),
            config="/etc/server-kit/wstunnel.json", page="network-wstunnel",
            detail="连不上 AWG 的设备经它用 AWG 和内网服务"),
    Service("clash", "Clash 订阅", "secure-clash-service.service", managed=True, collector="manager"),
    Service("client-report", "线路上报", "server-kit-client-report.service", related=("server-kit-client-facts.service",),
            page="network-nodes", detail="MoonSage 客户端经 AWG 隧道报线路状态（内网 TCP 9081），节点卡片显示"),
    Service("exit-dns", "出口 DNS", "server-kit-exit-dns@.service", page="network-proxy-resources",
            detail="每个代理出口一份，域名按出口所在地解析"),
    Service("duckdns", "动态 DNS", "server-kit-duckdns.timer", related=("server-kit-duckdns.service",),
            config="/etc/server-kit/duckdns.json", page="network-subscriptions",
            detail="每分钟把公网域名改成本机当前 IP"),
    Service("awg-enrollment", "AWG 入网对账", "server-kit-awg-enrollment.timer",
            related=("server-kit-awg-enrollment.service",), page="network-nodes",
            detail="定时把入网申请对到 AWG 配置"),
    Service("mosh", "Mosh 终端", "server-kit-mosh", managed=True, collector="manager"),
    Service("cert-renew", "证书续期", "secure-file-cert-renew.timer", related=("secure-file-cert-renew.service",),
            managed=True, collector="manager"),
    Service("firewall", "主机防火墙", "server-kit-firewall.service", managed=True, collector="manager"),
    Service("ssh", "系统 SSH", "ssh.service", related=("ssh.socket",), managed=True, collector="manager"),
)

# 已下线的组件：主机上还留着它们的 unit 文件时，总览提示可以删。
RETIRED_UNITS: dict[str, str] = {
    "server-kit-tcp-split@.service": "TCP 中转 已下线",
    "secure-file-service.service": "普通文件下载服务 已下线（ADR 0010）",
    "server-kit-msgrelay.service": "消息收发器 已下线（ADR 0011）",
}

BY_ID = {service.id: service for service in SERVICES}


def managed_ids() -> tuple[str, ...]:
    return tuple(service.id for service in SERVICES if service.managed)


def _template_of(unit: str) -> str:
    """name@instance.service → name@.service；不是模板实例就原样返回。"""
    if "@" in unit:
        name, _, rest = unit.partition("@")
        suffix = rest[rest.rfind("."):] if "." in rest else ""
        return f"{name}@{suffix}"
    return unit


def owner(unit: str) -> Service | None:
    """这个 unit 属于哪个登记过的服务（模板实例按模板算）。"""
    for candidate in (unit, _template_of(unit)):
        for service in SERVICES:
            if candidate in service.units():
                return service
    return None


def is_project_unit(unit: str) -> bool:
    return any(fnmatch.fnmatch(unit, pattern) for pattern in PROJECT_UNIT_PATTERNS)


def unregistered(unit_files: Iterable[str]) -> list[dict[str, str]]:
    """主机上装着、以本项目前缀开头、却没登记的 unit 文件；已下线组件的残留单独注明。"""
    found = []
    for unit in sorted(set(unit_files)):
        if not is_project_unit(unit) or owner(unit) is not None:
            continue
        retired = RETIRED_UNITS.get(unit) or RETIRED_UNITS.get(_template_of(unit), "")
        found.append({"unit": unit, "retired": retired})
    return found


# ---- 按 systemd 状态通用采集（collector="systemd" 的服务） ----

class Systemd:
    def __init__(self, binary: str) -> None:
        self.binary = binary

    def _run(self, *args: str) -> str | None:
        """读不到（命令不在、超时、非 0 退出）时返回 None；输出里有乱码照样解码，不让整个快照失败。"""
        try:
            completed = subprocess.run([self.binary, *args], capture_output=True, text=True, errors="replace",
                                       timeout=20, check=False)
        except (OSError, subprocess.SubprocessError):
            return None
        return completed.stdout if completed.returncode == 0 else None

    def show(self, units: list[str]) -> dict[str, dict[str, str]] | None:
        """一次读所有普通 unit 的状态（模板不能放进来：systemctl show 会整条失败）；整批读不到时返回 None。"""
        if not units:
            return {}
        output = self._run("show", "--property=Id", "--property=LoadState", "--property=ActiveState",
                           "--property=UnitFileState", *units)
        if output is None:
            return None
        states: dict[str, dict[str, str]] = {}
        block: dict[str, str] = {}
        for line in (output + "\n").splitlines():
            if not line.strip():
                if block.get("Id"):
                    states[block["Id"]] = block
                block = {}
                continue
            key, _, value = line.partition("=")
            block[key] = value
        return states

    def unit_files(self) -> list[str]:
        """装在主机上的 unit 文件。systemd-run 临时建的（变更期间的回滚定时器之类，状态 transient）
        和生成器生成的（generated）不是装上去的服务，不算。"""
        output = self._run("list-unit-files", "--no-legend", "--plain", *PROJECT_UNIT_PATTERNS) or ""
        names = []
        for line in output.splitlines():
            parts = line.split()
            if parts and (len(parts) < 2 or parts[1] not in {"transient", "generated"}):
                names.append(parts[0])
        return names

    def instances(self, template: str) -> list[tuple[str, str]]:
        """模板的各个实例：(名字, ActiveState)。"""
        pattern = template.replace("@.", "@*.")
        output = self._run("list-units", "--all", "--no-legend", "--plain", pattern) or ""
        rows = []
        for line in output.splitlines():
            parts = line.split()
            if len(parts) >= 3:
                rows.append((parts[0], parts[2]))
        return rows


def _state(active: str) -> str:
    # 和管理脚本一样只认 active；在自动重启循环里（activating）的不算运行中
    return {"active": "运行中", "failed": "失败"}.get(active, "已停止")


def collect(services: Iterable[Service], systemd: Systemd, unit_files: list[str],
            port_summaries: dict[str, str]) -> list[dict[str, str]]:
    """collector="systemd" 的服务按 systemd 状态出一行，字段和管理脚本给的服务行一样。"""
    services = list(services)
    # 同组件的其它 unit 一起读：定时器背后的 service 一直失败时，卡片要显示失败
    plain = [unit for service in services if not service.template
             for unit in service.units() if not unit.endswith("@.service")]
    states = systemd.show(plain)
    installed_files = set(unit_files)
    rows = []
    for service in services:
        detail = service.detail
        # os.path.exists 碰到没权限的目录返回 False，不像 Path.exists 那样抛错把整个快照拖垮
        if service.config and not os.path.exists(service.config):
            state, autostart = "未安装", "-"
        elif states is None:
            state, autostart, detail = "状态未知", "-", "读不到 systemd 状态"
        elif service.template:
            if service.unit not in installed_files:
                state, autostart = "未安装", "-"
            else:
                instances = systemd.instances(service.unit)
                actives = [active for _, active in instances]
                if "failed" in actives:
                    state = "失败"
                elif "active" in actives:
                    state = "运行中"
                else:
                    state = "已停止"
                autostart = "按需"
                running = actives.count("active")
                detail = f"{running} 个实例运行中" + (f" · {detail}" if detail else "")
        else:
            info = states.get(service.unit, {})
            if info.get("LoadState", "not-found") == "not-found":
                state, autostart = "未安装", "-"
            else:
                state = _state(info.get("ActiveState", "inactive"))
                autostart = "自启" if info.get("UnitFileState", "").startswith("enabled") else "未自启"
                failed = [unit for unit in service.related if states.get(unit, {}).get("ActiveState") == "failed"]
                if failed:
                    state, detail = "失败", f"{'、'.join(failed)} 上次失败 · {detail}"
        rows.append({"id": service.id, "label": service.label, "state": state, "autostart": autostart,
                     "detail": detail, "unit": service.unit, "port_summary": port_summaries.get(service.unit, "")})
    return rows


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    commands = parser.add_subparsers(dest="command", required=True)
    commands.add_parser("managed-ids", help="有服务详情页、能启停的服务 id（管理脚本的 SERVICE_IDS）")
    commands.add_parser("table", help="id、名称、unit，制表符分隔")
    args = parser.parse_args(argv)
    if args.command == "managed-ids":
        print("\n".join(managed_ids()))
    else:
        for service in SERVICES:
            print("\t".join((service.id, service.label, service.unit)))
    return 0


if __name__ == "__main__":
    sys.exit(main())
