#!/usr/bin/env python3
"""把总管脚本采集的服务行转换为稳定的 JSON 快照。"""

from __future__ import annotations

import json
import os
import sys
from datetime import datetime, timezone
from pathlib import Path

try:
    from . import server_kit_services as registry
    from .server_kit_port_facts import PortFacts, PortFactsError
    from .server_kit_resources import collect_resources
except ImportError:  # 脚本由总管直接执行时使用同目录导入
    import server_kit_services as registry
    from server_kit_port_facts import PortFacts, PortFactsError
    from server_kit_resources import collect_resources


SCHEMA_VERSION = 1


def parse_ports(summary: str) -> list[dict[str, str]]:
    """解析总管内部端口摘要，不向调用者暴露展示用分隔符。"""
    ports: list[dict[str, str]] = []
    if not summary:
        return ports
    for item in summary.split("|"):
        parts = item.split(" · ")
        if len(parts) != 3 or " " not in parts[0]:
            continue
        protocol, port = parts[0].split(" ", 1)
        ports.append(
            {
                "protocol": protocol.lower(),
                "port": port,
                "scope": parts[1],
                "state": parts[2],
            }
        )
    return ports


def read_services() -> list[dict[str, object]]:
    services: list[dict[str, object]] = []
    for raw in sys.stdin:
        fields = raw.rstrip("\n").split("\t")
        if len(fields) != 7:
            raise ValueError("服务快照字段数量不正确")
        identifier, label, state, autostart, detail, unit, port_summary = fields
        services.append(
            {
                "id": identifier,
                "label": label,
                "state": state,
                "autostart": autostart,
                "detail": detail,
                "unit": unit or None,
                "ports": parse_ports(port_summary),
            }
        )
    return services


def _port_summaries() -> dict[str, str]:
    path = Path(os.environ.get("PORTS_PATH", "/etc/server-kit/ports.json"))
    try:
        return PortFacts.load(path).service_summaries()
    except (OSError, ValueError, KeyError, TypeError, PortFactsError):
        # 端口清单读不到时只是少了端口那一行，服务照样列出来
        return {}


def with_registered_services(manager_rows: list[dict[str, object]], systemd: registry.Systemd) -> tuple[
        list[dict[str, object]], list[dict[str, str]]]:
    """管理脚本采集的服务 + 登记表里其余服务（按 systemd 状态通用采集），按登记表的顺序排；另给出主机上没登记的 unit 文件。"""
    unit_files = systemd.unit_files()
    extra = registry.collect(
        (service for service in registry.SERVICES if service.collector == "systemd"),
        systemd, unit_files, _port_summaries(),
    )
    by_id = {str(row["id"]): row for row in manager_rows}
    for row in extra:
        by_id[row["id"]] = {
            "id": row["id"], "label": row["label"], "state": row["state"], "autostart": row["autostart"],
            "detail": row["detail"], "unit": row["unit"] or None, "ports": parse_ports(row["port_summary"]),
        }
    order = [service.id for service in registry.SERVICES]
    services = [by_id[identifier] for identifier in order if identifier in by_id]
    services += [row for identifier, row in by_id.items() if identifier not in order]
    return services, registry.unregistered(unit_files)


def main() -> int:
    services, unregistered = with_registered_services(
        read_services(), registry.Systemd(os.environ.get("SYSTEMCTL_BIN", "/usr/bin/systemctl")),
    )
    counts = {"running": 0, "stopped": 0, "failed": 0, "missing": 0}
    state_keys = {
        "运行中": "running",
        "已停止": "stopped",
        "失败": "failed",
        "未安装": "missing",
    }
    for service in services:
        key = state_keys.get(str(service["state"]))
        if key:
            counts[key] += 1
    payload = {
        "schema_version": SCHEMA_VERSION,
        "generated_at": datetime.now(timezone.utc).isoformat(),
        "summary": counts,
        "resources": collect_resources(),
        "services": services,
        "unregistered_units": unregistered,
    }
    json.dump(payload, sys.stdout, ensure_ascii=False, separators=(",", ":"))
    sys.stdout.write("\n")
    return 0


if __name__ == "__main__":
    try:
        raise SystemExit(main())
    except (OSError, ValueError) as exc:
        print(f"无法生成服务快照：{exc}", file=sys.stderr)
        raise SystemExit(1)
