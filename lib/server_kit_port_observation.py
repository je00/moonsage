"""通过 Linux 命令读取实际监听、systemd 单元和系统套接字范围。"""

from __future__ import annotations

import re
import subprocess
from pathlib import Path
from typing import Iterable


class CommandObservationAdapter:
    """通过 ss 与一次 systemctl show 读取 Linux 运行事实。"""

    def __init__(
        self, ss_bin: str = "/usr/bin/ss", systemctl_bin: str = "/usr/bin/systemctl", *,
        sshd_bin: str = "/usr/sbin/sshd", port_range_path: str = "/proc/sys/net/ipv4/ip_local_port_range",
    ) -> None:
        self.ss_bin = ss_bin
        self.systemctl_bin = systemctl_bin
        self.sshd_bin = sshd_bin
        self.port_range_path = Path(port_range_path)

    def sockets(self) -> list[dict[str, object]]:
        try:
            text = subprocess.check_output(
                [self.ss_bin, "-H", "-lntup"], text=True, stderr=subprocess.DEVNULL, timeout=5
            )
        except (OSError, subprocess.SubprocessError):
            return []
        sockets: list[dict[str, object]] = []
        for line in text.splitlines():
            parts = line.split()
            if len(parts) < 5 or parts[0].lower() not in {"tcp", "udp"}:
                continue
            endpoint = _split_endpoint(parts[4])
            if endpoint is None:
                continue
            process_match = re.search(r'users:\(\(\"([^\"]+)', line)
            sockets.append(
                {
                    "protocol": parts[0].lower(),
                    "address": endpoint[0],
                    "port": endpoint[1],
                    "process": process_match.group(1) if process_match else "未知",
                }
            )
        return sockets

    def unit_states(self, units: Iterable[str]) -> dict[str, dict[str, bool]]:
        states = {
            unit: {"enabled": False, "active": False}
            for unit in sorted(set(units)) if unit
        }
        if not states:
            return states
        try:
            result = subprocess.run(
                [
                    self.systemctl_bin,
                    "show",
                    "--all",
                    "--property=Id",
                    "--property=LoadState",
                    "--property=ActiveState",
                    "--property=UnitFileState",
                    *states,
                ],
                stdout=subprocess.PIPE,
                stderr=subprocess.DEVNULL,
                text=True,
                check=False,
                timeout=5,
            )
        except (OSError, subprocess.SubprocessError):
            return states
        for block in result.stdout.split("\n\n"):
            values = dict(
                line.split("=", 1) for line in block.splitlines() if "=" in line
            )
            unit = values.get("Id", "")
            if unit not in states or values.get("LoadState") == "not-found":
                continue
            states[unit] = {
                "enabled": values.get("UnitFileState", "").startswith("enabled"),
                "active": values.get("ActiveState") == "active",
            }
        return states

    def sshd_listen_addresses(self) -> list[tuple[str, int]]:
        try:
            text = subprocess.check_output([self.sshd_bin, "-T"], text=True, stderr=subprocess.DEVNULL, timeout=5)
        except (OSError, subprocess.SubprocessError):
            return []
        return [endpoint for line in text.splitlines() if line.startswith("listenaddress ")
                if (endpoint := _split_endpoint(line.split(None, 1)[1])) is not None]

    def ephemeral_port_range(self) -> tuple[int, int] | None:
        try:
            low, high = map(int, self.port_range_path.read_text(encoding="ascii").split())
        except (OSError, ValueError):
            return None
        return (low, high) if 0 < low <= high <= 65535 else None


SYSTEM_LISTENERS = {
    "systemd-resolve": {("udp", 5353), ("udp", 5355), ("tcp", 5355)},
    **{process: {("udp", 68), ("udp", 546)} for process in
       ("systemd-network", "dhclient", "dhcpcd", "NetworkManager")},
}
AUDIT_NOTICES = {
    "system": "提示：系统自带监听，不放行",
    "ephemeral-udp": "提示：临时 UDP 监听，不放行",
}


def unmanaged_notice(item: dict[str, object], port_range: tuple[int, int] | None) -> str:
    protocol, port = item["protocol"], item["port"]
    if (protocol, port) in SYSTEM_LISTENERS.get(str(item.get("process")), ()):
        return "system"
    if protocol == "udp" and isinstance(port, int) and port_range and port_range[0] <= port <= port_range[1]:
        return "ephemeral-udp"
    return ""


def unmanaged_audit_prefix(item: dict[str, object]) -> str:
    if item.get("exposure") == "loopback":
        return "提示：仅回环监听"
    return AUDIT_NOTICES.get(str(item.get("audit_notice")), "警告：未托管监听")


def _split_endpoint(value: str) -> tuple[str, int] | None:
    value = value.strip()
    if value.startswith("[") and "]:" in value:
        address, port = value[1:].rsplit("]:", 1)
    else:
        try:
            address, port = value.rsplit(":", 1)
        except ValueError:
            return None
    try:
        return address, int(port)
    except ValueError:
        return None
