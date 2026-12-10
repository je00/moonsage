"""AWG 访问策略（awg-access.json 和待应用的那份）的读、写、清洗，和节点登记的宽松读法。

规则生成（lib/awg_rules.py）、命令行（lib/awg_access.py）、直连名单、面板、server-kit-manager.sh 都经这里读策略，
读法只有这一份。这里不导入那几个模块（命令行当脚本跑时叫 __main__，反过来导入会多出一份类）。
"""

from __future__ import annotations

import copy
import ipaddress
import json
import os
from pathlib import Path

try:
    from lib.server_kit_port_ranges import PortRangeError, parse_ports as parse_port_ranges
except ModuleNotFoundError:
    from server_kit_port_ranges import PortRangeError, parse_ports as parse_port_ranges

try:
    from lib.awg_registry import NAME_RE
except ModuleNotFoundError:
    from awg_registry import NAME_RE


# 节点互访不放行临时端口：远控软件（UU 远程等）会把对方的 AWG 地址当成“局域网”直连，
# 流量绕到 VPS 再回来，延时翻倍；它们直连用的是系统临时分配的高位端口，正常内网服务用固定端口。
# 开关放在访问策略里（缺省关），开启后 VPS 拒绝节点之间新建到这一段端口的连接，并计数、限速记日志。
PEER_PORTS_KEY = "peer_ephemeral_block"
PEER_PORTS_RANGE = (49152, 65535)


class PolicyError(RuntimeError):
    """表示可由用户修正的访问策略错误。"""


def empty_policy() -> dict:
    return {"version": 1, "clients": {}}


def load_json(path: Path, default: dict | None = None) -> dict:
    if not path.exists():
        if default is None:
            raise PolicyError(f"文件不存在：{path}")
        return copy.deepcopy(default)
    try:
        value = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError) as exc:
        raise PolicyError(f"无法读取策略：{path}") from exc
    if not isinstance(value, dict):
        raise PolicyError("策略顶层必须是对象。")
    return value


def write_json(path: Path, value: dict) -> None:
    path.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
    temporary = path.with_name(f".{path.name}.tmp.{os.getpid()}")
    with temporary.open("w", encoding="utf-8", newline="\n") as handle:
        json.dump(value, handle, ensure_ascii=False, indent=2)
        handle.write("\n")
        handle.flush()
        os.fsync(handle.fileno())
    os.chmod(temporary, 0o600)
    os.replace(temporary, path)


def validate_name(value: str, label: str) -> str:
    if not NAME_RE.fullmatch(value):
        raise PolicyError(f"{label}格式不正确。")
    return value


def normalize_policy(value: dict) -> dict:
    if value.get("version", 1) != 1:
        raise PolicyError("策略版本不受支持。")
    clients = value.setdefault("clients", {})
    value["version"] = 1
    if not isinstance(clients, dict):
        raise PolicyError("策略中的 clients 必须是对象。")
    if not isinstance(value.get(PEER_PORTS_KEY, False), bool):
        raise PolicyError("节点互访临时端口开关必须是 true 或 false。")
    for name, client in clients.items():
        validate_name(name, "节点名称")
        if not isinstance(client, dict):
            raise PolicyError(f"节点 {name} 的策略格式不正确。")
        if client.get("mode", "unrestricted") not in {"unrestricted", "restricted"}:
            raise PolicyError(f"节点 {name} 的访问模式无效。")
        if not isinstance(client.setdefault("allow", []), list):
            raise PolicyError(f"节点 {name} 的允许列表格式不正确。")
    return value


def pending_policy(active: Path, pending: Path) -> dict:
    source = pending if pending.exists() else active
    return normalize_policy(load_json(source, empty_policy()))


def parse_ports(value: str) -> list[int]:
    try:
        return parse_port_ranges(value)
    except PortRangeError as error:
        raise PolicyError(str(error)) from error


def parse_peers(path: Path) -> dict[str, str]:
    try:
        return parse_peers_text(path.read_text(encoding="utf-8"))
    except OSError:
        return {}


def parse_peers_text(text: str) -> dict[str, str]:
    """peers.tsv（「节点名<TAB>地址」）→ 节点名到地址；看不懂的行跳过。render_nft 和直连名单读的都是这一份。"""
    result: dict[str, str] = {}
    for line in text.splitlines():
        fields = line.split("\t")
        if len(fields) != 2 or not NAME_RE.fullmatch(fields[0]):
            continue
        try:
            result[fields[0]] = str(ipaddress.ip_address(fields[1]))
        except ValueError:
            continue
    return result


def clean_permissions(value: object) -> list[dict]:
    if not isinstance(value, list):
        return []
    result = []
    for item in value:
        if not isinstance(item, dict):
            continue
        target = item.get("target")
        network = item.get("network")
        ports = item.get("ports")
        try:
            address = (
                str(ipaddress.ip_network(item.get("ip", ""), strict=False))
                if target == "all"
                else str(ipaddress.ip_address(item.get("ip", "")))
            )
        except ValueError:
            continue
        if (
            not isinstance(target, str) or not NAME_RE.fullmatch(target)
            or network not in {"all", "tcp", "udp"} or not isinstance(ports, list)
        ):
            continue
        clean_ports = sorted({port for port in ports if isinstance(port, int) and 1 <= port <= 65535})
        if clean_ports or network == "all":
            result.append({"target": target, "ip": address, "ports": clean_ports, "network": network})
    return sorted(result, key=lambda item: item["target"].lower())
