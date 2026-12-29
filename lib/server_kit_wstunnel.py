#!/usr/bin/env python3
"""AWG UDP over TCP（wstunnel）：事实配置、systemd 收敛、独立公网 nft 集合与高风险放行事务。

设计见 docs/adr/0006-wstunnel-awg-udp-relay.md。
"""

from __future__ import annotations

import argparse
import concurrent.futures
import hashlib
import json
import os
import re
import secrets
import shlex
import shutil
import socket
import subprocess
import sys
import tarfile
import tempfile
import time
import urllib.request
from dataclasses import dataclass, field
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Callable, Iterable

if __package__:
    from .server_kit_public_endpoint import PublicIPv4Error, resolve_public_ipv4
else:
    from server_kit_public_endpoint import PublicIPv4Error, resolve_public_ipv4


SCHEMA_VERSION = 1
UNIT = "server-kit-wstunnel.service"
FIREWALL_UNIT = "server-kit-wstunnel-firewall.service"
ROLLBACK_UNIT = "server-kit-wstunnel-firewall-rollback"
PERMANENT_SET = "wstunnel_public_tcp_ports"
TEMP_SET = "temporary_wstunnel_public_tcp_ports"
TABLE = "server_kit_wstunnel"
TABLE_FAMILY = "inet"
FIREWALL_HOOK_PRIORITY = -10
DEFAULT_PORT = 8443
# 固定保留的系统端口，公网监听端口不能用这些。
RESERVED_PORTS = frozenset({22, 443, 9080})
SESSION_PATTERN = re.compile(r"^[0-9a-f]{64}$")
ACTOR_PATTERN = re.compile(r"^[A-Za-z0-9_@.+-]{1,150}$")
PATH_SECRET_PATTERN = re.compile(r"^/[0-9a-f]{32}$")
CHANNEL_ID_PATTERN = re.compile(r"^[a-z][a-z0-9_-]{0,31}$")
HOSTNAME_PATTERN = re.compile(
    r"^(?:[a-zA-Z0-9](?:[a-zA-Z0-9-]{0,61}[a-zA-Z0-9])?)(?:\.(?:[a-zA-Z0-9](?:[a-zA-Z0-9-]{0,61}[a-zA-Z0-9])?))*$",
)
LOCAL_UDP_BIND = 51820
# 新通道的客户端本地端口从这里往上找空位；已分配的端口记在通道里，增删别的通道不会让它变。
LOCAL_PORT_FLOOR = 20000
# 各平台 wstunnel 二进制的清单（版本、sha256）；服务端装的是 linux-amd64 那份，客户端档案把全部给出去。
BINARY_MANIFEST_DIR = Path(__file__).resolve().parent.parent / "management" / "binaries"
DEFAULT_CHANNEL_ID = "awg"
# 通道限制写进 wstunnel 的 --restrict-config 文件：服务端监视这个文件，改通道时自动重载，不重启进程。
# 文件在 root-only 的 /etc/server-kit 下，单元用 drop-in 把所在目录只读挂进自己的命名空间。
RESTRICT_MOUNT = "/run/server-kit-wstunnel-restrict"
RESTRICT_FILE = "restrict.yaml"
RESTRICT_DROPIN = "10-server-kit-restrict.conf"
RELOAD_OK = "Restrictions config file has been reloaded"
RELOAD_FAILED = "Cannot reload restrictions config file"
RELOAD_WAIT_SECONDS = 5.0
LISTEN_WAIT_SECONDS = 8.0
# 端口上听到以后再隔这么久核对一次：起来就崩、被 Restart=on-failure 拉起来又崩的进程不算起来了。
SETTLE_SECONDS = 1.0
# 每次变更前把单元相关文件的原文备份在这里（环境文件目录下、不挂进单元）；变更或恢复成功后删掉，
# 恢复也失败时留着，给人工恢复用。
BACKUP_DIR = "rollback"
BACKUP_STATE = "state.json"
RESTORE_COMMAND = "python3 /opt/server-kit/current/lib/server_kit_wstunnel.py restore-backup"
RELOAD_UNCONFIRMED = "wstunnel_reload_unconfirmed"
PROBE_TIMEOUT = 2.0
FILTER_TABLE = "server_kit_filter"
FILTER_PUBLIC_SET = "public_tcp_ports"
# 监听地址：默认对公网；放到公网前门背后时只听本机，由前门按路径转进来（见 ADR 0009）。
LISTEN_HOSTS = ("0.0.0.0", "127.0.0.1")
FRONTDOOR_CONFIG = Path("/etc/server-kit/frontdoor.json")


class WstunnelError(RuntimeError):
    def __init__(self, message: str, code: str = "wstunnel_invalid") -> None:
        super().__init__(message)
        self.code = code


def dpkg_architecture() -> str:
    try:
        result = subprocess.run(["dpkg", "--print-architecture"], capture_output=True, text=True, timeout=5)
    except (OSError, subprocess.SubprocessError) as error:
        raise WstunnelError("无法读取宿主机架构。") from error
    if result.returncode != 0 or not result.stdout.strip():
        raise WstunnelError("无法读取宿主机架构。")
    return result.stdout.strip()


def manifest_name(architecture: str) -> str:
    if architecture not in {"amd64", "arm64"}:
        raise WstunnelError(f"不支持的 wstunnel 宿主机架构：{architecture or '未知'}")
    return f"wstunnel-linux-{architecture}.json"


def default_binary_manifest() -> Path:
    name = manifest_name(dpkg_architecture())
    installed = Path("/opt/server-kit/current/management/binaries") / name
    if installed.is_file():
        return installed
    return Path(__file__).resolve().parent.parent / "management/binaries" / name


@dataclass(frozen=True)
class Paths:
    config: Path = Path("/etc/server-kit/wstunnel.json")
    path_secret: Path = Path("/etc/server-kit/wstunnel.path")
    env_dir: Path = Path("/etc/server-kit/wstunnel.d")
    awg_state: Path = Path("/etc/amneziawg/manager.conf")
    peer_db: Path = Path("/etc/amneziawg/peers.tsv")
    ports: Path = Path("/etc/server-kit/ports.json")
    binary: Path = Path("/opt/server-kit/bin/wstunnel")
    binary_manifest: Path | None = None
    firewall_transaction_dir: Path = Path("/etc/server-kit/wstunnel-firewall-transaction")
    firewall_outcome: Path = Path("/etc/server-kit/wstunnel-firewall-outcome.json")
    tls_cert: Path = Path("/etc/server-kit/wstunnel.d/tls.crt")
    tls_key: Path = Path("/etc/server-kit/wstunnel.d/tls.key")
    restrict_dir: Path = Path("/etc/server-kit/wstunnel.d/restrict")
    unit_dir: Path = Path("/etc/systemd/system")
    frontdoor: Path = Path("/etc/server-kit/frontdoor.json")

    @classmethod
    def from_env(cls, environ: dict[str, str] | None = None, *, need_server_binary: bool = True) -> "Paths":
        env = os.environ if environ is None else environ
        base = cls()
        values = {}
        for name, key in (
            ("config", "WSTUNNEL_CONFIG"),
            ("path_secret", "WSTUNNEL_PATH_SECRET"),
            ("env_dir", "WSTUNNEL_ENV_DIR"),
            ("awg_state", "AWG_STATE_PATH"),
            ("peer_db", "AWG_PEER_DB"),
            ("ports", "PORTS_PATH"),
            ("binary", "WSTUNNEL_BINARY"),
            ("firewall_transaction_dir", "WSTUNNEL_FIREWALL_TRANSACTION_DIR"),
            ("firewall_outcome", "WSTUNNEL_FIREWALL_OUTCOME"),
            ("tls_cert", "WSTUNNEL_TLS_CERT"),
            ("tls_key", "WSTUNNEL_TLS_KEY"),
            ("restrict_dir", "WSTUNNEL_RESTRICT_DIR"),
            ("unit_dir", "WSTUNNEL_UNIT_DIR"),
            ("frontdoor", "FRONTDOOR_CONFIG"),
        ):
            values[name] = Path(env.get(key) or getattr(base, name))
        explicit_manifest = env.get("WSTUNNEL_BINARY_MANIFEST")
        if explicit_manifest:
            values["binary_manifest"] = Path(explicit_manifest)
        elif need_server_binary:
            values["binary_manifest"] = default_binary_manifest()
        return cls(**values)


@dataclass
class Host:
    nft: str = "/usr/sbin/nft"
    systemctl: str = "/usr/bin/systemctl"
    systemd_run: str = "/usr/bin/systemd-run"
    ss: str = "/usr/bin/ss"
    journalctl: str = "/usr/bin/journalctl"
    server_kit_manager: str = ""
    firewall_manager: str = ""
    security_manager: str = ""
    runner: Callable[..., subprocess.CompletedProcess] = field(default=subprocess.run)
    sleep: Callable[[float], None] = field(default=time.sleep)
    connect: Callable[..., Any] | None = None
    clock: Callable[[], float] = field(default=time.time)

    @classmethod
    def from_env(cls, environ: dict[str, str] | None = None) -> "Host":
        env = os.environ if environ is None else environ
        here = Path(__file__).resolve().parent.parent
        return cls(
            nft=env.get("NFT_BIN", "/usr/sbin/nft"),
            systemctl=env.get("SYSTEMCTL_BIN", "/usr/bin/systemctl"),
            systemd_run=env.get("SYSTEMD_RUN_BIN", "/usr/bin/systemd-run"),
            ss=env.get("SS_BIN", "/usr/bin/ss"),
            journalctl=env.get("JOURNALCTL_BIN", "/usr/bin/journalctl"),
            server_kit_manager=env.get("SERVER_KIT_MANAGER", str(here / "server-kit-manager.sh")),
            firewall_manager=env.get("FIREWALL_MANAGER", str(here / "debian_firewall_manager.sh")),
            security_manager=env.get("SECURITY_MANAGER", str(here / "debian_security_manager.sh")),
        )

    def run(self, argv: list[str], **kwargs: Any) -> subprocess.CompletedProcess:
        try:
            return self.runner(
                argv, capture_output=True, text=True, encoding="utf-8", errors="replace",
                timeout=kwargs.pop("timeout", 120.0), check=False, **kwargs,
            )
        except FileNotFoundError:
            return subprocess.CompletedProcess(argv, 127, "", f"{argv[0]}: not found")
        except subprocess.TimeoutExpired:
            return subprocess.CompletedProcess(argv, 124, "", f"{argv[0]}: timeout")

    def must(self, argv: list[str], message: str, **kwargs: Any) -> subprocess.CompletedProcess:
        completed = self.run(argv, **kwargs)
        if completed.returncode != 0:
            detail = (completed.stderr or completed.stdout or "").strip().splitlines()
            suffix = f"（{detail[-1][:160]}）" if detail else ""
            raise WstunnelError(f"{message}{suffix}", "wstunnel_host_failed")
        return completed


def _read_json(path: Path) -> Any:
    try:
        return json.loads(path.read_text(encoding="utf-8"))
    except FileNotFoundError:
        return None
    except (OSError, ValueError) as error:
        raise WstunnelError(f"无法读取 {path.name}：{error.__class__.__name__}") from error


def _atomic_write(path: Path, text: str | bytes, mode: int = 0o600) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    descriptor, temporary = tempfile.mkstemp(prefix=f".{path.name}.", dir=path.parent)
    try:
        # bytes 原样写回（恢复快照用），str 按 UTF-8、LF 写。
        opened = os.fdopen(descriptor, "wb") if isinstance(text, bytes) else os.fdopen(
            descriptor, "w", encoding="utf-8", newline="\n")
        with opened as handle:
            handle.write(text)
            handle.flush()
            os.fsync(handle.fileno())
        os.chmod(temporary, mode)
        os.replace(temporary, path)
        directory = os.open(path.parent, os.O_RDONLY | os.O_DIRECTORY)
        try:
            os.fsync(directory)
        finally:
            os.close(directory)
    except BaseException:
        try:
            os.unlink(temporary)
        except FileNotFoundError:
            pass
        raise


def _read_text(path: Path) -> str:
    try:
        return path.read_text(encoding="utf-8")
    except OSError:
        return ""


def _shell_values(path: Path) -> dict[str, str]:
    values: dict[str, str] = {}
    try:
        lines = path.read_text(encoding="utf-8").splitlines()
    except OSError:
        return values
    for line in lines:
        key, separator, value = line.partition("=")
        if separator and re.fullmatch(r"[A-Z][A-Z0-9_]*", key.strip()):
            values[key.strip()] = value.strip().strip("'\"")
    return values


def awg_udp_listen_port(paths: Paths) -> int:
    values = _shell_values(paths.awg_state)
    port_text = values.get("AWG_PRIMARY_PORT", "")
    if not port_text.isdigit() or not 1 <= int(port_text) <= 65535:
        raise WstunnelError("无法从 AWG 配置读取 UDP 监听端口（AWG_PRIMARY_PORT）。", "wstunnel_awg_missing")
    return int(port_text)


def awg_server_address(paths: Paths) -> str:
    """这台 VPS 的 AWG 内网地址（AWG_SERVER_IP），网页用它认出指向 VPS 自己的通道；读不到或不合法时给空串。"""
    return _parse_ipv4_host(_shell_values(paths.awg_state).get("AWG_SERVER_IP", "")) or ""


def awg_peers(paths: Paths) -> list[dict[str, str]]:
    """已登记的 AWG 节点（名称、地址），给网页的“转到哪台设备”下拉用；读不到当作没有。"""
    try:
        lines = paths.peer_db.read_text(encoding="utf-8").splitlines()
    except OSError:
        return []
    peers = []
    for line in lines:
        parts = line.split("\t")
        if len(parts) < 2 or not re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9_.-]{0,63}", parts[0]):
            continue
        address = _parse_ipv4_host(parts[1].split("/", 1)[0])
        if address:
            peers.append({"name": parts[0], "address": address})
    return sorted(peers, key=lambda item: item["name"])


def normalize_config(value: object | None, *, awg_udp_port: int = 443) -> dict[str, Any]:
    if value is None:
        value = {}
    if not isinstance(value, dict):
        raise WstunnelError("wstunnel 配置必须是对象。")
    enabled = value.get("enabled", False)
    tls_enabled = value.get("tls_enabled", False)
    if not isinstance(enabled, bool) or not isinstance(tls_enabled, bool):
        raise WstunnelError("开关字段必须是布尔值。")
    port = value.get("listen_port", DEFAULT_PORT)
    if not isinstance(port, int) or not 1024 <= port <= 65535:
        raise WstunnelError("监听端口必须是 1024–65535。")
    firewall_open = value.get("firewall_open", False)
    if not isinstance(firewall_open, bool):
        raise WstunnelError("防火墙状态必须是布尔值。")
    host_value = value.get("listen_host", LISTEN_HOSTS[0])
    if host_value not in LISTEN_HOSTS:
        raise WstunnelError("监听地址只能是 0.0.0.0（公网）或 127.0.0.1（只在公网前门背后）。")
    if "channels" in value:
        channels = normalize_channels(value.get("channels"), awg_udp_port=None)
    else:
        channels = normalize_channels(None, awg_udp_port=awg_udp_port)
    result = {
        "schema_version": SCHEMA_VERSION,
        "enabled": enabled,
        "listen_port": port,
        "tls_enabled": tls_enabled,
        "firewall_open": firewall_open,
        "channels": channels,
    }
    if host_value != LISTEN_HOSTS[0]:
        # 默认值不写出来：没用前门的主机上文件和以前一模一样，回滚到旧版 lib 不用先改配置。
        result["listen_host"] = host_value
    return result


def _parse_ipv4_host(host: str) -> str | None:
    match = re.fullmatch(r"(\d{1,3})\.(\d{1,3})\.(\d{1,3})\.(\d{1,3})", host)
    if not match:
        return None
    octets = [int(part) for part in match.groups()]
    if any(octet > 255 for octet in octets):
        return None
    if octets[0] == 0 or octets == [255, 255, 255, 255]:
        return None
    return ".".join(str(o) for o in octets)


def normalize_target_host(value: object) -> str:
    if not isinstance(value, str) or not value.strip():
        raise WstunnelError("目标主机必须是主机名或 IPv4 地址。")
    host = value.strip()
    ipv4 = _parse_ipv4_host(host)
    if ipv4:
        if ipv4 == "0.0.0.0":
            raise WstunnelError("目标主机不能为 0.0.0.0。")
        return ipv4
    if len(host) > 253 or not HOSTNAME_PATTERN.fullmatch(host):
        raise WstunnelError("目标主机名格式无效。")
    if host.lower() in {"0.0.0.0"}:
        raise WstunnelError("目标主机不能为 0.0.0.0。")
    return host


def normalize_channel(value: object) -> dict[str, Any]:
    if not isinstance(value, dict):
        raise WstunnelError("通道必须是对象。")
    channel_id = value.get("id")
    if not isinstance(channel_id, str) or not CHANNEL_ID_PATTERN.fullmatch(channel_id):
        raise WstunnelError("通道 id 必须是 1–32 位小写字母、数字、连字符或下划线。")
    name = value.get("name", channel_id)
    if not isinstance(name, str) or not 1 <= len(name.strip()) <= 64:
        raise WstunnelError("通道名称必须是 1–64 个字符。")
    protocol = value.get("protocol")
    if protocol not in {"udp", "tcp"}:
        raise WstunnelError("通道协议必须是 udp 或 tcp。")
    target_host = normalize_target_host(value.get("target_host"))
    target_port = value.get("target_port")
    if not isinstance(target_port, int) or isinstance(target_port, bool) or not 1 <= target_port <= 65535:
        raise WstunnelError("目标端口必须是 1–65535。")
    enabled = value.get("enabled", True)
    if not isinstance(enabled, bool):
        raise WstunnelError("通道启用状态必须是布尔值。")
    channel = {
        "id": channel_id,
        "name": name.strip(),
        "protocol": protocol,
        "target_host": target_host,
        "target_port": target_port,
        "enabled": enabled,
    }
    # 客户端本地端口：可选，分配后固定下来，客户端命令就不会因为别的通道增删而变。
    # 只在客户端那台设备上监听，和这台主机的端口无关；1024 以下要客户端有权限，
    # 由那边自己负责，这里照登记。自动分配仍只给 1024 以上的。
    local_port = value.get("local_port")
    if local_port is not None:
        if not isinstance(local_port, int) or isinstance(local_port, bool) or not 1 <= local_port <= 65535:
            raise WstunnelError("客户端本地端口必须是 1–65535。")
        channel["local_port"] = local_port
    return channel


def default_awg_channel(awg_udp_port: int) -> dict[str, Any]:
    return normalize_channel({
        "id": DEFAULT_CHANNEL_ID,
        "name": "AWG 隧道",
        "protocol": "udp",
        "target_host": "127.0.0.1",
        "target_port": awg_udp_port,
        "enabled": True,
    })


def migrate_config_value(value: dict[str, Any], awg_udp_port: int) -> dict[str, Any]:
    if "channels" in value:
        return value
    migrated = {key: value[key] for key in value if key != "extra_restrict_to"}
    channels: list[dict[str, Any]] = [default_awg_channel(awg_udp_port)]
    extra = value.get("extra_restrict_to", [])
    if isinstance(extra, list):
        for index, item in enumerate(extra):
            if not isinstance(item, str):
                continue
            match = re.fullmatch(r"(\d{1,3}(?:\.\d{1,3}){3}):(\d{1,5})", item)
            if not match:
                continue
            host = _parse_ipv4_host(match.group(1))
            port = int(match.group(2))
            if not host or not 1 <= port <= 65535:
                continue
            channels.append(normalize_channel({
                "id": f"legacy-{index + 1}",
                "name": f"通道 {host}:{port}",
                "protocol": "tcp",
                "target_host": host,
                "target_port": port,
                "enabled": True,
            }))
    migrated["channels"] = channels
    return migrated


def normalize_channels(value: object, *, awg_udp_port: int | None) -> list[dict[str, Any]]:
    if value is None:
        if awg_udp_port is None:
            raise WstunnelError("缺少通道列表。")
        return [default_awg_channel(awg_udp_port)]
    if not isinstance(value, list) or len(value) > 32:
        raise WstunnelError("通道列表必须是至多 32 项的数组。")
    channels = [normalize_channel(item) for item in value]
    ids = [item["id"] for item in channels]
    if len(ids) != len(set(ids)):
        raise WstunnelError("通道 id 重复。")
    signatures = {(item["protocol"], item["target_host"], item["target_port"]) for item in channels}
    if len(signatures) != len(channels):
        raise WstunnelError("通道目标重复（协议、主机与端口组合必须唯一）。")
    locals_ = [(item["protocol"], item["local_port"]) for item in channels if "local_port" in item]
    if len(locals_) != len(set(locals_)):
        raise WstunnelError("通道的客户端本地端口重复。")
    return channels


def is_awg_channel(channel: dict[str, Any], awg_udp_port: int | None) -> bool:
    """经隧道接入的 VPN：id 是 awg，或 UDP 指向本机的 AWG 端口。"""
    return channel.get("id") == DEFAULT_CHANNEL_ID or (
        channel.get("protocol") == "udp" and channel.get("target_host") == "127.0.0.1"
        and channel.get("target_port") == awg_udp_port
    )


def protected_confirm_text(
    config: dict[str, Any], awg_udp_port: int | None, operation: str, params: dict[str, Any],
) -> str:
    """会断开经隧道接入的 VPN 的变更，确认时要手打的文字；不需要时返回空串。

    由 root 在预览时算好写进任务，网页的每个确认入口都按任务里的这一项核对，不依赖浏览器会话。
    """
    if not config.get("enabled"):
        return ""
    if operation == "disable":
        return "停用"
    if operation == "configure":
        port = params.get("listen_port")
        if isinstance(port, int) and not isinstance(port, bool) and port != config.get("listen_port"):
            return str(port)
        tls = params.get("tls_enabled")
        if isinstance(tls, bool) and tls != bool(config.get("tls_enabled")):
            return "切换加密"
        return ""
    if operation != "channels":
        return ""
    new = {str(item.get("id")): item for item in params.get("channels") or [] if isinstance(item, dict)}
    for channel in config.get("channels") or []:
        if not channel.get("enabled") or not is_awg_channel(channel, awg_udp_port):
            continue
        after = new.get(str(channel.get("id")))
        if after is None or not after.get("enabled", True) or any(
            after.get(key) != channel.get(key) for key in ("protocol", "target_host", "target_port")
        ):
            return str(channel.get("name") or channel.get("id"))
    return ""


def enabled_channels(config: dict[str, Any]) -> list[dict[str, Any]]:
    return [channel for channel in config.get("channels", []) if channel.get("enabled")]


def suggested_local_port(channel: dict[str, Any], listen_port: int) -> int:
    """旧版的本地端口算法；已在用的三条通道（51820/10022/10443）按它得出，分配时优先沿用。"""
    if channel["protocol"] == "udp":
        return LOCAL_UDP_BIND
    port = channel["target_port"]
    if port == 22:
        return 10022
    if port == 443:
        return 10443
    candidate = 20000 + port
    return candidate if candidate != listen_port else candidate + 1


def assign_local_ports(channels: list[dict[str, Any]], listen_port: int) -> list[dict[str, Any]]:
    """给没有本地端口的通道分配一个，同协议内不重复、不越界；已有的保持不变。"""
    result = [dict(channel) for channel in channels]
    used: set[tuple[str, int]] = {
        (channel["protocol"], channel["local_port"]) for channel in result if "local_port" in channel
    }
    for channel in result:
        if "local_port" in channel:
            continue
        protocol = channel["protocol"]
        preferred = suggested_local_port(channel, listen_port)
        if 1024 <= preferred <= 65535 and (protocol, preferred) not in used and preferred != listen_port:
            port = preferred
        else:
            port = next(
                candidate for candidate in range(LOCAL_PORT_FLOOR, 65536)
                if (protocol, candidate) not in used and candidate != listen_port
                and not 32768 <= candidate <= 60999
            )
        channel["local_port"] = port
        used.add((protocol, port))
    return result


def load_config(paths: Paths) -> dict[str, Any]:
    raw = _read_json(paths.config)
    if raw is None:
        raw = {}
    if not isinstance(raw, dict):
        raise WstunnelError("wstunnel 配置必须是对象。")
    try:
        awg_port = awg_udp_listen_port(paths)
    except WstunnelError:
        awg_port = 443
    migrated = migrate_config_value(raw, awg_port) if "channels" not in raw else raw
    config = normalize_config(migrated, awg_udp_port=awg_port)
    if "channels" not in raw:
        _atomic_write(paths.config, config_text(config))
    return config


def revision_of(config: dict[str, Any]) -> str:
    return hashlib.sha256(json.dumps(config, sort_keys=True, separators=(",", ":")).encode()).hexdigest()


def config_text(config: dict[str, Any]) -> str:
    return json.dumps(config, ensure_ascii=False, indent=2) + "\n"


def validate_port(
    port: int, paths: Paths, *, ignore_reserved: bool = False, host: "Host | None" = None,
    own_port: int | None = None,
) -> None:
    if port in RESERVED_PORTS and not ignore_reserved:
        raise WstunnelError(f"端口 {port} 已被系统保留，请选择其他端口。")
    if 32768 <= port <= 60999:
        raise WstunnelError("监听端口不能位于本机临时端口范围 32768–60999。")
    listeners = _read_json(paths.ports)
    if isinstance(listeners, dict):
        for item in listeners.get("listeners", []):
            if (
                isinstance(item, dict) and item.get("port") == port and item.get("enabled")
                and item.get("id") != "wstunnel"
            ):
                raise WstunnelError(f"端口 {port} 已被其他服务使用。")
    if host is not None and port != own_port and listening_on(host, port):
        raise WstunnelError(f"端口 {port} 上已有别的程序在监听。")


def listening_on(host: Host, port: int) -> bool:
    completed = host.run([host.ss, "-Hltn"], timeout=10)
    if completed.returncode != 0:
        return False
    for line in completed.stdout.splitlines():
        parts = line.split()
        if len(parts) >= 4 and parts[3].rsplit(":", 1)[-1] == str(port):
            return True
    return False


def udp_listening_on(host: Host, port: int) -> bool:
    completed = host.run([host.ss, "-Hlun"], timeout=10)
    if completed.returncode != 0:
        return False
    for line in completed.stdout.splitlines():
        parts = line.split()
        if len(parts) >= 4 and parts[3].rsplit(":", 1)[-1] == str(port):
            return True
    return False


def established_count(host: Host, port: int) -> int:
    """公网入口上已建立的 TCP 连接数（每个在跑的客户端至少一条）。"""
    completed = host.run([host.ss, "-Htn", "state", "established", f"( sport = :{port} )"], timeout=10)
    if completed.returncode != 0:
        return 0
    return sum(1 for line in completed.stdout.splitlines() if line.strip())


def read_path_secret(paths: Paths) -> str:
    try:
        text = paths.path_secret.read_text(encoding="utf-8").strip()
    except OSError:
        return ""
    return text if PATH_SECRET_PATTERN.fullmatch(text) else ""


def path_secrets_in_use(paths: Paths) -> set[str]:
    """正在用的服务配置里写着的路径密钥（"/" 加 32 位十六进制；格式不对的照原样收进来）。

    旧版写在环境文件里（WSTUNNEL_PATH_PREFIX 和 --restrict-http-upgrade-path-prefix），
    新版另外写在限制文件里。环境文件不在（从没启用过、或已停用）时为空。
    """
    env = _read_text(paths.env_dir / "service.env")
    found = {value.strip().strip("'\"") for value in re.findall(r"^WSTUNNEL_PATH_PREFIX=(.*)$", env, re.MULTILINE)}
    found |= {"/" + value.lstrip("/") for value in re.findall(r"--restrict-http-upgrade-path-prefix\s+(\S+)", env)}
    if "--restrict-config" in env:
        found |= {"/" + value for value in re.findall(r"!PathPrefix '\^([^']*)\$'", _read_text(restrict_file(paths)))}
    return {value for value in found if value.strip("/")}


def check_path_secret(paths: Paths) -> None:
    """服务已经在用某个路径密钥时，wstunnel.path 必须就是它；否则改下去客户端就连不上了。"""
    in_use = path_secrets_in_use(paths)
    if not in_use:
        return
    current = read_path_secret(paths)
    if len(in_use) == 1 and current in in_use:
        return
    if len(in_use) > 1:
        reason = "服务的环境文件和限制文件里写着不同的路径密钥"
    elif not current:
        reason = f"{paths.path_secret} 缺失或格式不对"
    else:
        reason = f"{paths.path_secret} 和正在运行的 wstunnel 用的路径密钥不一致"
    raise WstunnelError(
        f"{reason}；照这样改下去客户端会连不上，已拒绝变更，什么也没改。"
        f"请在主机上按 {paths.env_dir / 'service.env'} 里 WSTUNNEL_PATH_PREFIX 的值"
        f"（/ 加 32 位十六进制）把 {paths.path_secret.name} 写回（600 root）后再试。",
        "wstunnel_path_secret_mismatch",
    )


def ensure_path_secret(paths: Paths) -> str:
    # 只有服务还没用过路径密钥（第一次启用）时才生成；在用时必须和 wstunnel.path 一致。
    check_path_secret(paths)
    current = read_path_secret(paths)
    if current:
        return current
    secret = "/" + secrets.token_hex(16)
    _atomic_write(paths.path_secret, secret + "\n")
    return secret


def load_binary_manifest(paths: Paths) -> dict[str, Any]:
    payload = _read_json(paths.binary_manifest or default_binary_manifest())
    if not isinstance(payload, dict) or payload.get("schema_version") != 1:
        raise WstunnelError("wstunnel 二进制清单无效。", "wstunnel_binary_missing")
    required = ("version", "archive_url", "archive_sha256", "binary_name", "binary_sha256")
    if not all(isinstance(payload.get(key), str) and payload[key] for key in required):
        raise WstunnelError("wstunnel 二进制清单字段不完整。", "wstunnel_binary_missing")
    return payload


def binary_installed(paths: Paths, manifest: dict[str, Any]) -> bool:
    if not paths.binary.is_file():
        return False
    digest = hashlib.sha256()
    try:
        with paths.binary.open("rb") as handle:
            while chunk := handle.read(1024 * 1024):
                digest.update(chunk)
    except OSError:
        return False
    return digest.hexdigest() == manifest["binary_sha256"]


def ensure_binary(paths: Paths, host: Host) -> None:
    manifest = load_binary_manifest(paths)
    if binary_installed(paths, manifest):
        return
    if os.environ.get("SERVER_KIT_NETWORK_WRITES") != "1":
        raise WstunnelError("wstunnel 二进制未安装，且当前未启用网络写操作。", "operation_forbidden")
    paths.binary.parent.mkdir(parents=True, exist_ok=True)
    with tempfile.TemporaryDirectory() as temporary:
        archive = Path(temporary) / "wstunnel.tgz"
        urllib.request.urlretrieve(manifest["archive_url"], archive)  # noqa: S310
        archive_digest = hashlib.sha256(archive.read_bytes()).hexdigest()
        if archive_digest != manifest["archive_sha256"]:
            raise WstunnelError("wstunnel 安装包校验失败。", "wstunnel_binary_failed")
        with tarfile.open(archive, "r:gz") as tar:
            tar.extractall(temporary, filter="data")  # type: ignore[arg-type]
        source = Path(temporary) / manifest["binary_name"]
        if not source.is_file():
            raise WstunnelError("wstunnel 安装包结构无效。", "wstunnel_binary_failed")
        digest = hashlib.sha256(source.read_bytes()).hexdigest()
        if digest != manifest["binary_sha256"]:
            raise WstunnelError("wstunnel 二进制校验失败。", "wstunnel_binary_failed")
        shutil.copy2(source, paths.binary)
        os.chmod(paths.binary, 0o755)


def _yaml_quote(text: str) -> str:
    return "'" + text.replace("'", "''") + "'"


def render_restrict_config(config: dict[str, Any], path_prefix: str) -> str:
    """wstunnel 的限制文件：只认路径密钥，只放行启用的通道（协议、目标、端口都要对上）。

    与旧版 --restrict-to/--restrict-http-upgrade-path-prefix 的放行范围相同（IP 目标按 /32 匹配、
    主机名目标按全名匹配），另外按通道的协议收紧：UDP 通道不能被当成 TCP 用，反之亦然。
    """
    channels = enabled_channels(config)
    if not channels:
        raise WstunnelError("至少需要启用一个转发通道。")
    secret = path_prefix.lstrip("/")
    if not re.fullmatch(r"[0-9a-f]{32}", secret):
        raise WstunnelError("路径密钥格式无效。")
    lines = [
        "# 此文件由 server-kit wstunnel 生成，请勿直接修改；wstunnel 会自动重新加载。",
        "restrictions:",
        "  - name: 'server-kit'",
        "    match:",
        f"      - !PathPrefix {_yaml_quote('^' + secret + '$')}",
        "    allow:",
    ]
    for channel in channels:
        host = channel["target_host"]
        lines += [
            "      - !Tunnel",
            f"        protocol: [{'Udp' if channel['protocol'] == 'udp' else 'Tcp'}]",
            f"        port: [{channel['target_port']}]",
        ]
        if _parse_ipv4_host(host):
            lines += ["        host: '^$'", f"        cidr: [{_yaml_quote(host + '/32')}]"]
        else:
            lines += [f"        host: {_yaml_quote('^' + host.replace('.', chr(92) + '.') + '$')}", "        cidr: []"]
    return "\n".join(lines) + "\n"


def listen_host(config: dict[str, Any]) -> str:
    return config.get("listen_host", LISTEN_HOSTS[0])


def frontdoor_endpoint(path: Path = FRONTDOOR_CONFIG) -> tuple[str, int] | None:
    """公网前门启用时客户端该连的（域名, 端口）；没有前门或读不出来时 None。只读两三个字段，不依赖前门组件。"""
    try:
        value = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, ValueError):
        return None
    if not isinstance(value, dict) or value.get("enabled") is not True:
        return None
    fqdn, port = value.get("fqdn"), value.get("public_port", 443)
    if (not isinstance(fqdn, str) or not HOSTNAME_PATTERN.match(fqdn)
            or not isinstance(port, int) or isinstance(port, bool) or not 1 <= port <= 65535):
        return None
    return fqdn, port


def frontdoor_passthrough(path: Path = FRONTDOOR_CONFIG) -> list[dict[str, str]]:
    """前门的按域名直通（给内网访问的架构图画）：[{sni, upstream}]；读不出来或没有就是空列表。"""
    try:
        value = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, ValueError):
        return []
    entries = value.get("passthrough") if isinstance(value, dict) and value.get("enabled") is True else None
    return [{"sni": item["sni"], "upstream": item["upstream"]} for item in entries or []
            if isinstance(item, dict) and isinstance(item.get("sni"), str) and isinstance(item.get("upstream"), str)]


def frontdoor_exclusive(path: Path = FRONTDOOR_CONFIG) -> bool:
    try:
        value = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, ValueError):
        return False
    return isinstance(value, dict) and value.get("enabled") is True and value.get("exclusive") is True


def render_service_env(paths: Paths, config: dict[str, Any], path_prefix: str) -> str:
    scheme = "wss" if config["tls_enabled"] else "ws"
    targets = [f"{ch['target_host']}:{ch['target_port']}" for ch in enabled_channels(config)]
    if not targets:
        raise WstunnelError("至少需要启用一个转发通道。")
    tls_args = ""
    if config["tls_enabled"]:
        if not paths.tls_cert.is_file() or not paths.tls_key.is_file():
            raise WstunnelError("已启用 TLS，但缺少 tls.crt / tls.key。", "wstunnel_tls_missing")
        tls_args = f" --tls-certificate {paths.tls_cert} --tls-private-key {paths.tls_key}"
    # 通道和路径密钥都在限制文件里；改通道只换文件，环境文件不变，服务也就不用重启。
    args = (
        f" --restrict-config {RESTRICT_MOUNT}/{RESTRICT_FILE}"
        f"{tls_args} {scheme}://{listen_host(config)}:{config['listen_port']}/"
    )
    return (
        f"WSTUNNEL_BIN={paths.binary}\n"
        f"WSTUNNEL_LISTEN_PORT={config['listen_port']}\n"
        f"WSTUNNEL_PATH_PREFIX={path_prefix}\n"
        f"WSTUNNEL_SERVER_ARGS={args}\n"
    )


def render_restrict_dropin(paths: Paths) -> str:
    # 前缀 “-”：目录不在时（例如回滚到旧版之后）不让单元起不来。
    return (
        "# 此文件由 server-kit wstunnel 生成，请勿直接修改。\n"
        "[Service]\n"
        f"BindReadOnlyPaths=-{paths.restrict_dir}:{RESTRICT_MOUNT}\n"
    )


def restrict_dropin_path(paths: Paths) -> Path:
    return paths.unit_dir / f"{UNIT}.d" / RESTRICT_DROPIN


def restrict_file(paths: Paths) -> Path:
    return paths.restrict_dir / RESTRICT_FILE


def hot_reload_ready(paths: Paths) -> bool:
    """服务是否已经按限制文件运行（改通道不用重启）。"""
    try:
        env = (paths.env_dir / "service.env").read_text(encoding="utf-8")
    except OSError:
        return False
    return "--restrict-config" in env and restrict_dropin_path(paths).is_file()


def backup_dir(paths: Paths) -> Path:
    return paths.env_dir / BACKUP_DIR


@dataclass
class ServiceSnapshot:
    """变更前单元相关文件的原文（不在的记成 None）和服务的运行状态，失败时照它逐字节放回去。

    文件按名字记：config 是 wstunnel.json，env、dropin、restrict 是单元用的三份。
    """

    files: dict[str, tuple[bytes, int] | None]
    dirs: dict[str, bool]
    active: bool
    enabled: bool

    @staticmethod
    def targets(paths: Paths) -> dict[str, Path]:
        return {
            "config": paths.config,
            "env": paths.env_dir / "service.env",
            "dropin": restrict_dropin_path(paths),
            "restrict": restrict_file(paths),
        }

    @staticmethod
    def target_dirs(paths: Paths) -> dict[str, Path]:
        return {"dropin": restrict_dropin_path(paths).parent, "restrict": paths.restrict_dir}

    @classmethod
    def take(cls, paths: Paths, host: Host) -> "ServiceSnapshot":
        files: dict[str, tuple[bytes, int] | None] = {}
        for name, path in cls.targets(paths).items():
            try:
                files[name] = (path.read_bytes(), path.stat().st_mode & 0o7777)
            except FileNotFoundError:
                files[name] = None
            except OSError as error:
                raise WstunnelError(f"无法读取 {path.name}，没有做任何变更：{error.__class__.__name__}") from error
        enabled = host.run([host.systemctl, "is-enabled", "--quiet", UNIT], timeout=15).returncode == 0
        return cls(
            files=files,
            dirs={name: path.is_dir() for name, path in cls.target_dirs(paths).items()},
            active=service_active(host),
            enabled=enabled,
        )

    @property
    def listen_port(self) -> int | None:
        env = self.files.get("env")
        match = re.search(rb"^WSTUNNEL_LISTEN_PORT=(\d{1,5})$", env[0] if env else b"", re.MULTILINE)
        return int(match.group(1)) if match else None

    def save(self, paths: Paths) -> None:
        """写到磁盘上：state.json 最后写，有它才算一份完整的备份。"""
        directory = backup_dir(paths)
        directory.mkdir(mode=0o700, parents=True, exist_ok=True)
        os.chmod(directory, 0o700)
        state: dict[str, Any] = {"schema_version": 1, "files": {}, "dirs": self.dirs,
                                 "active": self.active, "enabled": self.enabled}
        for name, item in self.files.items():
            state["files"][name] = None if item is None else {
                "mode": item[1], "sha256": hashlib.sha256(item[0]).hexdigest(),
            }
            if item is not None:
                _atomic_write(directory / name, item[0], 0o600)
        _atomic_write(directory / BACKUP_STATE, json.dumps(state, sort_keys=True) + "\n", 0o600)

    @classmethod
    def load(cls, paths: Paths) -> "ServiceSnapshot | None":
        directory = backup_dir(paths)
        state = _read_json(directory / BACKUP_STATE)
        if state is None:
            return None
        if not isinstance(state, dict) or state.get("schema_version") != 1 or not isinstance(state.get("files"), dict):
            raise WstunnelError(f"备份 {directory / BACKUP_STATE} 无法识别，请人工恢复。", "wstunnel_restore_failed")
        files: dict[str, tuple[bytes, int] | None] = {}
        for name in cls.targets(paths):
            meta = state["files"].get(name)
            if meta is None:
                files[name] = None
                continue
            try:
                data = (directory / name).read_bytes()
            except OSError as error:
                raise WstunnelError(f"备份里缺 {name}，请人工恢复。", "wstunnel_restore_failed") from error
            if hashlib.sha256(data).hexdigest() != meta.get("sha256") or not isinstance(meta.get("mode"), int):
                raise WstunnelError(f"备份里的 {name} 校验不对，请人工恢复。", "wstunnel_restore_failed")
            files[name] = (data, meta["mode"])
        dirs = state.get("dirs") if isinstance(state.get("dirs"), dict) else {}
        return cls(
            files=files,
            dirs={name: bool(dirs.get(name, True)) for name in cls.target_dirs(paths)},
            active=bool(state.get("active")),
            enabled=bool(state.get("enabled")),
        )

    @staticmethod
    def discard(paths: Paths) -> None:
        directory = backup_dir(paths)
        try:
            (directory / BACKUP_STATE).unlink()
        except FileNotFoundError:
            return
        shutil.rmtree(directory, ignore_errors=True)

    def put_back(self, paths: Paths, names: Iterable[str] | None = None) -> None:
        """把文件逐字节、按原权限放回去；原来不在的删掉，原来没有的目录空了就删掉。"""
        targets = self.targets(paths)
        for name in names if names is not None else targets:
            path, item = targets[name], self.files[name]
            if item is None:
                try:
                    path.unlink()
                except FileNotFoundError:
                    pass
            elif not path.is_file() or path.read_bytes() != item[0] or path.stat().st_mode & 0o7777 != item[1]:
                _atomic_write(path, item[0], item[1])
        if names is None:
            for name, path in self.target_dirs(paths).items():
                if not self.dirs.get(name, True):
                    try:
                        path.rmdir()
                    except OSError:
                        pass


def detect_public_interface(host: Host) -> str:
    env = os.environ.get("PUBLIC_INTERFACE", "").strip()
    if env:
        return env
    completed = host.run(
        ["bash", "-c", "ip -4 route show default 2>/dev/null | awk '{print $5; exit}'"],
        timeout=10,
    )
    if completed.returncode == 0:
        candidate = completed.stdout.strip()
        if re.fullmatch(r"[A-Za-z0-9_.-]{1,15}", candidate):
            return candidate
    raise WstunnelError("无法检测公网网卡名称，请设置 PUBLIC_INTERFACE。", "wstunnel_public_iface_missing")


def wstunnel_table_present(host: Host) -> bool:
    return host.run([host.nft, "list", "table", TABLE_FAMILY, TABLE], timeout=10).returncode == 0


def render_wstunnel_table(
    public_interface: str,
    permanent_ports: Iterable[int],
    temporary_ports: dict[int, int],
) -> str:
    permanent = sorted({int(port) for port in permanent_ports})
    perm_line = f"        elements = {{ {', '.join(str(port) for port in permanent)} }}\n" if permanent else ""
    temp_parts = [f"{port} timeout {seconds}s" for port, seconds in sorted(temporary_ports.items())]
    temp_line = f"        elements = {{ {', '.join(temp_parts)} }}\n" if temp_parts else ""
    return (
        f"table inet {TABLE} {{\n"
        f"    set {PERMANENT_SET} {{\n"
        f"        type inet_service\n"
        f"{perm_line}"
        f"    }}\n\n"
        f"    set {TEMP_SET} {{\n"
        f"        type inet_service\n"
        f"        flags timeout\n"
        f"        timeout 15m\n"
        f"{temp_line}"
        f"    }}\n\n"
        f"    chain input {{\n"
        f"        type filter hook input priority {FIREWALL_HOOK_PRIORITY}; policy accept;\n"
        f'        meta nfproto ipv4 iifname "{public_interface}" tcp dport @{PERMANENT_SET} counter accept\n'
        f'        meta nfproto ipv4 iifname "{public_interface}" tcp dport @{TEMP_SET} counter accept\n'
        f"    }}\n"
        f"}}\n"
    )


def load_wstunnel_table(
    host: Host,
    public_interface: str,
    permanent_ports: Iterable[int],
    temporary_ports: dict[int, int],
) -> None:
    permanent = sorted({int(port) for port in permanent_ports})
    temporary = {int(port): int(seconds) for port, seconds in temporary_ports.items()}
    if not permanent and not temporary:
        delete_wstunnel_table(host)
        return
    # 表不在时（比如有人清过 nft 规则集）不能先 delete，否则整批校验失败、每次变更都跟着失败。
    prefix = f"delete table inet {TABLE}\n" if wstunnel_table_present(host) else ""
    batch = prefix + render_wstunnel_table(public_interface, permanent, temporary)
    descriptor, temporary_path = tempfile.mkstemp(prefix=".wstunnel-nft.", suffix=".nft")
    try:
        with os.fdopen(descriptor, "w", encoding="utf-8") as handle:
            handle.write(batch)
        host.must([host.nft, "--check", "-f", temporary_path], "wstunnel 防火墙规则校验失败")
        host.must([host.nft, "-f", temporary_path], "wstunnel 防火墙规则加载失败")
    finally:
        os.unlink(temporary_path)


def delete_wstunnel_table(host: Host) -> None:
    if wstunnel_table_present(host):
        host.run([host.nft, "delete", "table", TABLE_FAMILY, TABLE], timeout=10)


def _set_text(host: Host, name: str) -> str:
    if not wstunnel_table_present(host):
        return ""
    completed = host.run([host.nft, "list", "set", TABLE_FAMILY, TABLE, name], timeout=10)
    return completed.stdout if completed.returncode == 0 else ""


def port_in_set(text: str, port: int) -> bool:
    return port in {int(value) for value in re.findall(r"(?<![\w.:])(\d{1,5})(?![\w.:])", text)}


def firewall_runtime(host: Host, port: int) -> dict[str, bool]:
    permanent = _set_text(host, PERMANENT_SET)
    temporary = _set_text(host, TEMP_SET)
    return {
        "permanent": port_in_set(permanent, port),
        "temporary": port_in_set(temporary, port),
    }


def filter_present(host: Host) -> bool:
    """server-kit 主防火墙（inet server_kit_filter）在不在运行。"""
    return host.run([host.nft, "list", "table", "inet", FILTER_TABLE], timeout=10).returncode == 0


def filter_set_has(host: Host, set_name: str, port: int) -> bool:
    completed = host.run([host.nft, "list", "set", "inet", FILTER_TABLE, set_name], timeout=10)
    return completed.returncode == 0 and port_in_set(completed.stdout, port)


def persist_base_firewall(host: Host) -> None:
    """按端口清单重新生成并确认主防火墙（与 SSH 换端口确认时的做法相同）。

    端口清单读 wstunnel.json：firewall_open 为真时公网 TCP 入口进 public_tcp_ports，否则不进。
    主防火墙没在运行时什么也不做——以后启用防火墙时会按清单带上。
    """
    if not filter_present(host):
        return
    host.must(["bash", host.security_manager, "refresh-ports", "--quiet"], "刷新端口清单失败", timeout=120)
    host.must(["bash", host.firewall_manager, "apply", "--yes"], "主防火墙候选规则应用失败", timeout=180)
    try:
        host.must(["bash", host.firewall_manager, "confirm", "--yes"], "主防火墙规则确认失败", timeout=120)
    except WstunnelError:
        host.run(["bash", host.firewall_manager, "rollback"], timeout=120)
        raise


def sync_firewall(host: Host, config: dict[str, Any]) -> None:
    iface = detect_public_interface(host)
    permanent: set[int] = set()
    if config.get("enabled") and config.get("firewall_open"):
        permanent.add(int(config["listen_port"]))
    load_wstunnel_table(host, iface, permanent, {})


def service_active(host: Host) -> bool:
    return host.run([host.systemctl, "is-active", "--quiet", UNIT], timeout=15).returncode == 0


def main_pid(host: Host) -> str:
    completed = host.run([host.systemctl, "show", "-p", "MainPID", "--value", UNIT], timeout=15)
    return completed.stdout.strip() if completed.returncode == 0 else ""


def _brief(error: BaseException, limit: int) -> str:
    """错误原因压成一行、限长，放进给人看的一句话里。"""
    text = " ".join(str(error).split()).rstrip("。") or error.__class__.__name__
    return text if len(text) <= limit else text[: max(1, limit - 1)] + "…"


class Applier:
    def __init__(self, paths: Paths, host: Host) -> None:
        self.paths = paths
        self.host = host
        # 最近一次收敛是热加载（"reloaded"）还是重启（"restarted"），给 CLI 输出和测试看。
        self.last_mode = ""
        # 这次变更有没有动过单元（环境文件、drop-in、启停）；没动过的失败只需把限制文件放回去。
        self.unit_touched = False

    def _journal_cursor(self) -> str:
        completed = self.host.run(
            [self.host.journalctl, "-u", UNIT, "-n", "0", "--show-cursor", "--no-pager"], timeout=10,
        )
        match = re.search(r"^-- cursor: (\S+)$", completed.stdout if completed.returncode == 0 else "", re.MULTILINE)
        return match.group(1) if match else ""

    def _wait_reload(self, cursor: str, since: float) -> bool:
        """等 wstunnel 在日志里报告重新加载限制文件；加载失败抛错，等不到返回 False。

        优先从写文件之前的日志游标往后读：按时间往前留余量会把上一次的失败日志也算进来
        （例如上一次被拒、紧接着回滚时）。拿不到游标才退回按时间读。
        """
        position = ["--after-cursor", cursor] if cursor else ["--since", f"@{since:.3f}"]
        deadline = self.host.clock() + RELOAD_WAIT_SECONDS
        while True:
            completed = self.host.run(
                [self.host.journalctl, "-u", UNIT, *position, "-o", "cat", "--no-pager"], timeout=10,
            )
            text = completed.stdout if completed.returncode == 0 else ""
            if RELOAD_FAILED in text:
                raise WstunnelError("wstunnel 拒绝了新的通道配置（已保留旧配置）。", "wstunnel_reload_failed")
            if RELOAD_OK in text:
                return True
            if self.host.clock() >= deadline:
                return False
            self.host.sleep(0.25)

    def _wait_listening(self, port: int | None) -> bool:
        """等服务起来并在端口上听，隔一会儿再核对一次：还在跑、还在听、没换进程。"""
        deadline = self.host.clock() + LISTEN_WAIT_SECONDS
        while not (service_active(self.host) and (port is None or listening_on(self.host, port))):
            if self.host.clock() >= deadline:
                return False
            self.host.sleep(0.25)
        pid = main_pid(self.host)
        self.host.sleep(SETTLE_SECONDS)
        return (
            service_active(self.host) and (port is None or listening_on(self.host, port))
            and main_pid(self.host) == pid
        )

    def reconcile_service(self, config: dict[str, Any], previous: dict[str, Any] | None = None) -> None:
        env_path = self.paths.env_dir / "service.env"
        if not config["enabled"]:
            self.unit_touched = True
            self.host.run([self.host.systemctl, "disable", "--now", UNIT], timeout=60)
            for path in (env_path, restrict_file(self.paths)):
                try:
                    path.unlink()
                except FileNotFoundError:
                    pass
            self.last_mode = "stopped"
            return
        ensure_binary(self.paths, self.host)
        path_prefix = ensure_path_secret(self.paths)
        # 自己正在用的端口不算“被别的程序占用”：上一版配置的端口，以及当前环境文件里的端口。
        own_ports = {previous["listen_port"]} if previous and previous.get("enabled") else set()
        own_ports |= {int(value) for value in re.findall(
            r"^WSTUNNEL_LISTEN_PORT=(\d{1,5})$", _read_text(env_path), re.MULTILINE)}
        validate_port(
            config["listen_port"], self.paths, host=self.host,
            own_port=config["listen_port"] if config["listen_port"] in own_ports else None,
        )
        if not enabled_channels(config):
            raise WstunnelError("至少需要启用一个转发通道。")
        env_text = render_service_env(self.paths, config, path_prefix)
        restrict_text = render_restrict_config(config, path_prefix)
        dropin_text = render_restrict_dropin(self.paths)
        dropin = restrict_dropin_path(self.paths)
        try:
            current_env = env_path.read_text(encoding="utf-8")
            current_dropin = dropin.read_text(encoding="utf-8")
        except OSError:
            current_env = current_dropin = ""
        if (
            current_env == env_text and current_dropin == dropin_text and service_active(self.host)
            and listening_on(self.host, config["listen_port"])
        ):
            # 只有通道变了：换掉限制文件，wstunnel 自己重新加载，现有连接不断。
            # 还要进程确实在配置的端口上听：环境文件已经写成新端口、进程却还是旧的（上次变更半途失败）时，必须重启。
            cursor, since = self._journal_cursor(), self.host.clock()
            _atomic_write(restrict_file(self.paths), restrict_text, 0o644)
            if self._wait_reload(cursor, since):
                self.last_mode = "reloaded"
                return
            # 等不到重新加载的日志（例如日志被限速）：不再悄悄重启（会断开现有连接），照实报“未确认”，由人决定。
            self.last_mode = "unconfirmed"
            raise WstunnelError(
                f"新的通道配置已写入，但 {RELOAD_WAIT_SECONDS:.0f} 秒内没在日志里等到 wstunnel 报告已重新加载"
                "（日志可能被限速）。没有重启，现有连接没断，多半已经生效：请看通道检查，"
                f"或在主机上用 journalctl -u {UNIT} 查看；确实没生效时在主机上 systemctl restart {UNIT}（会断几秒）。",
                RELOAD_UNCONFIRMED,
            )
        self.unit_touched = True
        self.paths.restrict_dir.mkdir(mode=0o755, parents=True, exist_ok=True)
        os.chmod(self.paths.restrict_dir, 0o755)
        _atomic_write(restrict_file(self.paths), restrict_text, 0o644)
        _atomic_write(dropin, dropin_text, 0o644)
        _atomic_write(env_path, env_text)
        self.host.must([self.host.systemctl, "daemon-reload"], "systemd 重新加载失败", timeout=60)
        self.host.must([self.host.systemctl, "enable", UNIT], "启用 wstunnel 失败", timeout=60)
        self.host.must([self.host.systemctl, "restart", UNIT], "启动 wstunnel 失败", timeout=60)
        self.last_mode = "restarted"
        if not self._wait_listening(config["listen_port"]):
            raise WstunnelError("wstunnel 未在预期端口开始监听。", "wstunnel_not_listening")

    def restore(self, snapshot: ServiceSnapshot, cause: BaseException) -> None:
        """变更失败后照快照恢复原样；恢复也失败时抛 wstunnel_restore_failed，备份留在磁盘上。

        以前的回滚是把旧配置按新代码再渲染一遍再重启：升级后第一次切换失败时，
        原来的 --restrict-to 环境文件已经被盖掉，失败原因若就在新方式上（挂载、权限、限制文件被拒），回滚照样失败。
        """
        try:
            if not self.unit_touched and self._restore_restrict_only(snapshot, cause):
                ServiceSnapshot.discard(self.paths)
                return
            self.restore_unit(snapshot)
        except Exception as error:
            raise self._restore_failed(snapshot, cause, error) from error
        ServiceSnapshot.discard(self.paths)

    def _restore_restrict_only(self, snapshot: ServiceSnapshot, cause: BaseException) -> bool:
        """单元没动过、只换过限制文件（热加载）：放回原文件，等 wstunnel 重新加载；不行再走完整恢复（会重启）。"""
        snapshot.put_back(self.paths, ["config"])
        before = snapshot.files["restrict"]
        path = restrict_file(self.paths)
        if (path.read_bytes() if path.is_file() else None) == (before[0] if before else None):
            # 限制文件也没动过（在动单元之前就失败了）：什么都不用重启。
            return True
        if before is None:
            return False
        cursor, since = self._journal_cursor(), self.host.clock()
        snapshot.put_back(self.paths, ["restrict"])
        try:
            reloaded = self._wait_reload(cursor, since)
        except WstunnelError:
            return False
        # 新文件被拒时 wstunnel 一直用着旧的，放回旧文件就是原样，不必非等到重新加载的日志。
        return reloaded or getattr(cause, "code", "") == "wstunnel_reload_failed"

    def restore_unit(self, snapshot: ServiceSnapshot) -> None:
        """文件逐字节放回去、daemon-reload，按原来的启用与运行状态收敛，运行的要核对在原端口上听。"""
        snapshot.put_back(self.paths)
        self.host.must([self.host.systemctl, "daemon-reload"], "systemd 重新加载失败", timeout=60)
        if snapshot.enabled:
            self.host.must([self.host.systemctl, "enable", UNIT], "启用 wstunnel 失败", timeout=60)
        else:
            self.host.run([self.host.systemctl, "disable", UNIT], timeout=60)
        if not snapshot.active:
            self.host.run([self.host.systemctl, "stop", UNIT], timeout=60)
            return
        self.host.must([self.host.systemctl, "restart", UNIT], "启动 wstunnel 失败", timeout=60)
        port = snapshot.listen_port
        if not self._wait_listening(port):
            where = f"端口 {port} 上" if port else ""
            raise WstunnelError(f"恢复后 wstunnel 没有在{where}起来", "wstunnel_not_listening")

    def _restore_failed(self, snapshot: ServiceSnapshot, cause: BaseException, error: BaseException) -> WstunnelError:
        port = snapshot.listen_port
        if not service_active(self.host):
            state = "wstunnel 现在没有运行" + ("，经隧道接入的设备都断着" if snapshot.active else "")
        elif port and not listening_on(self.host, port):
            state = f"wstunnel 在运行，但没在原端口 {port} 上监听"
        else:
            state = "wstunnel 在运行，但没能确认已回到原样"
        fixed = (
            "变更失败（{}），自动恢复原配置也失败（{}）：" + state + "。"
            f"原文件备份在 {backup_dir(self.paths)}，在主机上运行 {RESTORE_COMMAND} 重试恢复。"
        )
        budget = max(8, (300 - len(fixed) + 4) // 2)
        message = fixed.format(_brief(cause, budget), _brief(error, budget))
        return WstunnelError(message, "wstunnel_restore_failed")

    def change(self, operation: str, request: dict[str, Any]) -> dict[str, Any]:
        self.unit_touched = False
        current = load_config(self.paths)
        expected = request.get("revision", "")
        if expected and expected != revision_of(current):
            raise WstunnelError("配置已被其他会话修改，请刷新后重试。", "wstunnel_stale")
        if FirewallTransaction(self.paths, self.host)._metadata():
            raise WstunnelError("公网放行事务待确认，请先确认或回滚。", "wstunnel_firewall_pending")
        if (backup_dir(self.paths) / BACKUP_STATE).exists():
            raise WstunnelError(
                f"上一次变更没能恢复原配置，原文件备份还在 {backup_dir(self.paths)}。先在主机上运行 {RESTORE_COMMAND} "
                "恢复原样（确认 wstunnel 现在正常时也可以删掉这个目录），再来修改。",
                "wstunnel_restore_pending",
            )
        target = dict(current)
        if operation == "enable":
            target["enabled"] = True
            patch = request.get("config", {})
            if isinstance(patch, dict):
                if "listen_port" in patch:
                    target["listen_port"] = int(patch["listen_port"])
                if "tls_enabled" in patch:
                    target["tls_enabled"] = bool(patch["tls_enabled"])
        elif operation == "disable":
            target["enabled"] = False
            target["firewall_open"] = False
        elif operation == "configure":
            params = request.get("config", {})
            if not isinstance(params, dict):
                raise WstunnelError("配置参数无效。")
            if "listen_port" in params:
                target["listen_port"] = int(params["listen_port"])
            if "tls_enabled" in params:
                target["tls_enabled"] = bool(params["tls_enabled"])
            if "listen_host" in params:
                target["listen_host"] = params["listen_host"]
                if params["listen_host"] == "127.0.0.1":
                    # 只听本机时公网放行没有意义：一并撤掉 wstunnel 自己表里的放行，状态里也就不报“不一致”。
                    target["firewall_open"] = False
                if params["listen_host"] == "127.0.0.1" and frontdoor_endpoint(self.paths.frontdoor) is None:
                    # 只听本机又没有前门转进来，客户端就一个也连不上了。
                    raise WstunnelError("公网前门没有启用：只听本机的话客户端连不上，先启用前门。", "wstunnel_no_frontdoor")
                if params["listen_host"] != "127.0.0.1" and frontdoor_exclusive(self.paths.frontdoor):
                    raise WstunnelError("公网前门设成了“只走前门”：先关掉它，再让 wstunnel 对公网监听。",
                                        "wstunnel_frontdoor_only")
            validate_port(target["listen_port"], self.paths)
        elif operation == "channels":
            params = request.get("channels")
            if not isinstance(params, list):
                raise WstunnelError("channels 必须是数组。")
            awg_udp_listen_port(self.paths)
            target["channels"] = assign_local_ports(
                normalize_channels(params, awg_udp_port=None), int(target["listen_port"]),
            )
            if not target["enabled"]:
                raise WstunnelError("请先启用 wstunnel 再编辑通道。")
        else:
            raise WstunnelError("wstunnel 动作未登记。")
        target = normalize_config(target, awg_udp_port=awg_udp_listen_port(self.paths))
        target["channels"] = assign_local_ports(target["channels"], int(target["listen_port"]))
        if target["listen_port"] != current["listen_port"] and current["firewall_open"]:
            raise WstunnelError("请先关闭公网放行或完成防火墙事务后再修改监听端口。")
        if target["enabled"]:
            # 写任何东西之前：服务在用的路径密钥和 wstunnel.path 对不上就拒绝，不悄悄换一个新的。
            check_path_secret(self.paths)
        # 改动前把单元相关文件的原文和运行状态记下来（内存里一份、磁盘上一份），失败时照它逐字节放回。
        snapshot = ServiceSnapshot.take(self.paths, self.host)
        snapshot.save(self.paths)
        unconfirmed: WstunnelError | None = None
        try:
            _atomic_write(self.paths.config, config_text(target))
            try:
                self.reconcile_service(target, current)
            except WstunnelError as error:
                if error.code != RELOAD_UNCONFIRMED:
                    raise
                unconfirmed = error
            sync_firewall(self.host, target)
        except Exception as error:
            self.restore(snapshot, error)
            try:
                sync_firewall(self.host, current)
            except WstunnelError as firewall_error:
                print(f"wstunnel: 恢复后 wstunnel 防火墙表未能同步：{firewall_error}", file=sys.stderr)
            raise
        ServiceSnapshot.discard(self.paths)
        if unconfirmed is not None:
            raise unconfirmed
        if operation == "disable" and current["firewall_open"]:
            # 停用时公网放行一并关掉：主防火墙里的这个端口也要撤，否则端口清单与持久规则会对不上。
            # 服务已经停了，这一步失败不算停用失败，状态里会显示“运行态不一致”并给出修法。
            try:
                persist_base_firewall(self.host)
            except WstunnelError as error:
                print(f"wstunnel: 停用后主防火墙未能同步：{error}", file=sys.stderr)
        return build_status(self.paths, self.host)

    def firewall_restore(self) -> dict[str, Any]:
        transaction = FirewallTransaction(self.paths, self.host)
        metadata = transaction._metadata()
        if metadata:
            transaction._rollback(metadata, "automatic_rollback")
        config = load_config(self.paths)
        sync_firewall(self.host, config)
        return build_status(self.paths, self.host)


def client_endpoint(config: dict[str, Any], public_host: str, frontdoor: tuple[str, int] | None) -> str:
    """客户端连哪：有公网前门时走它，TLS 由前门（经 Reality 的 443）做，路径密钥包在 TLS 里，公网上不另开端口。"""
    if frontdoor is not None:
        return f"wss://{frontdoor[0]}:{frontdoor[1]}"
    return f"{'wss' if config['tls_enabled'] else 'ws'}://{public_host}:{config['listen_port']}"


def client_instructions(
    config: dict[str, Any],
    path_prefix: str,
    public_host: str,
    local_ports: dict[str, int] | None = None,
    frontdoor: tuple[str, int] | None = None,
) -> dict[str, Any]:
    endpoint = client_endpoint(config, public_host, frontdoor)
    # wstunnel v10 起客户端不再从 URL 路径里取前缀（照旧写在 URL 里会被服务端回 400），
    # 必须用 --http-upgrade-path-prefix 传路径密钥。
    server_url = f"--http-upgrade-path-prefix {path_prefix.lstrip('/')} {endpoint}"
    local_ports = local_ports or {}
    forwards: list[dict[str, Any]] = []
    listen_port = int(config["listen_port"])
    # 还没记下本地端口的旧通道按顺序补一个（与下次保存时分配的结果相同），保证命令里不撞端口。
    assigned = {item["id"]: item["local_port"] for item in assign_local_ports(config["channels"], listen_port)}
    for channel in enabled_channels(config):
        local = int(local_ports.get(channel["id"], assigned[channel["id"]]))
        spec = f"{channel['protocol']}://127.0.0.1:{local}:{channel['target_host']}:{channel['target_port']}"
        if channel["protocol"] == "udp":
            # wstunnel 客户端默认 30 秒没有 UDP 包就关掉这条转发；AWG 握手间隔可能更长，关掉后
            # 隧道那头要等下一次重连。timeout_sec=0 表示不超时。
            spec += "?timeout_sec=0"
        forwards.append({
            "id": channel["id"],
            "name": channel["name"],
            "protocol": channel["protocol"],
            "local_port": local,
            "target": f"{channel['target_host']}:{channel['target_port']}",
            # 带 ? 的要加引号，否则 zsh 会当成通配符报 no matches found
            "flag": f"-L {shlex.quote(spec)}",
        })
    # 每 10 秒发一次 WebSocket ping：没流量时中间的 NAT、前门不会把连接当成死的掐掉，
    # 真断了客户端也能很快发现、重连。
    client_cmd = ("wstunnel client --websocket-ping-frequency 10s "
                  + " ".join(item["flag"] for item in forwards) + f" {server_url}")
    awg = next((item for item in forwards if item["id"] == DEFAULT_CHANNEL_ID and item["protocol"] == "udp"), None)
    mtu_note = "若使用 AWG 通道，建议将 awg0.conf 中 MTU 设为 1280（或更低），UDP over TCP 隧道开销较大。"
    return {
        "client_command": client_cmd.strip(),
        "channel_forwards": forwards,
        "awg_endpoint": f"127.0.0.1:{awg['local_port']}" if awg else "",
        "mtu_note": mtu_note if awg else "",
    }


def client_profile_tcp(paths: Paths, public_host: str) -> dict[str, Any] | None:
    """客户端档案（docs/client/客户端设计.md 7.1）里的 TCP 线路：连法照 client_instructions，只给 AWG 那条通道。

    没启用、没有路径密钥、没有开着的 AWG 通道、外面连不进来（不经前门又没对公网放行）时给 None：档案照发，只是没有 TCP 线路。
    wstunnel 的 sha256 按仓库里 management/binaries 的清单给上游原样那份的，客户端拿它核自己带的二进制。
    """
    if not paths.config.is_file():
        return None
    try:
        config = load_config(paths)
        awg_port = awg_udp_listen_port(paths)
    except (WstunnelError, OSError):
        return None
    path_prefix = read_path_secret(paths)
    frontdoor = frontdoor_endpoint(paths.frontdoor)
    reachable = frontdoor is not None or (config["firewall_open"] and listen_host(config) == LISTEN_HOSTS[0])
    # is_awg_channel 只看 id 也认；档案还要通道真的指向本机 AWG 在听的口：不然经 TCP 连到的不是 AWG，
    # 面板也认不出「经 TCP」（它看 AWG 对端是不是回环地址）。
    channel = next((item for item in enabled_channels(config) if is_awg_channel(item, awg_port)
                    and item["protocol"] == "udp" and item["target_host"] == "127.0.0.1"
                    and item["target_port"] == awg_port), None)
    if not config["enabled"] or not path_prefix or not reachable or channel is None or not public_host:
        return None
    manifests = {}
    for manifest in sorted(BINARY_MANIFEST_DIR.glob("wstunnel-*.json")):
        try:
            value = json.loads(manifest.read_text(encoding="utf-8"))
        except (OSError, ValueError):
            continue
        platform = manifest.stem[len("wstunnel-"):]
        if not isinstance(value, dict):
            continue
        # macOS 换成我们签过名的那份以后，档案照旧给上游值：首版 Mac 包里是上游原样的，只认这个值；
        # 带签过那份的客户端自己有对照表（client/internal/profile/wstunnel.go）。
        digest = value.get("upstream_binary_sha256") or value.get("binary_sha256")
        if isinstance(digest, str) and isinstance(value.get("version"), str):
            manifests[platform] = (value["version"], digest)
    versions = {version for version, _digest in manifests.values()}
    if len(versions) != 1:
        return None
    return {
        "url": client_endpoint(config, public_host, frontdoor),
        "path_prefix": path_prefix.lstrip("/"),
        "remote": f"{channel['target_host']}:{channel['target_port']}",
        "wstunnel": {"version": versions.pop(), "sha256": {platform: digest for platform, (_v, digest) in manifests.items()}},
    }


def detect_public_host(_host: Host) -> str:
    """客户端命令里的服务器地址：WSTUNNEL_PUBLIC_HOST 优先，否则探测公网 IPv4。"""
    configured = os.environ.get("WSTUNNEL_PUBLIC_HOST", "").strip()
    if configured:
        return configured
    try:
        return resolve_public_ipv4().address
    except PublicIPv4Error:
        return "YOUR_VPS_PUBLIC_IP"


def probe_channel(host: Host, channel: dict[str, Any], awg_udp_port: int) -> dict[str, Any]:
    """从这台主机看通道目标通不通：TCP 试连 2 秒；本机 UDP 看有没有程序在听；其他 UDP 没法探测。"""
    if channel["protocol"] == "udp":
        if channel["target_host"] in {"127.0.0.1", "localhost"}:
            ok = udp_listening_on(host, channel["target_port"])
            note = "" if ok else "本机这个 UDP 端口没有程序在监听"
            if ok and channel["target_port"] == awg_udp_port:
                note = "本机 AWG 正在监听"
            return {"reachable": ok, "latency_ms": None, "error": "" if ok else note, "note": note if ok else ""}
        return {"reachable": None, "latency_ms": None, "error": "", "note": "UDP 目标无法探测"}
    if host.connect is not None:
        return host.connect(channel["target_host"], channel["target_port"])
    started = time.monotonic()
    try:
        connection = socket.create_connection((channel["target_host"], channel["target_port"]), timeout=PROBE_TIMEOUT)
    except socket.timeout:
        return {"reachable": False, "latency_ms": None, "error": "连接超时", "note": ""}
    except ConnectionRefusedError:
        return {"reachable": False, "latency_ms": None, "error": "目标拒绝连接", "note": ""}
    except socket.gaierror:
        return {"reachable": False, "latency_ms": None, "error": "主机名解析不了", "note": ""}
    except OSError as error:
        return {"reachable": False, "latency_ms": None, "error": f"无法连接（{error.strerror or error.__class__.__name__}）", "note": ""}
    connection.close()
    return {"reachable": True, "latency_ms": int((time.monotonic() - started) * 1000), "error": "", "note": ""}


def probe_channels(host: Host, config: dict[str, Any], awg_udp_port: int) -> dict[str, dict[str, Any]]:
    channels = enabled_channels(config) if config.get("enabled") else []
    if not channels:
        return {}
    results: dict[str, dict[str, Any]] = {}
    with concurrent.futures.ThreadPoolExecutor(max_workers=min(8, len(channels))) as pool:
        futures = {channel["id"]: pool.submit(probe_channel, host, channel, awg_udp_port) for channel in channels}
        for channel_id, future in futures.items():
            try:
                results[channel_id] = future.result(timeout=PROBE_TIMEOUT + 3)
            except Exception:
                results[channel_id] = {"reachable": False, "latency_ms": None, "error": "探测失败", "note": ""}
    return results


def build_status(paths: Paths, host: Host) -> dict[str, Any]:
    blockers: list[str] = []
    try:
        udp_port = awg_udp_listen_port(paths)
        awg_ok = True
    except WstunnelError as error:
        udp_port = 0
        awg_ok = False
        blockers.append(str(error))
    try:
        config = load_config(paths)
    except WstunnelError as error:
        config = normalize_config(None)
        blockers.append(str(error))
    manifest_ok = False
    try:
        manifest_ok = binary_installed(paths, load_binary_manifest(paths))
    except WstunnelError:
        pass
    path_prefix = read_path_secret(paths)
    unit_state = host.run(
        [host.systemctl, "show", UNIT, "--property=UnitFileState,ActiveState"],
        timeout=15,
    )
    enabled = active = False
    if unit_state.returncode == 0:
        for line in unit_state.stdout.splitlines():
            if line.startswith("UnitFileState="):
                enabled = line.split("=", 1)[1] == "enabled"
            if line.startswith("ActiveState="):
                active = line.split("=", 1)[1] == "active"
    fw_active = wstunnel_table_present(host)
    fw_runtime = firewall_runtime(host, config["listen_port"]) if fw_active else {"permanent": False, "temporary": False}
    base_active = filter_present(host)
    base = {
        "active": base_active,
        "public": base_active and filter_set_has(host, FILTER_PUBLIC_SET, config["listen_port"]),
        "temporary": base_active and filter_set_has(host, "temporary_public_tcp_ports", config["listen_port"]),
    }
    pending = (paths.firewall_transaction_dir / "metadata.json").exists()
    # “已放行”要两张表都放：自己的表和主防火墙（主防火墙没运行时只看自己的表）。
    open_runtime = fw_runtime["permanent"] and (not base_active or base["public"])
    in_sync = (
        (config["firewall_open"] == fw_runtime["permanent"])
        and not (fw_runtime["temporary"] and config["firewall_open"])
        and (not base_active or base["public"] == config["firewall_open"])
    ) or pending
    public_host = detect_public_host(host)
    frontdoor = frontdoor_endpoint(paths.frontdoor)
    # 只听本机时公网放行没有用（端口上没人听），客户端只能经前门来。
    reachable = frontdoor is not None or (config["firewall_open"] and listen_host(config) == LISTEN_HOSTS[0])
    instructions = (
        client_instructions(config, path_prefix, public_host, frontdoor=frontdoor)
        if config["enabled"] and path_prefix and awg_ok and reachable and enabled_channels(config)
        else {"client_command": "", "channel_forwards": [], "awg_endpoint": "", "mtu_note": ""}
    )
    return {
        "schema_version": 1,
        "available": awg_ok,
        "error": blockers[0] if blockers and not awg_ok else "",
        "revision": revision_of(config),
        "config": config,
        "awg_udp_port": udp_port,
        "awg_address": awg_server_address(paths),
        "path_prefix": path_prefix,
        "binary_installed": manifest_ok,
        "unit": UNIT,
        "service_enabled": enabled,
        "service_active": active,
        "listening": listening_on(host, config["listen_port"]) if config["enabled"] else False,
        "firewall_active": fw_active,
        "firewall_base": base,
        "firewall_open_runtime": open_runtime,
        "firewall_temporary_runtime": fw_runtime["temporary"],
        "firewall_in_sync": in_sync,
        "firewall_pending": pending,
        "default_port": DEFAULT_PORT,
        "reserved_ports": sorted(RESERVED_PORTS),
        "instructions": instructions,
        "network_writes": os.environ.get("SERVER_KIT_NETWORK_WRITES") == "1",
        "hot_reload": hot_reload_ready(paths) and config["enabled"],
        "public_host": public_host,
        "frontdoor": ({"fqdn": frontdoor[0], "port": frontdoor[1], "exclusive": frontdoor_exclusive(paths.frontdoor),
                       "passthrough": frontdoor_passthrough(paths.frontdoor)}
                      if frontdoor else None),
        "active_connections": established_count(host, config["listen_port"]) if config["enabled"] else 0,
        "channel_checks": probe_channels(host, config, udp_port) if awg_ok else {},
        "peers": awg_peers(paths),
    }


class FirewallTransaction:
    """HIGH_RISK：仅在 wstunnel 专用 nft 集合中临时/永久放行公网 TCP 端口。"""

    def __init__(self, paths: Paths, host: Host, rollback_seconds: int = 300) -> None:
        if not 60 <= rollback_seconds <= 3600:
            raise WstunnelError("防火墙回滚窗口必须为 60–3600 秒。")
        self.paths = paths
        self.host = host
        self.rollback_seconds = rollback_seconds
        self.metadata_path = paths.firewall_transaction_dir / "metadata.json"

    def _metadata(self) -> dict[str, Any] | None:
        value = _read_json(self.metadata_path)
        return value if isinstance(value, dict) else None

    def _write_outcome(self, transaction_id: str, outcome: str) -> None:
        _atomic_write(
            self.paths.firewall_outcome,
            json.dumps({"transaction_id": transaction_id, "last_outcome": outcome}, separators=(",", ":")) + "\n",
        )

    def _remove_metadata(self) -> None:
        try:
            self.metadata_path.unlink()
        except FileNotFoundError:
            pass
        try:
            self.paths.firewall_transaction_dir.rmdir()
        except OSError:
            pass

    def _stop_timer(self, *, include_service: bool = True) -> None:
        units = [f"{ROLLBACK_UNIT}.timer"]
        if include_service:
            units.append(f"{ROLLBACK_UNIT}.service")
        self.host.run([self.host.systemctl, "stop", *units], timeout=30)

    def render(self, session_id: str = "") -> dict[str, Any]:
        writes = os.environ.get("SERVER_KIT_HIGH_RISK_WRITES") == "1"
        blockers: list[str] = []
        try:
            config = load_config(self.paths)
        except WstunnelError as error:
            config = normalize_config(None)
            blockers.append(str(error))
        if not config["enabled"]:
            blockers.append("请先启用 wstunnel 服务。")
        try:
            detect_public_interface(self.host)
        except WstunnelError as error:
            blockers.append(str(error))
        metadata = self._metadata()
        state, expires_at, remaining, independent = "idle", "", 0, True
        transaction_id, last_outcome = "", ""
        if metadata:
            state = "pending"
            transaction_id = str(metadata.get("transaction_id", ""))
            expires_at = str(metadata.get("expires_at", ""))
            remaining = max(0, int(metadata.get("expires_epoch", 0)) - int(time.time()))
            independent = hashlib.sha256(session_id.encode("ascii")).hexdigest() != metadata.get("session_hash")
            target_open = bool(metadata.get("target_firewall_open"))
            current_open = not target_open
        else:
            outcome = _read_json(self.paths.firewall_outcome)
            if isinstance(outcome, dict):
                transaction_id = str(outcome.get("transaction_id", ""))
                last_outcome = str(outcome.get("last_outcome", ""))
            current_open = config["firewall_open"]
            target_open = not current_open
        port = config["listen_port"]
        label = f"公网 TCP {port}（wstunnel）"
        if state == "idle" and target_open and listen_host(config) == "127.0.0.1":
            blockers.append("wstunnel 只听本机（客户端经公网前门接入），放行公网端口没有用。")
        elif state == "idle" and target_open and frontdoor_exclusive(self.paths.frontdoor):
            blockers.append("公网前门设成了“只走前门”，不能另外放行 wstunnel 的公网端口。")
        if state == "idle" and not blockers:
            runtime = firewall_runtime(self.host, port)
            if config["firewall_open"] != runtime["permanent"]:
                blockers.append("防火墙运行态与事实不一致；请执行 network wstunnel firewall-restore。")
            if config["enabled"] and not listening_on(self.host, port):
                blockers.append("wstunnel 尚未在监听端口上运行。")
        return {
            "schema_version": 1,
            "transaction_type": "wstunnel_firewall",
            "title": "wstunnel 公网放行",
            "state": state,
            "expires_at": expires_at,
            "remaining_seconds": remaining,
            "writes_enabled": writes,
            "rollback_seconds": self.rollback_seconds,
            "changes": [{
                "label": label,
                "current": "已放行" if current_open else "未放行",
                "target": "已放行" if target_open else "未放行",
                "changed": True,
            }],
            "verifications": [
                "从受限网络用 wstunnel 客户端探测隧道是否建立",
                "确认 SSH、VLESS、管理面板与 AWG 内网仍正常",
                "确认后会按端口清单重新生成并确认主防火墙，重启后放行状态保持不变",
            ],
            "ready": not blockers,
            "blockers": blockers,
            "independent_session": independent,
            "transaction_id": transaction_id,
            "last_outcome": last_outcome,
        }

    def _expire_if_needed(self) -> None:
        metadata = self._metadata()
        if metadata and int(metadata.get("expires_epoch", 0)) <= int(time.time()):
            self._rollback(metadata, "automatic_rollback")

    def _rollback(self, metadata: dict[str, Any], outcome: str, *, from_timer: bool = False) -> None:
        config = load_config(self.paths)
        port = int(metadata.get("listen_port", config["listen_port"]))
        sync_firewall(self.host, config)
        if filter_present(self.host):
            # 撤掉试运行期间在主防火墙里加的临时放行；关闭放行的试运行则把端口加回去。
            self.host.run(
                ["bash", self.host.firewall_manager, "close-transaction-temporary", str(port), "--yes"], timeout=60,
            )
            if config["firewall_open"] and not metadata.get("target_firewall_open"):
                self.host.run(
                    [self.host.nft, "add", "element", "inet", FILTER_TABLE, FILTER_PUBLIC_SET, f"{{ {port} }}"],
                    timeout=10,
                )
        self._write_outcome(str(metadata.get("transaction_id", "")), outcome)
        self._remove_metadata()
        self._stop_timer(include_service=not from_timer)

    def apply(self, session_id: str) -> dict[str, Any]:
        self._require_writes()
        self._expire_if_needed()
        if self._metadata():
            raise WstunnelError("已有待确认的 wstunnel 防火墙事务。", "operation_forbidden")
        view = self.render(session_id)
        if not view["ready"]:
            raise WstunnelError("、".join(view["blockers"]), "operation_forbidden")
        config = load_config(self.paths)
        target_open = not config["firewall_open"]
        port = config["listen_port"]
        expires = int(time.time()) + self.rollback_seconds
        metadata = {
            "transaction_id": secrets.token_hex(32),
            "session_hash": hashlib.sha256(session_id.encode("ascii")).hexdigest(),
            "target_firewall_open": target_open,
            "listen_port": port,
            "expires_epoch": expires,
            "expires_at": datetime.fromtimestamp(expires, timezone.utc).isoformat(),
        }
        self.paths.firewall_transaction_dir.mkdir(mode=0o700, parents=True, exist_ok=True)
        _atomic_write(self.metadata_path, json.dumps(metadata, separators=(",", ":")) + "\n")
        try:
            self.paths.firewall_outcome.unlink()
        except FileNotFoundError:
            pass
        self._stop_timer()
        scheduled = self.host.run([
            self.host.systemd_run, "--quiet", f"--unit={ROLLBACK_UNIT}",
            f"--on-active={self.rollback_seconds}s", "--timer-property=AccuracySec=1s",
            "--property=Restart=on-failure", "--property=RestartSec=10s",
            self.host.server_kit_manager, "transaction", "wstunnel_firewall", "automatic-rollback", "--json",
        ], timeout=30)
        if scheduled.returncode != 0:
            self._remove_metadata()
            raise WstunnelError("无法创建自动回滚计时器。", "wstunnel_firewall_timer")
        try:
            iface = detect_public_interface(self.host)
            if target_open:
                load_wstunnel_table(self.host, iface, set(), {port: self.rollback_seconds})
            else:
                load_wstunnel_table(self.host, iface, set(), {})
            if filter_present(self.host):
                # 只在自己的表里 accept 过不了主防火墙（ADR 0006）：试运行期间在主防火墙的临时集合里也放行，
                # 到时自动失效；关闭放行则先从主防火墙的运行态撤掉，确认时再按端口清单持久化。
                if target_open:
                    self.host.must(
                        ["bash", self.host.firewall_manager, "open-transaction-temporary",
                         str(port), str(self.rollback_seconds), "--yes"],
                        "主防火墙临时放行失败", timeout=60,
                    )
                else:
                    self.host.run(
                        [self.host.nft, "delete", "element", "inet", FILTER_TABLE, FILTER_PUBLIC_SET,
                         f"{{ {port} }}"], timeout=10,
                    )
        except Exception as error:
            try:
                self._rollback(metadata, "rolled_back")
            except Exception:
                pass
            raise WstunnelError(f"防火墙变更失败，已回滚：{error}", "wstunnel_firewall_failed") from error
        return self.render(session_id)

    def confirm(self, session_id: str) -> dict[str, Any]:
        self._require_writes()
        metadata = self._metadata()
        if not metadata:
            raise WstunnelError("当前没有待确认的 wstunnel 防火墙事务。", "operation_forbidden")
        if int(metadata.get("expires_epoch", 0)) <= int(time.time()):
            self._rollback(metadata, "automatic_rollback")
            raise WstunnelError("事务已到期并回滚，不能再确认。", "operation_forbidden")
        if hashlib.sha256(session_id.encode("ascii")).hexdigest() == metadata.get("session_hash"):
            raise WstunnelError("原发起会话不能确认，请从另一条独立连接确认。", "operation_forbidden")
        config = load_config(self.paths)
        target_open = bool(metadata.get("target_firewall_open"))
        port = int(metadata.get("listen_port", config["listen_port"]))
        runtime = firewall_runtime(self.host, port)
        if target_open and not runtime["temporary"]:
            self._rollback(metadata, "rolled_back")
            raise WstunnelError("临时放行与目标不一致，已回滚。", "wstunnel_firewall_unverified")
        if not target_open and runtime["permanent"]:
            self._rollback(metadata, "rolled_back")
            raise WstunnelError("防火墙运行态与目标不一致，已回滚。", "wstunnel_firewall_unverified")
        if target_open and filter_present(self.host) and not filter_set_has(
            self.host, "temporary_public_tcp_ports", port,
        ):
            self._rollback(metadata, "rolled_back")
            raise WstunnelError("主防火墙的临时放行已不在，已回滚。", "wstunnel_firewall_unverified")
        previous_text = config_text(config)
        config["firewall_open"] = target_open
        iface = detect_public_interface(self.host)
        if target_open:
            load_wstunnel_table(self.host, iface, {port}, {})
            self.host.run([self.host.systemctl, "enable", FIREWALL_UNIT], timeout=60)
        else:
            load_wstunnel_table(self.host, iface, set(), {})
            self.host.run([self.host.systemctl, "disable", FIREWALL_UNIT], timeout=60)
        _atomic_write(self.paths.config, config_text(config))
        try:
            # 端口清单按新的 firewall_open 重算，主防火墙重新生成并确认：重启后也还在（或也不在）。
            persist_base_firewall(self.host)
        except WstunnelError as error:
            _atomic_write(self.paths.config, previous_text)
            self._rollback(metadata, "rolled_back")
            raise WstunnelError(f"{error}；已回滚公网放行。", "wstunnel_firewall_failed") from error
        if filter_present(self.host):
            self.host.run(
                ["bash", self.host.firewall_manager, "close-transaction-temporary", str(port), "--yes"], timeout=60,
            )
        self._write_outcome(str(metadata.get("transaction_id", "")), "confirmed")
        self._remove_metadata()
        self._stop_timer()
        return self.render(session_id)

    def rollback(self, session_id: str, automatic: bool = False) -> dict[str, Any]:
        metadata = self._metadata()
        if not metadata:
            if automatic:
                return self.render(session_id)
            raise WstunnelError("当前没有待确认的 wstunnel 防火墙事务。", "operation_forbidden")
        self._rollback(metadata, "automatic_rollback" if automatic else "rolled_back", from_timer=automatic)
        return self.render(session_id)

    def status(self, session_id: str = "") -> dict[str, Any]:
        self._expire_if_needed()
        return self.render(session_id)

    @staticmethod
    def _require_writes() -> None:
        if os.environ.get("SERVER_KIT_HIGH_RISK_WRITES") != "1":
            raise WstunnelError("高风险网页写操作尚未启用。", "operation_forbidden")


def _session_actor(request: dict[str, Any], *, session_required: bool) -> str:
    session_id = request.get("session_id", "")
    actor = request.get("actor", "")
    if not isinstance(actor, str) or not ACTOR_PATTERN.fullmatch(actor):
        raise WstunnelError("操作账号格式不正确。")
    if not isinstance(session_id, str) or (
        (session_required or session_id) and not SESSION_PATTERN.fullmatch(session_id)
    ):
        raise WstunnelError("独立连接标识无效。")
    return session_id


def _emit_error(error: WstunnelError) -> None:
    print(f"WSTUNNEL_ERROR:{error.code}:{error}", file=sys.stderr)


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    commands = parser.add_subparsers(dest="command", required=True)
    commands.add_parser("status")
    change = commands.add_parser("change")
    change.add_argument("operation", choices=("enable", "disable", "configure", "channels"))
    commands.add_parser("firewall-restore")
    commands.add_parser("restore-backup")
    fw = commands.add_parser("firewall")
    fw.add_argument(
        "operation",
        choices=("status", "preview", "apply", "confirm", "rollback", "automatic-rollback"),
    )
    args = parser.parse_args(argv)
    try:
        paths = Paths.from_env()
        host = Host.from_env()
        if args.command == "status":
            print(json.dumps(build_status(paths, host), ensure_ascii=False, separators=(",", ":")))
            return 0
        if args.command == "change":
            request = json.loads(sys.stdin.read() or "{}")
            if not isinstance(request, dict):
                raise WstunnelError("请求格式无效。")
            actor = request.get("actor", "")
            if not isinstance(actor, str) or not ACTOR_PATTERN.fullmatch(actor):
                raise WstunnelError("操作账号格式不正确。")
            applier = Applier(paths, host)
            result = applier.change(args.operation, request)
            print(json.dumps({**result, "apply_mode": applier.last_mode}, ensure_ascii=False, separators=(",", ":")))
            return 0
        if args.command == "restore-backup":
            # 自动恢复失败后由人在主机上运行：照磁盘上的备份再恢复一次，成功后删掉备份。
            snapshot = ServiceSnapshot.load(paths)
            if snapshot is None:
                raise WstunnelError(f"{backup_dir(paths)} 里没有待恢复的备份。", "wstunnel_no_backup")
            try:
                Applier(paths, host).restore_unit(snapshot)
            except WstunnelError as error:
                raise WstunnelError(
                    f"恢复失败（{_brief(error, 120)}），备份仍在 {backup_dir(paths)}。", "wstunnel_restore_failed",
                ) from error
            ServiceSnapshot.discard(paths)
            sync_firewall(host, load_config(paths))
            print(json.dumps(build_status(paths, host), ensure_ascii=False, separators=(",", ":")))
            return 0
        if args.command == "firewall-restore":
            print(json.dumps(Applier(paths, host).firewall_restore(), ensure_ascii=False, separators=(",", ":")))
            return 0
        if args.operation == "automatic-rollback":
            # 由回滚计时器调用，没有账号也没有会话；以前这里照样校验账号，计时器每次都失败、事务一直挂着。
            session = ""
        else:
            request = json.loads(sys.stdin.read() or "{}")
            session = _session_actor(request, session_required=args.operation in {"apply", "confirm", "rollback"})
        transaction = FirewallTransaction(
            paths, host, int(os.environ.get("WSTUNNEL_FIREWALL_ROLLBACK_SECONDS", "300")),
        )
        if args.operation in {"status", "preview"}:
            print(json.dumps(transaction.render(session), ensure_ascii=False, separators=(",", ":")))
        elif args.operation == "apply":
            print(json.dumps(transaction.apply(session), ensure_ascii=False, separators=(",", ":")))
        elif args.operation == "confirm":
            print(json.dumps(transaction.confirm(session), ensure_ascii=False, separators=(",", ":")))
        elif args.operation == "rollback":
            print(json.dumps(transaction.rollback(session), ensure_ascii=False, separators=(",", ":")))
        else:
            print(json.dumps(transaction.rollback("", automatic=True), ensure_ascii=False, separators=(",", ":")))
        return 0
    except WstunnelError as error:
        _emit_error(error)
        return 1


if __name__ == "__main__":
    raise SystemExit(main())
