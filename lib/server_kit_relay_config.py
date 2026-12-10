"""服务端中转配置（server-relay.json）和出口目录的读法，加写回用的原子写。

94 从 server_kit_relay 拆出来：中转身份、xray 渲染（server_kit_relay）和出口一致 DNS（server_kit_relay_dns）都要读这两份，
放在这里两边都朝它引，不互相引。server_kit_relay 当脚本跑时叫 __main__，这里和 server_kit_relay_dns 都不许导入它，
不然同一个进程里多出一份 RelayError，main() 接不住。
"""

from __future__ import annotations

import ipaddress
import json
import os
import re
import tempfile
from pathlib import Path


SCHEMA_VERSION = 1
DEFAULT_METHOD = "chacha20-poly1305"
DEFAULT_CLIENT_CIPHER = "chacha20-ietf-poly1305"
DEFAULT_VLESS_NODE_NAME = "SERVER.RELAY.VLESS"
NAME_PATTERN = re.compile(r"^[A-Za-z0-9][A-Za-z0-9_.-]{0,63}$")
SALT_PATTERN = re.compile(r"^[0-9a-f]{32}$")
MAX_SALTS = 4096


class RelayError(RuntimeError):
    """表示中转配置不完整或不安全。"""


def _load_json(path: Path) -> dict:
    try:
        value = json.loads(path.read_text(encoding="utf-8"))
    except FileNotFoundError as error:
        raise RelayError(f"文件不存在：{path}") from error
    except (OSError, ValueError) as error:
        raise RelayError(f"无法读取 JSON {path}：{error}") from error
    if not isinstance(value, dict):
        raise RelayError(f"JSON 顶层必须是对象：{path}")
    return value


def _atomic_write(path: Path, value: dict, mode: int = 0o600) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    descriptor, temporary = tempfile.mkstemp(prefix=f".{path.name}.", dir=path.parent)
    try:
        with os.fdopen(descriptor, "w", encoding="utf-8", newline="\n") as handle:
            json.dump(value, handle, ensure_ascii=False, indent=2)
            handle.write("\n")
            handle.flush()
            os.fsync(handle.fileno())
        os.chmod(temporary, mode)
        os.replace(temporary, path)
        directory = os.open(path.parent, os.O_DIRECTORY)
        try:
            os.fsync(directory)
        finally:
            os.close(directory)
    except Exception:
        try:
            os.unlink(temporary)
        except FileNotFoundError:
            pass
        raise


def _valid_port(value: object) -> int:
    if isinstance(value, bool) or not isinstance(value, int) or not 1 <= value <= 65535:
        raise RelayError("服务端中转端口必须是 1–65535 的整数。")
    return value


def load_config(path: Path, *, required: bool = True) -> dict | None:
    if not path.is_file():
        if required:
            raise RelayError(f"服务端中转尚未配置：{path}")
        return None
    value = _load_json(path)
    if value.get("schema_version") != SCHEMA_VERSION:
        raise RelayError("服务端中转配置版本无效。")
    if not isinstance(value.get("enabled"), bool):
        raise RelayError("服务端中转 enabled 必须是布尔值。")
    shadowsocks_enabled = value.get("shadowsocks_enabled", True)
    if not isinstance(shadowsocks_enabled, bool):
        raise RelayError("Shadowsocks 服务端中转开关必须是布尔值。")
    listen = value.get("listen")
    try:
        listen = str(ipaddress.ip_address(listen))
    except (TypeError, ValueError) as error:
        raise RelayError("服务端中转监听地址必须是 IP。") from error
    method = value.get("method")
    cipher = value.get("client_cipher")
    if method != DEFAULT_METHOD or cipher != DEFAULT_CLIENT_CIPHER:
        raise RelayError("服务端中转必须使用兼容旧 Stash 的 chacha20-poly1305。")
    password = value.get("password")
    if not isinstance(password, str) or not 24 <= len(password) <= 256:
        raise RelayError("服务端中转密码长度必须为 24–256 个字符。")
    node_name = value.get("node_name")
    if not isinstance(node_name, str) or not NAME_PATTERN.fullmatch(node_name):
        raise RelayError("服务端中转节点名称无效。")
    vless_enabled = value.get("vless_enabled", False)
    if not isinstance(vless_enabled, bool):
        raise RelayError("VLESS 服务端转发开关必须是布尔值。")
    identity_secret = value.get("identity_secret", "")
    if not isinstance(identity_secret, str) or (vless_enabled and len(identity_secret) < 32):
        raise RelayError("VLESS 服务端转发身份密钥无效。")
    vless_node_name = value.get("vless_node_name", DEFAULT_VLESS_NODE_NAME)
    if not isinstance(vless_node_name, str) or not NAME_PATTERN.fullmatch(vless_node_name):
        raise RelayError("VLESS 服务端转发节点名称无效。")
    # X16：名字的转发身份盐。新建设备（AWG 导入、批准，VLESS 新建客户端）时生成，删设备收拾时删；没有盐的名字照旧
    # 只按名字算（X16 以前的设备 UUID 一个不变）。有了盐，同名新设备的 UUID 和删掉的旧设备不同，旧设备留着的订阅
    # 经 VPS 转发不了。
    salts = value.get("identity_salts", {})
    if (
        not isinstance(salts, dict) or len(salts) > MAX_SALTS
        or any(not isinstance(key, str) or not NAME_PATTERN.fullmatch(key)
               or not isinstance(item, str) or not SALT_PATTERN.fullmatch(item) for key, item in salts.items())
    ):
        raise RelayError("服务端转发身份盐无效。")
    dns_ids = value.get("dns_consistent_exit_ids", [])
    if (
        not isinstance(dns_ids, list)
        or any(not isinstance(item, str) or not re.fullmatch(r"[a-f0-9]{12}", item) for item in dns_ids)
        or len(dns_ids) != len(set(dns_ids))
    ):
        raise RelayError("出口一致 DNS 必须指定不重复的出口 ID。")
    result = {
        "schema_version": SCHEMA_VERSION,
        "enabled": value["enabled"],
        "shadowsocks_enabled": shadowsocks_enabled,
        "listen": listen,
        "port": _valid_port(value.get("port")),
        "method": method,
        "client_cipher": cipher,
        "password": password,
        "node_name": node_name,
        "vless_enabled": vless_enabled,
        "identity_secret": identity_secret,
        "vless_node_name": vless_node_name,
        "dns_consistent_exit_ids": dns_ids,
    }
    if salts:   # 没有就不写这个键：现在的配置文件照原样
        result["identity_salts"] = dict(sorted(salts.items()))
    return result


def _exit_proxies(path: Path) -> tuple[list[dict], str, dict[str, list[str]]]:
    config = _load_json(path)
    if config.get("version") == 4:
        default_exit_id = config.get("default_exit_id")
        exits = config.get("exits", [])
        selections = config.get("awg_exit_selections", {})
        if not isinstance(exits, list) or not isinstance(selections, dict):
            raise RelayError("多出口目录格式无效。")
    else:
        value = config.get("exit_proxy")
        exits = [{"id": "000000000001", "name": "默认出口", "proxy": value}]
        default_exit_id = "000000000001"
        selections = {}
    result: list[dict] = []
    known_ids: set[str] = set()
    for record in exits:
        if not isinstance(record, dict):
            raise RelayError("出口节点记录格式无效。")
        exit_id = record.get("id")
        name = record.get("name")
        value = record.get("proxy")
        if not isinstance(exit_id, str) or not re.fullmatch(r"[a-f0-9]{12}", exit_id):
            raise RelayError("出口节点标识无效。")
        if not isinstance(name, str) or not name.strip() or len(name.strip()) > 40:
            raise RelayError("出口节点名称无效。")
        if isinstance(value, dict) and not value.get("type") and value.get("server"):
            value = {**value, "type": "socks5"}
        if not isinstance(value, dict) or value.get("type") != "socks5":
            raise RelayError(f"VLESS 服务端中转只支持 SOCKS5 出口：{name}")
        server = value.get("server")
        port = value.get("port")
        if not isinstance(server, str) or not server or any(char.isspace() for char in server):
            raise RelayError(f"SOCKS5 出口地址无效：{name}")
        _valid_port(port)
        username = value.get("username", "")
        password = value.get("password", "")
        if not isinstance(username, str) or not isinstance(password, str):
            raise RelayError(f"SOCKS5 出口认证信息无效：{name}")
        known_ids.add(exit_id)
        result.append({
            "id": exit_id, "name": name.strip(), "server": server, "port": port,
            "username": username, "password": password,
        })
    if not result or default_exit_id not in known_ids:
        raise RelayError("服务端中转缺少有效的默认出口。")
    clean_selections: dict[str, list[str]] = {}
    for node_name, exit_ids in selections.items():
        if isinstance(node_name, str) and NAME_PATTERN.fullmatch(node_name) and isinstance(exit_ids, list):
            clean_selections[node_name] = [
                item for item in exit_ids if isinstance(item, str) and item in known_ids
            ]
    return result, str(default_exit_id), clean_selections
