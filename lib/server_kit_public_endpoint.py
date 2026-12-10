#!/usr/bin/env python3
"""管理稳定公网入口事实，并提供不会因网络失败而中断的只读诊断。"""

from __future__ import annotations

import argparse
import ipaddress
import json
import math
import os
import re
import shlex
import stat
import subprocess
import sys
import tempfile
import time
from collections.abc import Callable, Iterable, Mapping
from dataclasses import dataclass
from pathlib import Path


LABEL = re.compile(r"[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\Z")
# 换名过渡期留着的旧名字最多几个：每个都要写进证书、每次续期都要验证。
MAX_ALIASES = 4
IPV4_ECHO_SERVICES = (
    "https://api.ipify.org",
    "https://checkip.amazonaws.com",
    "https://ipv4.icanhazip.com",
)
IPV4_CACHE_SECONDS = 300


class PublicIPv4Error(ValueError):
    pass


@dataclass(frozen=True)
class PublicIPv4:
    address: str
    source: str
    warning: str = ""


def management_conf_path(environ: Mapping[str, str] | None = None) -> Path:
    env = os.environ if environ is None else environ
    if env.get("SERVER_KIT_TESTING") == "1" and env.get("SERVER_KIT_MANAGEMENT_CONF"):
        return Path(env["SERVER_KIT_MANAGEMENT_CONF"])
    return Path("/etc/server-kit/management.conf")


def public_ipv4_cache_path(environ: Mapping[str, str] | None = None) -> Path:
    env = os.environ if environ is None else environ
    if env.get("SERVER_KIT_TESTING") == "1" and env.get("SERVER_KIT_PUBLIC_IPV4_CACHE"):
        return Path(env["SERVER_KIT_PUBLIC_IPV4_CACHE"])
    return Path("/var/lib/server-kit/public-ipv4.json")


def normalize_fqdn(value: str) -> str:
    value = value.strip().rstrip(".").lower()
    try:
        ascii_name = value.encode("idna").decode("ascii")
    except UnicodeError as error:
        raise ValueError("稳定入口域名格式不正确。") from error
    labels = ascii_name.split(".")
    if len(ascii_name) > 253 or len(labels) < 2 or any(not LABEL.fullmatch(x) for x in labels):
        raise ValueError("稳定入口必须是完整主机名（FQDN），不能包含协议、端口或路径。")
    try:
        ipaddress.ip_address(ascii_name)
    except ValueError:
        return ascii_name
    raise ValueError("稳定入口必须是 FQDN，不能是 IP 地址。")


def _load_document(path: Path) -> dict[str, object]:
    value = json.loads(path.read_text(encoding="utf-8"))
    if not isinstance(value, dict) or value.get("schema_version") != 1:
        raise ValueError("稳定公网入口事实文件版本无效。")
    return value


def load(path: Path, *, strict: bool = False) -> str:
    if not path.exists():
        return ""
    try:
        return normalize_fqdn(_load_document(path).get("fqdn", ""))
    except (OSError, ValueError, AttributeError, TypeError) as error:
        if strict:
            raise ValueError("稳定公网入口事实文件无效。") from error
        return ""


def normalize_aliases(values: object, fqdn: str) -> list[str]:
    """别名：换名过渡期还要能用的旧名字，和入口名字一起写进证书。去重，不含入口名字本身。"""
    if not isinstance(values, list):
        raise ValueError("稳定公网入口别名必须是列表。")
    aliases: list[str] = []
    for item in values:
        if not isinstance(item, str):
            raise ValueError("稳定公网入口别名必须是字符串。")
        name = normalize_fqdn(item)
        if name != fqdn and name not in aliases:
            aliases.append(name)
    if len(aliases) > MAX_ALIASES:
        raise ValueError(f"稳定公网入口别名最多 {MAX_ALIASES} 个。")
    return aliases


def load_aliases(path: Path, *, strict: bool = False) -> list[str]:
    """旧版事实文件没有 aliases 字段，等于没有别名；旧版代码读新文件时也只认 fqdn。"""
    if not path.exists():
        return []
    try:
        value = _load_document(path)
        return normalize_aliases(value.get("aliases", []), normalize_fqdn(value.get("fqdn", "")))
    except (OSError, ValueError, AttributeError, TypeError) as error:
        if strict:
            raise ValueError("稳定公网入口事实文件无效。") from error
        return []


def carried_aliases(path: Path, fqdn: str) -> list[str]:
    """换名时留下哪些旧名字：原来的入口名字和别名，只留还解析到新名字同一地址的。

    客户端可以慢慢换（和 Reality 换伪装名时默认留着旧名字一样）。已经不指向这里的名字不留：
    签证书和以后每次续期都要验证它，留着只会让签发失败（比如原来的域名丢了、换了新域名的时候）。
    """
    try:
        previous = load(path, strict=True)
        candidates = [previous, *load_aliases(path, strict=True)] if previous else []
    except ValueError:
        return []
    targets = set(resolve_ipv4s(fqdn)[0])
    kept: list[str] = []
    for name in candidates:
        if name and name != fqdn and name not in kept and targets & set(resolve_ipv4s(name)[0]):
            kept.append(name)
    return kept[:MAX_ALIASES]


def atomic_write(path: Path, fqdn: str, aliases: list[str] | None = None) -> None:
    path.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
    os.chmod(path.parent, 0o700)
    document: dict[str, object] = {"schema_version": 1, "fqdn": fqdn}
    if aliases:
        document["aliases"] = aliases
    _atomic_write_json(path, document)


def _atomic_write_json(path: Path, document: dict[str, object]) -> None:
    descriptor, temporary = tempfile.mkstemp(prefix=f".{path.name}.", dir=path.parent)
    try:
        with os.fdopen(descriptor, "w", encoding="utf-8") as target:
            json.dump(document, target, separators=(",", ":"))
            target.write("\n")
            target.flush()
            os.fsync(target.fileno())
        os.chmod(temporary, stat.S_IRUSR | stat.S_IWUSR)
        os.replace(temporary, path)
        directory = os.open(path.parent, os.O_RDONLY)
        try:
            os.fsync(directory)
        finally:
            os.close(directory)
    finally:
        if os.path.exists(temporary):
            os.unlink(temporary)


def current_ipv4() -> tuple[str, str]:
    testing = os.environ.get("SERVER_KIT_TESTING") == "1"
    if testing and "SERVER_KIT_PUBLIC_IPV4" in os.environ:
        candidate = os.environ["SERVER_KIT_PUBLIC_IPV4"]
    else:
        try:
            completed = subprocess.run(
                ["ip", "-4", "route", "get", "1.1.1.1"],
                check=False,
                capture_output=True,
                text=True,
                timeout=2,
            )
        except (OSError, subprocess.SubprocessError) as error:
            return "", f"无法读取本机默认路由 IPv4：{type(error).__name__}"
        match = re.search(r"(?:^|\s)src\s+(\S+)", completed.stdout) if completed.returncode == 0 else None
        if match is None:
            return "", "本机默认路由没有可识别的 IPv4 源地址。"
        candidate = match.group(1)
    try:
        address = ipaddress.ip_address(candidate)
        if address.version != 4:
            return "", "本机默认路由源地址不是 IPv4。"
        warning = (
            "本机默认路由源地址不是可路由公网 IPv4；VPS 位于 NAT 后时请以云控制台地址为准。"
            if not address.is_global else ""
        )
        return str(address), warning
    except ValueError:
        return "", "无法取得有效的本机默认路由 IPv4。"


def _global_public_ipv4(value: object) -> str:
    try:
        if isinstance(value, str):
            address = ipaddress.IPv4Address(value.strip())
            if address.is_global and not address.is_multicast and not address.is_reserved:
                return str(address)
    except ValueError:
        pass
    return ""


def _read_ipv4_cache(path: Path) -> tuple[str, float]:
    try:
        data = _load_document(path)
        address = _global_public_ipv4(data.get("ipv4"))
        checked_at = data.get("checked_at")
        if data.get("schema_version") == 1 and address and type(checked_at) in (int, float) and math.isfinite(checked_at):
            return address, float(checked_at)
    except (OSError, ValueError, OverflowError):
        pass
    return "", 0.0


def _fetch_ipv4(url: str, seconds: float) -> str:
    if os.environ.get("SERVER_KIT_TESTING") == "1":
        return ""
    return subprocess.run(
        ["curl", "-4fsS", "--proto", "=https", "--max-time", str(seconds),
         "--max-filesize", "128", url],
        check=True, capture_output=True, text=True, timeout=seconds + 0.5,
    ).stdout


def resolve_public_ipv4(
    *,
    config_path: Path | None = None,
    cache_path: Path | None = None,
    route_source: Callable[[], str] | None = None,
    fetch: Callable[[str, float], str] = _fetch_ipv4,
    now: Callable[[], float] = time.time,
) -> PublicIPv4:
    """取得对外使用的公网 IPv4，供发布、拨号和 DNS 使用。"""
    try:
        configured = _state_value(config_path or management_conf_path(), "PUBLIC_IPV4", strict=True)
    except ValueError as error:
        raise PublicIPv4Error("management.conf 的 PUBLIC_IPV4 写法无效。") from error
    if configured:
        address = _global_public_ipv4(configured)
        if not address:
            raise PublicIPv4Error("management.conf 的 PUBLIC_IPV4 必须是可路由的公网 IPv4。")
        return PublicIPv4(address, "config")

    address = _global_public_ipv4(route_source() if route_source else current_ipv4()[0])
    if address:
        return PublicIPv4(address, "route")
    cache_path = cache_path or public_ipv4_cache_path()
    cached_address, checked_at = _read_ipv4_cache(cache_path)
    timestamp = now()
    if cached_address and 0 <= timestamp - checked_at < IPV4_CACHE_SECONDS:
        return PublicIPv4(cached_address, "cache")

    answers: dict[str, str] = {}
    for url in IPV4_ECHO_SERVICES:
        try:
            address = _global_public_ipv4(fetch(url, 3.0))
        except (OSError, ValueError, subprocess.SubprocessError):
            continue
        if not address:
            continue
        if address in answers:
            try:
                cache_path.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
                _atomic_write_json(cache_path, {"schema_version": 1, "ipv4": address,
                                                "checked_at": now(), "sources": [answers[address], url]})
            except OSError:
                pass  # 缓存不可写时这次探测结果仍可用。
            return PublicIPv4(address, "echo")
        answers[address] = url
    if cached_address:
        return PublicIPv4(cached_address, "stale-cache", "公网 IPv4 回显未取得一致结果，暂用上一次的缓存。")
    raise PublicIPv4Error("无法确认公网 IPv4，请用 moonsage-server init --public-ip <IPv4> 指定。")


def _as_cidrs(addresses: Iterable[ipaddress.IPv4Address | ipaddress.IPv6Address]) -> list[str]:
    return [f"{item}/{item.max_prefixlen}" for item in sorted(set(addresses), key=lambda item: (item.version, int(item)))]


def addresses_from_ip_json(text: str | None) -> list[str]:
    """`ip -j address show` 里本机网卡上的地址：scope global 的都收（私网的也收，不全靠 geoip.dat）；本机、链路本地
    不收，IPv6 临时地址也不收（会轮换，收了每次刷新都换配置、重启 xray）。看不懂的整份当没有。"""
    try:
        interfaces = json.loads(text) if text else []
    except ValueError:
        return []
    found = set()
    for interface in interfaces if isinstance(interfaces, list) else []:
        infos = interface.get("addr_info") if isinstance(interface, dict) else None
        for info in infos if isinstance(infos, list) else []:
            if not isinstance(info, dict) or info.get("scope") != "global" or info.get("temporary"):
                continue
            try:
                address = ipaddress.ip_address(str(info.get("local", "")))
            except ValueError:
                continue
            if not (address.is_loopback or address.is_link_local or address.is_unspecified):
                found.add(address)
    return _as_cidrs(found)


def _read_ip_addresses() -> str | None:
    try:
        completed = subprocess.run(["ip", "-j", "address", "show"], check=False, capture_output=True,
                                   text=True, timeout=5)
    except (OSError, subprocess.SubprocessError):
        return None
    return completed.stdout if completed.returncode == 0 else None


def vps_self_addresses(
    awg_state: Path, public_state: Path, ip_reader: Callable[[], str | None] = _read_ip_addresses,
) -> tuple[list[str], list[str]]:
    """VPS 自己的地址（挡法用）：网卡上的，加 AWG 入口地址（AWG_PUBLIC_IP）和 Reality 入口地址
    （VLESS_PUBLIC_CLIENT_ADDRESS）。云主机在 NAT 后面时公网地址不在网卡上，靠后两个。返回（地址，警告）。"""
    warnings: list[str] = []
    text = ip_reader()
    if text is None:
        warnings.append("读不到本机网卡地址（ip -j address show），VPS 自己的地址这次只按状态文件挡。")
    addresses = {ipaddress.ip_network(item).network_address for item in addresses_from_ip_json(text)}
    for path, key in ((awg_state, "AWG_PUBLIC_IP"), (public_state, "VLESS_PUBLIC_CLIENT_ADDRESS")):
        try:
            address = ipaddress.ip_address(_state_value(path, key).strip("[]"))
        except ValueError:
            continue
        if not (address.is_loopback or address.is_unspecified):
            addresses.add(address)
    return _as_cidrs(addresses), warnings


def _state_value(path: Path, key: str, *, strict: bool = False) -> str:
    """状态文件（shell 赋值，只读不执行）里某个键的值；读不到、写得不对就是空的。"""
    try:
        lines = path.read_text(encoding="utf-8").splitlines()
    except (OSError, UnicodeDecodeError):
        return ""
    for raw in lines:
        name, separator, encoded = raw.strip().partition("=")
        if separator and name == key:
            try:
                parts = shlex.split(encoded, posix=True)
            except ValueError:
                if strict:
                    raise
                return ""
            if strict and len(parts) > 1:
                raise ValueError(f"{key} 格式无效")
            return parts[0] if len(parts) == 1 else ""
    return ""


def resolve_ipv4s(fqdn: str) -> tuple[list[str], str]:
    if not fqdn:
        return [], ""
    if os.environ.get("SERVER_KIT_TESTING") == "1" and "SERVER_KIT_DNS_IPV4S" in os.environ:
        raw = os.environ["SERVER_KIT_DNS_IPV4S"].split(",")
        error = os.environ.get("SERVER_KIT_DNS_ERROR", "")
    else:
        try:
            completed = subprocess.run(
                [os.environ.get("SERVER_KIT_GETENT_BIN", "/usr/bin/getent"), "ahostsv4", fqdn],
                check=False, capture_output=True, text=True, timeout=2,
            )
        except subprocess.TimeoutExpired:
            return [], "FQDN IPv4 解析超时（2 秒）。"
        except OSError as exc:
            return [], f"FQDN IPv4 解析失败：{exc}"
        if completed.returncode != 0:
            detail = completed.stderr.strip() or f"getent 退出码 {completed.returncode}"
            return [], f"FQDN IPv4 解析失败：{detail}"
        raw = [line.split()[0] for line in completed.stdout.splitlines() if line.split()]
        error = ""
    values: set[str] = set()
    for candidate in raw:
        try:
            address = ipaddress.ip_address(candidate.strip())
            if address.version == 4:
                values.add(str(address))
        except ValueError:
            continue
    return sorted(values, key=lambda value: int(ipaddress.ip_address(value))), error


def status(path: Path) -> dict[str, object]:
    try:
        fqdn = load(path, strict=True)
        config_error = ""
    except ValueError:
        fqdn = ""
        config_error = "稳定公网入口事实文件无效；当前按未配置处理。"
    try:
        detected = resolve_public_ipv4()
        current, current_error = detected.address, detected.warning
    except PublicIPv4Error as error:
        current, current_error = "", str(error)
    answers, dns_error = resolve_ipv4s(fqdn)

    diagnostics = [value for value in (config_error, current_error, dns_error) if value]
    matches = current in answers if fqdn and current and answers else None
    return {
        "schema_version": 1,
        "configured": bool(fqdn),
        "fqdn": fqdn,
        "current_ipv4": current,
        "dns_ipv4s": answers,
        "matches_current_ipv4": matches,
        "dns_ttl": None,
        "dns_ttl_status": "未知（Python 标准库解析接口不提供可靠 TTL）",
        "diagnostics": diagnostics,
        "recovery_hint": "DNS 缓存受 TTL 和递归解析器影响；变更 A 记录后等待解析一致并从外部验证入口。",
    }


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("operation", choices=("status", "set", "clear", "get", "aliases", "public-ipv4"))
    parser.add_argument("--config", type=Path)
    parser.add_argument("--fqdn", default="")
    parser.add_argument("--keep-previous", action="store_true",
                        help="原来的名字还解析到同一地址时留作别名（换名过渡期）")
    args = parser.parse_args(argv)
    if args.operation == "public-ipv4":
        try:
            detected = resolve_public_ipv4(config_path=args.config)
        except PublicIPv4Error as error:
            print(error, file=sys.stderr)
            return 1
        if detected.warning:
            print(detected.warning, file=sys.stderr)
        print(detected.address)
        return 0
    if args.config is None:
        parser.error("需要 --config")
    if args.operation == "set":
        fqdn = normalize_fqdn(args.fqdn)
        aliases = carried_aliases(args.config, fqdn) if args.keep_previous else []
        atomic_write(args.config, fqdn, aliases)
        result = {"schema_version": 1, "operation": "set", "fqdn": fqdn, "aliases": aliases}
    elif args.operation == "clear":
        try:
            args.config.unlink()
        except FileNotFoundError:
            pass
        else:
            directory = os.open(args.config.parent, os.O_RDONLY)
            try:
                os.fsync(directory)
            finally:
                os.close(directory)
        result = {"schema_version": 1, "operation": "clear", "fqdn": ""}
    elif args.operation == "get":
        print(load(args.config, strict=True))
        return 0
    elif args.operation == "aliases":
        for alias in load_aliases(args.config, strict=True):
            print(alias)
        return 0
    else:
        result = status(args.config)
    print(json.dumps(result, ensure_ascii=False, separators=(",", ":")))
    return 0


if __name__ == "__main__":
    try:
        raise SystemExit(main())
    except ValueError as error:
        raise SystemExit(str(error)) from error
