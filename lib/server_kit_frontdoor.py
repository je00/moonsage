#!/usr/bin/env python3
"""公网前门：公网只留 Reality 的 443，其余服务从它背后的本机 nginx 按路径分进去。

Reality 认不出的连接（探测、wstunnel、订阅下载）原样转给伪装目标；伪装目标就是这里管的 nginx：
只听 127.0.0.1、用本机域名的真证书、挂一个普通网站，按路径的形状把请求转给只在本机或 AWG 上听的服务，
其余一律回同一个 404。配置里只写路径的形状，不写任何令牌。设计见 docs/adr/0009-public-frontdoor.md。

按域名直通（passthrough）：别的子域名的 TLS 不在这里解开，nginx stream 按握手里的 SNI
原样转给 AWG 上的某台机器，证书和内容都在那台机器上。有直通时前门端口由 stream 接，网站挪到 site_port。
"""

from __future__ import annotations

import argparse
import hashlib
import ipaddress
import json
import os
import re
import secrets
import socket
import ssl
import subprocess
import sys
import tempfile
import threading
import time
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Callable

try:
    from .server_kit_publication_state import validate_file_port
except ImportError:
    from server_kit_publication_state import validate_file_port


SCHEMA_VERSION = 1
DEFAULT_LISTEN_PORT = 9443
DEFAULT_PUBLIC_PORT = 443
# 有按域名直通时网站挪到的本机端口（前门端口由 nginx stream 接）。
DEFAULT_SITE_PORT = 9444
LOOPBACK = "127.0.0.1"
# 只认这几个字段；别的字段（旧版或手写的）一律拒绝，免得以为生效了其实没有。
CONFIG_FIELDS = {"schema_version", "enabled", "fqdn", "listen_port", "public_port", "tls_cert", "tls_key", "exclusive",
                 "site_port", "passthrough", "site_root", "site_upstream"}
PASSTHROUGH_FIELDS = {"sni", "upstream"}
PASSTHROUGH_LIMIT = 16
# 直通那层按来源地址限并发连接；登录限速、封地址由后端自己做（它从 PROXY 头拿到真实地址）。
# 这里每条连接都算，包括 Reality 每次握手回源的短连接（网站那层只算正在处理请求的），一家人共用一个出口地址时
# 瞬间能有几十条，所以给得宽。
PASSTHROUGH_PEER_CONNECTIONS = 128
# stream 默认空闲 10 分钟就断：网站后面的 wstunnel 原来是 1 天，直通后端的长连接（websocket、SSE）也要留着。
PASSTHROUGH_IDLE_TIMEOUT = "1d"
# 网站那层按来源限“正在处理的请求”：普通请求（网页、订阅）每个来源 16 条。
SITE_PEER_CONNECTIONS = 16
# wstunnel 隧道是长连接，单独一个名额池：一家人共用一个出口地址，隧道客户端攒下的空闲隧道（2026-11-14 NAS 的
# wstunnel 留着 16 条不放）不能把同一个出口的订阅下载、网页挤掉，被挤时前门回的是统一 404，看着像订阅链接坏了。
TUNNEL_PEER_CONNECTIONS = 32
# 直通后端只能在这些私网里（AWG、局域网）；ipaddress 的 is_private 还算上了文档网段、回环之类，不用它。
PASSTHROUGH_NETWORKS = tuple(ipaddress.IPv4Network(item) for item in
                             ("10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16", "100.64.0.0/10"))
PASSTHROUGH_CHECK_TIMEOUT = 1.5
# 整组检查（DNS、后端）并发做、一共最多等这么久：getaddrinfo 没有超时，16 条串行可能超过管理代理读状态的 60 秒，
# 页面打不开、预览也做不了（连删直通都不行）。没等到的写成 unknown / None。
PASSTHROUGH_CHECKS_DEADLINE = 8.0
# Debian 把 nginx 的 stream 模块（含 ssl_preread、realip）拆成单独的包，装上后由这个文件加载。
STREAM_PACKAGE = "libnginx-mod-stream"
DNS_LABEL = r"[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?"
HOSTNAME_PATTERN = re.compile(rf"(?=.{{1,253}}$){DNS_LABEL}(?:\.{DNS_LABEL})+")
SITE_ORIGIN = re.compile(rf"(https?)://(\[[0-9a-f:.]+\]|{DNS_LABEL}(?:\.{DNS_LABEL})*\.?)(?::([0-9]{{1,5}}))?/?")
ACTOR_PATTERN = re.compile(r"^[A-Za-z0-9_@.+-]{1,150}$")
# 各服务的路径形状（与各自的令牌格式一致）：wstunnel 的路径密钥 32 位、订阅服务的令牌 64 位。
WSTUNNEL_PATH = r"^/[0-9a-f]{32}/"
SUBSCRIPTION_PATH = r"^/[0-9a-f]{64}/[^/]+$"
RESERVED_PATH = r"^/(?:[0-9a-f]{32}|[0-9a-f]{64})(?:/|$)"
# 后端没在答时 nginx 给的状态码；和“没有这个令牌”一样换成统一的 404。
UPSTREAM_DOWN = "500 502 503 504"
PROBE_TIMEOUT = 5.0
RELOAD_WAIT_SECONDS = 8.0
# 前门网站的内容随代码发布（management/frontdoor-site），configure/apply 时发布到网站目录，规则见 publish_site。
SITE_SOURCE = Path(__file__).resolve().parent.parent / "management" / "frontdoor-site"
SITE_MANIFEST_VERSION = 1
NOT_FOUND_PAGE = (
    "<html>\n<head><title>404 Not Found</title></head>\n<body>\n<center><h1>404 Not Found</h1></center>\n"
    "<hr><center>nginx</center>\n</body>\n</html>\n"
)
NGINX_DROPIN = (
    "# 由 server-kit 公网前门生成（lib/server_kit_frontdoor.py）：Reality 的伪装目标是这台 nginx，挂了要马上拉起。\n"
    "[Service]\nRestart=always\nRestartSec=2s\n"
)
RENEWAL_HOOK = (
    "#!/bin/sh\n"
    "# 由 server-kit 公网前门生成（lib/server_kit_frontdoor.py）：证书续期后让 nginx 换上新证书。\n"
    "if systemctl is-active --quiet nginx.service; then\n"
    "    systemctl reload nginx.service\n"
    "fi\n"
)
INDEX_PAGE = (
    "<!doctype html>\n<html lang=\"en\"><head><meta charset=\"utf-8\">"
    "<meta name=\"viewport\" content=\"width=device-width, initial-scale=1\"><title>{title}</title></head>\n"
    "<body style=\"font-family: system-ui, sans-serif; max-width: 40rem; margin: 4rem auto; padding: 0 1rem\">\n"
    "<h1>{title}</h1>\n<p>Nothing to see here yet.</p>\n</body></html>\n"
)
# 旧版只写过这一页占位的首页：认得出来就当是自己发布的，换成网站的首页。
LEGACY_INDEX = re.compile(re.escape(INDEX_PAGE).replace(re.escape("{title}"), "[^<]*"))


class FrontdoorError(RuntimeError):
    def __init__(self, message: str, code: str = "frontdoor_invalid") -> None:
        super().__init__(message)
        self.code = code


@dataclass(frozen=True)
class Paths:
    config: Path = Path("/etc/server-kit/frontdoor.json")
    site: Path = Path("/etc/nginx/conf.d/server-kit-frontdoor.conf")
    # stream 块只能写在 nginx 的最外层；Debian 的 nginx.conf 在最外层引入 modules-enabled/*.conf（按名字排序，
    # 排在 50-mod-stream.conf 加载模块之后），放这里不用改 nginx.conf。只在有按域名直通时存在。
    stream: Path = Path("/etc/nginx/modules-enabled/90-server-kit-frontdoor-stream.conf")
    stream_module: Path = Path("/etc/nginx/modules-enabled/50-mod-stream.conf")
    stream_module_library: Path = Path("/usr/lib/nginx/modules/ngx_stream_module.so")
    nginx_default_site: Path = Path("/etc/nginx/sites-enabled/default")
    # 网站放在 nginx（www-data）进得去的地方：/var/lib/server-kit 是 0700 root，worker 读不到页面，首页就成了 404。
    www: Path = Path("/var/www/server-kit-frontdoor")
    # 网站的文件从哪来，以及上次发布了哪些文件、各自的摘要（不放在网站目录里，免得被访问到）。
    site_source: Path = SITE_SOURCE
    site_manifest: Path = Path("/var/lib/server-kit/frontdoor-site.json")
    # nginx 挂了自动拉起：Reality 指着前门以后，每条 Reality 连接（包括救援通道）都要先连它。
    nginx_dropin: Path = Path("/etc/systemd/system/nginx.service.d/10-server-kit-frontdoor.conf")
    # certbot 续期后跑这里的钩子；nginx 不会自己重新读证书，续期后得 reload，不然到期后订阅客户端校验证书失败。
    renewal_hook: Path = Path("/etc/letsencrypt/renewal-hooks/deploy/server-kit-frontdoor")
    xray: Path = Path("/usr/local/etc/xray/config.json")
    wstunnel: Path = Path("/etc/server-kit/wstunnel.json")
    clash_service: Path = Path("/etc/secure-file-service/clash-config.json")

    @classmethod
    def from_env(cls, environ: dict[str, str] | None = None) -> "Paths":
        env = os.environ if environ is None else environ
        base = cls()
        values = {}
        for name, key in (
            ("config", "FRONTDOOR_CONFIG"),
            ("site", "FRONTDOOR_NGINX_SITE"),
            ("stream", "FRONTDOOR_NGINX_STREAM"),
            ("stream_module", "FRONTDOOR_NGINX_STREAM_MODULE"),
            ("stream_module_library", "FRONTDOOR_NGINX_STREAM_MODULE_LIBRARY"),
            ("nginx_default_site", "FRONTDOOR_NGINX_DEFAULT_SITE"),
            ("www", "FRONTDOOR_WWW"),
            ("site_source", "FRONTDOOR_SITE_SOURCE"),
            ("site_manifest", "FRONTDOOR_SITE_MANIFEST"),
            ("renewal_hook", "FRONTDOOR_RENEWAL_HOOK"),
            ("nginx_dropin", "FRONTDOOR_NGINX_DROPIN"),
            ("xray", "XRAY_CONFIG"),
            ("wstunnel", "WSTUNNEL_CONFIG"),
            ("clash_service", "CLASH_SERVICE_CONFIG"),
        ):
            values[name] = Path(env.get(key) or getattr(base, name))
        return cls(**values)


@dataclass
class Host:
    nginx: str = "/usr/sbin/nginx"
    systemctl: str = "/usr/bin/systemctl"
    ss: str = "/usr/bin/ss"
    apt_get: str = "/usr/bin/apt-get"
    dpkg_query: str = "/usr/bin/dpkg-query"
    security_manager: str = ""
    firewall_manager: str = ""
    runner: Callable[..., subprocess.CompletedProcess] = field(default=subprocess.run)
    sleep: Callable[[float], None] = field(default=time.sleep)
    clock: Callable[[], float] = field(default=time.monotonic)
    # 探测前门：(端口, 主机名, 路径) -> HTTP 状态码；测试里换成假的。
    fetch: Callable[[int, str, str], int] | None = None
    # 这个地址是不是本机的（直通后端不能是本机：AWG 服务端地址后面是管理网页）；测试里换成假的。
    local_address: Callable[[str], bool] | None = None
    # 直通的检查：域名解析到哪些 IPv4、后端连不连得上；测试里换成假的。
    resolver: Callable[[str], list[str] | None] | None = None
    connector: Callable[[str, int], bool] | None = None

    @classmethod
    def from_env(cls, environ: dict[str, str] | None = None) -> "Host":
        env = os.environ if environ is None else environ
        here = Path(__file__).resolve().parent.parent
        return cls(
            nginx=env.get("NGINX_BIN", "/usr/sbin/nginx"),
            systemctl=env.get("SYSTEMCTL_BIN", "/usr/bin/systemctl"),
            ss=env.get("SS_BIN", "/usr/bin/ss"),
            apt_get=env.get("APT_GET_BIN", "/usr/bin/apt-get"),
            dpkg_query=env.get("DPKG_QUERY_BIN", "/usr/bin/dpkg-query"),
            security_manager=env.get("SECURITY_MANAGER", str(here / "debian_security_manager.sh")),
            firewall_manager=env.get("FIREWALL_MANAGER", str(here / "debian_firewall_manager.sh")),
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
            suffix = f"（{detail[-1][:200]}）" if detail else ""
            raise FrontdoorError(f"{message}{suffix}", "frontdoor_host_failed")
        return completed

    def get(self, port: int, server_name: str, path: str) -> int:
        return (self.fetch or fetch_status)(port, server_name, path)

    def is_local(self, address: str) -> bool:
        return (self.local_address or is_local_address)(address)

    def resolve(self, name: str) -> list[str] | None:
        return (self.resolver or resolve_ipv4)(name)

    def reachable(self, address: str, port: int) -> bool:
        return (self.connector or tcp_reachable)(address, port)


# 解析器明确说“没有这个名字 / 没有 A 记录”的错误码；其余（超时、临时失败）是“这次没查出来”。
NO_RECORD_ERRORS = {code for code in (getattr(socket, "EAI_NONAME", None), getattr(socket, "EAI_NODATA", None))
                    if code is not None}


def resolve_ipv4(name: str) -> list[str] | None:
    """查 A 记录（CNAME 会跟到底）。没有记录是空列表，超时或临时失败为 None。"""
    try:
        return sorted({item[4][0] for item in socket.getaddrinfo(name, 443, socket.AF_INET, socket.SOCK_STREAM)})
    except socket.gaierror as error:
        return [] if error.errno in NO_RECORD_ERRORS else None
    except (OSError, UnicodeError):
        return None


def tcp_reachable(address: str, port: int) -> bool:
    """后端在不在答：建 TCP 连接，送一行 PROXY UNKNOWN（协议里“来源不明”的合法写法）就关，
    后端不会把它当成协议错误、去封 10.20.0.1（所有直通流量都从这个地址来）。"""
    try:
        with socket.create_connection((address, port), timeout=PASSTHROUGH_CHECK_TIMEOUT) as connection:
            connection.sendall(b"PROXY UNKNOWN\r\n")
            return True
    except OSError:
        return False


def is_local_address(address: str) -> bool:
    """能绑上就是本机接口上的地址。"""
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as probe_socket:
        try:
            probe_socket.bind((address, 0))
        except OSError:
            return False
    return True


def fetch_status(port: int, server_name: str, path: str, *, proxy_header: bool = True) -> int:
    """用本机域名握手并取回 HTTP 状态码。直连前门时先发 PROXY 协议头。"""
    context = ssl.create_default_context()
    # 只看前门答不答、按路径分得对不对；证书由 status 里单独核对（测试机上是自签的）。
    context.check_hostname = False
    context.verify_mode = ssl.CERT_NONE
    with socket.create_connection((LOOPBACK, port), timeout=PROBE_TIMEOUT) as raw:
        if proxy_header:
            raw.sendall(b"PROXY TCP4 127.0.0.1 127.0.0.1 1 %d\r\n" % port)
        with context.wrap_socket(raw, server_hostname=server_name) as tls:
            tls.sendall(
                f"GET {path} HTTP/1.1\r\nHost: {server_name}\r\nConnection: close\r\n\r\n".encode("ascii"),
            )
            with tls.makefile("rb") as response:
                head = response.readline(128).decode("latin-1")
    match = re.match(r"HTTP/1\.[01] (\d{3})", head)
    if not match:
        raise FrontdoorError("前门没有按 HTTP 应答。", "frontdoor_probe_failed")
    return int(match.group(1))


# ---------------------------------------------------------------- 事实

def _read_json(path: Path) -> Any:
    try:
        return json.loads(path.read_text(encoding="utf-8"))
    except FileNotFoundError:
        return None
    except (OSError, ValueError) as error:
        raise FrontdoorError(f"{path} 读不出来或不是 JSON。") from error


def _atomic_write(path: Path, text: str | bytes, mode: int = 0o644) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    fd, temp = tempfile.mkstemp(prefix=f".{path.name}.", dir=str(path.parent))
    try:
        with (os.fdopen(fd, "wb") if isinstance(text, bytes)
              else os.fdopen(fd, "w", encoding="utf-8", newline="\n")) as handle:
            handle.write(text)
        os.chmod(temp, mode)
        os.replace(temp, path)
    except BaseException:
        try:
            os.unlink(temp)
        except FileNotFoundError:
            pass
        raise


def _port(value: object, field_name: str, default: int, low: int) -> int:
    value = default if value is None else value
    if not isinstance(value, int) or isinstance(value, bool) or not low <= value <= 65535:
        raise FrontdoorError(f"{field_name} 必须是 {low}–65535 的整数。")
    return value


def _absolute_path(value: object, field: str) -> str:
    if not isinstance(value, str) or (value and (not value.startswith("/") or
            any(not char.isprintable() or char in '"\\$' for char in value))):
        raise FrontdoorError(f"{field} 必须是安全的绝对路径。")
    return value


def _site_origin(value: object) -> str:
    if value == "":
        return ""
    match = SITE_ORIGIN.fullmatch(value.lower()) if isinstance(value, str) and len(value) < 275 else None
    if not match:
        raise FrontdoorError("site_upstream 请填写 HTTP(S) 上游地址，可带端口。")
    scheme, host, port = match.groups()
    if host.startswith("["):
        try:
            host = f"[{ipaddress.IPv6Address(host[1:-1])}]"
        except ValueError as error:
            raise FrontdoorError("site_upstream 的 IPv6 地址无效。") from error
    if port:
        host += f":{_port(int(port), 'site_upstream 端口', 0, 1)}"
    return f"{scheme}://{host}"


def _passthrough(value: object, fqdn: str) -> list[dict[str, str]]:
    """按域名直通的条目：{sni, upstream}。后端只能是私网地址（AWG 上的机器），不能是本机回环——
    不然从公网按 SNI 就能直通到只在本机听的服务（管理网页之类）。"""
    if value is None:
        return []
    if not isinstance(value, list) or len(value) > PASSTHROUGH_LIMIT:
        raise FrontdoorError(f"passthrough 必须是列表，最多 {PASSTHROUGH_LIMIT} 条。")
    entries: list[dict[str, str]] = []
    for item in value:
        if not isinstance(item, dict) or set(item) - PASSTHROUGH_FIELDS:
            raise FrontdoorError("直通条目只认 sni、upstream 两个字段。")
        sni, upstream = item.get("sni"), item.get("upstream")
        if not isinstance(sni, str) or not isinstance(upstream, str):
            raise FrontdoorError("直通条目的 sni、upstream 必须是字符串。")
        sni = sni.strip().rstrip(".").lower()
        # fullmatch：match 的 $ 放过结尾的换行，"前门域名\n." 会绕过下面“不能是前门自己的域名”
        if not HOSTNAME_PATTERN.fullmatch(sni):
            raise FrontdoorError(f"直通域名格式不正确：{sni}。")
        if sni == fqdn:
            raise FrontdoorError("直通域名不能是前门自己的域名。")
        if any(entry["sni"] == sni for entry in entries):
            raise FrontdoorError(f"直通域名重复：{sni}。")
        host, _, port = upstream.strip().rpartition(":")
        try:
            address = ipaddress.IPv4Address(host)
            port_number = int(port, 10) if port.isdigit() else 0
        except ValueError:
            address, port_number = None, 0
        if (address is None or not 1 <= port_number <= 65535
                or not any(address in network for network in PASSTHROUGH_NETWORKS)):
            raise FrontdoorError(f"直通后端必须是“私网 IPv4:端口”（不能是本机回环）：{upstream}。")
        entries.append({"sni": sni, "upstream": f"{address}:{port_number}"})
    return sorted(entries, key=lambda entry: entry["sni"])


def normalize_config(value: object | None) -> dict[str, Any]:
    if value is None:
        value = {}
    if not isinstance(value, dict):
        raise FrontdoorError("前门配置必须是对象。")
    unknown = set(value) - CONFIG_FIELDS
    if unknown:
        raise FrontdoorError(f"前门配置里有不认识的字段：{', '.join(sorted(unknown))}。")
    enabled = value.get("enabled", False)
    exclusive = value.get("exclusive", False)
    if not isinstance(enabled, bool) or not isinstance(exclusive, bool):
        raise FrontdoorError("enabled、exclusive 必须是布尔值。")
    if exclusive and not enabled:
        raise FrontdoorError("前门没启用时不能设“只走前门”。")
    fqdn = value.get("fqdn", "")
    if not isinstance(fqdn, str):
        raise FrontdoorError("域名必须是字符串。")
    fqdn = fqdn.strip().rstrip(".").lower()
    if fqdn and not HOSTNAME_PATTERN.fullmatch(fqdn):
        raise FrontdoorError("域名格式不正确。")
    if enabled and not fqdn:
        raise FrontdoorError("启用前门需要本机域名（证书签的那个名字）。")
    config = {
        "schema_version": SCHEMA_VERSION,
        "enabled": enabled,
        "fqdn": fqdn,
        # 前门只听本机，端口不对公网；1024 以下留给系统服务。
        "listen_port": _port(value.get("listen_port"), "listen_port", DEFAULT_LISTEN_PORT, 1024),
        # 客户端连的端口（Reality 在听的那个），只用来拼地址。
        "public_port": _port(value.get("public_port"), "public_port", DEFAULT_PUBLIC_PORT, 1),
        "tls_cert": "",
        "tls_key": "",
        # 只走前门：订阅下载不再对公网放行（各组件按这个字段收敛）。
        "exclusive": exclusive,
        # 有按域名直通时网站挪到这个本机端口，前门端口由 nginx stream 接。
        "site_port": _port(value.get("site_port"), "site_port", DEFAULT_SITE_PORT, 1024),
        "passthrough": _passthrough(value.get("passthrough"), fqdn),
    }
    if config["site_port"] == config["listen_port"]:
        raise FrontdoorError("site_port 不能和 listen_port 相同。")
    for key in ("tls_cert", "tls_key"):
        config[key] = _absolute_path(value.get(key, ""), key)
    site_root = _absolute_path(value.get("site_root", ""), "site_root")
    site_upstream = _site_origin(value.get("site_upstream", ""))
    if site_root:
        if site_upstream:
            raise FrontdoorError("site_root 和 site_upstream 只能选一种。")
        if Path(site_root) == Path("/") or ".." in Path(site_root).parts:
            raise FrontdoorError("site_root 必须指向独立的网站目录。")
        config["site_root"] = site_root
    if site_upstream:
        config["site_upstream"] = site_upstream
    return config


def load_config(paths: Paths) -> dict[str, Any]:
    return normalize_config(_read_json(paths.config))


def config_text(config: dict[str, Any]) -> str:
    # 没有直通、网站端口是默认值时不写这两个字段：文件和旧版一样，旧版代码（回滚后）照样读得懂。
    stored = dict(config)
    if not stored["passthrough"]:
        del stored["passthrough"]
    if stored["site_port"] == DEFAULT_SITE_PORT:
        del stored["site_port"]
    return json.dumps(stored, ensure_ascii=False, indent=2, sort_keys=True) + "\n"


def site_listen_port(config: dict[str, Any]) -> int:
    """网站实际听的本机端口：有直通时是 site_port（前门端口归 stream），否则就是前门端口。"""
    return config["site_port"] if config["passthrough"] else config["listen_port"]


def revision_of(config: dict[str, Any]) -> str:
    return hashlib.sha256(json.dumps(config, sort_keys=True).encode("utf-8")).hexdigest()


def cert_paths(config: dict[str, Any]) -> tuple[Path, Path]:
    live = Path("/etc/letsencrypt/live") / config["fqdn"]
    return (
        Path(config["tls_cert"] or live / "fullchain.pem"),
        Path(config["tls_key"] or live / "privkey.pem"),
    )


def public_endpoint(config_path: Path = Paths.config) -> tuple[str, int] | None:
    """别的组件拼客户端地址用：前门启用时返回（域名, 公网端口），否则 None。读不出来也当没启用。"""
    try:
        config = normalize_config(_read_json(config_path))
    except FrontdoorError:
        return None
    return (config["fqdn"], config["public_port"]) if config["enabled"] else None


def public_base(address: str, port: int, config_path: Path | None = None) -> str:
    """给手机、订阅客户端的地址前缀（不带结尾斜杠）。

    前门启用时一律走它（本机域名、Reality 的端口，443 不写），这样服务自己的端口不必对公网开；否则照旧是服务自己的地址和端口。
    没给事实文件时按 FRONTDOOR_CONFIG（测试里指到临时文件），再退回默认位置。
    """
    endpoint = public_endpoint(config_path or Paths.from_env().config)
    host, port = endpoint if endpoint is not None else (address, port)
    return f"https://{host}" + ("" if port == 443 else f":{port}")


# ---------------------------------------------------------------- 路径分流

def _enabled_port(path: Path, key: str = "listen_port") -> int | None:
    try:
        document = _read_json(path)
    except FrontdoorError:
        return None
    if not isinstance(document, dict) or document.get("enabled") is not True:
        return None
    port = document.get(key)
    return port if isinstance(port, int) and not isinstance(port, bool) and 1 <= port <= 65535 else None


def _service_port(path: Path) -> int | None:
    """离线发布没有公网文件服务。"""
    try:
        document = _read_json(path)
    except FrontdoorError:
        return None
    if not isinstance(document, dict) or document.get("publication_mode") == "offline":
        return None
    port = document.get("port")
    try:
        return validate_file_port(port) if type(port) is int else None
    except ValueError:
        return None


def routes(paths: Paths) -> list[dict[str, Any]]:
    """前门后面有哪些服务：按各自的事实配置算，没启用的不分流（请求落到 404）。"""
    found: list[dict[str, Any]] = []
    wstunnel_port = _enabled_port(paths.wstunnel)
    if wstunnel_port is not None:
        try:
            tls = bool((_read_json(paths.wstunnel) or {}).get("tls_enabled"))
        except FrontdoorError:
            tls = False
        found.append({"id": "wstunnel", "label": "wstunnel 隧道", "pattern": WSTUNNEL_PATH,
                      "upstream": f"{'https' if tls else 'http'}://{LOOPBACK}:{wstunnel_port}"})
    clash_port = _service_port(paths.clash_service)
    if clash_port is not None:
        found.append({"id": "subscription", "label": "订阅", "pattern": SUBSCRIPTION_PATH,
                      "upstream": f"https://{LOOPBACK}:{clash_port}"})
    return found


def _proxy_common(upstream: str) -> list[str]:
    lines = [
        f"        proxy_pass {upstream};",
        "        proxy_set_header Host $host;",
        "        proxy_set_header X-Real-IP $remote_addr;",
        "        proxy_set_header X-Forwarded-For $remote_addr;",
        "        proxy_set_header X-Forwarded-Proto https;",
    ]
    if upstream.startswith("https://"):
        # 后端只在本机听、证书签的是公网域名：本机这一跳不核对证书。
        lines += ["        proxy_ssl_verify off;", "        proxy_ssl_server_name off;"]
    return lines


def _site_location(config: dict[str, Any]) -> list[str]:
    upstream = config.get("site_upstream")
    if not upstream:
        root = config.get("site_root")
        return ([f'        root "{root}";'] if root else []) + [
            "        disable_symlinks on;",
            "        try_files $uri $uri/ =404;",
        ]
    # 带结尾斜杠以转发规范化后的路径，禁止上游发起内部跳转。
    lines = [
        f"        proxy_pass {upstream}/;",
        '        proxy_set_header Referer "";',
        "        proxy_ignore_headers X-Accel-Redirect;",
        "        proxy_hide_header X-MoonSage-Profile-MAC;",
    ]
    if upstream.startswith("https://"):
        lines += [
            "        proxy_ssl_server_name on;",
            "        proxy_ssl_verify on;",
            "        proxy_ssl_verify_depth 4;",
            "        proxy_ssl_trusted_certificate /etc/ssl/certs/ca-certificates.crt;",
        ]
    return lines


def render_site(config: dict[str, Any], paths: Paths) -> str:
    cert, key = cert_paths(config)
    port = site_listen_port(config)
    lines = [
        "# 此文件由 server-kit 公网前门生成，请勿直接修改（lib/server_kit_frontdoor.py）。",
        "# Reality 认不出的连接转到这里；只听本机，带 PROXY 协议头，里面是客户端的真实地址。",
        "limit_conn_zone $binary_remote_addr zone=server_kit_frontdoor_peer:1m;",
        "limit_conn_zone $binary_remote_addr zone=server_kit_frontdoor_tunnel_peer:1m;",
        "",
        "server {",
        f"    listen {LOOPBACK}:{port} ssl proxy_protocol default_server;",
        f"    server_name {config['fqdn']};",
        f'    ssl_certificate "{cert}";',
        f'    ssl_certificate_key "{key}";',
        "    ssl_protocols TLSv1.2 TLSv1.3;",
        "    ssl_session_cache shared:server_kit_frontdoor:1m;",
        f"    set_real_ip_from {LOOPBACK};",
        "    real_ip_header proxy_protocol;",
        "    server_tokens off;",
        # 跳转（/about → /about/）只给路径：不然 Location 里是 https://域名:9443/…，从外面看得出背后的端口。
        "    absolute_redirect off;",
        "    charset utf-8;",
        # 不记访问日志：前门后面是订阅和隧道，不留来访者的地址。
        "    access_log off;",
        # 错误日志也不记：后端没在答、限流时 nginx 会把整条请求（带着令牌、隧道路径密钥）和来访者地址写进去。
        "    error_log /dev/null crit;",
        f'    root "{_absolute_path(str(paths.www), "www")}";',
        "    index index.html;",
        f"    limit_conn server_kit_frontdoor_peer {SITE_PEER_CONNECTIONS};",
        "    client_max_body_size 1m;",
        # 认不出的、出错的，一律是同一个 404 页（后端说“没有这个令牌”时也一样），从外面分不出后面有什么。
        "    error_page 400 401 403 404 405 500 502 503 504 =404 /404.html;",
        "",
        "    location = /404.html {",
        "        internal;",
        "        disable_symlinks on;",
        "    }",
        "",
        "    location / {",
        *_site_location(config),
        "    }",
    ]
    for route in routes(paths):
        lines += ["", f"    # {route['label']}", f"    location ~ \"{route['pattern']}\" {{"]
        if route["id"] == "wstunnel":
            lines += _proxy_common(route["upstream"]) + [
                "        proxy_http_version 1.1;",
                "        proxy_set_header Upgrade $http_upgrade;",
                "        proxy_set_header Connection \"upgrade\";",
                "        proxy_buffering off;",
                # 隧道是长连接，里面跑着 AWG；不能按普通请求的超时断。
                "        proxy_read_timeout 1d;",
                "        proxy_send_timeout 1d;",
                # 本层写了 limit_conn，外层按 server_kit_frontdoor_peer 的那条就不再算到隧道头上：隧道只占自己的名额。
                f"        limit_conn server_kit_frontdoor_tunnel_peer {TUNNEL_PEER_CONNECTIONS};",
                "        proxy_intercept_errors on;",
            ]
        else:
            lines += _proxy_common(route["upstream"]) + [
                "        proxy_pass_header X-MoonSage-Profile-MAC;",
                "        proxy_intercept_errors on;",
                # 本层的 error_page 会盖掉外层的：后端没在答（502 之类）也得写上，不然从外面看得出这里有个服务。
                f"        error_page {UPSTREAM_DOWN} =404 /404.html;",
                "        error_page 404 =404 /404.html;",
            ]
        lines.append("    }")
    lines += ["", f'    location ~* "{RESERVED_PATH}" {{ return 404; }}']
    if not config.get("site_upstream"):
        lines.append('    location ~ "(?:^|/)[.]" { return 404; }')
    lines.append("}")
    return "\n".join(lines) + "\n"


def render_stream(config: dict[str, Any]) -> str:
    """按域名直通：前门端口由 stream 接，读出握手里的 SNI，列出来的域名原样转给后端，其余（含没有 SNI 的）交给网站。

    Reality 转来的连接带 PROXY 协议头；realip 把来源换成头里的真实地址，转出去时再带一个 PROXY 头（v1），
    网站和直通后端都从它拿到客户端的真实地址。TLS 不在这里解开，证书和内容都在后端。
    """
    lines = [
        "# 此文件由 server-kit 公网前门生成，请勿直接修改（lib/server_kit_frontdoor.py）。",
        "# 按域名直通：放在 modules-enabled 里，是因为 stream 块只能写在 nginx 的最外层。",
        "stream {",
        "    limit_conn_zone $binary_remote_addr zone=server_kit_frontdoor_stream_peer:1m;",
        "",
        "    map $ssl_preread_server_name $server_kit_frontdoor_upstream {",
    ]
    lines += [f"        {entry['sni']} {entry['upstream']};" for entry in config["passthrough"]]
    lines += [
        f"        default {LOOPBACK}:{config['site_port']};",
        "    }",
        "",
        "    server {",
        f"        listen {LOOPBACK}:{config['listen_port']} proxy_protocol;",
        f"        set_real_ip_from {LOOPBACK};",
        "        ssl_preread on;",
        "        preread_timeout 10s;",
        "        proxy_pass $server_kit_frontdoor_upstream;",
        "        proxy_protocol on;",
        "        proxy_connect_timeout 5s;",
        f"        proxy_timeout {PASSTHROUGH_IDLE_TIMEOUT};",
        f"        limit_conn server_kit_frontdoor_stream_peer {PASSTHROUGH_PEER_CONNECTIONS};",
        # 和网站一样不留来访者的地址。
        "        access_log off;",
        "        error_log /dev/null crit;",
        "    }",
        "}",
    ]
    return "\n".join(lines) + "\n"


# ---------------------------------------------------------------- 网站内容

def _digest(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def site_bundle(source: Path) -> dict[str, bytes]:
    """随代码发布的网站文件：相对路径 -> 内容。点开头的文件和目录不算（不发布到网站上）。"""
    found = {}
    for folder, directories, files in os.walk(source):
        directories[:] = sorted(name for name in directories if not name.startswith("."))
        for name in sorted(files):
            path = Path(folder) / name
            if not name.startswith(".") and not path.is_symlink():
                found[path.relative_to(source).as_posix()] = path.read_bytes()
    return found


def _site_manifest(paths: Paths) -> dict[str, str]:
    try:
        document = _read_json(paths.site_manifest)
    except FrontdoorError:
        document = None
    files = document.get("files") if isinstance(document, dict) else None
    if not isinstance(files, dict):
        return {}
    # 只认网站目录里面的相对路径：清单是 root 自己写的，但删文件时照它删，多防一层。
    return {name: digest for name, digest in files.items() if isinstance(name, str) and isinstance(digest, str)
            and name and not name.startswith("/") and ".." not in Path(name).parts}


def _site_target(paths: Paths, name: str) -> Path | None:
    folder = paths.www
    if folder.is_symlink():
        return None
    for part in Path(name).parts[:-1]:
        folder = folder / part
        # 路径上有一段被换成了文件或符号链接：归本机管，不往里写。
        if folder.is_symlink() or (folder.exists() and not folder.is_dir()):
            return None
    target = paths.www / name
    return target if not target.is_symlink() else None


def _classify(paths: Paths, name: str, content: bytes, manifest: dict[str, str]) -> str:
    """用文件内容和发布清单区分当前模板、缺失文件、旧模板与本机文件。"""
    target = _site_target(paths, name)
    if target is None:
        return "local"
    if not target.exists():
        return "missing"
    if not target.is_file():
        return "local"
    existing = target.read_bytes()
    if existing == content:
        return "current"
    if manifest.get(name) == _digest(existing):
        return "ours"
    if name == "index.html" and LEGACY_INDEX.fullmatch(existing.decode("utf-8", "replace")):
        return "ours"
    return "local"


def site_state(paths: Paths) -> dict[str, Any]:
    """网站目录和随代码发布的内容对得上多少：outdated 是该更新还没更新的（apply 一下），local 是本机改过、发布时不动的。"""
    bundle = site_bundle(paths.site_source)
    manifest = _site_manifest(paths)
    kinds = {name: _classify(paths, name, content, manifest) for name, content in bundle.items()}
    return {
        "files": len(bundle),
        "current": sum(1 for kind in kinds.values() if kind == "current"),
        "outdated": [name for name, kind in kinds.items() if kind in {"missing", "ours"}],
        "local": [name for name, kind in kinds.items() if kind == "local"],
    }


def publish_site(paths: Paths) -> dict[str, list[str]]:
    """把随代码发布的网站文件发布到网站目录。

    规则：没有的写上；上次是我们发布的、没被改过的换成新版；本机改过的、本机自己加的一概不动（改过的从此归本机管）。
    新版里去掉的文件，没被改过就删掉。随代码发布的内容找不到时什么也不做（ensure_pages 会补一页最简单的首页）。
    """
    bundle = site_bundle(paths.site_source)
    result: dict[str, list[str]] = {"written": [], "kept": [], "removed": []}
    if not bundle:
        return result
    manifest = _site_manifest(paths)
    published: dict[str, str] = {}
    for name, content in bundle.items():
        kind = _classify(paths, name, content, manifest)
        if kind == "local":
            result["kept"].append(name)
            continue
        if kind != "current":
            target = paths.www / name
            for directory in reversed(Path(name).parents):
                folder = paths.www / directory
                folder.mkdir(exist_ok=True)
                os.chmod(folder, 0o755)
            _atomic_write(target, content, 0o644)
            result["written"].append(name)
        published[name] = _digest(content)
    for name in sorted(set(manifest) - set(bundle)):
        target = _site_target(paths, name)
        if target is None or not target.is_file() or _digest(target.read_bytes()) != manifest[name]:
            continue
        target.unlink()
        result["removed"].append(name)
        # 删完空了的目录一并去掉（网站目录本身留着）。
        for directory in Path(name).parents:
            folder = paths.www / directory
            if folder == paths.www or any(folder.iterdir()):
                break
            folder.rmdir()
    _atomic_write(paths.site_manifest, json.dumps(
        {"schema_version": SITE_MANIFEST_VERSION, "files": published}, indent=2, sort_keys=True) + "\n", 0o600)
    return result


# ---------------------------------------------------------------- 主机状态

def nginx_installed(host: Host) -> bool:
    return host.run([host.nginx, "-v"], timeout=10).returncode == 0


def stream_module_loaded(paths: Paths) -> bool:
    return paths.stream_module.exists()


def stream_module_has_realip(paths: Paths) -> bool:
    try:
        return b"set_real_ip_from\0" in paths.stream_module_library.read_bytes()
    except OSError:
        return False


def service_active(host: Host) -> bool:
    return host.run([host.systemctl, "is-active", "--quiet", "nginx.service"], timeout=10).returncode == 0


def _tcp_listeners(host: Host) -> list[tuple[str, bool]]:
    """在听的 TCP 地址（“地址:端口”, 是不是 nginx）。"""
    completed = host.run([host.ss, "-Hltnp"], timeout=10)
    if completed.returncode != 0:
        return []
    return [(parts[3], '"nginx"' in line) for line in completed.stdout.splitlines()
            if len(parts := line.split()) >= 4]


def nginx_listeners(host: Host) -> list[str]:
    """nginx 在听的地址（“地址:端口”）。"""
    return sorted({address for address, nginx in _tcp_listeners(host) if nginx})


def port_taken_by_others(host: Host, port: int) -> list[str]:
    """别的程序已经在听这个端口（本机或任意地址上）：nginx 新配置会绑不上，reload 静悄悄地失败。"""
    return sorted({address for address, nginx in _tcp_listeners(host)
                   if not nginx and address.rsplit(":", 1)[-1] == str(port)})


def public_listeners(listeners: list[str]) -> list[str]:
    """不在本机回环上的 nginx 监听：前门只该听本机，有这种说明别处的站点配置开了公网口。"""
    return [item for item in listeners if not (item.startswith("127.") or item.startswith("[::1]"))]


def reality_targets(paths: Paths) -> list[str]:
    """xray 配置里各 Reality 入口的伪装目标。"""
    try:
        document = _read_json(paths.xray)
    except FrontdoorError:
        return []
    found = []
    for inbound in (document or {}).get("inbounds", []) if isinstance(document, dict) else []:
        stream = inbound.get("streamSettings") if isinstance(inbound, dict) else None
        reality = stream.get("realitySettings") if isinstance(stream, dict) else None
        if isinstance(reality, dict):
            target = reality.get("target") or reality.get("dest")
            if isinstance(target, str):
                found.append(target)
    return found


def wstunnel_behind_frontdoor(paths: Paths) -> bool:
    try:
        document = _read_json(paths.wstunnel)
    except FrontdoorError:
        return False
    return isinstance(document, dict) and document.get("enabled") is True and document.get("listen_host") == LOOPBACK


def reality_server_names(paths: Paths) -> set[str]:
    """各 Reality 入口认的域名：这些名字的连接是代理本身，不能直通给别人。"""
    try:
        document = _read_json(paths.xray)
    except FrontdoorError:
        return set()
    names: set[str] = set()
    for inbound in (document or {}).get("inbounds", []) if isinstance(document, dict) else []:
        stream = inbound.get("streamSettings") if isinstance(inbound, dict) else None
        reality = stream.get("realitySettings") if isinstance(stream, dict) else None
        if isinstance(reality, dict) and isinstance(reality.get("serverNames"), list):
            names |= {str(name).lower() for name in reality["serverNames"]}
    return names


def reality_uses(paths: Paths, port: int) -> bool:
    return f"{LOOPBACK}:{port}" in reality_targets(paths)


def probe(host: Host, config: dict[str, Any], port: int | None = None) -> dict[str, Any]:
    """自带首页须返回 200，自定义网站可用 2xx 或 3xx。未知的令牌路径须返回 404。

    默认连前门端口（有直通时经 stream 再到网站）；port 给网站端口时直接问网站。
    """
    port = config["listen_port"] if port is None else port
    result = {"ok": False, "index": 0, "unknown": 0, "error": ""}
    try:
        result["index"] = host.get(port, config["fqdn"], "/")
        result["unknown"] = host.get(port, config["fqdn"], f"/{secrets.token_hex(32)}/x")
    except (OSError, ssl.SSLError, FrontdoorError) as error:
        result["error"] = str(error)[:200]
        return result
    index = result["index"]
    index_ok = 200 <= index < 400 if config.get("site_upstream") else index == 200
    result["ok"] = index_ok and result["unknown"] == 404
    return result


def passthrough_checks(config: dict[str, Any], host: Host) -> list[dict[str, Any]]:
    """每条直通：后端连不连得上；域名是不是和前门域名解析到同一个地址（DNS 里该是指向前门域名的 CNAME）。

    dns：ok（和前门一样）、other（解析到了别处）、missing（确实没有记录）、unknown（这次没查出来：超时、临时失败，或前门域名自己查不到没法比）。
    """
    if not config["passthrough"]:
        return []
    results: dict[tuple[str, str], Any] = {}

    def run(key: tuple[str, str], call: Callable[[], Any]) -> None:
        try:
            results[key] = call()
        except Exception:  # noqa: BLE001 - 检查失败只是“没测出来”，不能让整个状态读不出来
            results[key] = None

    jobs = [(("dns", config["fqdn"]), lambda: host.resolve(config["fqdn"]))]
    for entry in config["passthrough"]:
        address, _, port = entry["upstream"].rpartition(":")
        jobs.append((("dns", entry["sni"]), lambda name=entry["sni"]: host.resolve(name)))
        jobs.append((("tcp", entry["upstream"]), lambda a=address, p=int(port): host.reachable(a, p)))
    threads = [threading.Thread(target=run, args=job, daemon=True) for job in jobs]
    for thread in threads:
        thread.start()
    # 用真时钟：join 等的是真秒数
    deadline = time.monotonic() + PASSTHROUGH_CHECKS_DEADLINE
    for thread in threads:
        thread.join(max(0.0, deadline - time.monotonic()))
    frontdoor = results.get(("dns", config["fqdn"]))
    checks = []
    for entry in config["passthrough"]:
        addresses = results.get(("dns", entry["sni"]))
        if addresses is None or frontdoor is None:
            dns = "unknown" if addresses is None or addresses else "missing"
        elif not addresses:
            dns = "missing"
        elif not frontdoor:
            dns = "unknown"
        else:
            dns = "ok" if set(addresses) <= set(frontdoor) else "other"
        checks.append({"sni": entry["sni"], "upstream": entry["upstream"],
                       "reachable": results.get(("tcp", entry["upstream"])), "dns": dns,
                       "addresses": addresses or [], "frontdoor_addresses": sorted(frontdoor or [])})
    return checks


def build_status(paths: Paths, host: Host) -> dict[str, Any]:
    try:
        config = load_config(paths)
        error = ""
    except FrontdoorError as failure:
        config = normalize_config(None)
        error = str(failure)
    installed = nginx_installed(host)
    active = installed and service_active(host)
    listeners = nginx_listeners(host) if active else []
    cert, key = cert_paths(config) if config["fqdn"] else (None, None)
    return {
        "schema_version": 1,
        "error": error,
        "revision": revision_of(config),
        "config": config,
        "nginx_installed": installed,
        "nginx_active": active,
        "listening": f"{LOOPBACK}:{config['listen_port']}" in listeners,
        # 有按域名直通时网站在 site_port 上；没有时和前门端口是同一个
        "site_listening": f"{LOOPBACK}:{site_listen_port(config)}" in listeners,
        "stream_module": stream_module_loaded(paths),
        "public_listeners": public_listeners(listeners),
        "cert_present": bool(cert and cert.is_file() and key and key.is_file()),
        "routes": [{"id": item["id"], "label": item["label"]} for item in routes(paths)],
        "site": site_state(paths),
        "reality_targets": reality_targets(paths),
        "reality_uses_frontdoor": reality_uses(paths, config["listen_port"]),
        "probe": probe(host, config) if config["enabled"] and active else {"ok": False},
        "passthrough_checks": passthrough_checks(config, host) if config["enabled"] else [],
        "network_writes": os.environ.get("SERVER_KIT_NETWORK_WRITES") == "1",
    }


# ---------------------------------------------------------------- 变更

@dataclass
class Snapshot:
    """变更前各文件的原文（不在的记成 None），失败时照它放回去。"""

    files: dict[Path, bytes | None]

    @classmethod
    def take(cls, targets: list[Path]) -> "Snapshot":
        files: dict[Path, bytes | None] = {}
        for path in targets:
            try:
                files[path] = path.read_bytes() if not path.is_symlink() else ("->" + os.readlink(path)).encode()
            except FileNotFoundError:
                files[path] = None
        return cls(files)

    def restore(self) -> None:
        for path, content in self.files.items():
            if path.is_symlink() or path.exists():
                path.unlink()
            if content is None:
                continue
            if content.startswith(b"->"):
                path.parent.mkdir(parents=True, exist_ok=True)
                os.symlink(content[2:].decode(), path)
            else:
                path.parent.mkdir(parents=True, exist_ok=True)
                path.write_bytes(content)


class Applier:
    def __init__(self, paths: Paths, host: Host) -> None:
        self.paths = paths
        self.host = host

    def ensure_nginx(self) -> None:
        if nginx_installed(self.host):
            return
        environment = {**os.environ, "DEBIAN_FRONTEND": "noninteractive"}
        self.host.must([self.host.apt_get, "update"], "apt-get update 失败", timeout=600, env=environment)
        self.host.must([self.host.apt_get, "install", "-y", "--no-install-recommends", "nginx"],
                       "安装 nginx 失败", timeout=900, env=environment)

    def ensure_stream_module(self) -> None:
        """装和在跑的 nginx 同一版本的 stream 模块：模块包要求 nginx 版本完全一致，不钉住版本的话 apt 会顺手
        把 nginx 升级、重启，Reality 每条连接都要经过它。先不更新软件源直接装，装不上再更新后重试同一版本。"""
        if stream_module_loaded(self.paths):
            return
        version = self.host.must([self.host.dpkg_query, "-W", "-f=${Version}", "nginx"],
                                 "读不出 nginx 的软件包版本", timeout=30).stdout.strip()
        if not re.fullmatch(r"[A-Za-z0-9.+~:-]+", version):
            raise FrontdoorError("nginx 的软件包版本不对劲。", "frontdoor_host_failed")
        environment = {**os.environ, "DEBIAN_FRONTEND": "noninteractive"}
        install = [self.host.apt_get, "install", "-y", "--no-install-recommends", f"{STREAM_PACKAGE}={version}"]
        if self.host.run(install, timeout=900, env=environment).returncode != 0:
            self.host.must([self.host.apt_get, "update"], "apt-get update 失败", timeout=600, env=environment)
            self.host.must(install, f"安装 {STREAM_PACKAGE}={version} 失败", timeout=900, env=environment)
        if not stream_module_loaded(self.paths):
            raise FrontdoorError(f"装了 {STREAM_PACKAGE}，但 {self.paths.stream_module} 不在。", "frontdoor_host_failed")

    def ensure_pages(self, config: dict[str, Any]) -> None:
        """404 页由前门统一提供，首页随所选站点提供。"""
        if self.paths.www.is_symlink():
            raise FrontdoorError("默认网站目录不能是符号链接。")
        self.paths.www.mkdir(parents=True, exist_ok=True)
        for directory in (self.paths.www, self.paths.www.parent):
            os.chmod(directory, 0o755)
        pages = {"404.html": NOT_FOUND_PAGE}
        if not config.get("site_root") and not config.get("site_upstream"):
            publish_site(self.paths)
            pages["index.html"] = INDEX_PAGE.format(title=config["fqdn"])
        for name, text in pages.items():
            if not (self.paths.www / name).exists():
                _atomic_write(self.paths.www / name, text, 0o644)

    def sync_nginx_dropin(self, wanted: bool) -> None:
        present = self.paths.nginx_dropin.is_file()
        if wanted and not present:
            _atomic_write(self.paths.nginx_dropin, NGINX_DROPIN, 0o644)
        elif not wanted and present:
            self.paths.nginx_dropin.unlink()
        else:
            return
        self.host.must([self.host.systemctl, "daemon-reload"], "systemd 重新加载失败", timeout=60)

    def sync_renewal_hook(self, config: dict[str, Any]) -> None:
        """证书归 certbot 管（在 /etc/letsencrypt 下）时装续期钩子，否则（或停用时）去掉。"""
        cert, _key = cert_paths(config) if config["enabled"] else (None, None)
        if cert is not None and str(cert).startswith("/etc/letsencrypt/") and self.paths.renewal_hook.parent.is_dir():
            _atomic_write(self.paths.renewal_hook, RENEWAL_HOOK, 0o755)
        elif self.paths.renewal_hook.exists():
            self.paths.renewal_hook.unlink()

    def _reload(self) -> None:
        self.host.must([self.host.nginx, "-t", "-q"], "nginx 配置检查没通过")
        self.host.must([self.host.systemctl, "enable", "nginx.service"], "启用 nginx 失败", timeout=60)
        if service_active(self.host):
            self.host.must([self.host.systemctl, "reload", "nginx.service"], "nginx 重新加载失败", timeout=60)
        else:
            self.host.must([self.host.systemctl, "start", "nginx.service"], "启动 nginx 失败", timeout=60)

    def _wait_probe(self, config: dict[str, Any]) -> dict[str, Any]:
        """reload 是异步的：新的 worker 起来之前旧的还在答，等到探测通过或超时。

        有没有直通会改变网站听的端口：先等 nginx 的监听变成新配置的样子（网站端口在听 / 不在听），
        不然答话的可能还是旧 worker——新配置绑不上端口时 reload 静悄悄地失败，旧的照样答 200。
        有直通时再直接问一次网站端口。
        """
        deadline = self.host.clock() + RELOAD_WAIT_SECONDS
        site = f"{LOOPBACK}:{config['site_port']}"
        while True:
            live = (site in nginx_listeners(self.host)) == bool(config["passthrough"])
            result = probe(self.host, config) if live else {
                "ok": False, "index": 0, "unknown": 0, "error": "nginx 的新配置还没生效（网站端口的监听没跟上）"}
            if result["ok"] and config["passthrough"]:
                direct = probe(self.host, config, config["site_port"])
                if not direct["ok"]:
                    result = {**direct, "error": "网站端口直接问不对" + (f"：{direct['error']}" if direct["error"] else "")}
            if result["ok"] or self.host.clock() >= deadline:
                return result
            self.host.sleep(0.25)

    def _wait_no_public_listeners(self) -> list[str]:
        """reload 后旧 worker 退出之前还握着旧的监听（比如 apt 刚装好时默认站点的 80）：等它们放下再判断。"""
        deadline = self.host.clock() + RELOAD_WAIT_SECONDS
        while True:
            exposed = public_listeners(nginx_listeners(self.host))
            if not exposed or self.host.clock() >= deadline:
                return exposed
            self.host.sleep(0.25)

    def _wait_closed(self, port: int) -> None:
        """停用后等 nginx 放下前门的端口（reload 是异步的），免得紧接着看状态还以为在听。"""
        deadline = self.host.clock() + RELOAD_WAIT_SECONDS
        while f"{LOOPBACK}:{port}" in nginx_listeners(self.host) and self.host.clock() < deadline:
            self.host.sleep(0.25)

    def check_passthrough(self, target: dict[str, Any]) -> None:
        """直通的域名不能是 Reality 认的（那是代理本身），后端不能是本机，网站要挪去的端口没被别人占着。"""
        taken = reality_server_names(self.paths) & {entry["sni"] for entry in target["passthrough"]}
        if taken:
            raise FrontdoorError(f"{', '.join(sorted(taken))} 是 Reality 认的域名，不能直通。")
        for entry in target["passthrough"]:
            if self.host.is_local(entry["upstream"].rsplit(":", 1)[0]):
                raise FrontdoorError(f"直通后端 {entry['upstream']} 是本机地址：本机的服务不能经直通露到公网。")
        others = port_taken_by_others(self.host, target["site_port"])
        if others:
            raise FrontdoorError(f"网站要挪去的端口 {target['site_port']} 已经有别的程序在听（{', '.join(others)}）。",
                                 "frontdoor_port_taken")

    def check_exclusive(self, target: dict[str, Any]) -> None:
        """只走前门之前：客户端得都能从 443 进来，不然关掉各自的公网口就把它们关在门外了。"""
        if not reality_uses(self.paths, target["listen_port"]):
            raise FrontdoorError("Reality 的伪装目标还不是前门：先执行 debian_vless_manager.sh set-public-frontdoor。",
                                 "frontdoor_not_ready")
        if _enabled_port(self.paths.wstunnel) is not None and not wstunnel_behind_frontdoor(self.paths):
            raise FrontdoorError("wstunnel 还在对公网监听：先把它改成只听本机（盒子换成 wss://域名:443 之后）。",
                                 "frontdoor_not_ready")

    def follow_firewall(self) -> None:
        """“只走前门”变了：按端口清单重新生成并确认主防火墙（订阅下载跟着开关）。

        主防火墙没在跑时什么也不做——以后启用时会按清单来。
        """
        if self.host.run(["nft", "list", "table", "inet", "server_kit_filter"], timeout=10).returncode != 0:
            return
        self.host.must(["bash", self.host.security_manager, "refresh-ports", "--quiet"], "刷新端口清单失败", timeout=120)
        self.host.must(["bash", self.host.firewall_manager, "apply", "--yes"], "主防火墙候选规则应用失败", timeout=180)
        try:
            self.host.must(["bash", self.host.firewall_manager, "confirm", "--yes"], "主防火墙规则确认失败", timeout=120)
        except FrontdoorError:
            self.host.run(["bash", self.host.firewall_manager, "rollback"], timeout=120)
            raise

    def change(self, operation: str, request: dict[str, Any]) -> dict[str, Any]:
        current = load_config(self.paths)
        expected = request.get("revision", "")
        if expected and expected != revision_of(current):
            raise FrontdoorError("配置已被其他会话修改，请刷新后重试。", "frontdoor_stale")
        target = dict(current)
        if operation == "configure":
            params = request.get("config", {})
            if not isinstance(params, dict):
                raise FrontdoorError("配置参数无效。")
            target.update(params)
            target["enabled"] = True
        elif operation == "apply":
            # 只按现有事实重新生成（别的服务启停、换端口之后让分流跟上）。
            if not current["enabled"]:
                raise FrontdoorError("前门没有启用。")
        elif operation == "disable":
            if current["exclusive"]:
                raise FrontdoorError("现在是“只走前门”：先把它关掉（configure 传 exclusive: false），再停用前门。",
                                     "frontdoor_in_use")
            target["enabled"] = False
        else:
            raise FrontdoorError("前门动作未登记。")
        target = normalize_config(target)
        uses_old = current["enabled"] and reality_uses(self.paths, current["listen_port"])
        if uses_old and (not target["enabled"] or target["listen_port"] != current["listen_port"]):
            # Reality 每条连接都要连伪装目标：前门没了或换了端口，代理本身也就断了。
            raise FrontdoorError(
                "Reality 的伪装目标正指着前门：先把伪装站改回去（debian_vless_manager.sh set-public-sni），"
                "再停用前门或换端口。", "frontdoor_in_use",
            )
        if target["exclusive"] and not current["exclusive"]:
            self.check_exclusive(target)
        if current["enabled"] and not target["enabled"] and wstunnel_behind_frontdoor(self.paths):
            raise FrontdoorError(
                "wstunnel 只听本机、客户端全靠前门转进来：先把它改回对公网监听，再停用前门。", "frontdoor_in_use",
            )
        if target["enabled"]:
            cert, key = cert_paths(target)
            if not cert.is_file() or not key.is_file():
                raise FrontdoorError(f"找不到证书 {cert} 或私钥 {key}。", "frontdoor_cert_missing")
            if target.get("site_root") and not Path(target["site_root"]).is_dir():
                raise FrontdoorError("找不到 site_root 网站目录。")
        if target["enabled"] and target["passthrough"]:
            self.check_passthrough(target)
        nginx_was_active = nginx_installed(self.host) and service_active(self.host)
        if target["enabled"]:
            self.ensure_nginx()
            if target["passthrough"]:
                self.ensure_stream_module()
                if not stream_module_has_realip(self.paths):
                    raise FrontdoorError("这台机器的 nginx stream 模块不带 realip，不支持按域名直通。",
                                         "frontdoor_not_supported")
        # Debian 的默认站点（公网 80）不放回快照：前门这台 nginx 永远不该有它，留着还会挡住证书续期（certbot 要占 80）。
        snapshot = Snapshot.take([self.paths.config, self.paths.site, self.paths.stream, self.paths.renewal_hook,
                                  self.paths.nginx_dropin])
        try:
            _atomic_write(self.paths.config, config_text(target), 0o644)
            if target["enabled"]:
                self.ensure_pages(target)
                _atomic_write(self.paths.site, render_site(target, self.paths), 0o644)
                if target["passthrough"]:
                    _atomic_write(self.paths.stream, render_stream(target), 0o644)
                elif self.paths.stream.exists():
                    self.paths.stream.unlink()
                # Debian 自带的默认站点听着公网 80，前门这台 nginx 不该有它。
                if self.paths.nginx_default_site.is_symlink() or self.paths.nginx_default_site.exists():
                    self.paths.nginx_default_site.unlink()
                self.sync_nginx_dropin(True)
                self._reload()
                result = self._wait_probe(target)
                if not result["ok"]:
                    raise FrontdoorError(
                        f"前门没有按预期应答（首页 {result['index']}，未知路径 {result['unknown']}"
                        f"{'，' + result['error'] if result['error'] else ''}）。", "frontdoor_probe_failed",
                    )
                exposed = self._wait_no_public_listeners()
                if exposed:
                    raise FrontdoorError(
                        f"nginx 还在公网地址上听（{', '.join(exposed)}）：前门这台 nginx 只该听本机，"
                        "先去掉 /etc/nginx 里别的站点。", "frontdoor_public_listener",
                    )
                self.sync_renewal_hook(target)
                if target["exclusive"] != current["exclusive"]:
                    self.follow_firewall()
                elif target["passthrough"] != current["passthrough"] or target["site_port"] != current["site_port"]:
                    # 端口清单要写上网站挪去的端口和直通；只是清单，防火墙不变，刷不成也不算这次失败
                    refreshed = self.host.run(["bash", self.host.security_manager, "refresh-ports", "--quiet"], timeout=120)
                    if refreshed.returncode != 0:
                        print("frontdoor: 端口清单没刷新成功，下次刷新时会跟上。", file=sys.stderr)
            else:
                self.sync_renewal_hook(target)
                self.sync_nginx_dropin(False)
                for generated in (self.paths.site, self.paths.stream):
                    if generated.exists():
                        generated.unlink()
                if nginx_installed(self.host) and service_active(self.host):
                    self.host.must([self.host.nginx, "-t", "-q"], "nginx 配置检查没通过")
                    self.host.must([self.host.systemctl, "reload", "nginx.service"], "nginx 重新加载失败", timeout=60)
                    self._wait_closed(current["listen_port"])
                    self._wait_closed(current["site_port"])
        except Exception:
            snapshot.restore()
            self.host.run([self.host.systemctl, "daemon-reload"], timeout=60)
            if not nginx_was_active and not current["enabled"]:
                # 首次启用、原来没在跑（多半是这次才装的）：停掉并取消开机自启，不留下任何监听。
                # 前门已经在用时绝不停它：可能正赶上它被自动拉起的那两秒，停了 Reality 和救援通道就全断。
                self.host.run([self.host.systemctl, "disable", "--now", "nginx.service"], timeout=60)
            elif nginx_installed(self.host) and service_active(self.host):
                if self.host.run([self.host.nginx, "-t", "-q"], timeout=30).returncode == 0:
                    self.host.run([self.host.systemctl, "reload", "nginx.service"], timeout=60)
            if target["exclusive"] != current["exclusive"]:
                # 防火墙可能已经按新的事实改了一半：按放回的事实再收敛一次。
                try:
                    self.follow_firewall()
                except FrontdoorError as error:
                    print(f"frontdoor: 恢复后主防火墙没能跟上：{error}", file=sys.stderr)
            raise
        return build_status(self.paths, self.host)


def _emit_error(error: FrontdoorError) -> None:
    print(f"FRONTDOOR_ERROR:{error.code}:{error}", file=sys.stderr)


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    commands = parser.add_subparsers(dest="command", required=True)
    commands.add_parser("status")
    probe_command = commands.add_parser("probe", help="检查前门的首页与未知令牌路径")
    probe_command.add_argument("--reality-port", type=int, help="从指定的本机 Reality 入口验证")
    change = commands.add_parser("change")
    change.add_argument("operation", choices=("configure", "apply", "disable"))
    args = parser.parse_args(argv)
    paths = Paths.from_env()
    host = Host.from_env()
    try:
        if args.command == "status":
            print(json.dumps(build_status(paths, host), ensure_ascii=False, separators=(",", ":")))
            return 0
        if args.command == "probe":
            config = load_config(paths)
            if not config["enabled"]:
                raise FrontdoorError("前门没有启用。", "frontdoor_disabled")
            if args.reality_port is None:
                result = probe(host, config)
            else:
                host.fetch = lambda port, name, path: fetch_status(port, name, path, proxy_header=False)
                deadline = host.clock() + 10
                while True:
                    result = probe(host, config, args.reality_port)
                    if result["ok"] or host.clock() >= deadline:
                        break
                    host.sleep(0.5)
            print(json.dumps(result, ensure_ascii=False, separators=(",", ":")))
            return 0 if result["ok"] else 1
        request = json.loads(sys.stdin.read() or "{}")
        if not isinstance(request, dict):
            raise FrontdoorError("请求格式无效。")
        actor = request.get("actor", "")
        if not isinstance(actor, str) or not ACTOR_PATTERN.fullmatch(actor):
            raise FrontdoorError("操作账号格式不正确。")
        result = Applier(paths, host).change(args.operation, request)
        print(json.dumps(result, ensure_ascii=False, separators=(",", ":")))
        return 0
    except FrontdoorError as error:
        _emit_error(error)
        return 1


if __name__ == "__main__":
    raise SystemExit(main())
