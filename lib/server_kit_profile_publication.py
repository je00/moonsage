"""从 AWG 登记和发布条目生成签名档案。"""

from __future__ import annotations

import base64
import dataclasses
import hashlib
import hmac
import json
import os
import shlex
import sys
import time
from pathlib import Path
from urllib.parse import quote

try:
    from .server_kit_client_profile import CONTENT_TYPE, ProfileError, build_profile, download_name, render
    from .server_kit_frontdoor import public_base
    from .server_kit_home_lan import Context, HomeLanError, load_config, resolve
    from .server_kit_profile_tokens import DOWNLOAD_NAME, TokenStateError, payload_name, pending
    from .server_kit_subscription_rules import profile_doh
    from .server_kit_wstunnel import Paths, client_profile_tcp
except ImportError:
    from server_kit_client_profile import CONTENT_TYPE, ProfileError, build_profile, download_name, render
    from server_kit_frontdoor import public_base
    from server_kit_home_lan import Context, HomeLanError, load_config, resolve
    from server_kit_profile_tokens import DOWNLOAD_NAME, TokenStateError, payload_name, pending
    from server_kit_subscription_rules import profile_doh
    from server_kit_wstunnel import Paths, client_profile_tcp


def load_psks(path: Path) -> dict[str, bytes]:
    try:
        lines = path.read_text(encoding="utf-8").splitlines()
    except (OSError, UnicodeError):
        raise ProfileError("无法读取 AWG 凭据表。") from None
    keys = {}
    for line in lines:
        if not line:
            continue
        fields = line.split("\t")
        try:
            node = fields[0]
            download_name(node)
            key = base64.b64decode(fields[2], validate=True)
            if len(fields) != 4 or fields[3] != "client" or len(key) != 32 or not any(key) or node in keys:
                raise ValueError()
        except (ValueError, IndexError):
            raise ProfileError("AWG 凭据表含有无效或重复的预共享密钥记录。") from None
        keys[node] = key
    return keys


def signed_profile(content: bytes, psk: bytes) -> bytes:
    key = hmac.digest(psk, b"moonsage-profile-mac-v1", "sha256")
    document = {"format": "moonsage-profile-file-v1", "profile": content.decode("utf-8"),
                "mac": hmac.new(key, content, "sha256").hexdigest()}
    return (json.dumps(document, ensure_ascii=False) + "\n").encode("utf-8")


def path_component(token: str, name: str) -> str:
    return f"{hashlib.sha256(token.encode('ascii')).hexdigest()}-{name}"


def panel_address(path: Path) -> str | None:
    try:
        lines = path.read_text(encoding="utf-8").splitlines()
    except FileNotFoundError:
        return None
    values = {}
    for line in lines:
        key, delimiter, value = line.partition("=")
        if delimiter and key in {"MANAGEMENT_ENABLED", "MANAGEMENT_AWG_IP", "MANAGEMENT_PORT"}:
            parts = shlex.split(value)
            if len(parts) == 1:
                values[key] = parts[0]
    if values.get("MANAGEMENT_ENABLED") != "yes":
        return None
    return f"http://{values.get('MANAGEMENT_AWG_IP', '')}:{values.get('MANAGEMENT_PORT', '')}"


def _write(path: Path, data: bytes) -> None:
    fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
    with os.fdopen(fd, "wb") as stream:
        stream.write(data)
        stream.flush()
        os.fsync(stream.fileno())


def publish_profiles(args, peers, downloads, token_for, *, awg_endpoint, awg_network, vps_ipv4,
                     host_mappings, node_domains, address_domains, rules):
    if not peers:
        return []
    strict = args.awg_credentials is not None
    offline = args.publication_mode == "offline"

    def warn(message):
        print(f"警告：{message}", file=sys.stderr)

    try:
        if args.awg_context is None:
            raise ProfileError("缺少 AWG 登记上下文")
        context = json.loads(args.awg_context.read_text(encoding="utf-8"))
        panel = panel_address(args.management)
    except (OSError, ValueError) as error:
        if strict:
            raise ProfileError("无法读取档案生成所需的 AWG 或面板配置。") from error
        warn(f"AWG 登记上下文读不出来（{error}），这次不发客户端档案（订阅照发）")
        return []
    psks = load_psks(args.awg_credentials) if strict else {}
    tcp = client_profile_tcp(dataclasses.replace(Paths.from_env(need_server_binary=False), awg_state=args.awg_state), awg_endpoint)
    try:
        home, warnings = resolve(load_config(args.home_lan), Context(dict(peers), node_domains, address_domains, awg_network))
    except HomeLanError as error:
        home, warnings = None, [f"{error}档案这次不带在家直连"]
    for message in warnings:
        warn(f"在家直连：{message}")
    try:
        tokens = {} if offline else pending(args.profile_tokens, time.time(), args.one_time_state_dir)
    except TokenStateError as error:
        if strict:
            raise
        warn(f"{error}，这次不发一次性档案（订阅和常规档案照发）")
        tokens = {}
    entries = {entry["peer_name"]: entry for entry in downloads}
    one_time = []
    for name, address in peers:
        entry = entries.get(name)
        if entry is None and not (strict or args.profiles_only):
            continue
        if entry is None:
            entry = {"peer_name": name, "node_kind": "amneziawg", "token": token_for(name)}
            downloads.append(entry)
        filename = download_name(name)
        base = None if offline else f"{public_base(args.server_address, args.port)}/{entry['token']}/"
        try:
            content = render(build_profile(
                node=name, address=address, context=context, tcp=tcp,
                subscription_url=base + quote(entry["download_name"], safe="") if base and "download_name" in entry else None,
                profile_url=base + quote(filename, safe="") if base else None,
                vps_ipv4=vps_ipv4, hosts=host_mappings, home=home, panel_url=panel,
                doh=profile_doh(rules),
            ))
            if strict and name not in psks:
                raise ProfileError("节点缺少预共享密钥")
            payload = signed_profile(content, psks[name]) if strict else content
        except ProfileError as error:
            if strict:
                raise ProfileError(f"节点 {name} 的档案无法发布：{error}") from error
            warn(f"节点 {name} 的客户端档案无法生成（{error}），这次不发它的档案（订阅照发）")
            continue
        disk_name = path_component(entry["token"], filename) if strict and not offline else filename
        try:
            _write(args.staging_dir / disk_name, payload)
        except FileExistsError:
            if strict:
                raise
            warn(f"发布目录里已有 {filename}，这份不发")
            continue
        entry["profile"] = {"download_name": filename, "payload_path": str(args.final_dir / disk_name),
                            "content_type": CONTENT_TYPE, "sha256": hashlib.sha256(content).hexdigest(),
                            "file_size": len(content)}
        if strict:
            entry["profile"]["signed_profile"] = True
        if name in tokens:
            once = tokens[name]
            once_name = path_component(entry["token"] + once["token"], filename) if strict else payload_name(name)
            try:
                _write(args.staging_dir / once_name, payload)
            except FileExistsError:
                if strict:
                    raise
                warn(f"发布目录里已有 {once_name}，这份不发")
                continue
            one_time.append({"content_type": CONTENT_TYPE, "peer_name": name, "token": once["token"],
                             "expires_epoch": once["expires_epoch"], "download_name": DOWNLOAD_NAME,
                             "payload_path": str(args.final_dir / once_name)})
            if strict:
                one_time[-1]["signed_profile"] = True
    return one_time
